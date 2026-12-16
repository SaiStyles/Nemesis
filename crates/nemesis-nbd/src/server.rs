use crate::protocol::*;
use crate::store::{BlockStore, SECTOR_SIZE};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const MAX_BLOCK_IO_LEN: u32 = 32 * 1024 * 1024;
const PREFERRED_BLOCK_SIZE: u32 = 4096;

#[derive(Debug, Clone)]
pub struct NbdServerOptions {
    pub export_name: String,
    /// Optional fault trigger: freeze immediately BEFORE executing `NBD_CMD_FLUSH` at this 1-based flush count.
    pub freeze_before_flush: Option<u64>,
}

impl Default for NbdServerOptions {
    fn default() -> Self {
        Self {
            export_name: "main".to_string(),
            freeze_before_flush: None,
        }
    }
}

pub struct NbdServerHandle {
    socket_path: PathBuf,
    store: Option<Arc<Mutex<BlockStore>>>,
    frozen: Arc<AtomicBool>,
    freeze_notified: Arc<Notify>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl NbdServerHandle {
    pub async fn start(
        socket_path: PathBuf,
        store: BlockStore,
        opts: NbdServerOptions,
    ) -> Result<Self> {
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("failed to bind NBD unix socket {}", socket_path.display()))?;

        let store = Arc::new(Mutex::new(store));
        let frozen = Arc::new(AtomicBool::new(false));
        let freeze_notified = Arc::new(Notify::new());
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let store_bg = Arc::clone(&store);
        let frozen_bg = Arc::clone(&frozen);
        let freeze_notified_bg = Arc::clone(&freeze_notified);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        debug!("NBD server shutting down");
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _addr)) => {
                                let store_conn = Arc::clone(&store_bg);
                                let frozen_conn = Arc::clone(&frozen_bg);
                                let notify_conn = Arc::clone(&freeze_notified_bg);
                                let opts_conn = opts.clone();
                                if let Err(e) = handle_connection(
                                    stream,
                                    store_conn,
                                    frozen_conn,
                                    notify_conn,
                                    opts_conn,
                                ).await {
                                    debug!("NBD client disconnected: {e:#}");
                                }
                            }
                            Err(e) => {
                                warn!("NBD accept error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            store: Some(store),
            frozen,
            freeze_notified,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn store(&self) -> Arc<Mutex<BlockStore>> {
        Arc::clone(self.store.as_ref().expect("store already taken"))
    }

    /// Atomically freeze the NBD server so no further disk writes or flushes can mutate state.
    pub fn freeze(&self) {
        self.frozen.store(true, Ordering::SeqCst);
        self.freeze_notified.notify_waiters();
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::SeqCst)
    }

    pub async fn wait_until_frozen(&self) {
        while !self.is_frozen() {
            self.freeze_notified.notified().await;
        }
    }

    pub async fn shutdown(mut self) -> Result<BlockStore> {
        self.freeze();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
        let store_arc = self
            .store
            .take()
            .ok_or_else(|| anyhow::anyhow!("BlockStore already taken"))?;
        let store = Arc::try_unwrap(store_arc)
            .map_err(|_| anyhow::anyhow!("BlockStore still referenced during shutdown"))?
            .into_inner()
            .map_err(|_| anyhow::anyhow!("BlockStore mutex poisoned"))?;
        Ok(store)
    }
}

impl Drop for NbdServerHandle {
    fn drop(&mut self) {
        self.frozen.store(true, Ordering::SeqCst);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn write_opt_reply(
    stream: &mut UnixStream,
    opt: u32,
    reply_type: u32,
    payload: &[u8],
) -> Result<()> {
    let mut hdr = [0u8; 20];
    hdr[0..8].copy_from_slice(&NBD_REP_MAGIC.to_be_bytes());
    hdr[8..12].copy_from_slice(&opt.to_be_bytes());
    hdr[12..16].copy_from_slice(&reply_type.to_be_bytes());
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&hdr).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn write_simple_reply(
    stream: &mut UnixStream,
    error: u32,
    handle: u64,
    data: Option<&[u8]>,
) -> Result<()> {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
    hdr[4..8].copy_from_slice(&error.to_be_bytes());
    hdr[8..16].copy_from_slice(&handle.to_be_bytes());
    stream.write_all(&hdr).await?;
    if let Some(bytes) = data {
        stream.write_all(bytes).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn handle_connection(
    mut stream: UnixStream,
    store: Arc<Mutex<BlockStore>>,
    frozen: Arc<AtomicBool>,
    freeze_notified: Arc<Notify>,
    opts: NbdServerOptions,
) -> Result<()> {
    let export_size = {
        let guard = store.lock().unwrap();
        guard.size_bytes()
    };

    // 1. Server handshake greeting (18 bytes)
    let mut greet = [0u8; 18];
    greet[0..8].copy_from_slice(&NBD_MAGIC.to_be_bytes());
    greet[8..16].copy_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
    let server_flags = NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES;
    greet[16..18].copy_from_slice(&server_flags.to_be_bytes());
    stream.write_all(&greet).await?;
    stream.flush().await?;

    // 2. Client flags (4 bytes)
    let mut cflags_buf = [0u8; 4];
    stream.read_exact(&mut cflags_buf).await?;
    let client_flags = u32::from_be_bytes(cflags_buf);
    if (client_flags & NBD_FLAG_C_FIXED_NEWSTYLE) == 0 {
        bail!("NBD client did not negotiate FIXED_NEWSTYLE: 0x{client_flags:x}");
    }
    let no_zeroes = (client_flags & NBD_FLAG_C_NO_ZEROES) != 0;

    // 3. Option haggling loop
    loop {
        let mut opt_hdr = [0u8; 16];
        stream.read_exact(&mut opt_hdr).await?;
        let magic = u64::from_be_bytes(opt_hdr[0..8].try_into().unwrap());
        let opt = u32::from_be_bytes(opt_hdr[8..12].try_into().unwrap());
        let data_len = u32::from_be_bytes(opt_hdr[12..16].try_into().unwrap());
        if magic != NBD_OPT_MAGIC {
            bail!("invalid NBD option magic: 0x{magic:x}");
        }
        if data_len > 65536 {
            bail!("NBD option payload too large: {data_len}");
        }
        let mut payload = vec![0u8; data_len as usize];
        if data_len > 0 {
            stream.read_exact(&mut payload).await?;
        }

        match opt {
            NBD_OPT_ABORT => {
                let _ = write_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await;
                return Ok(());
            }
            NBD_OPT_LIST => {
                let name = opts.export_name.as_bytes();
                let mut rep = Vec::with_capacity(4 + name.len());
                rep.extend_from_slice(&(name.len() as u32).to_be_bytes());
                rep.extend_from_slice(name);
                write_opt_reply(&mut stream, opt, NBD_REP_SERVER, &rep).await?;
                write_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
            }
            NBD_OPT_EXPORT_NAME => {
                let mut resp = Vec::with_capacity(134);
                resp.extend_from_slice(&export_size.to_be_bytes());
                resp.extend_from_slice(&DEFAULT_TRANSMISSION_FLAGS.to_be_bytes());
                if !no_zeroes {
                    resp.extend_from_slice(&[0u8; 124]);
                }
                stream.write_all(&resp).await?;
                stream.flush().await?;
                break;
            }
            NBD_OPT_INFO | NBD_OPT_GO => {
                // Validate payload minimum: 4B export name len + name + 2B info request count
                if payload.len() < 6 {
                    write_opt_reply(&mut stream, opt, NBD_REP_ERR_INVALID, &[]).await?;
                    continue;
                }
                let name_len = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
                if payload.len() < 4 + name_len + 2 {
                    write_opt_reply(&mut stream, opt, NBD_REP_ERR_INVALID, &[]).await?;
                    continue;
                }

                // Always reply with NBD_INFO_EXPORT (0)
                let mut info_export = [0u8; 12];
                info_export[0..2].copy_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
                info_export[2..10].copy_from_slice(&export_size.to_be_bytes());
                info_export[10..12].copy_from_slice(&DEFAULT_TRANSMISSION_FLAGS.to_be_bytes());
                write_opt_reply(&mut stream, opt, NBD_REP_INFO, &info_export).await?;

                // Always reply with NBD_INFO_BLOCK_SIZE (3): min=512, pref=4096, max=32MB
                let mut info_bs = [0u8; 14];
                info_bs[0..2].copy_from_slice(&NBD_INFO_BLOCK_SIZE.to_be_bytes());
                info_bs[2..6].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
                info_bs[6..10].copy_from_slice(&PREFERRED_BLOCK_SIZE.to_be_bytes());
                info_bs[10..14].copy_from_slice(&MAX_BLOCK_IO_LEN.to_be_bytes());
                write_opt_reply(&mut stream, opt, NBD_REP_INFO, &info_bs).await?;

                write_opt_reply(&mut stream, opt, NBD_REP_ACK, &[]).await?;
                if opt == NBD_OPT_GO {
                    break;
                }
            }
            NBD_OPT_STRUCTURED_REPLY | NBD_OPT_EXTENDED_HEADERS => {
                write_opt_reply(&mut stream, opt, NBD_REP_ERR_UNSUP, &[]).await?;
            }
            _ => {
                write_opt_reply(&mut stream, opt, NBD_REP_ERR_UNSUP, &[]).await?;
            }
        }
    }

    // 4. Transmission phase (sequential per-connection processing guarantees strict FLUSH ordering)
    let mut seen_flushes: u64 = 0;
    loop {
        if frozen.load(Ordering::SeqCst) {
            return Ok(());
        }

        let mut req_hdr = [0u8; 28];
        if let Err(e) = stream.read_exact(&mut req_hdr).await {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                return Ok(());
            }
            return Err(e.into());
        }

        let magic = u32::from_be_bytes(req_hdr[0..4].try_into().unwrap());
        if magic != NBD_REQUEST_MAGIC {
            bail!("invalid NBD request magic: 0x{magic:x}");
        }
        let flags = u16::from_be_bytes(req_hdr[4..6].try_into().unwrap());
        let cmd = u16::from_be_bytes(req_hdr[6..8].try_into().unwrap());
        let handle = u64::from_be_bytes(req_hdr[8..16].try_into().unwrap());
        let offset = u64::from_be_bytes(req_hdr[16..24].try_into().unwrap());
        let length = u32::from_be_bytes(req_hdr[24..28].try_into().unwrap());
        let fua = (flags & NBD_CMD_FLAG_FUA) != 0;

        let mut write_buf = if cmd == NBD_CMD_WRITE {
            if length > MAX_BLOCK_IO_LEN {
                bail!("NBD_CMD_WRITE exceeds max block size: {length}");
            }
            let mut b = vec![0u8; length as usize];
            stream.read_exact(&mut b).await?;
            Some(b)
        } else {
            None
        };

        // Re-check freeze BEFORE mutating store
        if frozen.load(Ordering::SeqCst) {
            return Ok(());
        }

        match cmd {
            NBD_CMD_DISC => return Ok(()),
            NBD_CMD_READ => {
                let res = {
                    let mut guard = store.lock().unwrap();
                    guard.read(offset, length)
                };
                match res {
                    Ok(data) => write_simple_reply(&mut stream, NBD_OK, handle, Some(&data)).await?,
                    Err(_) => write_simple_reply(&mut stream, NBD_EINVAL, handle, None).await?,
                }
            }
            NBD_CMD_WRITE => {
                let data = write_buf.take().unwrap_or_default();
                let res = {
                    let mut guard = store.lock().unwrap();
                    guard.write(offset, &data, fua)
                };
                match res {
                    Ok(()) => write_simple_reply(&mut stream, NBD_OK, handle, None).await?,
                    Err(_) => write_simple_reply(&mut stream, NBD_EINVAL, handle, None).await?,
                }
            }
            NBD_CMD_FLUSH => {
                seen_flushes += 1;
                if let Some(target_flush) = opts.freeze_before_flush {
                    if seen_flushes == target_flush {
                        // Power cuts RIGHT BEFORE this FLUSH reaches durable media!
                        frozen.store(true, Ordering::SeqCst);
                        freeze_notified.notify_waiters();
                        return Ok(());
                    }
                }
                {
                    let mut guard = store.lock().unwrap();
                    guard.flush();
                }
                write_simple_reply(&mut stream, NBD_OK, handle, None).await?;
            }
            NBD_CMD_WRITE_ZEROES => {
                let res = {
                    let mut guard = store.lock().unwrap();
                    guard.write_zeroes(offset, length, fua)
                };
                match res {
                    Ok(()) => write_simple_reply(&mut stream, NBD_OK, handle, None).await?,
                    Err(_) => write_simple_reply(&mut stream, NBD_EINVAL, handle, None).await?,
                }
            }
            NBD_CMD_TRIM => {
                let res = {
                    let mut guard = store.lock().unwrap();
                    guard.trim(offset, length, fua)
                };
                match res {
                    Ok(()) => write_simple_reply(&mut stream, NBD_OK, handle, None).await?,
                    Err(_) => write_simple_reply(&mut stream, NBD_EINVAL, handle, None).await?,
                }
            }
            _ => {
                write_simple_reply(&mut stream, NBD_EINVAL, handle, None).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crash::{apply_crash, CowDiskPatch, CrashPolicy, ExplicitOpAction, OpCrashAction};
    use crate::store::BaseDisk;

    #[test]
    fn fua_persists_only_itself_and_prevents_stale_non_fua_clobber() {
        let base = BaseDisk::zeroed(16 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base);

        // Non-FUA write #1 to sector 0 = 0xAA, sector 1 = 0xBB
        store.write(0, &[0xAA; SECTOR_SIZE], false).unwrap();
        store.write(SECTOR_SIZE as u64, &[0xBB; SECTOR_SIZE], false).unwrap();

        // FUA write #3 overwrites sector 0 = 0xCC (must NOT flush sector 1!)
        store.write(0, &[0xCC; SECTOR_SIZE], true).unwrap();

        // Power cut dropping all unflushed writes:
        // Sector 0 MUST be 0xCC (FUA survived), Sector 1 MUST be 0x00 (unrelated non-FUA dropped!)
        let crashed = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            42,
        );
        assert_eq!(crashed.snapshot.read_sector(0), [0xCC; SECTOR_SIZE]);
        assert_eq!(crashed.snapshot.read_sector(1), [0x00; SECTOR_SIZE]);

        // Even if write #1 is kept during ReorderSubset or flushed later, it MUST NOT clobber newer FUA write #3!
        let reordered = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::ReorderSubset { keep_prob_pct: 100 },
            42,
        );
        assert_eq!(reordered.snapshot.read_sector(0), [0xCC; SECTOR_SIZE]);
        assert_eq!(reordered.snapshot.read_sector(1), [0xBB; SECTOR_SIZE]);

        // Flush now: sector 0 MUST stay 0xCC, sector 1 becomes 0xBB
        store.flush();
        assert_eq!(store.durable_snapshot().read_sector(0), [0xCC; SECTOR_SIZE]);
        assert_eq!(store.durable_snapshot().read_sector(1), [0xBB; SECTOR_SIZE]);
    }

    #[test]
    fn crash_amnesia_is_bit_exact_deterministic_and_patch_roundtrips() {
        let base = BaseDisk::zeroed(128 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base.clone());

        // Flushed baseline
        store.write(0, &[0x11; 4096], false).unwrap();
        store.flush();

        // Unflushed multi-sector writes
        for i in 1..10u64 {
            let payload = vec![(i as u8) + 0x20; 4096];
            store.write(i * 4096, &payload, false).unwrap();
        }

        let policy = CrashPolicy::TornWrite {
            keep_prob_pct: 60,
            tear_prob_pct: 50,
        };
        let r1 = apply_crash(store.durable_snapshot(), store.volatile_ops(), &policy, 987654);
        let r2 = apply_crash(store.durable_snapshot(), store.volatile_ops(), &policy, 987654);
        assert_eq!(r1.post_crash_disk_sha256, r2.post_crash_disk_sha256);
        assert_eq!(r1.decisions.len(), r2.decisions.len());

        // Flushed baseline sector 0..8 must be untouched
        for s in 0..8u64 {
            assert_eq!(r1.snapshot.read_sector(s), [0x11; SECTOR_SIZE]);
        }

        // CowDiskPatch roundtrip produces bit-identical SHA-256
        let patch = CowDiskPatch::from_snapshot(&r1.snapshot).unwrap();
        let restored = patch.apply_to_base(base).unwrap();
        assert_eq!(restored.disk_sha256(), r1.post_crash_disk_sha256);
    }

    #[test]
    fn explicit_mask_supports_exact_sector_tearing() {
        let base = BaseDisk::zeroed(16 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base);
        store.write(0, &[0x55; 4096], false).unwrap(); // op_seq = 1, 8 sectors

        let policy = CrashPolicy::ExplicitMask {
            actions: vec![ExplicitOpAction {
                op_seq: 1,
                action: OpCrashAction::KeepSectors {
                    indices: vec![0, 1, 2],
                },
            }],
        };
        let out = apply_crash(store.durable_snapshot(), store.volatile_ops(), &policy, 0);
        assert_eq!(out.volatile_ops_torn, 1);
        assert_eq!(out.snapshot.read_sector(0), [0x55; SECTOR_SIZE]);
        assert_eq!(out.snapshot.read_sector(2), [0x55; SECTOR_SIZE]);
        assert_eq!(out.snapshot.read_sector(3), [0x00; SECTOR_SIZE]);
        assert_eq!(out.snapshot.read_sector(7), [0x00; SECTOR_SIZE]);
    }

    #[tokio::test]
    async fn nbd_unix_socket_handshake_and_rw_flush_roundtrip() {
        let base = BaseDisk::zeroed(32 * SECTOR_SIZE).unwrap();
        let store = BlockStore::new(base);
        let sock = std::env::temp_dir().join(format!("nemesis-nbd-test-{}.sock", std::process::id()));
        let handle = NbdServerHandle::start(sock.clone(), store, NbdServerOptions::default())
            .await
            .unwrap();

        let mut client = UnixStream::connect(&sock).await.unwrap();

        // Read 18-byte greeting
        let mut greet = [0u8; 18];
        client.read_exact(&mut greet).await.unwrap();
        assert_eq!(&greet[0..8], b"NBDMAGIC");
        assert_eq!(&greet[8..16], b"IHAVEOPT");

        // Send client flags (FIXED_NEWSTYLE | NO_ZEROES)
        client
            .write_all(&(NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES).to_be_bytes())
            .await
            .unwrap();

        // Probe EXTENDED_HEADERS (11) -> expect ERR_UNSUP
        let mut opt11 = [0u8; 16];
        opt11[0..8].copy_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
        opt11[8..12].copy_from_slice(&NBD_OPT_EXTENDED_HEADERS.to_be_bytes());
        client.write_all(&opt11).await.unwrap();
        let mut rep = [0u8; 20];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(u32::from_be_bytes(rep[12..16].try_into().unwrap()), NBD_REP_ERR_UNSUP);

        // Send NBD_OPT_GO ("main")
        let name = b"main";
        let mut go_payload = Vec::new();
        go_payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
        go_payload.extend_from_slice(name);
        go_payload.extend_from_slice(&0u16.to_be_bytes());
        let mut go_hdr = [0u8; 16];
        go_hdr[0..8].copy_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
        go_hdr[8..12].copy_from_slice(&NBD_OPT_GO.to_be_bytes());
        go_hdr[12..16].copy_from_slice(&(go_payload.len() as u32).to_be_bytes());
        client.write_all(&go_hdr).await.unwrap();
        client.write_all(&go_payload).await.unwrap();

        // Expect NBD_REP_INFO (EXPORT), NBD_REP_INFO (BLOCK_SIZE), NBD_REP_ACK
        let mut got_ack = false;
        let mut info_count = 0;
        while !got_ack {
            client.read_exact(&mut rep).await.unwrap();
            let rtype = u32::from_be_bytes(rep[12..16].try_into().unwrap());
            let rlen = u32::from_be_bytes(rep[16..20].try_into().unwrap()) as usize;
            let mut rdata = vec![0u8; rlen];
            if rlen > 0 {
                client.read_exact(&mut rdata).await.unwrap();
            }
            if rtype == NBD_REP_INFO {
                info_count += 1;
            } else if rtype == NBD_REP_ACK {
                got_ack = true;
            }
        }
        assert_eq!(info_count, 2);

        // Send WRITE 512 bytes of 0x77 at offset 0 (non-FUA)
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        req[6..8].copy_from_slice(&NBD_CMD_WRITE.to_be_bytes());
        req[8..16].copy_from_slice(&1u64.to_be_bytes());
        req[24..28].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
        client.write_all(&req).await.unwrap();
        client.write_all(&[0x77; SECTOR_SIZE]).await.unwrap();
        let mut srep = [0u8; 16];
        client.read_exact(&mut srep).await.unwrap();
        assert_eq!(u32::from_be_bytes(srep[4..8].try_into().unwrap()), NBD_OK);

        // Verify pending volatile = 1 before FLUSH
        {
            let guard = handle.store();
            let st = guard.lock().unwrap();
            assert_eq!(st.volatile_ops().len(), 1);
            assert_eq!(st.durable_snapshot().dirty_sector_count(), 0);
        }

        // Send FLUSH
        let mut flush_req = [0u8; 28];
        flush_req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        flush_req[6..8].copy_from_slice(&NBD_CMD_FLUSH.to_be_bytes());
        flush_req[8..16].copy_from_slice(&2u64.to_be_bytes());
        client.write_all(&flush_req).await.unwrap();
        client.read_exact(&mut srep).await.unwrap();
        assert_eq!(u32::from_be_bytes(srep[4..8].try_into().unwrap()), NBD_OK);

        // Send READ 512 bytes at offset 0
        let mut read_req = [0u8; 28];
        read_req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        read_req[6..8].copy_from_slice(&NBD_CMD_READ.to_be_bytes());
        read_req[8..16].copy_from_slice(&3u64.to_be_bytes());
        read_req[24..28].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
        client.write_all(&read_req).await.unwrap();
        client.read_exact(&mut srep).await.unwrap();
        assert_eq!(u32::from_be_bytes(srep[4..8].try_into().unwrap()), NBD_OK);
        let mut read_data = [0u8; SECTOR_SIZE];
        client.read_exact(&mut read_data).await.unwrap();
        assert_eq!(read_data, [0x77; SECTOR_SIZE]);

        // Disconnect
        let mut disc_req = [0u8; 28];
        disc_req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        disc_req[6..8].copy_from_slice(&NBD_CMD_DISC.to_be_bytes());
        client.write_all(&disc_req).await.unwrap();
        drop(client);

        let final_store = handle.shutdown().await.unwrap();
        assert_eq!(final_store.volatile_ops().len(), 0);
        assert_eq!(final_store.durable_snapshot().read_sector(0), [0x77; SECTOR_SIZE]);
        assert_eq!(final_store.metrics().flushes, 1);
    }

    #[test]
    fn trim_and_write_zeroes_respect_volatile_vs_fua_barriers() {
        let base = BaseDisk::from_bytes(vec![0xFF; 16 * SECTOR_SIZE]).unwrap();
        let mut store = BlockStore::new(base);

        // Non-FUA write_zeroes on sector 0, FUA write_zeroes on sector 1, non-FUA trim on sector 2
        store.write_zeroes(0, SECTOR_SIZE as u32, false).unwrap();
        store
            .write_zeroes(SECTOR_SIZE as u64, SECTOR_SIZE as u32, true)
            .unwrap();
        store
            .trim((2 * SECTOR_SIZE) as u64, SECTOR_SIZE as u32, false)
            .unwrap();

        // Live reads see zeroes on all 3 sectors
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap(), vec![0u8; SECTOR_SIZE]);
        assert_eq!(
            store.read(SECTOR_SIZE as u64, SECTOR_SIZE as u32).unwrap(),
            vec![0u8; SECTOR_SIZE]
        );
        assert_eq!(
            store
                .read((2 * SECTOR_SIZE) as u64, SECTOR_SIZE as u32)
                .unwrap(),
            vec![0u8; SECTOR_SIZE]
        );

        // Power-cut dropping all unflushed ops: ONLY FUA sector 1 remains zeroed; sectors 0 and 2 revert to 0xFF!
        let crashed = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            7,
        );
        assert_eq!(crashed.snapshot.read_sector(0), [0xFF; SECTOR_SIZE]);
        assert_eq!(crashed.snapshot.read_sector(1), [0x00; SECTOR_SIZE]);
        assert_eq!(crashed.snapshot.read_sector(2), [0xFF; SECTOR_SIZE]);
    }
}
