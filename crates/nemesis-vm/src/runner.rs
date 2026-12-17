use anyhow::{bail, Context, Result};
use nemesis_protocol::{
    DuckdbVerifyResult, GuestRequest, GuestResponse, KvSyncMode, KvVerifyResult, PackVerifyResult,
    ReadyInfo, RpcRequest, RpcResponse, SqliteVerifyResult, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixListener;
use tokio::process::{Child, Command};
use tokio::time::timeout_at;
use tracing::debug;

const MAX_UNIX_SOCK_LEN: usize = 104;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmAccel {
    /// Fast hardware-accelerated KVM microvm (~300ms boot).
    Kvm,
    /// Deterministic single-vCPU TCG with fixed icount shift=2 & pinned VM RTC (no /dev/kvm required).
    TcgIcount,
}

#[derive(Debug, Clone)]
pub struct GuestAssets {
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub base_ext4: PathBuf,
    pub tools_duckdb: PathBuf,
}

impl GuestAssets {
    pub fn from_cache_dir(cache_dir: &Path) -> Self {
        let guest = cache_dir.join("guest");
        Self {
            kernel: guest.join("vmlinuz-virt"),
            initramfs: guest.join("initramfs.cpio"),
            base_ext4: guest.join("base-ext4-32m.img"),
            tools_duckdb: guest.join("tools-duckdb.img"),
        }
    }

    pub fn validate_duckdb(&self) -> Result<()> {
        self.validate()?;
        if !self.tools_duckdb.is_file() {
            bail!(
                "missing DuckDB tools disk at {} — run `./scripts/build-guest.sh` first",
                self.tools_duckdb.display()
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (label, path) in [
            ("kernel", &self.kernel),
            ("initramfs", &self.initramfs),
            ("base_ext4", &self.base_ext4),
        ] {
            if !path.is_file() {
                bail!(
                    "missing guest asset `{label}` at {} — run `./scripts/build-guest.sh` first",
                    path.display()
                );
            }
        }
        Ok(())
    }
}

/// Optional virtual Ethernet port attached to the rootless `nemesis-net` L2 Unix-socket switch.
#[derive(Debug, Clone)]
pub struct VmNetConfig {
    pub socket: PathBuf,
    pub mac: [u8; 6],
    /// 1-based node ID (`1..=254`), configured inside guest as `10.77.0.<node_id>/24`.
    pub node_id: u8,
}

#[derive(Debug, Clone)]
pub struct VmConfig {
    pub qemu_bin: PathBuf,
    pub assets: GuestAssets,
    pub nbd_socket: PathBuf,
    /// Optional 2nd NBD data disk (`serial=nemesis-data2`, mounted at `/mnt/data2`, e.g., Litestream replica).
    pub extra_nbd_socket: Option<PathBuf>,
    pub ctl_socket: PathBuf,
    pub console_log: PathBuf,
    pub stderr_log: PathBuf,
    pub accel: VmAccel,
    pub memory_mb: u32,
    /// Optional read-only ext4 tools disk attached with `serial=nemesis-tools` -> `/mnt/tools`.
    pub tools_disk: Option<PathBuf>,
    /// Optional virtual NIC connected to a `nemesis-net` userspace L2 switch.
    pub net: Option<VmNetConfig>,
    pub boot_timeout: Duration,
    pub rpc_timeout: Duration,
    /// If true, fail boot immediately when guest mount fails (false during post-crash recovery checks!).
    pub require_mount_ok: bool,
}

impl VmConfig {
    pub fn new(assets: GuestAssets, nbd_socket: PathBuf, work_dir: &Path, accel: VmAccel) -> Self {
        let boot_timeout = match accel {
            VmAccel::Kvm => Duration::from_secs(12),
            VmAccel::TcgIcount => Duration::from_secs(45),
        };
        let rpc_timeout = match accel {
            VmAccel::Kvm => Duration::from_secs(10),
            VmAccel::TcgIcount => Duration::from_secs(30),
        };
        Self {
            qemu_bin: PathBuf::from("qemu-system-x86_64"),
            assets,
            nbd_socket,
            extra_nbd_socket: None,
            ctl_socket: work_dir.join("ctl.sock"),
            console_log: work_dir.join("console.log"),
            stderr_log: work_dir.join("qemu.stderr.log"),
            accel,
            memory_mb: 256,
            tools_disk: None,
            net: None,
            boot_timeout,
            rpc_timeout,
            require_mount_ok: true,
        }
    }
}

/// RAII Unix socket cleanup guard so ctl.sock is never leaked on any boot error path.
struct SocketGuard {
    path: PathBuf,
    active: bool,
}

impl SocketGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn cleanup(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.path);
            self.active = false;
        }
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn validate_sock_path(label: &str, path: &Path) -> Result<String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_UNIX_SOCK_LEN {
        bail!(
            "{label} Unix socket path exceeds {MAX_UNIX_SOCK_LEN}B SUN_LEN limit ({} bytes): {}",
            bytes.len(),
            path.display()
        );
    }
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} path is not valid UTF-8: {}", path.display()))?;
    Ok(s.to_string())
}

fn escape_qemu_opt(val: &str) -> String {
    val.replace(',', ",,")
}

/// Drop guard that marks a `RunningVm`'s control stream poisoned if a `call()` future is cancelled
/// mid-flight (e.g., via `timeout` or `tokio::select!`), preventing shifted RPC responses.
struct StreamPoisonGuard<'a> {
    poisoned: &'a mut bool,
    completed: bool,
}

impl<'a> Drop for StreamPoisonGuard<'a> {
    fn drop(&mut self) {
        if !self.completed {
            *self.poisoned = true;
        }
    }
}

pub struct RunningVm {
    child: Child,
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    ctl_guard: SocketGuard,
    console_log: PathBuf,
    stderr_log: PathBuf,
    rpc_timeout: Duration,
    ready: ReadyInfo,
    boot_wall_ms: u64,
    next_req_id: u64,
    stream_poisoned: bool,
    exited: bool,
}

impl RunningVm {
    pub async fn boot(cfg: VmConfig) -> Result<Self> {
        Self::boot_cancellable(cfg, std::future::pending())
            .await?
            .ok_or_else(|| anyhow::anyhow!("VM boot unexpectedly cancelled"))
    }

    /// Boot a microVM while racing `accept()` and `Ready` handshake against a cancellation future
    /// (e.g. `nbd.wait_until_frozen()` when a pre-flush barrier fires during ext4 journal replay).
    /// On cancellation, cleanly SIGKILLs and reaps QEMU before returning `Ok(None)`.
    pub async fn boot_cancellable<F>(cfg: VmConfig, cancel: F) -> Result<Option<Self>>
    where
        F: std::future::Future<Output = ()>,
    {
        tokio::pin!(cancel);
        cfg.assets.validate()?;
        if let Some(tools_path) = &cfg.tools_disk {
            if !tools_path.is_file() {
                bail!(
                    "missing tools_disk image at {} — run `./scripts/build-guest.sh` or `nemesis pack` first",
                    tools_path.display()
                );
            }
        }
        if let Some(net) = &cfg.net {
            if !(1..=254).contains(&net.node_id) {
                bail!(
                    "invalid VmNetConfig.node_id {}: must be in 1..=254 (usable IPv4 host ID on 10.77.0.0/24)",
                    net.node_id
                );
            }
        }
        let nbd_str = validate_sock_path("nbd_socket", &cfg.nbd_socket)?;
        let ctl_str = validate_sock_path("ctl_socket", &cfg.ctl_socket)?;

        if let Some(parent) = cfg.ctl_socket.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if cfg.ctl_socket.exists() {
            let _ = std::fs::remove_file(&cfg.ctl_socket);
        }
        if let Some(parent) = cfg.console_log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = cfg.stderr_log.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&cfg.ctl_socket).with_context(|| {
            format!(
                "failed to bind virtio-serial socket {}",
                cfg.ctl_socket.display()
            )
        })?;
        let ctl_guard = SocketGuard::new(cfg.ctl_socket.clone());

        let stderr_file = File::create(&cfg.stderr_log).with_context(|| {
            format!("failed creating QEMU stderr log {}", cfg.stderr_log.display())
        })?;

        let start = Instant::now();
        let boot_deadline = tokio::time::Instant::now() + cfg.boot_timeout;

        let mut cmd = Command::new(&cfg.qemu_bin);
        cmd.kill_on_drop(true);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file));

        let machine_arg = match cfg.accel {
            VmAccel::Kvm => {
                "microvm,x-option-roms=off,isa-serial=on,rtc=on,acpi=off,pic=off,pit=off,auto-kernel-cmdline=on,accel=kvm"
            }
            VmAccel::TcgIcount => {
                "microvm,x-option-roms=off,isa-serial=on,rtc=on,acpi=off,pic=on,pit=on,auto-kernel-cmdline=on"
            }
        };

        cmd.arg("-M").arg(machine_arg);
        match cfg.accel {
            VmAccel::Kvm => {
                cmd.arg("-cpu").arg("host");
            }
            VmAccel::TcgIcount => {
                cmd.arg("-accel").arg("tcg,thread=single");
                // sleep=on preserves deterministic instruction counting WITHOUT warping
                // QEMU_CLOCK_VIRTUAL forward across HLT while guest poll(2) waits on host I/O!
                cmd.arg("-icount").arg("shift=2,align=off,sleep=on");
                cmd.arg("-rtc").arg("base=2026-01-01T00:00:00,clock=vm");
                cmd.arg("-cpu").arg("max,rdrand=off");
            }
        }

        // JSON -blockdev avoids QemuOpts comma ambiguity entirely.
        let blockdev_json = serde_json::json!({
            "driver": "nbd",
            "node-name": "disk0",
            "server": {
                "type": "unix",
                "path": nbd_str,
            },
            "export": "main",
            "cache": {
                "direct": false,
                "no-flush": false,
            }
        })
        .to_string();

        let chardev_arg = format!("socket,id=ctl0,path={},server=off", escape_qemu_opt(&ctl_str));
        let serial_arg = format!(
            "file:{}",
            cfg.console_log
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF-8 console_log path"))?
        );

        let mut append_cmdline =
            "console=ttyS0 loglevel=4 nokaslr rdinit=/init reboot=t acpi=off pci=off 8250.nr_uarts=1"
                .to_string();
        let guest_rpc_ms = cfg
            .rpc_timeout
            .as_millis()
            .saturating_sub(1_000)
            .clamp(2_000, 120_000);
        append_cmdline.push_str(&format!(" nemesis.rpc_timeout_ms={guest_rpc_ms}"));
        if cfg.tools_disk.is_some() {
            append_cmdline.push_str(" nemesis.expect_tools=1");
        }
        if cfg.extra_nbd_socket.is_some() {
            append_cmdline.push_str(" nemesis.expect_data2=1");
        }
        if let Some(net) = &cfg.net {
            append_cmdline.push_str(&format!(" nemesis.node_id={}", net.node_id));
        }

        cmd.arg("-m")
            .arg(format!("{}M", cfg.memory_mb))
            .arg("-smp")
            .arg("1")
            .arg("-display")
            .arg("none")
            .arg("-monitor")
            .arg("none")
            .arg("-nodefaults")
            .arg("-no-reboot")
            .arg("-kernel")
            .arg(&cfg.assets.kernel)
            .arg("-initrd")
            .arg(&cfg.assets.initramfs)
            .arg("-append")
            .arg(&append_cmdline)
            .arg("-serial")
            .arg(&serial_arg)
            .arg("-blockdev")
            .arg(&blockdev_json)
            .arg("-device")
            .arg("virtio-blk-device,drive=disk0,serial=nemesis-data,write-cache=on,config-wce=on,rerror=report,werror=report,logical_block_size=512,physical_block_size=4096");

        if let Some(tools_path) = &cfg.tools_disk {
            let tools_str = tools_path
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF-8 tools_disk path"))?;
            let tools_blockdev = serde_json::json!({
                "driver": "raw",
                "node-name": "tools0",
                "read-only": true,
                "file": {
                    "driver": "file",
                    "filename": tools_str,
                    "locking": "off"
                }
            })
            .to_string();
            cmd.arg("-blockdev")
                .arg(&tools_blockdev)
                .arg("-device")
                .arg("virtio-blk-device,drive=tools0,serial=nemesis-tools");
        }

        if let Some(extra_sock) = &cfg.extra_nbd_socket {
            let extra_str = validate_sock_path("extra_nbd_socket", extra_sock)?;
            let extra_blockdev = serde_json::json!({
                "driver": "nbd",
                "node-name": "disk1",
                "server": {
                    "type": "unix",
                    "path": extra_str,
                },
                "export": "main",
                "cache": {
                    "direct": false,
                    "no-flush": false,
                }
            })
            .to_string();
            cmd.arg("-blockdev")
                .arg(&extra_blockdev)
                .arg("-device")
                .arg("virtio-blk-device,drive=disk1,serial=nemesis-data2,write-cache=on,config-wce=on,rerror=report,werror=report,logical_block_size=512,physical_block_size=4096");
        }

        if let Some(net) = &cfg.net {
            let net_sock = validate_sock_path("net_socket", &net.socket)?;
            let mac_str = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                net.mac[0], net.mac[1], net.mac[2], net.mac[3], net.mac[4], net.mac[5]
            );
            let netdev_arg = format!(
                "stream,id=net0,server=off,addr.type=unix,addr.path={}",
                escape_qemu_opt(&net_sock)
            );
            // Disable virtio-net hardware offloads so the userspace L2 switch receives clean <=1518B Ethernet frames.
            let dev_arg = format!(
                "virtio-net-device,netdev=net0,mac={mac_str},csum=off,gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off"
            );
            cmd.arg("-netdev")
                .arg(&netdev_arg)
                .arg("-device")
                .arg(&dev_arg);
        }

        cmd.arg("-chardev")
            .arg(&chardev_arg)
            .arg("-device")
            .arg("virtio-serial-device")
            .arg("-device")
            .arg("virtserialport,chardev=ctl0,name=nemesis.ctl");

        debug!("spawning QEMU: {:?}", cmd.as_std());
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", cfg.qemu_bin.display()))?;

        // Race ctl.sock accept() against child.wait() and cancellation under a SINGLE shared boot deadline
        let accept_stream = timeout_at(boot_deadline, async {
            tokio::select! {
                biased;
                _ = &mut cancel => None,
                res = listener.accept() => Some(Ok(res)),
                status = child.wait() => Some(Err(status)),
            }
        })
        .await;

        let stream = match accept_stream {
            Ok(None) => {
                kill_and_reap(&mut child).await;
                return Ok(None);
            }
            Ok(Some(Ok(Ok((s, _))))) => s,
            Ok(Some(Ok(Err(e)))) => {
                kill_and_reap(&mut child).await;
                bail!("ctl.sock accept failed: {e}");
            }
            Ok(Some(Err(status_res))) => {
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!(
                    "QEMU exited early before virtio-serial connect ({status_res:?})\n{diag}"
                );
            }
            Err(_) => {
                kill_and_reap(&mut child).await;
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!(
                    "timed out waiting for QEMU virtio-serial connection after {:?}\n{diag}",
                    cfg.boot_timeout
                );
            }
        };

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        // Race Ready greeting read against child.wait() and cancellation under the SAME boot deadline
        let mut line = String::new();
        let ready_read = timeout_at(boot_deadline, async {
            tokio::select! {
                biased;
                _ = &mut cancel => None,
                res = reader.read_line(&mut line) => Some(Ok(res)),
                status = child.wait() => Some(Err(status)),
            }
        })
        .await;

        match ready_read {
            Ok(None) => {
                kill_and_reap(&mut child).await;
                return Ok(None);
            }
            Ok(Some(Ok(Ok(0)))) => {
                kill_and_reap(&mut child).await;
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!("guest closed virtio-serial before Ready greeting\n{diag}");
            }
            Ok(Some(Ok(Ok(_)))) => {}
            Ok(Some(Ok(Err(e)))) => {
                kill_and_reap(&mut child).await;
                bail!("failed reading Ready greeting: {e}");
            }
            Ok(Some(Err(status_res))) => {
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!("QEMU exited before Ready greeting ({status_res:?})\n{diag}");
            }
            Err(_) => {
                kill_and_reap(&mut child).await;
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!(
                    "timed out waiting for guest Ready greeting after {:?}\n{diag}",
                    cfg.boot_timeout
                );
            }
        }

        let boot_wall_ms = start.elapsed().as_millis() as u64;
        let rpc_resp: RpcResponse = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                kill_and_reap(&mut child).await;
                bail!("invalid guest Ready JSON ({e}): {line:?}");
            }
        };

        let ready = match rpc_resp.payload {
            GuestResponse::Ready(info) => info,
            other => {
                kill_and_reap(&mut child).await;
                bail!("expected Ready greeting, got {other:?}");
            }
        };

        if ready.protocol_version != PROTOCOL_VERSION {
            kill_and_reap(&mut child).await;
            bail!(
                "guest protocol_version mismatch: guest sent {}, host expects {} — rebuild guest via `./scripts/build-guest.sh`",
                ready.protocol_version,
                PROTOCOL_VERSION
            );
        }

        if ready.write_cache != "write back" {
            kill_and_reap(&mut child).await;
            bail!(
                "SAFETY INVARIANT VIOLATED: guest /dev/vda write_cache is {:?}, expected \"write back\" (guest would skip FLUSH barriers!)",
                ready.write_cache
            );
        }

        if cfg.tools_disk.is_some() && !ready.tools_mounted {
            kill_and_reap(&mut child).await;
            bail!("guest failed to mount attached read-only tools_disk at /mnt/tools");
        }

        if let Some(net) = &cfg.net {
            if ready.node_id != Some(net.node_id) {
                kill_and_reap(&mut child).await;
                bail!(
                    "guest node_id mismatch: expected Some({}), guest reported {:?}",
                    net.node_id,
                    ready.node_id
                );
            }
        }

        if cfg.extra_nbd_socket.is_some() {
            if ready.data2_write_cache.as_deref() != Some("write back") {
                kill_and_reap(&mut child).await;
                bail!(
                    "SAFETY INVARIANT VIOLATED: guest data2 write_cache is {:?}, expected Some(\"write back\")",
                    ready.data2_write_cache
                );
            }
            if cfg.require_mount_ok && !ready.data2_mounted {
                kill_and_reap(&mut child).await;
                bail!(
                    "guest failed clean rw mount of attached data2 disk (/mnt/data2): err={:?}",
                    ready.data2_mount_err
                );
            }
        }

        if cfg.require_mount_ok && (!ready.mount_ok || ready.remounted_ro) {
            kill_and_reap(&mut child).await;
            bail!(
                "guest failed clean rw mount of /dev/vda: mount_ok={} remounted_ro={} err={:?}",
                ready.mount_ok,
                ready.remounted_ro,
                ready.mount_err
            );
        }

        Ok(Some(Self {
            child,
            reader,
            writer: write_half,
            ctl_guard,
            console_log: cfg.console_log,
            stderr_log: cfg.stderr_log,
            rpc_timeout: cfg.rpc_timeout,
            ready,
            boot_wall_ms,
            next_req_id: 1,
            stream_poisoned: false,
            exited: false,
        }))
    }

    pub fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }

    pub fn boot_wall_ms(&self) -> u64 {
        self.boot_wall_ms
    }

    pub fn read_console_log(&self) -> String {
        std::fs::read_to_string(&self.console_log).unwrap_or_default()
    }

    pub fn read_stderr_log(&self) -> String {
        std::fs::read_to_string(&self.stderr_log).unwrap_or_default()
    }

    pub async fn call(&mut self, req: GuestRequest) -> Result<GuestResponse> {
        if self.stream_poisoned {
            bail!("virtio-serial control stream was poisoned by a prior cancelled/timed-out RPC");
        }
        let req_id = self.next_req_id;
        self.next_req_id += 1;

        let envelope = RpcRequest {
            id: req_id,
            payload: req,
        };
        let mut payload = serde_json::to_string(&envelope)?;
        payload.push('\n');

        let mut guard = StreamPoisonGuard {
            poisoned: &mut self.stream_poisoned,
            completed: false,
        };

        let deadline = tokio::time::Instant::now() + self.rpc_timeout;
        let resp = timeout_at(deadline, async {
            self.writer.write_all(payload.as_bytes()).await?;
            self.writer.flush().await?;
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await?;
            if n == 0 {
                bail!("virtio-serial EOF while awaiting response id={req_id}");
            }
            let rpc_resp: RpcResponse = serde_json::from_str(line.trim())
                .with_context(|| format!("invalid guest JSON reply: {line:?}"))?;
            if rpc_resp.id != req_id {
                bail!(
                    "virtio-serial RPC id mismatch: expected {req_id}, got {}",
                    rpc_resp.id
                );
            }
            Ok(rpc_resp.payload)
        })
        .await
        .with_context(|| format!("RPC id={req_id} timed out after {:?}", self.rpc_timeout))??;

        guard.completed = true;
        Ok(resp)
    }

    pub async fn kv_put(&mut self, mode: KvSyncMode, key: &str, value: &str) -> Result<()> {
        let resp = self
            .call(GuestRequest::KvPut {
                mode,
                key: key.to_string(),
                value: value.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("kv_put failed: {error}"),
            other => bail!("unexpected kv_put response: {other:?}"),
        }
    }

    pub async fn kv_read_all(&mut self) -> Result<KvVerifyResult> {
        let resp = self.call(GuestRequest::KvReadAll).await?;
        match resp {
            GuestResponse::KvState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("kv_read_all failed: {error}"),
            other => bail!("unexpected kv_read_all response: {other:?}"),
        }
    }

    pub async fn sqlite_open(
        &mut self,
        db: &str,
        journal_mode: &str,
        synchronous: &str,
        wal_autocheckpoint: i64,
        bootstrap_durable: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::SqliteOpen {
                db: db.to_string(),
                journal_mode: journal_mode.to_string(),
                synchronous: synchronous.to_string(),
                wal_autocheckpoint,
                bootstrap_durable,
            })
            .await?;
        match resp {
            GuestResponse::SqliteOpened {
                ok: true,
                journal_mode: actual_jm,
                synchronous: actual_sync,
            } => {
                if !actual_jm.eq_ignore_ascii_case(journal_mode)
                    || !actual_sync.eq_ignore_ascii_case(synchronous)
                {
                    bail!(
                        "sqlite_open mode mismatch: requested ({journal_mode}, {synchronous}), got ({actual_jm}, {actual_sync})"
                    );
                }
                Ok(())
            }
            GuestResponse::Error { error, .. } => bail!("sqlite_open failed: {error}"),
            other => bail!("unexpected sqlite_open response: {other:?}"),
        }
    }

    pub async fn sqlite_put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        checkpoint: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::SqlitePut {
                seq,
                key: key.to_string(),
                value: value.to_string(),
                checkpoint,
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("sqlite_put failed: {error}"),
            other => bail!("unexpected sqlite_put response: {other:?}"),
        }
    }

    pub async fn sqlite_verify(&mut self, db: &str) -> Result<SqliteVerifyResult> {
        let resp = self
            .call(GuestRequest::SqliteVerify { db: db.to_string() })
            .await?;
        match resp {
            GuestResponse::SqliteState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("sqlite_verify failed: {error}"),
            other => bail!("unexpected sqlite_verify response: {other:?}"),
        }
    }

    pub async fn duckdb_open(
        &mut self,
        db: &str,
        fsync_mode: &str,
        wal_autocheckpoint_entries: u64,
        bootstrap_durable: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::DuckdbOpen {
                db: db.to_string(),
                fsync_mode: fsync_mode.to_string(),
                wal_autocheckpoint_entries,
                bootstrap_durable,
            })
            .await?;
        match resp {
            GuestResponse::DuckdbOpened {
                ok: true,
                fsync_mode: actual_fsync,
            } => {
                if !actual_fsync.eq_ignore_ascii_case(fsync_mode) {
                    bail!(
                        "duckdb_open fsync_mode mismatch: requested {fsync_mode}, got {actual_fsync}"
                    );
                }
                Ok(())
            }
            GuestResponse::Error { error, .. } => bail!("duckdb_open failed: {error}"),
            other => bail!("unexpected duckdb_open response: {other:?}"),
        }
    }

    pub async fn duckdb_put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<String>,
        checkpoint: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::DuckdbPut {
                seq,
                key: key.to_string(),
                value: value.to_string(),
                delete_key,
                checkpoint,
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("duckdb_put failed: {error}"),
            other => bail!("unexpected duckdb_put response: {other:?}"),
        }
    }

    pub async fn duckdb_verify(
        &mut self,
        db: &str,
        run_checkpoint: bool,
        fsync_mode: Option<&str>,
    ) -> Result<DuckdbVerifyResult> {
        let resp = self
            .call(GuestRequest::DuckdbVerify {
                db: db.to_string(),
                run_checkpoint,
                fsync_mode: fsync_mode.map(|s| s.to_string()),
            })
            .await?;
        match resp {
            GuestResponse::DuckdbState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("duckdb_verify failed: {error}"),
            other => bail!("unexpected duckdb_verify response: {other:?}"),
        }
    }

    pub async fn pack_open(&mut self, adapter: &str, config_json: &str) -> Result<String> {
        let resp = self
            .call(GuestRequest::PackOpen {
                adapter: adapter.to_string(),
                config_json: config_json.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::PackOpened { ok: true, info } => Ok(info),
            GuestResponse::Error { error, .. } => bail!("pack_open failed: {error}"),
            other => bail!("unexpected pack_open response: {other:?}"),
        }
    }

    pub async fn pack_step(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<String>,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::PackStep {
                seq,
                key: key.to_string(),
                value: value.to_string(),
                delete_key,
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("pack_step failed: {error}"),
            other => bail!("unexpected pack_step response: {other:?}"),
        }
    }

    pub async fn pack_verify(
        &mut self,
        adapter: &str,
        config_json: &str,
    ) -> Result<PackVerifyResult> {
        let resp = self
            .call(GuestRequest::PackVerify {
                adapter: adapter.to_string(),
                config_json: config_json.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::PackState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("pack_verify failed: {error}"),
            other => bail!("unexpected pack_verify response: {other:?}"),
        }
    }

    pub async fn exec(&mut self, program: &str, args: Vec<String>) -> Result<(i32, String, String)> {
        let resp = self
            .call(GuestRequest::Exec {
                program: program.to_string(),
                args,
            })
            .await?;
        match resp {
            GuestResponse::ExecResult {
                exit_code,
                stdout,
                stderr,
                ..
            } => Ok((exit_code, stdout, stderr)),
            GuestResponse::Error { error, .. } => bail!("exec failed: {error}"),
            other => bail!("unexpected exec response: {other:?}"),
        }
    }

    pub async fn fsck(&mut self) -> Result<(i32, String)> {
        let resp = self
            .call(GuestRequest::Fsck { device: None })
            .await?;
        match resp {
            GuestResponse::FsckResult {
                exit_code, output, ..
            } => Ok((exit_code, output)),
            GuestResponse::Error { error, .. } => bail!("fsck failed: {error}"),
            other => bail!("unexpected fsck response: {other:?}"),
        }
    }

    pub async fn trigger_writeback(&mut self) -> Result<(usize, Vec<String>)> {
        let resp = self.call(GuestRequest::TriggerWriteback).await?;
        match resp {
            GuestResponse::WritebackDone {
                files_flushed,
                errors,
                ..
            } => Ok((files_flushed, errors)),
            GuestResponse::Error { error, .. } => bail!("trigger_writeback failed: {error}"),
            other => bail!("unexpected trigger_writeback response: {other:?}"),
        }
    }

    /// Simulated sudden AC power loss: immediate SIGKILL and wait to reap QEMU.
    /// Caller MUST freeze the NBD server first so zero trailing writes/flushes race.
    pub async fn kill_hard(mut self) -> Result<()> {
        if !self.exited {
            kill_and_reap(&mut self.child).await;
            self.exited = true;
        }
        self.ctl_guard.cleanup();
        Ok(())
    }

    /// Clean guest shutdown (used after recovery verification).
    pub async fn shutdown_graceful(mut self) -> Result<()> {
        if !self.exited {
            if !self.stream_poisoned {
                let _ = self.call(GuestRequest::Shutdown).await;
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let _ = timeout_at(deadline, self.child.wait()).await;
            if self.child.try_wait()?.is_none() {
                kill_and_reap(&mut self.child).await;
            }
            self.exited = true;
        }
        self.ctl_guard.cleanup();
        Ok(())
    }
}

impl Drop for RunningVm {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.start_kill();
            // Bounded reap loop prevents zombie QEMU children if RunningVm is dropped on an error path.
            for _ in 0..25 {
                if let Ok(Some(_)) = self.child.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            self.exited = true;
        }
        self.ctl_guard.cleanup();
    }
}

async fn kill_and_reap(child: &mut Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

fn read_vm_diag(console_log: &Path, stderr_log: &Path) -> String {
    let console = std::fs::read_to_string(console_log).unwrap_or_default();
    let stderr = std::fs::read_to_string(stderr_log).unwrap_or_default();
    format!(
        "qemu stderr:\n{}\nguest console:\n{}",
        stderr.trim(),
        console.trim()
    )
}
