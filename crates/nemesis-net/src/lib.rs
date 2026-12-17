use anyhow::{Context, Result};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

pub type NodeId = u8;

/// Maximum single L2 Ethernet frame accepted from QEMU `-netdev stream`.
/// Standard MTU is 1518B (1522B with VLAN); cap generously at 65536B to guard against malformed framing.
const MAX_FRAME_LEN: usize = 65_536;
const OUTBOUND_QUEUE_CAP: usize = 512;
const MAX_TRACE_EVENTS: usize = 100_000;

#[derive(Debug, Clone)]
pub struct NetSwitchConfig {
    pub nodes: Vec<NodeId>,
    pub socket_dir: PathBuf,
    pub seed: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetFaultMatrix {
    /// Directed blocked links `(src, dst)`. Asymmetric partitions are first-class:
    /// blocking `(1, 3)` drops 1->3 while allowing 3->1 unless `(3, 1)` is also present.
    pub blocked_links: BTreeSet<(NodeId, NodeId)>,
    /// Random per-link frame drop probability in percent (`0..=100`).
    pub drop_pct: u8,
    /// Random per-link frame duplication probability in percent (`0..=100`).
    pub duplicate_pct: u8,
    /// Optional bounded deterministic jitter delay (0 = immediate delivery).
    pub delay_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetAction {
    Forward,
    Broadcast,
    DropPartition,
    DropRandom,
    Duplicate,
    DelayForward,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetFaultEvent {
    pub seq: u64,
    pub elapsed_ms: u64,
    pub src: NodeId,
    pub dst: Option<NodeId>,
    pub ethertype: u16,
    pub bytes: usize,
    pub action: NetAction,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetSwitchStats {
    pub frames_rx: u64,
    pub frames_forwarded: u64,
    pub frames_broadcast: u64,
    pub frames_dropped_partition: u64,
    pub frames_dropped_random: u64,
    pub frames_duplicated: u64,
    pub frames_delayed: u64,
    pub frames_dropped_disconnected: u64,
}

struct SwitchState {
    started_at: Instant,
    nodes: Vec<NodeId>,
    mac_table: HashMap<[u8; 6], NodeId>,
    senders: BTreeMap<NodeId, mpsc::Sender<Vec<u8>>>,
    faults: NetFaultMatrix,
    rng: ChaCha8Rng,
    stats: NetSwitchStats,
    trace: Vec<NetFaultEvent>,
    next_seq: u64,
}

impl SwitchState {
    fn new(nodes: Vec<NodeId>, seed: u64) -> Self {
        Self {
            started_at: Instant::now(),
            nodes,
            mac_table: HashMap::new(),
            senders: BTreeMap::new(),
            faults: NetFaultMatrix::default(),
            rng: ChaCha8Rng::seed_from_u64(seed),
            stats: NetSwitchStats::default(),
            trace: Vec::new(),
            next_seq: 1,
        }
    }

    fn record(
        &mut self,
        src: NodeId,
        dst: Option<NodeId>,
        ethertype: u16,
        bytes: usize,
        action: NetAction,
    ) {
        if self.trace.len() < MAX_TRACE_EVENTS {
            let seq = self.next_seq;
            self.next_seq += 1;
            self.trace.push(NetFaultEvent {
                seq,
                elapsed_ms: self.started_at.elapsed().as_millis() as u64,
                src,
                dst,
                ethertype,
                bytes,
                action,
            });
        }
    }
}

/// Rootless userspace L2 Ethernet virtual switch over Unix domain sockets.
/// Speaks QEMU `-netdev stream` framing (4-byte big-endian length prefix + raw Ethernet frame).
pub struct NetSwitchHandle {
    sockets: BTreeMap<NodeId, PathBuf>,
    state: Arc<Mutex<SwitchState>>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl NetSwitchHandle {
    /// Canonical locally-administered deterministic MAC address for a Nemesis cluster node.
    pub fn mac_for_node(node: NodeId) -> [u8; 6] {
        [0x52, 0x54, 0x00, 0x77, 0x00, node]
    }

    /// Start the virtual L2 switch and bind one Unix socket listener per node.
    /// Listeners stay alive across VM power-cuts so rebooted VMs reconnect seamlessly.
    pub async fn start(cfg: NetSwitchConfig) -> Result<Self> {
        anyhow::ensure!(!cfg.nodes.is_empty(), "NetSwitchConfig.nodes cannot be empty");
        std::fs::create_dir_all(&cfg.socket_dir).with_context(|| {
            format!("failed to create switch socket dir {}", cfg.socket_dir.display())
        })?;

        let mut unique_nodes = cfg.nodes.clone();
        unique_nodes.sort_unstable();
        unique_nodes.dedup();

        let state = Arc::new(Mutex::new(SwitchState::new(unique_nodes.clone(), cfg.seed)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut sockets = BTreeMap::new();
        let mut tasks = Vec::with_capacity(unique_nodes.len());

        for &node_id in &unique_nodes {
            let sock_path = cfg.socket_dir.join(format!("net-node-{node_id}.sock"));
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path).with_context(|| {
                format!("failed to bind switch socket {}", sock_path.display())
            })?;
            sockets.insert(node_id, sock_path);

            let st = Arc::clone(&state);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_node_listener(node_id, listener, st, rx).await;
            }));
        }

        Ok(Self {
            sockets,
            state,
            shutdown_tx,
            tasks,
        })
    }

    pub fn socket_path(&self, node: NodeId) -> Option<&Path> {
        self.sockets.get(&node).map(PathBuf::as_path)
    }

    pub fn set_partition(&self, blocked_links: BTreeSet<(NodeId, NodeId)>) {
        let mut st = self.state.lock().unwrap();
        st.faults.blocked_links = blocked_links;
    }

    pub fn block_unidirectional(&self, src: NodeId, dst: NodeId) {
        let mut st = self.state.lock().unwrap();
        st.faults.blocked_links.insert((src, dst));
    }

    pub fn block_bidirectional(&self, a: NodeId, b: NodeId) {
        let mut st = self.state.lock().unwrap();
        st.faults.blocked_links.insert((a, b));
        st.faults.blocked_links.insert((b, a));
    }

    pub fn heal_all(&self) {
        let mut st = self.state.lock().unwrap();
        st.faults.blocked_links.clear();
        st.faults.drop_pct = 0;
        st.faults.duplicate_pct = 0;
        st.faults.delay_ms = 0;
    }

    pub fn set_drop_pct(&self, pct: u8) {
        let mut st = self.state.lock().unwrap();
        st.faults.drop_pct = pct.min(100);
    }

    pub fn set_duplicate_pct(&self, pct: u8) {
        let mut st = self.state.lock().unwrap();
        st.faults.duplicate_pct = pct.min(100);
    }

    pub fn set_delay_ms(&self, ms: u64) {
        let mut st = self.state.lock().unwrap();
        st.faults.delay_ms = ms;
    }

    pub fn stats(&self) -> NetSwitchStats {
        self.state.lock().unwrap().stats.clone()
    }

    pub fn trace(&self) -> Vec<NetFaultEvent> {
        self.state.lock().unwrap().trace.clone()
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        for sock in self.sockets.values() {
            let _ = std::fs::remove_file(sock);
        }
    }
}

impl Drop for NetSwitchHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        for sock in self.sockets.values() {
            let _ = std::fs::remove_file(sock);
        }
    }
}

async fn run_node_listener(
    node_id: NodeId,
    listener: UnixListener,
    state: Arc<Mutex<SwitchState>>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let accept_res = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };

        let (stream, _) = match accept_res {
            Ok(pair) => pair,
            Err(e) => {
                warn!("nemesis-net node {node_id} accept error: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };

        debug!("nemesis-net node {node_id} connected");
        let (mut reader, mut writer) = stream.into_split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_CAP);

        {
            let mut st = state.lock().unwrap();
            st.senders.insert(node_id, tx.clone());
        }

        let writer_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write_qemu_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });

        loop {
            let read_res = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = read_qemu_frame(&mut reader) => res,
            };

            match read_res {
                Ok(Some(frame)) => {
                    route_frame(node_id, frame, &state);
                }
                Ok(None) => {
                    debug!("nemesis-net node {node_id} disconnected cleanly");
                    break;
                }
                Err(e) => {
                    debug!("nemesis-net node {node_id} read closed: {e}");
                    break;
                }
            }
        }

        writer_task.abort();
        let _ = writer_task.await;

        {
            let mut st = state.lock().unwrap();
            // Only remove if no newer reconnect already replaced it.
            if let Some(cur) = st.senders.get(&node_id) {
                if cur.same_channel(&tx) {
                    st.senders.remove(&node_id);
                }
            }
        }

        if *shutdown.borrow() {
            break;
        }
    }
}

/// Read one QEMU `-netdev stream` frame: 4-byte big-endian length prefix + raw Ethernet bytes.
pub async fn read_qemu_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(Some(Vec::new()));
    }
    anyhow::ensure!(
        len <= MAX_FRAME_LEN,
        "QEMU stream frame exceeds cap ({len} > {MAX_FRAME_LEN})"
    );
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

/// Write one QEMU `-netdev stream` frame: 4-byte big-endian length prefix + raw Ethernet bytes.
pub async fn write_qemu_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, frame: &[u8]) -> Result<()> {
    let len = u32::try_from(frame.len()).context("frame exceeds u32 length")?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

fn route_frame(src: NodeId, frame: Vec<u8>, state: &Arc<Mutex<SwitchState>>) {
    if frame.len() < 14 {
        return;
    }
    let mut dst_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let is_broadcast_or_mcast = dst_mac == [0xff; 6] || (dst_mac[0] & 0x01) != 0;

    // Collect deliveries while holding the lock briefly, then dispatch outside the lock.
    enum Delivery {
        Immediate(mpsc::Sender<Vec<u8>>, Vec<u8>),
        Delayed(mpsc::Sender<Vec<u8>>, Vec<u8>, Duration),
    }

    let mut deliveries: Vec<Delivery> = Vec::new();
    {
        let mut st = state.lock().unwrap();
        st.stats.frames_rx += 1;
        st.mac_table.insert(src_mac, src);

        let targets: Vec<(NodeId, bool)> = if is_broadcast_or_mcast {
            st.nodes
                .iter()
                .copied()
                .filter(|&n| n != src)
                .map(|n| (n, true))
                .collect()
        } else if let Some(&learned_dst) = st.mac_table.get(&dst_mac) {
            if learned_dst == src {
                Vec::new()
            } else {
                vec![(learned_dst, false)]
            }
        } else {
            // Unknown unicast: flood like a real L2 learning switch.
            st.nodes
                .iter()
                .copied()
                .filter(|&n| n != src)
                .map(|n| (n, true))
                .collect()
        };

        let drop_pct = st.faults.drop_pct;
        let dup_pct = st.faults.duplicate_pct;
        let delay_ms = st.faults.delay_ms;

        for (dst, was_flood) in targets {
            if st.faults.blocked_links.contains(&(src, dst)) {
                st.stats.frames_dropped_partition += 1;
                st.record(src, Some(dst), ethertype, frame.len(), NetAction::DropPartition);
                continue;
            }
            if drop_pct > 0 && st.rng.gen_range(0..100) < drop_pct {
                st.stats.frames_dropped_random += 1;
                st.record(src, Some(dst), ethertype, frame.len(), NetAction::DropRandom);
                continue;
            }
            let Some(sender) = st.senders.get(&dst).cloned() else {
                st.stats.frames_dropped_disconnected += 1;
                continue;
            };

            let dup = dup_pct > 0 && st.rng.gen_range(0..100) < dup_pct;
            let delay = if delay_ms > 0 {
                st.rng.gen_range(1..=delay_ms)
            } else {
                0
            };

            if delay > 0 {
                st.stats.frames_delayed += 1;
                st.record(src, Some(dst), ethertype, frame.len(), NetAction::DelayForward);
                deliveries.push(Delivery::Delayed(
                    sender.clone(),
                    frame.clone(),
                    Duration::from_millis(delay),
                ));
            } else {
                if was_flood {
                    st.stats.frames_broadcast += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::Broadcast);
                } else {
                    st.stats.frames_forwarded += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::Forward);
                }
                deliveries.push(Delivery::Immediate(sender.clone(), frame.clone()));
            }

            if dup {
                st.stats.frames_duplicated += 1;
                st.record(src, Some(dst), ethertype, frame.len(), NetAction::Duplicate);
                deliveries.push(Delivery::Immediate(sender, frame.clone()));
            }
        }
    }

    for d in deliveries {
        match d {
            Delivery::Immediate(tx, buf) => {
                let _ = tx.try_send(buf);
            }
            Delivery::Delayed(tx, buf, dur) => {
                tokio::spawn(async move {
                    tokio::time::sleep(dur).await;
                    let _ = tx.try_send(buf);
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;
    use tokio::time::timeout;

    fn make_eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn l2_switch_learning_asymmetric_partition_and_duplication() -> Result<()> {
        let tmp = std::env::temp_dir().join(format!("nemesis-net-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let sw = NetSwitchHandle::start(NetSwitchConfig {
            nodes: vec![1, 2, 3],
            socket_dir: tmp.clone(),
            seed: 42,
        })
        .await?;

        let mut s1 = UnixStream::connect(sw.socket_path(1).unwrap()).await?;
        let mut s2 = UnixStream::connect(sw.socket_path(2).unwrap()).await?;
        let mut s3 = UnixStream::connect(sw.socket_path(3).unwrap()).await?;
        tokio::time::sleep(Duration::from_millis(25)).await;

        let m1 = NetSwitchHandle::mac_for_node(1);
        let m2 = NetSwitchHandle::mac_for_node(2);
        let m3 = NetSwitchHandle::mac_for_node(3);

        // 1. Broadcast from node 1 reaches both node 2 and node 3 and teaches switch m1->1.
        let bcast = make_eth_frame([0xff; 6], m1, 0x0806, b"arp-who-has");
        write_qemu_frame(&mut s1, &bcast).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s2)).await??,
            Some(bcast.clone())
        );
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s3)).await??,
            Some(bcast)
        );

        // Teach m2 and m3 via unicast replies to m1.
        let f21 = make_eth_frame(m1, m2, 0x0800, b"hi-from-2");
        write_qemu_frame(&mut s2, &f21).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s1)).await??,
            Some(f21)
        );
        let f31 = make_eth_frame(m1, m3, 0x0800, b"hi-from-3");
        write_qemu_frame(&mut s3, &f31).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s1)).await??,
            Some(f31)
        );

        // 2. Asymmetric partition: block 1 -> 3 ONLY, keep 3 -> 1 and 1 <-> 2 open!
        sw.block_unidirectional(1, 3);
        let blocked_13 = make_eth_frame(m3, m1, 0x0800, b"blocked-1-to-3");
        write_qemu_frame(&mut s1, &blocked_13).await?;
        assert!(
            timeout(Duration::from_millis(80), read_qemu_frame(&mut s3))
                .await
                .is_err(),
            "1->3 must be dropped under unidirectional partition"
        );
        // Reverse direction 3 -> 1 must still succeed!
        let allowed_31 = make_eth_frame(m1, m3, 0x0800, b"allowed-3-to-1");
        write_qemu_frame(&mut s3, &allowed_31).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s1)).await??,
            Some(allowed_31)
        );
        // 1 -> 2 must still succeed!
        let allowed_12 = make_eth_frame(m2, m1, 0x0800, b"allowed-1-to-2");
        write_qemu_frame(&mut s1, &allowed_12).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s2)).await??,
            Some(allowed_12)
        );

        // 3. Heal and test 100% duplication.
        sw.heal_all();
        sw.set_duplicate_pct(100);
        let dup_frame = make_eth_frame(m3, m1, 0x0800, b"dup-me");
        write_qemu_frame(&mut s1, &dup_frame).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s3)).await??,
            Some(dup_frame.clone())
        );
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut s3)).await??,
            Some(dup_frame)
        );

        let stats = sw.stats();
        assert!(stats.frames_dropped_partition >= 1);
        assert!(stats.frames_duplicated >= 1);
        assert!(!sw.trace().is_empty());

        sw.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}
