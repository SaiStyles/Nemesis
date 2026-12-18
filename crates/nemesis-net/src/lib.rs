use anyhow::{Context, Result};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

pub type NodeId = u8;

/// Maximum single L2 Ethernet frame accepted from QEMU `-netdev stream`.
/// Standard MTU is 1518B (1522B with VLAN); cap generously at 65536B to guard against malformed framing.
const MAX_FRAME_LEN: usize = 65_536;
const OUTBOUND_QUEUE_CAP: usize = 512;
const MAX_TRACE_EVENTS: usize = 100_000;
/// Per-node cap on learned unicast MAC entries so a hostile guest cannot OOM the switch or evict peers.
const MAX_MACS_PER_NODE: usize = 64;
/// Upper bound on simulated per-frame delay so `Instant::now() + Duration` can never overflow.
const MAX_DELAY_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub struct NetSwitchConfig {
    pub nodes: Vec<NodeId>,
    pub socket_dir: PathBuf,
    pub seed: u64,
}

/// Per-directed-link impairment overriding global `NetFaultMatrix` drop/dup/delay settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkImpairment {
    pub drop_pct: u8,
    pub duplicate_pct: u8,
    pub delay_ms: u64,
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
    /// Optional directed-link overrides taking precedence over global drop/dup/delay.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub link_overrides: BTreeMap<(NodeId, NodeId), LinkImpairment>,
    /// One-shot TCP-payload triggers `(trigger_src, trigger_dst, block_src, block_dst)`:
    /// allows TCP SYN/SYN-ACK handshake to complete, then atomically inserts `(block_src, block_dst)`
    /// into `blocked_links` the moment a TCP segment with non-empty payload flows `trigger_src -> trigger_dst`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_payload_block_triggers: Vec<(NodeId, NodeId, NodeId, NodeId)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetAction {
    Forward,
    Broadcast,
    DropPartition,
    DropRandom,
    DropQueueFull,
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
    #[serde(default)]
    pub frames_dropped_queue_full: u64,
}

/// Outbound frame queued to a node's writer task (bounded by `OUTBOUND_QUEUE_CAP`).
struct OutboundFrame {
    deliver_at: Option<Instant>,
    seq: u64,
    src: NodeId,
    data: Vec<u8>,
}

/// Aborts the wrapped task automatically on drop so parent cancellation can never leak writer tasks.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Removes bound Unix socket files automatically if `NetSwitchHandle::start()` fails partway through.
struct SocketPathsGuard {
    paths: Vec<PathBuf>,
    disarmed: bool,
}

impl SocketPathsGuard {
    fn new() -> Self {
        Self {
            paths: Vec::new(),
            disarmed: false,
        }
    }

    fn push(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for SocketPathsGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            for p in &self.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

fn seed_for_link(base_seed: u64, src: NodeId, dst: NodeId) -> u64 {
    let link_key = ((src as u64) << 8) | (dst as u64);
    splitmix64(base_seed ^ splitmix64(link_key.wrapping_mul(0x517cc1b727220a95)))
}

struct SwitchState {
    started_at: Instant,
    base_seed: u64,
    nodes: Vec<NodeId>,
    mac_table: HashMap<[u8; 6], NodeId>,
    mac_counts: HashMap<NodeId, usize>,
    senders: BTreeMap<NodeId, mpsc::Sender<OutboundFrame>>,
    faults: NetFaultMatrix,
    /// Independent per-link RNGs so multi-node scheduling jitter never alters link fault sequences.
    link_rngs: BTreeMap<(NodeId, NodeId), ChaCha8Rng>,
    stats: NetSwitchStats,
    trace: Vec<NetFaultEvent>,
    next_seq: u64,
    next_outbound_seq: u64,
}

impl SwitchState {
    fn new(nodes: Vec<NodeId>, seed: u64) -> Self {
        Self {
            started_at: Instant::now(),
            base_seed: seed,
            nodes,
            mac_table: HashMap::new(),
            mac_counts: HashMap::new(),
            senders: BTreeMap::new(),
            faults: NetFaultMatrix::default(),
            link_rngs: BTreeMap::new(),
            stats: NetSwitchStats::default(),
            trace: Vec::new(),
            next_seq: 1,
            next_outbound_seq: 1,
        }
    }

    fn link_rng(&mut self, src: NodeId, dst: NodeId) -> &mut ChaCha8Rng {
        let base = self.base_seed;
        self.link_rngs
            .entry((src, dst))
            .or_insert_with(|| ChaCha8Rng::seed_from_u64(seed_for_link(base, src, dst)))
    }

    fn learn_mac(&mut self, src_mac: [u8; 6], node: NodeId) {
        // Ignore zero, broadcast, and multicast source MACs (RFC / IEEE 802.3 invalid source MACs).
        if src_mac == [0u8; 6] || (src_mac[0] & 0x01) != 0 {
            return;
        }
        if let Some(&existing_node) = self.mac_table.get(&src_mac) {
            if existing_node == node {
                return;
            }
            // Enforce per-node cap before reassigning ownership from another node.
            let node_count = self.mac_counts.get(&node).copied().unwrap_or(0);
            if node_count >= MAX_MACS_PER_NODE {
                return;
            }
            if let Some(prev_cnt) = self.mac_counts.get_mut(&existing_node) {
                *prev_cnt = prev_cnt.saturating_sub(1);
            }
            self.mac_table.insert(src_mac, node);
            *self.mac_counts.entry(node).or_insert(0) += 1;
            return;
        }
        let node_count = self.mac_counts.get(&node).copied().unwrap_or(0);
        if node_count >= MAX_MACS_PER_NODE {
            return;
        }
        self.mac_table.insert(src_mac, node);
        *self.mac_counts.entry(node).or_insert(0) += 1;
    }

    fn purge_node_macs(&mut self, node: NodeId) {
        self.mac_table.retain(|_, &mut owner| owner != node);
        self.mac_counts.remove(&node);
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
        for &node_id in &cfg.nodes {
            anyhow::ensure!(
                (1..=254).contains(&node_id),
                "invalid node_id {node_id}: must be in 1..=254 (usable IPv4 host ID on 10.77.0.0/24)"
            );
        }
        std::fs::create_dir_all(&cfg.socket_dir).with_context(|| {
            format!("failed to create switch socket dir {}", cfg.socket_dir.display())
        })?;

        let mut unique_nodes = cfg.nodes.clone();
        unique_nodes.sort_unstable();
        unique_nodes.dedup();

        // Pre-bind ALL listeners before spawning any tasks; guard removes partial sockets on error.
        let mut sock_guard = SocketPathsGuard::new();
        let mut bound: Vec<(NodeId, PathBuf, UnixListener)> = Vec::with_capacity(unique_nodes.len());
        for &node_id in &unique_nodes {
            let sock_path = cfg.socket_dir.join(format!("net-node-{node_id}.sock"));
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = UnixListener::bind(&sock_path).with_context(|| {
                format!("failed to bind switch socket {}", sock_path.display())
            })?;
            sock_guard.push(sock_path.clone());
            bound.push((node_id, sock_path, listener));
        }

        let state = Arc::new(Mutex::new(SwitchState::new(unique_nodes, cfg.seed)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut sockets = BTreeMap::new();
        let mut tasks = Vec::with_capacity(bound.len());

        for (node_id, sock_path, listener) in bound {
            sockets.insert(node_id, sock_path);
            let st = Arc::clone(&state);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_node_listener(node_id, listener, st, rx).await;
            }));
        }

        sock_guard.disarm();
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

    pub fn add_blocked_links(&self, links: impl IntoIterator<Item = (NodeId, NodeId)>) {
        let mut st = self.state.lock().unwrap();
        st.faults.blocked_links.extend(links);
    }

    pub fn set_link_impairment(&self, src: NodeId, dst: NodeId, mut imp: LinkImpairment) {
        imp.drop_pct = imp.drop_pct.min(100);
        imp.duplicate_pct = imp.duplicate_pct.min(100);
        imp.delay_ms = imp.delay_ms.min(MAX_DELAY_MS);
        let mut st = self.state.lock().unwrap();
        st.faults.link_overrides.insert((src, dst), imp);
    }

    pub fn clear_link_impairments(&self) {
        let mut st = self.state.lock().unwrap();
        st.faults.link_overrides.clear();
    }

    /// Arm a one-shot TCP-payload-triggered unidirectional blackhole:
    /// TCP SYN/SYN-ACK between `trigger_src` and `trigger_dst` succeeds cleanly, and as soon as
    /// `trigger_src` sends a TCP segment carrying application payload (e.g. an HTTP POST request)
    /// to `trigger_dst`, `block_src -> block_dst` is atomically blocked (dropping the HTTP response).
    pub fn block_after_tcp_payload(
        &self,
        trigger_src: NodeId,
        trigger_dst: NodeId,
        block_src: NodeId,
        block_dst: NodeId,
    ) {
        let mut st = self.state.lock().unwrap();
        st.faults
            .tcp_payload_block_triggers
            .push((trigger_src, trigger_dst, block_src, block_dst));
    }

    pub fn heal_all(&self) {
        let mut st = self.state.lock().unwrap();
        st.faults.blocked_links.clear();
        st.faults.drop_pct = 0;
        st.faults.duplicate_pct = 0;
        st.faults.delay_ms = 0;
        st.faults.link_overrides.clear();
        st.faults.tcp_payload_block_triggers.clear();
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
        st.faults.delay_ms = ms.min(MAX_DELAY_MS);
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

/// Bounded per-node outbound writer handling BOTH immediate frames and delayed frames
/// via a bounded min-heap (zero per-frame `tokio::spawn` tasks!).
/// Re-checks active link partitions on dequeue so delayed frames cannot leak across a partition!
async fn run_node_writer(
    dst: NodeId,
    state: Arc<Mutex<SwitchState>>,
    mut writer: OwnedWriteHalf,
    mut rx: mpsc::Receiver<OutboundFrame>,
    mut shutdown: watch::Receiver<bool>,
) {
    type DelayedFrame = Reverse<(Instant, u64, NodeId, Vec<u8>)>;
    let mut delayed: BinaryHeap<DelayedFrame> = BinaryHeap::new();
    let mut rx_closed = false;

    loop {
        if *shutdown.borrow() {
            break;
        }
        // Flush any delayed frames whose delivery deadline has already elapsed.
        let now = Instant::now();
        while let Some(Reverse((due, _, _, _))) = delayed.peek() {
            if *due <= now {
                let Reverse((_, _, src, data)) = delayed.pop().unwrap();
                let blocked = {
                    let mut st = state.lock().unwrap();
                    if st.faults.blocked_links.contains(&(src, dst)) {
                        st.stats.frames_dropped_partition += 1;
                        let ethertype = if data.len() >= 14 {
                            u16::from_be_bytes([data[12], data[13]])
                        } else {
                            0
                        };
                        st.record(src, Some(dst), ethertype, data.len(), NetAction::DropPartition);
                        true
                    } else {
                        false
                    }
                };
                if blocked {
                    continue;
                }
                if write_qemu_frame(&mut writer, &data).await.is_err() {
                    return;
                }
            } else {
                break;
            }
        }

        if rx_closed && delayed.is_empty() {
            break;
        }

        // Only accept new messages from `rx` when delayed buffer stays strictly bounded.
        let can_recv = !rx_closed && delayed.len() < OUTBOUND_QUEUE_CAP;
        let next_due = delayed.peek().map(|Reverse((due, _, _, _))| *due);

        enum WriterEvent {
            Shutdown,
            Wake,
            Frame(OutboundFrame),
            Closed,
        }

        let ev = match (can_recv, next_due) {
            (true, Some(due)) => {
                let sleep_fut = tokio::time::sleep_until(tokio::time::Instant::from_std(due));
                tokio::pin!(sleep_fut);
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|&s| s) => WriterEvent::Shutdown,
                    _ = &mut sleep_fut => WriterEvent::Wake,
                    maybe_frame = rx.recv() => match maybe_frame {
                        Some(f) => WriterEvent::Frame(f),
                        None => WriterEvent::Closed,
                    },
                }
            }
            (true, None) => {
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|&s| s) => WriterEvent::Shutdown,
                    maybe_frame = rx.recv() => match maybe_frame {
                        Some(f) => WriterEvent::Frame(f),
                        None => WriterEvent::Closed,
                    },
                }
            }
            (false, Some(due)) => {
                let sleep_fut = tokio::time::sleep_until(tokio::time::Instant::from_std(due));
                tokio::pin!(sleep_fut);
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|&s| s) => WriterEvent::Shutdown,
                    _ = &mut sleep_fut => WriterEvent::Wake,
                }
            }
            (false, None) => WriterEvent::Shutdown,
        };

        match ev {
            WriterEvent::Shutdown => break,
            WriterEvent::Wake => {}
            WriterEvent::Closed => rx_closed = true,
            WriterEvent::Frame(frame) => {
                if let Some(at) = frame.deliver_at {
                    if at <= Instant::now() {
                        if write_qemu_frame(&mut writer, &frame.data).await.is_err() {
                            return;
                        }
                    } else {
                        delayed.push(Reverse((at, frame.seq, frame.src, frame.data)));
                    }
                } else if write_qemu_frame(&mut writer, &frame.data).await.is_err() {
                    return;
                }
            }
        }
    }
}

fn cleanup_node_connection(
    state: &Arc<Mutex<SwitchState>>,
    node_id: NodeId,
    tx: &mpsc::Sender<OutboundFrame>,
) {
    let mut st = state.lock().unwrap();
    if let Some(cur) = st.senders.get(&node_id) {
        if cur.same_channel(tx) {
            st.senders.remove(&node_id);
        }
    }
    st.purge_node_macs(node_id);
}

async fn run_node_listener(
    node_id: NodeId,
    listener: UnixListener,
    state: Arc<Mutex<SwitchState>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut pending_stream: Option<UnixStream> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let stream = if let Some(s) = pending_stream.take() {
            s
        } else {
            let accept_res = tokio::select! {
                biased;
                res = shutdown.wait_for(|&s| s) => {
                    // Break on BOTH shutdown=true (`Ok`) AND `shutdown_tx` dropped (`Err`) — never spin!
                    let _ = res;
                    break;
                }
                res = listener.accept() => res,
            };
            match accept_res {
                Ok((s, _)) => s,
                Err(e) => {
                    warn!("nemesis-net node {node_id} accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            }
        };

        debug!("nemesis-net node {node_id} connected");
        let (mut reader, writer) = stream.into_split();
        let (tx, rx) = mpsc::channel::<OutboundFrame>(OUTBOUND_QUEUE_CAP);

        {
            let mut st = state.lock().unwrap();
            st.senders.insert(node_id, tx.clone());
        }

        let writer_shutdown = shutdown.clone();
        let writer_state = Arc::clone(&state);
        let mut writer_guard = AbortOnDrop(tokio::spawn(async move {
            run_node_writer(node_id, writer_state, writer, rx, writer_shutdown).await;
        }));

        let mut frame_reader = QemuFrameReader::new();
        loop {
            let mut accept_backoff = false;
            tokio::select! {
                biased;
                res = shutdown.wait_for(|&s| s) => {
                    let _ = res;
                    break;
                }
                // Preempt lingering/half-open old connection immediately when a rebooted VM reconnects!
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((new_stream, _)) => {
                            debug!("nemesis-net node {node_id} reconnected; replacing prior connection");
                            pending_stream = Some(new_stream);
                            break;
                        }
                        Err(e) => {
                            warn!("nemesis-net node {node_id} accept error during active conn: {e}");
                            accept_backoff = true;
                        }
                    }
                }
                // Evict dead sender promptly if outbound writer fails on broken socket.
                _ = &mut writer_guard.0 => {
                    debug!("nemesis-net node {node_id} writer exited");
                    break;
                }
                read_res = frame_reader.read_next(&mut reader) => {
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
            }
            if accept_backoff {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        // Abort & await writer task cleanly before cleaning up sender/MAC table.
        writer_guard.0.abort();
        let _ = (&mut writer_guard.0).await;
        drop(writer_guard);

        cleanup_node_connection(&state, node_id, &tx);

        if *shutdown.borrow() {
            break;
        }
    }
}

/// Cancel-safe incremental reader for QEMU `-netdev stream` frames (4-byte BE length + Ethernet bytes).
struct QemuFrameReader {
    len_buf: [u8; 4],
    len_pos: usize,
    body: Vec<u8>,
    body_pos: usize,
    reading_body: bool,
}

impl QemuFrameReader {
    fn new() -> Self {
        Self {
            len_buf: [0u8; 4],
            len_pos: 0,
            body: Vec::new(),
            body_pos: 0,
            reading_body: false,
        }
    }

    async fn read_next<R: AsyncReadExt + Unpin>(&mut self, reader: &mut R) -> Result<Option<Vec<u8>>> {
        if !self.reading_body {
            while self.len_pos < 4 {
                let n = reader.read(&mut self.len_buf[self.len_pos..]).await?;
                if n == 0 {
                    if self.len_pos == 0 {
                        return Ok(None);
                    }
                    anyhow::bail!("unexpected EOF mid-frame length header");
                }
                self.len_pos += n;
            }
            let len = u32::from_be_bytes(self.len_buf) as usize;
            self.len_pos = 0;
            if len == 0 {
                return Ok(Some(Vec::new()));
            }
            anyhow::ensure!(
                len <= MAX_FRAME_LEN,
                "QEMU stream frame exceeds cap ({len} > {MAX_FRAME_LEN})"
            );
            self.body.resize(len, 0);
            self.body_pos = 0;
            self.reading_body = true;
        }
        while self.body_pos < self.body.len() {
            let n = reader.read(&mut self.body[self.body_pos..]).await?;
            if n == 0 {
                anyhow::bail!("unexpected EOF mid-frame body");
            }
            self.body_pos += n;
        }
        self.reading_body = false;
        self.body_pos = 0;
        Ok(Some(std::mem::take(&mut self.body)))
    }
}

/// Returns `true` if `frame` is an IPv4 TCP Ethernet frame carrying non-empty application payload
/// (i.e., post-handshake data, NOT pure SYN/SYN-ACK/ACK/FIN control segments).
fn is_ipv4_tcp_with_payload(frame: &[u8]) -> bool {
    if frame.len() < 14 + 20 {
        return false;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return false;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 20 {
        return false;
    }
    if ip[9] != 6 {
        return false;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let tcp_hdr_len = ((ip[ihl + 12] >> 4) as usize) * 4;
    tcp_hdr_len >= 20 && total_len > ihl.saturating_add(tcp_hdr_len)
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

    let mut st = state.lock().unwrap();
    st.stats.frames_rx += 1;
    st.learn_mac(src_mac, src);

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

    let global_drop_pct = st.faults.drop_pct;
    let global_dup_pct = st.faults.duplicate_pct;
    let global_delay_ms = st.faults.delay_ms;

    let has_tcp_payload =
        !st.faults.tcp_payload_block_triggers.is_empty() && is_ipv4_tcp_with_payload(&frame);

    for (dst, was_flood) in targets {
        if has_tcp_payload {
            let mut newly_blocked = Vec::new();
            st.faults
                .tcp_payload_block_triggers
                .retain(|&(t_src, t_dst, b_src, b_dst)| {
                    if t_src == src && t_dst == dst {
                        newly_blocked.push((b_src, b_dst));
                        false
                    } else {
                        true
                    }
                });
            for link in newly_blocked {
                st.faults.blocked_links.insert(link);
            }
        }
        if st.faults.blocked_links.contains(&(src, dst)) {
            st.stats.frames_dropped_partition += 1;
            st.record(src, Some(dst), ethertype, frame.len(), NetAction::DropPartition);
            continue;
        }
        // Check receiver connectivity BEFORE rolling drop_pct so dead nodes don't skew RNG or random-drop stats.
        let Some(sender) = st.senders.get(&dst).cloned() else {
            st.stats.frames_dropped_disconnected += 1;
            continue;
        };
        let (drop_pct, dup_pct, delay_ms) = match st.faults.link_overrides.get(&(src, dst)) {
            Some(ov) => (
                ov.drop_pct.min(100),
                ov.duplicate_pct.min(100),
                ov.delay_ms.min(MAX_DELAY_MS),
            ),
            None => (
                global_drop_pct.min(100),
                global_dup_pct.min(100),
                global_delay_ms.min(MAX_DELAY_MS),
            ),
        };
        if drop_pct > 0 && st.link_rng(src, dst).gen_range(0..100) < drop_pct {
            st.stats.frames_dropped_random += 1;
            st.record(src, Some(dst), ethertype, frame.len(), NetAction::DropRandom);
            continue;
        }

        let (dup, delay, dup_delay) = {
            let rng = st.link_rng(src, dst);
            let dup = dup_pct > 0 && rng.gen_range(0..100) < dup_pct;
            let delay = if delay_ms > 0 {
                rng.gen_range(1..=delay_ms)
            } else {
                0
            };
            // Route duplicates through the same bounded delay pipeline so delay invariants hold.
            let dup_delay = if dup && delay_ms > 0 {
                rng.gen_range(1..=delay_ms)
            } else {
                0
            };
            (dup, delay, dup_delay)
        };

        let out_seq = st.next_outbound_seq;
        st.next_outbound_seq += 1;
        let deliver_at = if delay > 0 {
            Instant::now().checked_add(Duration::from_millis(delay))
        } else {
            None
        };
        match sender.try_send(OutboundFrame {
            deliver_at,
            seq: out_seq,
            src,
            data: frame.clone(),
        }) {
            Ok(()) => {
                if delay > 0 {
                    st.stats.frames_delayed += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::DelayForward);
                } else if was_flood {
                    st.stats.frames_broadcast += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::Broadcast);
                } else {
                    st.stats.frames_forwarded += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::Forward);
                }
            }
            Err(TrySendError::Full(_)) => {
                st.stats.frames_dropped_queue_full += 1;
                st.record(src, Some(dst), ethertype, frame.len(), NetAction::DropQueueFull);
            }
            Err(TrySendError::Closed(_)) => {
                st.stats.frames_dropped_disconnected += 1;
            }
        }

        if dup {
            let dup_seq = st.next_outbound_seq;
            st.next_outbound_seq += 1;
            let dup_at = if dup_delay > 0 {
                Instant::now().checked_add(Duration::from_millis(dup_delay))
            } else {
                None
            };
            match sender.try_send(OutboundFrame {
                deliver_at: dup_at,
                seq: dup_seq,
                src,
                data: frame.clone(),
            }) {
                Ok(()) => {
                    st.stats.frames_duplicated += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::Duplicate);
                }
                Err(TrySendError::Full(_)) => {
                    st.stats.frames_dropped_queue_full += 1;
                    st.record(src, Some(dst), ethertype, frame.len(), NetAction::DropQueueFull);
                }
                Err(TrySendError::Closed(_)) => {
                    st.stats.frames_dropped_disconnected += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::UnixStream;
    use tokio::time::timeout;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("nemesis-net-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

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
        let tmp = unique_tmp_dir("basic");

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

        // 3. Heal and test 100% duplication + bounded delay pipeline.
        sw.heal_all();
        sw.set_duplicate_pct(100);
        sw.set_delay_ms(15);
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
        assert!(stats.frames_delayed >= 1);
        assert!(!sw.trace().is_empty());

        sw.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_node_ids_and_cleans_up_on_partial_bind_error() -> Result<()> {
        let tmp = unique_tmp_dir("invalid");
        assert!(NetSwitchHandle::start(NetSwitchConfig {
            nodes: vec![0, 1],
            socket_dir: tmp.clone(),
            seed: 1,
        })
        .await
        .is_err());
        assert!(NetSwitchHandle::start(NetSwitchConfig {
            nodes: vec![1, 255],
            socket_dir: tmp.clone(),
            seed: 1,
        })
        .await
        .is_err());

        // Construct a socket_dir long enough so net-node-9.sock succeeds (<108B) and net-node-10.sock fails (>107B)
        // or exceeds SUN_LEN -> verify zero sockets remain on disk after error!
        let mut long_dir = tmp.clone();
        while long_dir.join("net-node-9.sock").to_string_lossy().len() < 106 {
            long_dir = long_dir.join("abcdefghij");
        }
        let s = long_dir.to_string_lossy().to_string();
        let pad_needed = 107usize.saturating_sub(s.len() + "/net-node-9.sock".len());
        let exact_dir = if pad_needed > 0 {
            PathBuf::from(format!("{s}/{}", "x".repeat(pad_needed)))
        } else {
            long_dir
        };
        let res = NetSwitchHandle::start(NetSwitchConfig {
            nodes: vec![9, 100],
            socket_dir: exact_dir.clone(),
            seed: 1,
        })
        .await;
        if res.is_err() {
            assert!(
                !exact_dir.join("net-node-9.sock").exists(),
                "partial bind leaked net-node-9.sock"
            );
        } else if let Ok(sw) = res {
            sw.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[tokio::test]
    async fn reconnect_preempts_lingering_connection_and_mac_table_is_bounded() -> Result<()> {
        let tmp = unique_tmp_dir("reconn");
        let sw = NetSwitchHandle::start(NetSwitchConfig {
            nodes: vec![1, 2],
            socket_dir: tmp.clone(),
            seed: 99,
        })
        .await?;

        let mut s1 = UnixStream::connect(sw.socket_path(1).unwrap()).await?;
        let _lingering_s2 = UnixStream::connect(sw.socket_path(2).unwrap()).await?;
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Reconnect node 2 WITHOUT closing `_lingering_s2` — switch MUST accept immediately!
        let mut new_s2 = UnixStream::connect(sw.socket_path(2).unwrap()).await?;
        tokio::time::sleep(Duration::from_millis(25)).await;

        let m1 = NetSwitchHandle::mac_for_node(1);
        let m2 = NetSwitchHandle::mac_for_node(2);
        let msg = make_eth_frame(m2, m1, 0x0800, b"after-reconnect");
        write_qemu_frame(&mut s1, &msg).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), read_qemu_frame(&mut new_s2)).await??,
            Some(msg)
        );

        // Flood randomized + multicast/zero source MACs from node 1 -> mac_table must stay bounded and reject mcast!
        let mcast_src = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        write_qemu_frame(&mut s1, &make_eth_frame([0xff; 6], mcast_src, 0x0800, b"mcast")).await?;
        write_qemu_frame(&mut s1, &make_eth_frame([0xff; 6], [0; 6], 0x0800, b"zero")).await?;
        for i in 0..200u16 {
            let fake_mac = [0x02, 0x00, 0x00, 0x00, (i >> 8) as u8, (i & 0xff) as u8];
            write_qemu_frame(&mut s1, &make_eth_frame(m2, fake_mac, 0x0800, b"flood")).await?;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        {
            let st = sw.state.lock().unwrap();
            assert!(!st.mac_table.contains_key(&mcast_src));
            assert!(!st.mac_table.contains_key(&[0; 6]));
            assert!(
                st.mac_table.len() <= MAX_MACS_PER_NODE * 2,
                "mac_table grew unbounded: {}",
                st.mac_table.len()
            );
        }

        // Disconnected node frames must count as disconnected, NOT random drops!
        drop(new_s2);
        tokio::time::sleep(Duration::from_millis(25)).await;
        sw.set_drop_pct(100);
        write_qemu_frame(&mut s1, &make_eth_frame([0xff; 6], m1, 0x0800, b"to-dead")).await?;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let stats = sw.stats();
        assert_eq!(stats.frames_dropped_random, 0);
        assert!(stats.frames_dropped_disconnected >= 1);

        sw.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}
