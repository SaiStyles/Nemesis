use crate::protocol::*;
use crate::store::{BlockStore, LiveBlockState, SECTOR_SIZE};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

/// Action performed when a [`NbdFaultRule`] matches an incoming NBD command.
/// Delays/hangs/throttles ALWAYS execute BEFORE mutating/flushing `BlockStore` so a sudden
/// mid-stall power-cut can never leak durability.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NbdFaultAction {
    /// Return the rule's `error` code immediately without mutating `BlockStore` (v1/v2 default).
    #[default]
    Error,
    /// Delay operation pre-commit by a deterministic seeded duration in `[min_ms, max_ms]`.
    Delay { min_ms: u64, max_ms: u64 },
    /// Hold operation pre-commit until `release_hangs()`, `freeze()`, `shutdown()`, or `max_hang_ms`.
    Hang { max_hang_ms: u64 },
    /// Pace operations via deterministic throughput cap (`bytes_per_sec`, modeling degraded EBS burst).
    Throttle { bytes_per_sec: u64 },
}

/// NBD wire error code injected by `NbdFaultSchedule`.
///
/// Transport note: `NbdErrKind::Enospc` transmits wire error `NBD_ENOSPC` (28) over NBD,
/// however QEMU `virtio-blk-device,werror=report` only has `VIRTIO_BLK_S_IOERR` in the
/// virtio-blk spec and downgrades `NBD_ENOSPC` to guest `-EIO`. Prefer `NbdErrKind::Eio`
/// when modeling `virtio-blk` disk errors in QEMU guests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NbdErrKind {
    #[default]
    Eio,
    Enospc,
}

impl NbdErrKind {
    pub fn wire_code(self) -> u32 {
        match self {
            NbdErrKind::Eio => NBD_EIO,
            NbdErrKind::Enospc => NBD_ENOSPC,
        }
    }
}

fn default_one() -> u64 {
    1
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NbdFaultCmd {
    #[default]
    Write,
    Flush,
    Read,
    WriteZeroes,
    Trim,
    AnyMutation,
}

impl NbdFaultCmd {
    fn matches(self, actual: FaultCmdClass) -> bool {
        matches!(
            (self, actual),
            (NbdFaultCmd::Write, FaultCmdClass::DataWrite)
                | (NbdFaultCmd::Flush, FaultCmdClass::Flush)
                | (NbdFaultCmd::Read, FaultCmdClass::Read)
                | (NbdFaultCmd::WriteZeroes, FaultCmdClass::WriteZeroes)
                | (NbdFaultCmd::Trim, FaultCmdClass::Trim)
                | (
                    NbdFaultCmd::AnyMutation,
                    FaultCmdClass::DataWrite | FaultCmdClass::WriteZeroes | FaultCmdClass::Trim
                )
        )
    }
}

/// Causal & structural block-layer matcher for live `NBD` fault injection (Wave 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "match", rename_all = "snake_case")]
pub enum NbdFaultMatcher {
    NthCmd {
        #[serde(default)]
        cmd: NbdFaultCmd,
        #[serde(default = "default_one")]
        nth: u64,
    },
    WriteShape {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_marker: Option<String>,
        /// Optional disarm marker: once stamped, this rule no longer matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_marker: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_len: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_len: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inplace: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fua: Option<bool>,
        #[serde(default = "default_one")]
        nth: u64,
    },
    OffsetRange {
        #[serde(default)]
        cmd: NbdFaultCmd,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_marker: Option<String>,
        /// Optional disarm marker: once stamped, this rule no longer matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_marker: Option<String>,
        start_byte: u64,
        /// Exclusive end byte offset; overlaps `[offset, offset + len)`.
        end_byte: u64,
        #[serde(default = "default_one")]
        nth: u64,
    },
    ContentMagic {
        #[serde(default)]
        cmd: NbdFaultCmd,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_marker: Option<String>,
        /// Optional disarm marker: once stamped, this rule no longer matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_marker: Option<String>,
        /// 1..=64 bytes hex-encoded magic pattern.
        magic_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        within_offset: Option<u32>,
        /// When true, check `within_offset` inside every 4 KiB page of the I/O buffer.
        #[serde(default)]
        page_aligned: bool,
        #[serde(default = "default_one")]
        nth: u64,
    },
    FlushAfterMarker {
        after_marker: String,
        /// Optional disarm marker: once stamped, this rule no longer matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_marker: Option<String>,
        #[serde(default = "default_one")]
        nth: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NbdFaultRule {
    pub matcher: NbdFaultMatcher,
    #[serde(default)]
    pub action: NbdFaultAction,
    #[serde(default)]
    pub error: NbdErrKind,
    /// Exact burst count of consecutive matches to fail (`>= 1`).
    #[serde(default = "default_one")]
    pub count: u64,
    #[serde(default)]
    pub sticky: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Optional live NBD I/O error injection schedule (models disk `EIO` / `ENOSPC` / `fsyncgate` / read-EIO).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NbdFaultSchedule {
    /// Fail 1-based `NBD_CMD_WRITE` #N without applying it to the block store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_write_at: Option<u64>,
    /// Fail 1-based `NBD_CMD_FLUSH` #N without committing volatile writes to durable storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_flush_at: Option<u64>,
    /// Fail 1-based `NBD_CMD_READ` #N with zero payload bytes after the error reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_read_at: Option<u64>,
    /// NBD wire error code to return for legacy `fail_*_at` triggers (`Eio` = 5 or `Enospc` = 28).
    #[serde(default)]
    pub error: NbdErrKind,
    /// If true, once a legacy trigger fires, subsequent writes/flushes (or reads for `fail_read_at`) also fail.
    #[serde(default)]
    pub sticky: bool,
    /// Ordered causal/structural multi-fault rules evaluated in priority order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<NbdFaultRule>,
}

fn decode_hex_magic(hex: &str) -> Result<Vec<u8>> {
    let clean = hex.trim();
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        bail!("ContentMagic.magic_hex must be non-empty even-length hex (got {hex:?})");
    }
    let bytes_len = clean.len() / 2;
    if bytes_len > 64 {
        bail!("ContentMagic.magic_hex exceeds 64 bytes (got {bytes_len})");
    }
    let mut out = Vec::with_capacity(bytes_len);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).context("invalid utf-8 in magic_hex")?;
        let b = u8::from_str_radix(s, 16)
            .with_context(|| format!("invalid hex byte {s:?} in magic_hex"))?;
        out.push(b);
    }
    Ok(out)
}

impl NbdFaultSchedule {
    pub fn is_empty(&self) -> bool {
        self.fail_write_at.is_none()
            && self.fail_flush_at.is_none()
            && self.fail_read_at.is_none()
            && self.rules.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        if self.fail_write_at == Some(0) {
            bail!("fault_schedule.fail_write_at is 1-based and cannot be 0");
        }
        if self.fail_flush_at == Some(0) {
            bail!("fault_schedule.fail_flush_at is 1-based and cannot be 0");
        }
        if self.fail_read_at == Some(0) {
            bail!("fault_schedule.fail_read_at is 1-based and cannot be 0");
        }
        for (i, rule) in self.rules.iter().enumerate() {
            if rule.count == 0 {
                bail!("fault_schedule.rules[{i}].count must be >= 1");
            }
            match &rule.action {
                NbdFaultAction::Error => {}
                NbdFaultAction::Delay { min_ms, max_ms } => {
                    if min_ms > max_ms {
                        bail!(
                            "fault_schedule.rules[{i}].action Delay min_ms ({min_ms}) > max_ms ({max_ms})"
                        );
                    }
                    if *max_ms > 60_000 {
                        bail!(
                            "fault_schedule.rules[{i}].action Delay max_ms ({max_ms}) exceeds 60000ms cap"
                        );
                    }
                }
                NbdFaultAction::Hang { max_hang_ms } => {
                    if *max_hang_ms == 0 || *max_hang_ms > 120_000 {
                        bail!(
                            "fault_schedule.rules[{i}].action Hang max_hang_ms ({max_hang_ms}) must be in 1..=120000"
                        );
                    }
                }
                NbdFaultAction::Throttle { bytes_per_sec } => {
                    if *bytes_per_sec == 0 {
                        bail!("fault_schedule.rules[{i}].action Throttle bytes_per_sec must be > 0");
                    }
                }
            }
            match &rule.matcher {
                NbdFaultMatcher::NthCmd { nth, .. } => {
                    if *nth == 0 {
                        bail!("fault_schedule.rules[{i}].matcher.nth is 1-based and cannot be 0");
                    }
                }
                NbdFaultMatcher::WriteShape {
                    min_len,
                    max_len,
                    nth,
                    ..
                } => {
                    if *nth == 0 {
                        bail!("fault_schedule.rules[{i}].matcher.nth is 1-based and cannot be 0");
                    }
                    if let (Some(lo), Some(hi)) = (min_len, max_len) {
                        if lo > hi {
                            bail!(
                                "fault_schedule.rules[{i}].matcher min_len ({lo}) > max_len ({hi})"
                            );
                        }
                    }
                }
                NbdFaultMatcher::OffsetRange {
                    cmd,
                    start_byte,
                    end_byte,
                    nth,
                    ..
                } => {
                    if *nth == 0 {
                        bail!("fault_schedule.rules[{i}].matcher.nth is 1-based and cannot be 0");
                    }
                    if matches!(cmd, NbdFaultCmd::Flush) {
                        bail!(
                            "fault_schedule.rules[{i}].matcher OffsetRange cannot match Flush (flushes have length 0)"
                        );
                    }
                    if start_byte >= end_byte {
                        bail!(
                            "fault_schedule.rules[{i}].matcher start_byte ({start_byte}) must be < end_byte ({end_byte})"
                        );
                    }
                }
                NbdFaultMatcher::ContentMagic {
                    cmd,
                    magic_hex,
                    within_offset,
                    page_aligned,
                    nth,
                    ..
                } => {
                    if *nth == 0 {
                        bail!("fault_schedule.rules[{i}].matcher.nth is 1-based and cannot be 0");
                    }
                    if !matches!(cmd, NbdFaultCmd::Write | NbdFaultCmd::Read) {
                        bail!(
                            "fault_schedule.rules[{i}].matcher ContentMagic only supports Write or Read commands"
                        );
                    }
                    let decoded = decode_hex_magic(magic_hex)?;
                    if *page_aligned {
                        let off = within_offset.unwrap_or(0) as usize;
                        if off.saturating_add(decoded.len()) > 4096 {
                            bail!(
                                "fault_schedule.rules[{i}].matcher page_aligned ContentMagic within_offset ({off}) + len ({}) exceeds 4096 bytes",
                                decoded.len()
                            );
                        }
                    }
                }
                NbdFaultMatcher::FlushAfterMarker {
                    after_marker, nth, ..
                } => {
                    if *nth == 0 {
                        bail!("fault_schedule.rules[{i}].matcher.nth is 1-based and cannot be 0");
                    }
                    if after_marker.trim().is_empty() {
                        bail!("fault_schedule.rules[{i}].matcher.after_marker cannot be empty");
                    }
                }
            }
        }
        Ok(())
    }

    fn build_rule_states(&self) -> Result<Vec<RuleRuntime>> {
        let mut states = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            let magic_bytes = match &rule.matcher {
                NbdFaultMatcher::ContentMagic { magic_hex, .. } => Some(decode_hex_magic(magic_hex)?),
                _ => None,
            };
            states.push(RuleRuntime {
                matches_seen: 0,
                fires_count: 0,
                magic_bytes,
                rng_state: splitmix64((states.len() as u64).wrapping_add(0x9e37_79b9_7f4a_7c15)),
            });
        }
        Ok(states)
    }

    fn has_read_content_magic_rule(&self) -> bool {
        self.rules.iter().any(|r| {
            matches!(
                r.matcher,
                NbdFaultMatcher::ContentMagic {
                    cmd: NbdFaultCmd::Read,
                    ..
                }
            )
        })
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[derive(Debug, Clone)]
struct RuleRuntime {
    matches_seen: u64,
    fires_count: u64,
    magic_bytes: Option<Vec<u8>>,
    rng_state: u64,
}

#[derive(Debug, Clone)]
pub struct NbdServerOptions {
    pub export_name: String,
    /// Optional 1-based fault trigger: freeze immediately BEFORE executing `NBD_CMD_FLUSH` #N.
    /// Passing `Some(0)` is rejected cleanly at server start.
    pub freeze_before_flush: Option<u64>,
    /// Optional live `EIO` / `ENOSPC` injection on specific 1-based writes or flushes.
    pub fault_schedule: Option<NbdFaultSchedule>,
}

impl Default for NbdServerOptions {
    fn default() -> Self {
        Self {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: None,
        }
    }
}

/// Unified mutex-guarded server state eliminating TOCTOU between freeze(), store mutation, and flush counting.
struct NbdSharedState {
    store: BlockStore,
    frozen: bool,
    frozen_by_barrier: bool,
    freeze_before_flush: Option<u64>,
    writes_seen: u64,
    flushes_seen: u64,
    reads_seen: u64,
    faults_injected: u64,
    delays_injected: u64,
    sticky_write_err: Option<u32>,
    sticky_read_err: Option<u32>,
    one_shot_write_fired: bool,
    one_shot_flush_fired: bool,
    one_shot_read_fired: bool,
    active_markers: BTreeSet<String>,
    fault_schedule: Option<NbdFaultSchedule>,
    rule_states: Vec<RuleRuntime>,
}

/// Lightweight `Weak`-backed reader for `BlockStore::trace_seq()` that can be cloned into
/// concurrent Tokio worker tasks without ever blocking `Arc::try_unwrap` during `shutdown()`.
#[derive(Clone, Default)]
pub struct NbdTraceSeqReader(std::sync::Weak<Mutex<NbdSharedState>>);

impl NbdTraceSeqReader {
    pub fn trace_seq(&self) -> u64 {
        self.0
            .upgrade()
            .map(|a| a.lock().unwrap_or_else(|e| e.into_inner()).store.trace_seq())
            .unwrap_or(0)
    }
}

pub struct NbdServerHandle {
    socket_path: PathBuf,
    socket_cleaned: bool,
    state: Option<Arc<Mutex<NbdSharedState>>>,
    active_hangs: Arc<AtomicUsize>,
    unhang_tx: watch::Sender<u64>,
    frozen_tx: watch::Sender<bool>,
    frozen_rx: watch::Receiver<bool>,
    flushes_rx: watch::Receiver<u64>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl NbdServerHandle {
    pub async fn start(
        socket_path: PathBuf,
        store: BlockStore,
        opts: NbdServerOptions,
    ) -> Result<Self> {
        if opts.freeze_before_flush == Some(0) {
            bail!("freeze_before_flush is 1-based and cannot be 0");
        }
        let rule_states = if let Some(fs) = &opts.fault_schedule {
            fs.validate()?;
            fs.build_rule_states()?
        } else {
            Vec::new()
        };
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("failed to bind NBD unix socket {}", socket_path.display()))?;

        let state = Arc::new(Mutex::new(NbdSharedState {
            store,
            frozen: false,
            frozen_by_barrier: false,
            freeze_before_flush: opts.freeze_before_flush,
            writes_seen: 0,
            flushes_seen: 0,
            reads_seen: 0,
            faults_injected: 0,
            delays_injected: 0,
            sticky_write_err: None,
            sticky_read_err: None,
            one_shot_write_fired: false,
            one_shot_flush_fired: false,
            one_shot_read_fired: false,
            active_markers: BTreeSet::new(),
            fault_schedule: opts.fault_schedule.clone(),
            rule_states,
        }));
        let active_hangs = Arc::new(AtomicUsize::new(0));
        let (unhang_tx, unhang_rx) = watch::channel(0u64);
        let (frozen_tx, frozen_rx) = watch::channel(false);
        let (flushes_tx, flushes_rx) = watch::channel(0u64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let state_bg = Arc::clone(&state);
        let active_hangs_bg = Arc::clone(&active_hangs);
        let frozen_tx_bg = frozen_tx.clone();
        let mut frozen_rx_bg = frozen_rx.clone();
        let flushes_tx_bg = flushes_tx.clone();

        let task = tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() || *frozen_rx_bg.borrow() {
                    break;
                }
                let accept_res = tokio::select! {
                    biased;
                    _ = shutdown_rx.wait_for(|&s| s) => {
                        debug!("NBD server shutting down");
                        break;
                    }
                    _ = frozen_rx_bg.wait_for(|&f| f) => {
                        debug!("NBD server frozen; stopping accept loop");
                        break;
                    }
                    res = listener.accept() => res,
                };

                match accept_res {
                    Ok((stream, _addr)) => {
                        let res = handle_connection(
                            stream,
                            Arc::clone(&state_bg),
                            Arc::clone(&active_hangs_bg),
                            unhang_rx.clone(),
                            frozen_tx_bg.clone(),
                            frozen_rx_bg.clone(),
                            flushes_tx_bg.clone(),
                            shutdown_rx.clone(),
                            opts.clone(),
                        )
                        .await;
                        if let Err(e) = res {
                            debug!("NBD client disconnected: {e:#}");
                        }
                    }
                    Err(e) => {
                        warn!("NBD accept error: {e}");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            socket_path,
            socket_cleaned: false,
            state: Some(state),
            active_hangs,
            unhang_tx,
            frozen_tx,
            frozen_rx,
            flushes_rx,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn faults_injected(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().faults_injected)
            .unwrap_or(0)
    }

    pub fn writes_seen(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().writes_seen)
            .unwrap_or(0)
    }

    pub fn flushes_seen(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().flushes_seen)
            .unwrap_or(0)
    }

    pub fn reads_seen(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().reads_seen)
            .unwrap_or(0)
    }

    /// Capture a coherent `LiveBlockState` clone (durable + live + volatile) for Depth-1 VM RAM snapshot forking.
    /// Call only after QMP `stop` has drained inflight guest I/O.
    pub fn snapshot_live_state(&self) -> Result<LiveBlockState> {
        let arc = self
            .state
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("NBD server already shut down"))?;
        let guard = arc.lock().unwrap();
        Ok(guard.store.snapshot_live_state())
    }

    /// Number of currently active hung NBD operations (used as a deadlock guard before QMP `stop`).
    pub fn active_hangs(&self) -> usize {
        self.active_hangs.load(Ordering::Acquire)
    }

    /// Release all currently hung NBD operations immediately (used before QMP `stop` or recovery).
    pub fn release_hangs(&self) {
        let next = self.unhang_tx.borrow().wrapping_add(1);
        let _ = self.unhang_tx.send(next);
    }

    /// Total NBD operations delayed, hung, or throttled by slow-disk gray-failure rules.
    pub fn delays_injected(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().delays_injected)
            .unwrap_or(0)
    }

    pub fn is_sticky_write_fault_active(&self) -> bool {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().sticky_write_err.is_some())
            .unwrap_or(false)
    }

    /// Atomically stamp a causal operation marker under `NbdSharedState` so every subsequent
    /// write, flush, multi-page FUA barrier, and `NbdFaultMatcher { after_marker }` sees it
    /// with strict happens-before ordering (zero TOCTOU race).
    ///
    /// Always registers `marker_id` in `active_markers` even when `quiesced == false` (e.g. during
    /// active slow-disk stalls >250ms where `QuiesceInflight` times out) so downstream `after_marker`
    /// and `before_marker` disarm rules never silently break.
    pub fn set_op_marker(&self, marker_id: Option<String>, op_index: Option<u64>, quiesced: bool) {
        if let Some(arc) = &self.state {
            let mut guard = arc.lock().unwrap();
            if let Some(id) = &marker_id {
                guard.active_markers.insert(id.clone());
            }
            guard.store.set_op_marker(marker_id, op_index, quiesced);
        }
    }

    /// Add an auxiliary active marker alias (e.g. `"byo_op:2"` alongside user marker `"step2"`)
    /// so generic `[faults].disk_eio` rules match BYO markers cleanly without replacing the primary marker.
    pub fn add_active_marker_alias(&self, alias: String) {
        if let Some(arc) = &self.state {
            let mut guard = arc.lock().unwrap();
            guard.active_markers.insert(alias);
        }
    }

    pub fn barriers_dropped(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().store.barriers_dropped())
            .unwrap_or(0)
    }

    pub fn volatile_bytes_evicted(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().store.volatile_bytes_evicted())
            .unwrap_or(0)
    }

    pub fn trace_events_dropped(&self) -> u64 {
        self.state
            .as_ref()
            .map(|s| s.lock().unwrap().store.trace_events_dropped())
            .unwrap_or(0)
    }

    /// Enable or disable pre-flush barrier recording on the live `BlockStore`
    /// (deferred until after DB `initdb`/migrations/seeding to keep barriers lean and avoid OOM).
    pub fn set_barrier_recording(&self, enabled: bool) {
        if let Some(arc) = &self.state {
            let mut guard = arc.lock().unwrap();
            guard.store.set_barrier_recording(enabled);
        }
    }

    /// Dynamically arm, replace, or clear the live `EIO`/`ENOSPC` fault schedule on a running NBD server.
    pub fn set_fault_schedule(&self, schedule: Option<NbdFaultSchedule>) -> Result<()> {
        let rule_states = if let Some(fs) = &schedule {
            fs.validate()?;
            fs.build_rule_states()?
        } else {
            Vec::new()
        };
        if let Some(arc) = &self.state {
            let mut guard = arc.lock().unwrap();
            guard.fault_schedule = schedule;
            guard.rule_states = rule_states;
            guard.sticky_write_err = None;
            guard.sticky_read_err = None;
            guard.one_shot_write_fired = false;
            guard.one_shot_flush_fired = false;
            guard.one_shot_read_fired = false;
        }
        Ok(())
    }

    /// Atomically arm a fault schedule relative to the live `writes_seen`/`flushes_seen`/`reads_seen` counters
    /// under a single mutex acquisition, eliminating TOCTOU missed-fault races.
    pub fn set_relative_fault_schedule(&self, rel: NbdFaultSchedule) -> Result<()> {
        rel.validate()?;
        let rule_states = rel.build_rule_states()?;
        if let Some(arc) = &self.state {
            let mut guard = arc.lock().unwrap();
            let abs = NbdFaultSchedule {
                fail_write_at: rel.fail_write_at.map(|w| guard.writes_seen.saturating_add(w)),
                fail_flush_at: rel.fail_flush_at.map(|f| guard.flushes_seen.saturating_add(f)),
                fail_read_at: rel.fail_read_at.map(|r| guard.reads_seen.saturating_add(r)),
                error: rel.error,
                sticky: rel.sticky,
                rules: rel.rules,
            };
            guard.fault_schedule = Some(abs);
            guard.rule_states = rule_states;
            guard.sticky_write_err = None;
            guard.sticky_read_err = None;
            guard.one_shot_write_fired = false;
            guard.one_shot_flush_fired = false;
            guard.one_shot_read_fired = false;
        }
        Ok(())
    }

    /// Atomically arm `freeze_before_flush` relative to current `flushes_seen` under the state mutex.
    /// `rel_flushes` is 1-based (`1` = freeze immediately before the very next `NBD_CMD_FLUSH`).
    pub fn arm_relative_freeze_before_flush(&self, rel_flushes: u64) -> Result<u64> {
        if rel_flushes == 0 {
            bail!("relative freeze_before_flush is 1-based and cannot be 0");
        }
        let arc = self
            .state
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("NBD state already taken"))?;
        let mut guard = arc.lock().unwrap();
        if guard.frozen {
            bail!("NBD server is already frozen; cannot arm relative freeze_before_flush");
        }
        let target = guard.flushes_seen.saturating_add(rel_flushes);
        guard.freeze_before_flush = Some(target);
        Ok(target)
    }

    /// Wait until at least `target` flushes have been observed (or until the server freezes/shuts down).
    /// Returns `true` if `target` was reached, `false` if frozen/shut down first.
    pub async fn wait_for_flush(&self, target: u64) -> bool {
        let mut flushes = self.flushes_rx.clone();
        let mut frozen = self.frozen_rx.clone();
        let mut shutdown = self.shutdown_tx.subscribe();
        if *flushes.borrow() >= target {
            return true;
        }
        if *frozen.borrow() || *shutdown.borrow() {
            return false;
        }
        tokio::select! {
            biased;
            res = flushes.wait_for(|&c| c >= target) => res.is_ok(),
            _ = frozen.wait_for(|&f| f) => false,
            _ = shutdown.wait_for(|&s| s) => false,
        }
    }

    /// Execute a read-only closure against the live `BlockStore` without leaking the internal mutex.
    pub fn with_store<R>(&self, f: impl FnOnce(&BlockStore) -> R) -> R {
        let arc = self.state.as_ref().expect("NBD state already taken");
        let guard = arc.lock().unwrap();
        f(&guard.store)
    }

    /// Return a lightweight `Weak`-backed reader for `BlockStore::trace_seq()` that can be cloned
    /// into concurrent Tokio tasks without ever holding a strong reference across `shutdown()`.
    pub fn trace_seq_reader(&self) -> NbdTraceSeqReader {
        let weak = self
            .state
            .as_ref()
            .map(Arc::downgrade)
            .unwrap_or_default();
        NbdTraceSeqReader(weak)
    }

    /// Execute a mutable closure against the live `BlockStore` under the internal mutex.
    pub fn with_store_mut<R>(&self, f: impl FnOnce(&mut BlockStore) -> R) -> R {
        let arc = self.state.as_ref().expect("NBD state already taken");
        let mut guard = arc.lock().unwrap();
        f(&mut guard.store)
    }

    /// Atomically freeze the NBD server under the store mutex so no in-flight write/flush can mutate or reply NBD_OK.
    pub fn freeze(&self) {
        if let Some(arc) = &self.state {
            let mut guard = arc.lock().unwrap();
            guard.frozen = true;
        }
        let _ = self.frozen_tx.send(true);
    }

    pub fn is_frozen(&self) -> bool {
        *self.frozen_rx.borrow()
    }

    pub fn was_frozen_by_barrier(&self) -> bool {
        self.state
            .as_ref()
            .map(|arc| arc.lock().unwrap().frozen_by_barrier)
            .unwrap_or(false)
    }

    /// Wait until frozen with zero lost-wakeup race (`watch::Receiver::wait_for` checks current value atomically).
    pub async fn wait_until_frozen(&self) {
        let mut rx = self.frozen_rx.clone();
        let _ = rx.wait_for(|&f| f).await;
    }

    fn cleanup_socket(&mut self) {
        if !self.socket_cleaned {
            let _ = std::fs::remove_file(&self.socket_path);
            self.socket_cleaned = true;
        }
    }

    pub async fn shutdown(mut self) -> Result<BlockStore> {
        self.freeze();
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.cleanup_socket();
        let state_arc = self
            .state
            .take()
            .ok_or_else(|| anyhow::anyhow!("NBD state already taken"))?;
        let state = Arc::try_unwrap(state_arc)
            .map_err(|_| anyhow::anyhow!("NBD state still referenced during shutdown"))?
            .into_inner()
            .map_err(|_| anyhow::anyhow!("NBD state mutex poisoned"))?;
        Ok(state.store)
    }
}

impl Drop for NbdServerHandle {
    fn drop(&mut self) {
        if let Some(arc) = &self.state {
            if let Ok(mut guard) = arc.lock() {
                guard.frozen = true;
            }
        }
        let _ = self.frozen_tx.send(true);
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
        self.cleanup_socket();
    }
}

async fn read_exact_cancel(
    stream: &mut UnixStream,
    buf: &mut [u8],
    frozen_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<bool> {
    if *frozen_rx.borrow() || *shutdown_rx.borrow() {
        return Ok(false);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|&s| s) => Ok(false),
        _ = frozen_rx.wait_for(|&f| f) => Ok(false),
        res = stream.read_exact(buf) => {
            match res {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
                Err(e) => Err(e.into()),
            }
        }
    }
}

async fn write_all_cancel(
    stream: &mut UnixStream,
    buf: &[u8],
    frozen_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<bool> {
    if *frozen_rx.borrow() || *shutdown_rx.borrow() {
        return Ok(false);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.wait_for(|&s| s) => Ok(false),
        _ = frozen_rx.wait_for(|&f| f) => Ok(false),
        res = async {
            stream.write_all(buf).await?;
            stream.flush().await
        } => {
            res?;
            Ok(true)
        }
    }
}

async fn write_opt_reply(
    stream: &mut UnixStream,
    opt: u32,
    reply_type: u32,
    payload: &[u8],
    frozen_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<bool> {
    let mut frame = Vec::with_capacity(20 + payload.len());
    frame.extend_from_slice(&NBD_REP_MAGIC.to_be_bytes());
    frame.extend_from_slice(&opt.to_be_bytes());
    frame.extend_from_slice(&reply_type.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    write_all_cancel(stream, &frame, frozen_rx, shutdown_rx).await
}

async fn write_simple_reply(
    stream: &mut UnixStream,
    error: u32,
    handle: u64,
    data: Option<&[u8]>,
    state: &Arc<Mutex<NbdSharedState>>,
    frozen_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<bool> {
    // Re-check freeze under mutex before transmitting NBD_OK so post-freeze ACKs never leak.
    if state.lock().unwrap().frozen {
        return Ok(false);
    }
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes());
    hdr[4..8].copy_from_slice(&error.to_be_bytes());
    hdr[8..16].copy_from_slice(&handle.to_be_bytes());
    if !write_all_cancel(stream, &hdr, frozen_rx, shutdown_rx).await? {
        return Ok(false);
    }
    if let Some(bytes) = data {
        if !write_all_cancel(stream, bytes, frozen_rx, shutdown_rx).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn export_name_matches(requested: &str, configured: &str) -> bool {
    requested == configured || requested.is_empty()
}

/// Unified post-validation fault gate shared by READ, WRITE, WRITE_ZEROES, TRIM, and FLUSH.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FaultCmdClass {
    DataWrite,
    WriteZeroes,
    Trim,
    Flush,
    Read,
}

fn buffer_matches_magic(
    payload: &[u8],
    magic: &[u8],
    within_offset: Option<u32>,
    page_aligned: bool,
) -> bool {
    if magic.is_empty() || payload.len() < magic.len() {
        return false;
    }
    if page_aligned {
        const PAGE: usize = 4096;
        let check_off = within_offset.unwrap_or(0) as usize;
        for chunk in payload.chunks(PAGE) {
            if check_off.saturating_add(magic.len()) <= chunk.len()
                && &chunk[check_off..check_off + magic.len()] == magic
            {
                return true;
            }
        }
        return false;
    }
    if let Some(off) = within_offset {
        let start = off as usize;
        return start.saturating_add(magic.len()) <= payload.len()
            && &payload[start..start + magic.len()] == magic;
    }
    payload.windows(magic.len()).any(|w| w == magic)
}

#[allow(clippy::too_many_arguments)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultDecision {
    None,
    Error(u32),
    DelayMs(u64),
    HangMs(u64),
}

fn maybe_inject_fault(
    guard: &mut NbdSharedState,
    cmd_class: FaultCmdClass,
    cmd_name: &str,
    offset: u64,
    length: u32,
    fua: bool,
    payload: Option<&[u8]>,
) -> FaultDecision {
    let Some(fs) = guard.fault_schedule.as_ref().cloned() else {
        return FaultDecision::None;
    };

    // 1. Sticky fault isolation: sticky write errors never fail reads; sticky read errors never fail writes.
    let sticky_code = match cmd_class {
        FaultCmdClass::Read => guard.sticky_read_err,
        FaultCmdClass::DataWrite
        | FaultCmdClass::Flush
        | FaultCmdClass::WriteZeroes
        | FaultCmdClass::Trim => guard.sticky_write_err,
    };
    if let Some(code) = sticky_code {
        guard.faults_injected += 1;
        guard
            .store
            .record_fault_injected_detailed(cmd_name, offset, length, code, true, None, None);
        return FaultDecision::Error(code);
    }

    // 2. Legacy 1-based `fail_write_at` / `fail_flush_at` / `fail_read_at` triggers (100% v1/v2 back-compat).
    let legacy_triggered = match cmd_class {
        FaultCmdClass::Flush => {
            !guard.one_shot_flush_fired
                && fs.fail_flush_at.is_some_and(|at| guard.flushes_seen >= at)
        }
        FaultCmdClass::DataWrite => {
            !guard.one_shot_write_fired
                && fs.fail_write_at.is_some_and(|at| guard.writes_seen >= at)
        }
        FaultCmdClass::Read => {
            !guard.one_shot_read_fired && fs.fail_read_at.is_some_and(|at| guard.reads_seen >= at)
        }
        FaultCmdClass::WriteZeroes | FaultCmdClass::Trim => false,
    };
    if legacy_triggered {
        let code = fs.error.wire_code();
        guard.faults_injected += 1;
        if fs.sticky {
            if cmd_class == FaultCmdClass::Read {
                guard.sticky_read_err = Some(code);
            } else {
                guard.sticky_write_err = Some(code);
            }
        } else {
            match cmd_class {
                FaultCmdClass::Flush => guard.one_shot_flush_fired = true,
                FaultCmdClass::DataWrite => guard.one_shot_write_fired = true,
                FaultCmdClass::Read => guard.one_shot_read_fired = true,
                FaultCmdClass::WriteZeroes | FaultCmdClass::Trim => {}
            }
        }
        guard
            .store
            .record_fault_injected_detailed(cmd_name, offset, length, code, fs.sticky, None, None);
        return FaultDecision::Error(code);
    }

    // 3. Multi-rule causal/structural matcher evaluation (priority order; first triggering rule wins).
    let end_byte_io = offset.saturating_add(length as u64);
    let mut inplace_cache: Option<bool> = None;

    for (idx, rule) in fs.rules.iter().enumerate() {
        let Some(rt) = guard.rule_states.get(idx) else {
            continue;
        };
        if !rule.sticky && rt.fires_count >= rule.count {
            continue;
        }
        let (matched, nth_target) = match &rule.matcher {
            NbdFaultMatcher::NthCmd { cmd, nth } => (cmd.matches(cmd_class), *nth),
            NbdFaultMatcher::WriteShape {
                after_marker,
                before_marker,
                min_len,
                max_len,
                inplace,
                fua: want_fua,
                nth,
            } => {
                let mut ok = cmd_class == FaultCmdClass::DataWrite;
                if ok {
                    if let Some(m) = after_marker {
                        ok = guard.active_markers.contains(m);
                    }
                }
                if ok {
                    if let Some(bm) = before_marker {
                        ok = !guard.active_markers.contains(bm);
                    }
                }
                if ok {
                    if let Some(lo) = min_len {
                        ok = length >= *lo;
                    }
                }
                if ok {
                    if let Some(hi) = max_len {
                        ok = length <= *hi;
                    }
                }
                if ok {
                    if let Some(wf) = want_fua {
                        ok = fua == *wf;
                    }
                }
                if ok {
                    if let Some(want_in) = inplace {
                        let is_in = *inplace_cache.get_or_insert_with(|| {
                            guard.store.is_inplace(
                                offset / SECTOR_SIZE as u64,
                                (length as u64) / SECTOR_SIZE as u64,
                            )
                        });
                        ok = is_in == *want_in;
                    }
                }
                (ok, *nth)
            }
            NbdFaultMatcher::OffsetRange {
                cmd,
                after_marker,
                before_marker,
                start_byte,
                end_byte,
                nth,
            } => {
                let mut ok =
                    cmd.matches(cmd_class) && offset < *end_byte && end_byte_io > *start_byte;
                if ok {
                    if let Some(m) = after_marker {
                        ok = guard.active_markers.contains(m);
                    }
                }
                if ok {
                    if let Some(bm) = before_marker {
                        ok = !guard.active_markers.contains(bm);
                    }
                }
                (ok, *nth)
            }
            NbdFaultMatcher::ContentMagic {
                cmd,
                after_marker,
                before_marker,
                within_offset,
                page_aligned,
                nth,
                ..
            } => {
                let mut ok = cmd.matches(cmd_class);
                if ok {
                    if let Some(m) = after_marker {
                        ok = guard.active_markers.contains(m);
                    }
                }
                if ok {
                    if let Some(bm) = before_marker {
                        ok = !guard.active_markers.contains(bm);
                    }
                }
                if ok {
                    ok = match (payload, rt.magic_bytes.as_deref()) {
                        (Some(buf), Some(magic)) => {
                            buffer_matches_magic(buf, magic, *within_offset, *page_aligned)
                        }
                        _ => false,
                    };
                }
                (ok, *nth)
            }
            NbdFaultMatcher::FlushAfterMarker {
                after_marker,
                before_marker,
                nth,
            } => {
                let mut ok = cmd_class == FaultCmdClass::Flush
                    && guard.active_markers.contains(after_marker);
                if ok {
                    if let Some(bm) = before_marker {
                        ok = !guard.active_markers.contains(bm);
                    }
                }
                (ok, *nth)
            }
        };

        if !matched {
            continue;
        }
        let rt_mut = &mut guard.rule_states[idx];
        rt_mut.matches_seen += 1;
        if rt_mut.matches_seen >= nth_target && (rule.sticky || rt_mut.fires_count < rule.count) {
            rt_mut.fires_count += 1;
            match rule.action {
                NbdFaultAction::Error => {
                    let code = rule.error.wire_code();
                    guard.faults_injected += 1;
                    if rule.sticky {
                        if cmd_class == FaultCmdClass::Read {
                            guard.sticky_read_err = Some(code);
                        } else {
                            guard.sticky_write_err = Some(code);
                        }
                    }
                    guard.store.record_fault_injected_detailed(
                        cmd_name,
                        offset,
                        length,
                        code,
                        rule.sticky,
                        Some(idx),
                        rule.label.clone(),
                    );
                    return FaultDecision::Error(code);
                }
                NbdFaultAction::Delay { min_ms, max_ms } => {
                    rt_mut.rng_state = splitmix64(rt_mut.rng_state);
                    let span = max_ms.saturating_sub(min_ms);
                    let delay_ms = if span == 0 {
                        min_ms
                    } else {
                        min_ms.saturating_add(rt_mut.rng_state % (span + 1))
                    };
                    guard.delays_injected += 1;
                    guard.store.record_fault_delayed(
                        cmd_name,
                        offset,
                        length,
                        delay_ms,
                        "delay",
                        Some(idx),
                        rule.label.clone(),
                    );
                    return FaultDecision::DelayMs(delay_ms);
                }
                NbdFaultAction::Hang { max_hang_ms } => {
                    guard.delays_injected += 1;
                    guard.store.record_fault_delayed(
                        cmd_name,
                        offset,
                        length,
                        max_hang_ms,
                        "hang",
                        Some(idx),
                        rule.label.clone(),
                    );
                    return FaultDecision::HangMs(max_hang_ms);
                }
                NbdFaultAction::Throttle { bytes_per_sec } => {
                    let eff_bytes = (length as u64).max(4096);
                    let delay_ms = eff_bytes
                        .saturating_mul(1000)
                        .div_ceil(bytes_per_sec.max(1))
                        .clamp(1, 30_000);
                    guard.delays_injected += 1;
                    guard.store.record_fault_delayed(
                        cmd_name,
                        offset,
                        length,
                        delay_ms,
                        "throttle",
                        Some(idx),
                        rule.label.clone(),
                    );
                    return FaultDecision::DelayMs(delay_ms);
                }
            }
        }
    }
    FaultDecision::None
}

struct ActiveHangGuard(Arc<AtomicUsize>);

impl ActiveHangGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveHangGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Wait out a pre-commit delay or hang OUTSIDE `Mutex<NbdSharedState>`, cancelling in <1ms on
/// `frozen_rx` or `shutdown_rx`. Returns `false` if cancelled by freeze/shutdown.
async fn await_pre_commit_stall(
    decision: FaultDecision,
    active_hangs: &Arc<AtomicUsize>,
    unhang_rx: &mut watch::Receiver<u64>,
    frozen_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    match decision {
        FaultDecision::None | FaultDecision::Error(_) => true,
        FaultDecision::DelayMs(ms) => {
            if ms == 0 {
                return !*frozen_rx.borrow() && !*shutdown_rx.borrow();
            }
            tokio::select! {
                biased;
                _ = frozen_rx.wait_for(|&f| f) => false,
                _ = shutdown_rx.wait_for(|&s| s) => false,
                _ = tokio::time::sleep(Duration::from_millis(ms)) => true,
            }
        }
        FaultDecision::HangMs(max_ms) => {
            let _hang_guard = ActiveHangGuard::enter(active_hangs);
            let _ = unhang_rx.borrow_and_update();
            let resumed = tokio::select! {
                biased;
                _ = frozen_rx.wait_for(|&f| f) => false,
                _ = shutdown_rx.wait_for(|&s| s) => false,
                _ = unhang_rx.changed() => true,
                _ = tokio::time::sleep(Duration::from_millis(max_ms)) => true,
            };
            resumed && !*frozen_rx.borrow() && !*shutdown_rx.borrow()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: UnixStream,
    state: Arc<Mutex<NbdSharedState>>,
    active_hangs: Arc<AtomicUsize>,
    mut unhang_rx: watch::Receiver<u64>,
    frozen_tx: watch::Sender<bool>,
    mut frozen_rx: watch::Receiver<bool>,
    flushes_tx: watch::Sender<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
    opts: NbdServerOptions,
) -> Result<()> {
    let res = handle_connection_inner(
        &mut stream,
        state,
        active_hangs,
        &mut unhang_rx,
        frozen_tx,
        &mut frozen_rx,
        flushes_tx,
        &mut shutdown_rx,
        opts,
    )
    .await;
    // Hold the UnixStream open while frozen so a live QEMU guest does not receive
    // a synthetic NBD EOF / -EIO before the host delivers SIGKILL and calls shutdown().
    if *frozen_rx.borrow() && !*shutdown_rx.borrow() {
        let _ = shutdown_rx.wait_for(|&s| s).await;
    }
    res
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection_inner(
    stream: &mut UnixStream,
    state: Arc<Mutex<NbdSharedState>>,
    active_hangs: Arc<AtomicUsize>,
    unhang_rx: &mut watch::Receiver<u64>,
    frozen_tx: watch::Sender<bool>,
    frozen_rx: &mut watch::Receiver<bool>,
    flushes_tx: watch::Sender<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
    opts: NbdServerOptions,
) -> Result<()> {
    let export_size = {
        let guard = state.lock().unwrap();
        if guard.frozen {
            return Ok(());
        }
        guard.store.size_bytes()
    };

    // 1. Server handshake greeting (18 bytes)
    let mut greet = [0u8; 18];
    greet[0..8].copy_from_slice(&NBD_MAGIC.to_be_bytes());
    greet[8..16].copy_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
    let server_flags = NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES;
    greet[16..18].copy_from_slice(&server_flags.to_be_bytes());
    if !write_all_cancel(stream, &greet, frozen_rx, shutdown_rx).await? {
        return Ok(());
    }

    // 2. Client flags (4 bytes)
    let mut cflags_buf = [0u8; 4];
    if !read_exact_cancel(stream, &mut cflags_buf, frozen_rx, shutdown_rx).await? {
        return Ok(());
    }
    let client_flags = u32::from_be_bytes(cflags_buf);
    if (client_flags & NBD_FLAG_C_FIXED_NEWSTYLE) == 0
        || (client_flags & !KNOWN_CLIENT_FLAGS_MASK) != 0
    {
        bail!("invalid NBD client_flags: 0x{client_flags:x}");
    }
    let no_zeroes = (client_flags & NBD_FLAG_C_NO_ZEROES) != 0;

    // 3. Option haggling loop
    loop {
        let mut opt_hdr = [0u8; 16];
        if !read_exact_cancel(stream, &mut opt_hdr, frozen_rx, shutdown_rx).await? {
            return Ok(());
        }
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
        if data_len > 0
            && !read_exact_cancel(stream, &mut payload, frozen_rx, shutdown_rx)
                .await?
        {
            return Ok(());
        }

        match opt {
            NBD_OPT_ABORT => {
                if data_len != 0 {
                    write_opt_reply(
                        stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        &[],
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?;
                    continue;
                }
                let _ = write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_ACK,
                    &[],
                    frozen_rx,
                    shutdown_rx,
                )
                .await;
                return Ok(());
            }
            NBD_OPT_LIST => {
                if data_len != 0 {
                    write_opt_reply(
                        stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        &[],
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?;
                    continue;
                }
                let name = opts.export_name.as_bytes();
                let mut rep = Vec::with_capacity(4 + name.len());
                rep.extend_from_slice(&(name.len() as u32).to_be_bytes());
                rep.extend_from_slice(name);
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_SERVER,
                    &rep,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_ACK,
                    &[],
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
            NBD_OPT_EXPORT_NAME => {
                let req_name = std::str::from_utf8(&payload)
                    .map_err(|_| anyhow::anyhow!("non-UTF-8 export name"))?;
                if !export_name_matches(req_name, &opts.export_name) {
                    bail!("unknown NBD export requested via EXPORT_NAME: {req_name:?}");
                }
                let mut resp = Vec::with_capacity(134);
                resp.extend_from_slice(&export_size.to_be_bytes());
                resp.extend_from_slice(&DEFAULT_TRANSMISSION_FLAGS.to_be_bytes());
                if !no_zeroes {
                    resp.extend_from_slice(&[0u8; 124]);
                }
                if !write_all_cancel(stream, &resp, frozen_rx, shutdown_rx).await? {
                    return Ok(());
                }
                break;
            }
            NBD_OPT_INFO | NBD_OPT_GO => {
                // Exact wire framing: 4B name_len + name_bytes + 2B info_req_count + (2B * count)
                if payload.len() < 6 {
                    write_opt_reply(
                        stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        &[],
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?;
                    continue;
                }
                let name_len = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
                let count_off = match 4usize.checked_add(name_len) {
                    Some(v) if v + 2 <= payload.len() => v,
                    _ => {
                        write_opt_reply(
                            stream,
                            opt,
                            NBD_REP_ERR_INVALID,
                            &[],
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await?;
                        continue;
                    }
                };
                let info_count =
                    u16::from_be_bytes(payload[count_off..count_off + 2].try_into().unwrap())
                        as usize;
                let expected_len = count_off
                    .checked_add(2)
                    .and_then(|v| v.checked_add(info_count * 2));
                if expected_len != Some(payload.len()) {
                    write_opt_reply(
                        stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        &[],
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?;
                    continue;
                }
                let Ok(req_name) = std::str::from_utf8(&payload[4..count_off]) else {
                    write_opt_reply(
                        stream,
                        opt,
                        NBD_REP_ERR_INVALID,
                        &[],
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?;
                    continue;
                };
                if !export_name_matches(req_name, &opts.export_name) {
                    write_opt_reply(
                        stream,
                        opt,
                        NBD_REP_ERR_UNKNOWN,
                        &[],
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?;
                    continue;
                }

                // Reply with NBD_INFO_EXPORT (0), NBD_INFO_NAME (1), NBD_INFO_BLOCK_SIZE (3), then ACK
                let mut info_export = [0u8; 12];
                info_export[0..2].copy_from_slice(&NBD_INFO_EXPORT.to_be_bytes());
                info_export[2..10].copy_from_slice(&export_size.to_be_bytes());
                info_export[10..12].copy_from_slice(&DEFAULT_TRANSMISSION_FLAGS.to_be_bytes());
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_INFO,
                    &info_export,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }

                let mut info_name = Vec::with_capacity(2 + opts.export_name.len());
                info_name.extend_from_slice(&NBD_INFO_NAME.to_be_bytes());
                info_name.extend_from_slice(opts.export_name.as_bytes());
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_INFO,
                    &info_name,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }

                let mut info_bs = [0u8; 14];
                info_bs[0..2].copy_from_slice(&NBD_INFO_BLOCK_SIZE.to_be_bytes());
                info_bs[2..6].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
                info_bs[6..10].copy_from_slice(&PREFERRED_BLOCK_SIZE.to_be_bytes());
                info_bs[10..14].copy_from_slice(&MAX_BLOCK_IO_LEN.to_be_bytes());
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_INFO,
                    &info_bs,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }

                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_ACK,
                    &[],
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
                if opt == NBD_OPT_GO {
                    break;
                }
            }
            NBD_OPT_STRUCTURED_REPLY | NBD_OPT_EXTENDED_HEADERS => {
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_ERR_UNSUP,
                    &[],
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
            _ => {
                if !write_opt_reply(
                    stream,
                    opt,
                    NBD_REP_ERR_UNSUP,
                    &[],
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
        }
    }

    // 4. Transmission phase (sequential processing + mutex-guarded freeze checks)
    loop {
        let mut req_hdr = [0u8; 28];
        if !read_exact_cancel(stream, &mut req_hdr, frozen_rx, shutdown_rx).await? {
            return Ok(());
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
            if length > 0
                && !read_exact_cancel(stream, &mut b, frozen_rx, shutdown_rx).await?
            {
                return Ok(());
            }
            Some(b)
        } else {
            None
        };

        if cmd == NBD_CMD_DISC {
            return Ok(());
        }

        if let Err(err_code) = validate_cmd_flags(cmd, flags) {
            if !write_simple_reply(
                stream,
                err_code,
                handle,
                None,
                &state,
                frozen_rx,
                shutdown_rx,
            )
            .await?
            {
                return Ok(());
            }
            continue;
        }

        match cmd {
            NBD_CMD_READ => {
                enum ReadStep {
                    Data(Vec<u8>),
                    ErrCode(u32),
                    Stall(FaultDecision),
                }
                let step = {
                    let mut guard = state.lock().unwrap();
                    if guard.frozen {
                        return Ok(());
                    }
                    // Validate range BEFORE advancing `reads_seen` or checking fault rules (RFC discipline).
                    if guard.store.validate_write_range(offset, length).is_err() {
                        ReadStep::ErrCode(NBD_EINVAL)
                    } else {
                        guard.reads_seen += 1;
                        let need_buf = guard
                            .fault_schedule
                            .as_ref()
                            .is_some_and(|fs| fs.has_read_content_magic_rule());
                        let decision = if need_buf {
                            match guard.store.peek_bytes(offset, length) {
                                Ok(peeked) => maybe_inject_fault(
                                    &mut guard,
                                    FaultCmdClass::Read,
                                    "read",
                                    offset,
                                    length,
                                    false,
                                    Some(&peeked),
                                ),
                                Err(_) => FaultDecision::Error(NBD_EINVAL),
                            }
                        } else {
                            maybe_inject_fault(
                                &mut guard,
                                FaultCmdClass::Read,
                                "read",
                                offset,
                                length,
                                false,
                                None,
                            )
                        };
                        match decision {
                            FaultDecision::Error(code) => ReadStep::ErrCode(code),
                            FaultDecision::DelayMs(_) | FaultDecision::HangMs(_) => {
                                ReadStep::Stall(decision)
                            }
                            FaultDecision::None => match guard.store.read(offset, length) {
                                Ok(data) => ReadStep::Data(data),
                                Err(_) => ReadStep::ErrCode(NBD_EINVAL),
                            },
                        }
                    }
                };
                let reply = match step {
                    ReadStep::Data(d) => Ok(d),
                    ReadStep::ErrCode(c) => Err(c),
                    ReadStep::Stall(dec) => {
                        if !await_pre_commit_stall(
                            dec,
                            &active_hangs,
                            unhang_rx,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await
                        {
                            return Ok(());
                        }
                        let mut guard = state.lock().unwrap();
                        if guard.frozen {
                            return Ok(());
                        }
                        match guard.store.read(offset, length) {
                            Ok(d) => Ok(d),
                            Err(_) => Err(NBD_EINVAL),
                        }
                    }
                };
                // Per NBD RFC: non-zero error reply on NBD_CMD_READ MUST carry ZERO payload bytes (`data = None`).
                let ok = match reply {
                    Ok(data) => {
                        write_simple_reply(
                            stream,
                            NBD_OK,
                            handle,
                            Some(&data),
                            &state,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await?
                    }
                    Err(err_code) => {
                        write_simple_reply(
                            stream,
                            err_code,
                            handle,
                            None,
                            &state,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await?
                    }
                };
                if !ok {
                    return Ok(());
                }
            }
            NBD_CMD_WRITE => {
                let data = write_buf.take().unwrap_or_default();
                enum WriteStep {
                    Done(u32),
                    Stall(FaultDecision),
                }
                let step = {
                    let mut guard = state.lock().unwrap();
                    if guard.frozen {
                        return Ok(());
                    }
                    // Validate BEFORE counting writes_seen or injecting faults (RFC-consistent with FLUSH).
                    let len_u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    if guard.store.validate_write_range(offset, len_u32).is_err() {
                        WriteStep::Done(NBD_EINVAL)
                    } else {
                        guard.writes_seen += 1;
                        match maybe_inject_fault(
                            &mut guard,
                            FaultCmdClass::DataWrite,
                            "write",
                            offset,
                            len_u32,
                            fua,
                            Some(&data),
                        ) {
                            FaultDecision::Error(err_code) => WriteStep::Done(err_code),
                            dec @ (FaultDecision::DelayMs(_) | FaultDecision::HangMs(_)) => {
                                WriteStep::Stall(dec)
                            }
                            FaultDecision::None => {
                                if guard.store.write(offset, &data, fua).is_ok() {
                                    WriteStep::Done(NBD_OK)
                                } else {
                                    WriteStep::Done(NBD_EINVAL)
                                }
                            }
                        }
                    }
                };
                let code = match step {
                    WriteStep::Done(c) => c,
                    WriteStep::Stall(dec) => {
                        if !await_pre_commit_stall(
                            dec,
                            &active_hangs,
                            unhang_rx,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await
                        {
                            return Ok(());
                        }
                        let mut guard = state.lock().unwrap();
                        if guard.frozen {
                            return Ok(());
                        }
                        if guard.store.write(offset, &data, fua).is_ok() {
                            NBD_OK
                        } else {
                            NBD_EINVAL
                        }
                    }
                };
                if !write_simple_reply(
                    stream,
                    code,
                    handle,
                    None,
                    &state,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
            NBD_CMD_FLUSH => {
                // RFC NBD spec mandates offset == 0 && length == 0 BEFORE counting or freezing.
                if offset != 0 || length != 0 {
                    if !write_simple_reply(
                        stream,
                        NBD_EINVAL,
                        handle,
                        None,
                        &state,
                        frozen_rx,
                        shutdown_rx,
                    )
                    .await?
                    {
                        return Ok(());
                    }
                    continue;
                }
                enum FlushStep {
                    Frozen,
                    Done(u32, Option<u64>),
                    Stall(FaultDecision),
                }
                let step = {
                    let mut guard = state.lock().unwrap();
                    if guard.frozen {
                        return Ok(());
                    }
                    guard.flushes_seen += 1;
                    let fc = guard.flushes_seen;
                    if guard.freeze_before_flush == Some(fc) {
                        guard.frozen = true;
                        guard.frozen_by_barrier = true;
                        FlushStep::Frozen
                    } else {
                        match maybe_inject_fault(
                            &mut guard,
                            FaultCmdClass::Flush,
                            "flush",
                            0,
                            0,
                            false,
                            None,
                        ) {
                            FaultDecision::Error(err_code) => FlushStep::Done(err_code, None),
                            dec @ (FaultDecision::DelayMs(_) | FaultDecision::HangMs(_)) => {
                                FlushStep::Stall(dec)
                            }
                            FaultDecision::None => {
                                guard.store.flush();
                                FlushStep::Done(NBD_OK, Some(guard.store.metrics().flushes))
                            }
                        }
                    }
                };
                let (reply_code, committed_flushes) = match step {
                    FlushStep::Frozen => {
                        let _ = frozen_tx.send(true);
                        return Ok(());
                    }
                    FlushStep::Done(code, cf) => (code, cf),
                    FlushStep::Stall(dec) => {
                        // ALWAYS delay/hang BEFORE `store.flush()` so a mid-stall power-cut never leaks durability!
                        if !await_pre_commit_stall(
                            dec,
                            &active_hangs,
                            unhang_rx,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await
                        {
                            return Ok(());
                        }
                        let mut guard = state.lock().unwrap();
                        if guard.frozen {
                            return Ok(());
                        }
                        guard.store.flush();
                        (NBD_OK, Some(guard.store.metrics().flushes))
                    }
                };
                if !write_simple_reply(
                    stream,
                    reply_code,
                    handle,
                    None,
                    &state,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
                // Broadcast committed flush count ONLY AFTER store.flush() and NBD_OK reply both succeeded.
                if let Some(done_flushes) = committed_flushes {
                    let _ = flushes_tx.send(done_flushes);
                }
            }
            NBD_CMD_WRITE_ZEROES => {
                enum ZeroStep {
                    Done(u32),
                    Stall(FaultDecision),
                }
                let step = {
                    let mut guard = state.lock().unwrap();
                    if guard.frozen {
                        return Ok(());
                    }
                    if guard.store.validate_zero_range(offset, length).is_err() {
                        ZeroStep::Done(NBD_EINVAL)
                    } else {
                        match maybe_inject_fault(
                            &mut guard,
                            FaultCmdClass::WriteZeroes,
                            "write_zeroes",
                            offset,
                            length,
                            fua,
                            None,
                        ) {
                            FaultDecision::Error(err_code) => ZeroStep::Done(err_code),
                            dec @ (FaultDecision::DelayMs(_) | FaultDecision::HangMs(_)) => {
                                ZeroStep::Stall(dec)
                            }
                            FaultDecision::None => {
                                if guard.store.write_zeroes(offset, length, fua).is_ok() {
                                    ZeroStep::Done(NBD_OK)
                                } else {
                                    ZeroStep::Done(NBD_EINVAL)
                                }
                            }
                        }
                    }
                };
                let code = match step {
                    ZeroStep::Done(c) => c,
                    ZeroStep::Stall(dec) => {
                        if !await_pre_commit_stall(
                            dec,
                            &active_hangs,
                            unhang_rx,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await
                        {
                            return Ok(());
                        }
                        let mut guard = state.lock().unwrap();
                        if guard.frozen {
                            return Ok(());
                        }
                        if guard.store.write_zeroes(offset, length, fua).is_ok() {
                            NBD_OK
                        } else {
                            NBD_EINVAL
                        }
                    }
                };
                if !write_simple_reply(
                    stream,
                    code,
                    handle,
                    None,
                    &state,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
            NBD_CMD_TRIM => {
                enum TrimStep {
                    Done(u32),
                    Stall(FaultDecision),
                }
                let step = {
                    let mut guard = state.lock().unwrap();
                    if guard.frozen {
                        return Ok(());
                    }
                    if guard.store.validate_zero_range(offset, length).is_err() {
                        TrimStep::Done(NBD_EINVAL)
                    } else {
                        match maybe_inject_fault(
                            &mut guard,
                            FaultCmdClass::Trim,
                            "trim",
                            offset,
                            length,
                            fua,
                            None,
                        ) {
                            FaultDecision::Error(err_code) => TrimStep::Done(err_code),
                            dec @ (FaultDecision::DelayMs(_) | FaultDecision::HangMs(_)) => {
                                TrimStep::Stall(dec)
                            }
                            FaultDecision::None => {
                                if guard.store.trim(offset, length, fua).is_ok() {
                                    TrimStep::Done(NBD_OK)
                                } else {
                                    TrimStep::Done(NBD_EINVAL)
                                }
                            }
                        }
                    }
                };
                let code = match step {
                    TrimStep::Done(c) => c,
                    TrimStep::Stall(dec) => {
                        if !await_pre_commit_stall(
                            dec,
                            &active_hangs,
                            unhang_rx,
                            frozen_rx,
                            shutdown_rx,
                        )
                        .await
                        {
                            return Ok(());
                        }
                        let mut guard = state.lock().unwrap();
                        if guard.frozen {
                            return Ok(());
                        }
                        if guard.store.trim(offset, length, fua).is_ok() {
                            NBD_OK
                        } else {
                            NBD_EINVAL
                        }
                    }
                };
                if !write_simple_reply(
                    stream,
                    code,
                    handle,
                    None,
                    &state,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
            _ => {
                if !write_simple_reply(
                    stream,
                    NBD_EINVAL,
                    handle,
                    None,
                    &state,
                    frozen_rx,
                    shutdown_rx,
                )
                .await?
                {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use crate::crash::{apply_crash, CowDiskPatch, CrashPolicy, ExplicitOpAction, OpCrashAction};
    use crate::store::{BaseDisk, DurableSector, DurableSnapshot};
    use std::collections::BTreeMap;
    use std::time::Duration;

    async fn connect_and_go(sock: &Path, export: &str) -> Result<UnixStream> {
        let mut client = UnixStream::connect(sock).await?;
        let mut greet = [0u8; 18];
        client.read_exact(&mut greet).await?;
        assert_eq!(&greet[0..8], b"NBDMAGIC");
        assert_eq!(&greet[8..16], b"IHAVEOPT");

        client
            .write_all(&(NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES).to_be_bytes())
            .await?;

        let name = export.as_bytes();
        let mut go_payload = Vec::new();
        go_payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
        go_payload.extend_from_slice(name);
        go_payload.extend_from_slice(&0u16.to_be_bytes());
        let mut go_hdr = [0u8; 16];
        go_hdr[0..8].copy_from_slice(&NBD_OPT_MAGIC.to_be_bytes());
        go_hdr[8..12].copy_from_slice(&NBD_OPT_GO.to_be_bytes());
        go_hdr[12..16].copy_from_slice(&(go_payload.len() as u32).to_be_bytes());
        client.write_all(&go_hdr).await?;
        client.write_all(&go_payload).await?;

        let mut rep = [0u8; 20];
        loop {
            client.read_exact(&mut rep).await?;
            let rtype = u32::from_be_bytes(rep[12..16].try_into().unwrap());
            let rlen = u32::from_be_bytes(rep[16..20].try_into().unwrap()) as usize;
            let mut rdata = vec![0u8; rlen];
            if rlen > 0 {
                client.read_exact(&mut rdata).await?;
            }
            if rtype == NBD_REP_ACK {
                break;
            }
            if (rtype & NBD_REP_FLAG_ERROR) != 0 {
                bail!("NBD_OPT_GO failed with error 0x{rtype:x}");
            }
        }
        Ok(client)
    }

    async fn send_cmd(
        client: &mut UnixStream,
        cmd: u16,
        flags: u16,
        handle: u64,
        offset: u64,
        length: u32,
        payload: Option<&[u8]>,
    ) -> Result<(u32, Vec<u8>)> {
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        req[4..6].copy_from_slice(&flags.to_be_bytes());
        req[6..8].copy_from_slice(&cmd.to_be_bytes());
        req[8..16].copy_from_slice(&handle.to_be_bytes());
        req[16..24].copy_from_slice(&offset.to_be_bytes());
        req[24..28].copy_from_slice(&length.to_be_bytes());
        client.write_all(&req).await?;
        if let Some(p) = payload {
            client.write_all(p).await?;
        }
        let mut srep = [0u8; 16];
        client.read_exact(&mut srep).await?;
        let err = u32::from_be_bytes(srep[4..8].try_into().unwrap());
        let mut data = Vec::new();
        if cmd == NBD_CMD_READ && err == NBD_OK {
            data.resize(length as usize, 0);
            client.read_exact(&mut data).await?;
        }
        Ok((err, data))
    }

    #[test]
    fn fua_persists_only_itself_prunes_shadowed_volatile_and_prevents_clobber() {
        let base = BaseDisk::zeroed(16 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base);

        // Non-FUA write #1 to sector 0 = 0xAA, write #2 to sector 1 = 0xBB
        store.write(0, &[0xAA; SECTOR_SIZE], false).unwrap();
        store.write(SECTOR_SIZE as u64, &[0xBB; SECTOR_SIZE], false).unwrap();
        assert_eq!(store.volatile_ops().len(), 2);

        // FUA write #3 overwrites sector 0 = 0xCC (must NOT flush sector 1, and MUST prune shadowed write #1!)
        store.write(0, &[0xCC; SECTOR_SIZE], true).unwrap();
        assert_eq!(store.volatile_ops().len(), 1);
        assert_eq!(store.volatile_ops()[0].offset, SECTOR_SIZE as u64);

        let crashed = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::DropAllUnflushed,
            42,
        );
        assert_eq!(crashed.snapshot.read_sector(0), [0xCC; SECTOR_SIZE]);
        assert_eq!(crashed.snapshot.read_sector(1), [0x00; SECTOR_SIZE]);

        let reordered = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            &CrashPolicy::ReorderSubset { keep_prob_pct: 100 },
            42,
        );
        assert_eq!(reordered.snapshot.read_sector(0), [0xCC; SECTOR_SIZE]);
        assert_eq!(reordered.snapshot.read_sector(1), [0xBB; SECTOR_SIZE]);

        store.flush();
        assert_eq!(store.durable_snapshot().read_sector(0), [0xCC; SECTOR_SIZE]);
        assert_eq!(store.durable_snapshot().read_sector(1), [0xBB; SECTOR_SIZE]);
    }

    #[test]
    fn sub_sector_and_unaligned_io_rejected_preventing_fua_smuggling() {
        let base = BaseDisk::zeroed(16 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base);
        assert!(store.write(0, &[0xAA; 256], false).is_err());
        assert!(store.write(256, &[0xBB; 256], true).is_err());
        assert!(store.read(128, 512).is_err());
        assert!(store.write(0, &[], false).is_err());
        assert!(store.trim(0, 256, false).is_err());
        assert!(store.write_zeroes(512, 0, false).is_err());
    }

    #[test]
    fn rebooted_cow_patch_and_reset_to_durable_accept_first_write() {
        let base = BaseDisk::zeroed(32 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base.clone());
        store.write(0, &[0x44; SECTOR_SIZE], false).unwrap();
        store.flush();
        let patch = CowDiskPatch::from_snapshot(store.durable_snapshot()).unwrap();

        // Reboot onto patch-restored snapshot (seq normalized to 0!)
        let restored = patch.apply_to_base(base.clone()).unwrap();
        assert_eq!(restored.max_seq(), 0);

        let mut store2 = BlockStore::new(base);
        store2.reset_to_durable(restored);
        // First write (op_seq = 1) MUST overwrite sector 0 durably (would silently drop if seq were 1!)
        store2.write(0, &[0x99; SECTOR_SIZE], false).unwrap();
        store2.flush();
        assert_eq!(store2.durable_snapshot().read_sector(0), [0x99; SECTOR_SIZE]);
    }

    #[test]
    fn corrupted_cow_patch_rejects_oob_and_duplicate_sectors() {
        let base = BaseDisk::zeroed(8 * SECTOR_SIZE).unwrap();
        let mut bad_sectors = BTreeMap::new();
        bad_sectors.insert(99, DurableSector { data: [1u8; SECTOR_SIZE], seq: 1 });
        assert!(DurableSnapshot::from_sectors(base.clone(), bad_sectors).is_err());

        // Craft patch with OOB sector 99
        let mut raw = Vec::new();
        raw.extend_from_slice(&99u64.to_le_bytes());
        raw.extend_from_slice(&[0x55; SECTOR_SIZE]);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut enc, &raw).unwrap();
        let gz = enc.finish().unwrap();
        let bad_patch = CowDiskPatch {
            base_sha256: base.sha256().to_string(),
            post_crash_sha256: "0".repeat(64),
            dirty_sector_count: 1,
            payload_gzip_b64: base64::engine::general_purpose::STANDARD.encode(gz),
        };
        assert!(bad_patch.apply_to_base(base).is_err());
    }

    #[test]
    fn crash_amnesia_determinism_normalization_and_barrier_recording() {
        let base = BaseDisk::zeroed(128 * SECTOR_SIZE).unwrap();
        let mut store = BlockStore::new(base.clone()).with_barrier_recording(true);

        store.write(0, &[0x11; 4096], false).unwrap();
        store.flush();
        assert_eq!(store.barriers().len(), 1);
        assert_eq!(store.barriers()[0].volatile_before_flush.len(), 1);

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
        assert_eq!(
            r1.snapshot.disk_sha256(),
            crate::store::sha256_hex(&r1.snapshot.materialize())
        );

        let patch = CowDiskPatch::from_snapshot(&r1.snapshot).unwrap();
        let restored = patch.apply_to_base(base).unwrap();
        assert_eq!(restored.disk_sha256(), r1.post_crash_disk_sha256);

        // ExplicitMask normalization: empty KeepSectors -> Drop, full -> KeepAll
        let norm_policy = CrashPolicy::ExplicitMask {
            actions: vec![
                ExplicitOpAction {
                    op_seq: 2,
                    offset: Some(4096),
                    len: Some(4096),
                    action: OpCrashAction::KeepSectors { indices: vec![999] }, // OOB -> Drop
                },
                ExplicitOpAction {
                    op_seq: 3,
                    offset: Some(8192),
                    len: Some(4096),
                    action: OpCrashAction::KeepSectors {
                        indices: (0..8).collect(), // all -> KeepAll
                    },
                },
            ],
        };
        let norm = apply_crash(store.durable_snapshot(), store.volatile_ops(), &norm_policy, 0);
        assert_eq!(norm.volatile_ops_dropped, 1);
        assert_eq!(norm.volatile_ops_torn, 0);
    }

    #[test]
    fn trim_and_write_zeroes_respect_volatile_vs_fua_barriers() {
        let base = BaseDisk::from_bytes(vec![0xFF; 16 * SECTOR_SIZE]).unwrap();
        let mut store = BlockStore::new(base);

        store.write_zeroes(0, SECTOR_SIZE as u32, false).unwrap();
        store
            .write_zeroes(SECTOR_SIZE as u64, SECTOR_SIZE as u32, true)
            .unwrap();
        store
            .trim((2 * SECTOR_SIZE) as u64, SECTOR_SIZE as u32, false)
            .unwrap();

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

    #[tokio::test]
    async fn nbd_protocol_validation_and_non_deadlocking_shutdown() {
        let base = BaseDisk::zeroed(32 * SECTOR_SIZE).unwrap();
        let store = BlockStore::new(base);
        let sock = std::env::temp_dir().join(format!(
            "nemesis-nbd-val-{}.sock",
            std::process::id()
        ));

        // freeze_before_flush == Some(0) must fail cleanly
        assert!(NbdServerHandle::start(
            sock.clone(),
            BlockStore::new(BaseDisk::zeroed(8 * SECTOR_SIZE).unwrap()),
            NbdServerOptions {
                export_name: "main".into(),
                freeze_before_flush: Some(0),
                fault_schedule: None,
            },
        )
        .await
        .is_err());

        let handle = NbdServerHandle::start(sock.clone(), store, NbdServerOptions::default())
            .await
            .unwrap();

        // Wrong export name must fail cleanly
        assert!(connect_and_go(&sock, "wrong_export").await.is_err());

        let mut client = connect_and_go(&sock, "main").await.unwrap();

        // FAST_ZERO must return NBD_EINVAL; NO_HOLE must return NBD_OK
        let (err, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE_ZEROES,
            NBD_CMD_FLAG_FAST_ZERO,
            1,
            0,
            SECTOR_SIZE as u32,
            None,
        )
        .await
        .unwrap();
        assert_eq!(err, NBD_EINVAL);

        let (err, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE_ZEROES,
            NBD_CMD_FLAG_NO_HOLE,
            2,
            0,
            SECTOR_SIZE as u32,
            None,
        )
        .await
        .unwrap();
        assert_eq!(err, NBD_OK);

        // Non-zero FLUSH offset/length must return NBD_EINVAL
        let (err, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 3, 512, 0, None)
            .await
            .unwrap();
        assert_eq!(err, NBD_EINVAL);

        // Valid write + flush
        let (err, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE,
            0,
            4,
            0,
            SECTOR_SIZE as u32,
            Some(&[0x77; SECTOR_SIZE]),
        )
        .await
        .unwrap();
        assert_eq!(err, NBD_OK);
        let (err, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 5, 0, 0, None)
            .await
            .unwrap();
        assert_eq!(err, NBD_OK);

        // Shutdown while client is STILL CONNECTED AND IDLE must complete immediately (<500ms, never deadlock!)
        let final_store = tokio::time::timeout(Duration::from_millis(500), handle.shutdown())
            .await
            .expect("shutdown deadlocked with idle connected client")
            .unwrap();
        assert_eq!(final_store.durable_snapshot().read_sector(0), [0x77; SECTOR_SIZE]);
        assert_eq!(final_store.metrics().flushes, 1);
    }

    #[tokio::test]
    async fn wait_until_frozen_has_no_lost_wakeup_when_already_frozen() {
        let base = BaseDisk::zeroed(16 * SECTOR_SIZE).unwrap();
        let sock = std::env::temp_dir().join(format!(
            "nemesis-nbd-freeze-{}.sock",
            std::process::id()
        ));
        let handle = NbdServerHandle::start(
            sock,
            BlockStore::new(base),
            NbdServerOptions::default(),
        )
        .await
        .unwrap();
        handle.freeze();
        assert!(handle.arm_relative_freeze_before_flush(1).is_err());
        tokio::time::timeout(Duration::from_millis(100), handle.wait_until_frozen())
            .await
            .expect("wait_until_frozen lost wakeup");
        let _ = handle.shutdown().await.unwrap();
    }

    #[test]
    fn torn_write_4k_never_tears_within_a_4k_page() {
        use crate::crash::{apply_crash, CrashPolicy, OpCrashAction, Tear4kPattern};

        // 64 KiB disk: 16 x 4 KiB pages
        let base = BaseDisk::zeroed(16 * 4096).unwrap();
        let mut store = BlockStore::new(base);
        // Op 1: single 4 KiB page (offset 4096, len 4096) -> MUST NEVER be torn!
        store.write(4096, &vec![0x11; 4096], false).unwrap();
        // Op 2: multi-page 16 KiB write (offset 16384, len 16384 = 4 pages = 32 sectors) -> torn ONLY on 4K boundaries!
        store.write(16384, &vec![0x22; 16384], false).unwrap();

        for pattern in [
            Tear4kPattern::HeadOnly,
            Tear4kPattern::TailOnly,
            Tear4kPattern::InOrderPrefix,
            Tear4kPattern::OutOfOrderSubset,
            Tear4kPattern::Random,
        ] {
            let pol = CrashPolicy::TornWrite4K {
                keep_prob_pct: 100,
                tear_prob_pct: 100,
                pattern,
            };
            let out = apply_crash(store.durable_snapshot(), store.volatile_ops(), &pol, 42);
            // Op 1 (single 4K page) MUST be KeepAll (never torn!)
            assert_eq!(out.decisions[0].action, OpCrashAction::KeepAll);
            // Op 2 (4 x 4K pages) MUST be torn STRICTLY along 8-sector (4 KiB) groups!
            match &out.decisions[1].action {
                OpCrashAction::KeepSectors { indices } => {
                    assert!(indices.len() % 8 == 0, "pattern {pattern:?} tore mid-4K page: {indices:?}");
                    for page in 0..4 {
                        let page_present = (0..8).filter(|s| indices.contains(&(page * 8 + s))).count();
                        assert!(
                            page_present == 0 || page_present == 8,
                            "pattern {pattern:?} split 4K page {page}: kept {page_present}/8 sectors"
                        );
                    }
                    if pattern == Tear4kPattern::HeadOnly {
                        assert_eq!(indices, &(0..8).collect::<Vec<_>>());
                    } else if pattern == Tear4kPattern::TailOnly {
                        assert_eq!(indices, &(8..32).collect::<Vec<_>>());
                    }
                }
                other => panic!("expected 4K tear for multi-page op with 100% tear prob, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn nbd_fault_schedule_injects_eio_and_enospc_without_mutating_store() {
        let base = BaseDisk::zeroed(16 * SECTOR_SIZE).unwrap();
        let sock = std::env::temp_dir().join(format!(
            "nemesis-nbd-faults-{}.sock",
            std::process::id()
        ));
        let opts = NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: Some(NbdFaultSchedule {
                fail_write_at: Some(2),
                fail_flush_at: Some(1),
                error: NbdErrKind::Enospc,
                sticky: false,
                ..Default::default()
            }),
        };
        let handle = NbdServerHandle::start(sock.clone(), BlockStore::new(base), opts)
            .await
            .unwrap();

        let mut client = connect_and_go(&sock, "main").await.unwrap();

        // Write #1 succeeds
        let (e1, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE,
            0,
            1,
            0,
            SECTOR_SIZE as u32,
            Some(&[0xAA; SECTOR_SIZE]),
        )
        .await
        .unwrap();
        assert_eq!(e1, NBD_OK);

        // Write #2 fails with ENOSPC and does NOT mutate sector 1
        let (e2, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE,
            0,
            2,
            SECTOR_SIZE as u64,
            SECTOR_SIZE as u32,
            Some(&[0xBB; SECTOR_SIZE]),
        )
        .await
        .unwrap();
        assert_eq!(e2, NBD_ENOSPC);

        // Flush #1 fails with ENOSPC and does NOT flush write #1 into durable!
        let (ef1, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 3, 0, 0, None)
            .await
            .unwrap();
        assert_eq!(ef1, NBD_ENOSPC);
        assert_eq!(handle.faults_injected(), 2);

        let final_store = handle.shutdown().await.unwrap();
        // Durable snapshot must still be zeroed because Flush #1 failed!
        assert_eq!(final_store.durable_snapshot().read_sector(0), [0x00; SECTOR_SIZE]);
        assert_eq!(final_store.durable_snapshot().read_sector(1), [0x00; SECTOR_SIZE]);
        // Only write #1 is in volatile buffer (write #2 was rejected!)
        assert_eq!(final_store.volatile_ops().len(), 1);
        assert_eq!(final_store.metrics().faults_injected, 2);
    }

    #[test]
    fn torn_write_4k_after_non_4k_fua_pruning_never_splits_physical_4k_page() {
        use crate::crash::{apply_crash, CrashPolicy, OpCrashAction, Tear4kPattern};

        // Test BOTH SectorData and ZeroSectors pruned on a non-4KiB boundary by a newer FUA write!
        for use_zeroes in [false, true] {
            let base = BaseDisk::from_bytes(vec![0xFF; 16 * 4096]).unwrap();
            let mut store = BlockStore::new(base);
            // Non-FUA 16 KiB op spanning physical 4K blocks 1..=4 (sectors 8..40)
            if use_zeroes {
                store.write_zeroes(4096, 16384, false).unwrap();
            } else {
                store.write(4096, &vec![0x22; 16384], false).unwrap();
            }
            // Non-4K-aligned 512B FUA write overwriting sector 8 (first sector of block 1)
            store.write(4096, &[0x99; SECTOR_SIZE], true).unwrap();
            assert_eq!(store.volatile_ops().len(), 1);
            // Remaining volatile op holds sectors 9..40 (31 sectors: 7 in block 1, 8 each in blocks 2, 3, 4)
            assert_eq!(store.volatile_ops()[0].sector_count(), 31);

            for pattern in [
                Tear4kPattern::HeadOnly,
                Tear4kPattern::TailOnly,
                Tear4kPattern::InOrderPrefix,
                Tear4kPattern::OutOfOrderSubset,
                Tear4kPattern::Random,
            ] {
                let pol = CrashPolicy::TornWrite4K {
                    keep_prob_pct: 100,
                    tear_prob_pct: 100,
                    pattern,
                };
                let out = apply_crash(store.durable_snapshot(), store.volatile_ops(), &pol, 77);
                let OpCrashAction::KeepSectors { indices } = &out.decisions[0].action else {
                    panic!("expected KeepSectors for pattern {pattern:?}");
                };
                let kept_secs: std::collections::BTreeSet<u64> = indices
                    .iter()
                    .map(|&i| store.volatile_ops()[0].sector_number_at(i).unwrap())
                    .collect();
                // Block 1 (remaining sectors 9..16): either all 7 kept or 0 kept!
                let b1_kept = (9..16u64).filter(|s| kept_secs.contains(s)).count();
                assert!(
                    b1_kept == 0 || b1_kept == 7,
                    "use_zeroes={use_zeroes} pattern={pattern:?} split pruned block 1: kept {b1_kept}/7"
                );
                // Blocks 2, 3, 4 (sectors 16..24, 24..32, 32..40): MUST be strictly all-8 or 0!
                for blk in 2..=4u64 {
                    let count = ((blk * 8)..((blk + 1) * 8))
                        .filter(|s| kept_secs.contains(s))
                        .count();
                    assert!(
                        count == 0 || count == 8,
                        "use_zeroes={use_zeroes} pattern={pattern:?} split physical 4K block {blk}: kept {count}/8"
                    );
                }
                if pattern == Tear4kPattern::HeadOnly {
                    assert_eq!(kept_secs, (9..16u64).collect());
                } else if pattern == Tear4kPattern::TailOnly {
                    assert_eq!(kept_secs, (16..40u64).collect());
                }
            }
        }
    }

    #[tokio::test]
    async fn nbd_sticky_fault_blocks_write_zeroes_and_trim_post_validation_and_logs_trace() {
        use crate::store::NbdEventKind;

        let base = BaseDisk::from_bytes(vec![0xAA; 16 * SECTOR_SIZE]).unwrap();
        let sock = std::env::temp_dir().join(format!(
            "nemesis-nbd-sticky-{}.sock",
            std::process::id()
        ));
        let opts = NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule: Some(NbdFaultSchedule {
                fail_write_at: Some(2),
                fail_flush_at: None,
                error: NbdErrKind::Eio,
                sticky: true,
                ..Default::default()
            }),
        };
        let handle = NbdServerHandle::start(sock.clone(), BlockStore::new(base), opts)
            .await
            .unwrap();
        let mut client = connect_and_go(&sock, "main").await.unwrap();

        // Invalid unaligned write must return EINVAL and MUST NOT advance writes_seen!
        let (e_bad, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE,
            0,
            1,
            128,
            SECTOR_SIZE as u32,
            Some(&[0x11; SECTOR_SIZE]),
        )
        .await
        .unwrap();
        assert_eq!(e_bad, NBD_EINVAL);

        // Valid write #1 -> succeeds
        let (e1, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE,
            0,
            2,
            0,
            SECTOR_SIZE as u32,
            Some(&[0x22; SECTOR_SIZE]),
        )
        .await
        .unwrap();
        assert_eq!(e1, NBD_OK);

        // Valid write #2 -> triggers sticky EIO!
        let (e2, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE,
            0,
            3,
            SECTOR_SIZE as u64,
            SECTOR_SIZE as u32,
            Some(&[0x33; SECTOR_SIZE]),
        )
        .await
        .unwrap();
        assert_eq!(e2, NBD_EIO);

        // Subsequent WRITE_ZEROES (even FUA) and TRIM and FLUSH must ALL fail with EIO!
        let (ez, _) = send_cmd(
            &mut client,
            NBD_CMD_WRITE_ZEROES,
            NBD_CMD_FLAG_FUA,
            4,
            0,
            SECTOR_SIZE as u32,
            None,
        )
        .await
        .unwrap();
        assert_eq!(ez, NBD_EIO);

        let (et, _) = send_cmd(
            &mut client,
            NBD_CMD_TRIM,
            0,
            5,
            0,
            SECTOR_SIZE as u32,
            None,
        )
        .await
        .unwrap();
        assert_eq!(et, NBD_EIO);

        let (ef, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 6, 0, 0, None)
            .await
            .unwrap();
        assert_eq!(ef, NBD_EIO);

        assert_eq!(handle.faults_injected(), 4);
        let final_store = handle.shutdown().await.unwrap();
        assert_eq!(final_store.metrics().faults_injected, 4);
        let fault_events: Vec<&str> = final_store
            .trace()
            .iter()
            .filter_map(|e| match &e.kind {
                NbdEventKind::FaultInjected { cmd, .. } => Some(cmd.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(fault_events, vec!["write", "write_zeroes", "trim", "flush"]);
        // Durable sector 0 must still be 0xAA (FUA WRITE_ZEROES and FLUSH both failed!)
        assert_eq!(final_store.durable_snapshot().read_sector(0), [0xAA; SECTOR_SIZE]);
    }

    #[test]
    fn reset_to_durable_clears_barriers_and_fua_records_multipage_barriers() {
        let base = BaseDisk::zeroed(1024 * 1024).unwrap();
        let mut store = BlockStore::new(base).with_barrier_recording(true);
        // Single 4 KiB FUA write on empty volatile queue does not double ext4 jbd2 barriers:
        store.write(0, &[0x11; 4096], true).unwrap();
        assert_eq!(store.barriers().len(), 0);
        // Multi-page (8 KiB) FUA write DOES record a pre-FUA barrier:
        store.write(4096, &[0x22; 8192], true).unwrap();
        assert_eq!(store.barriers().len(), 1);
        assert!(store.barriers()[0].is_fua);
        // Single 4 KiB FUA write while volatile is non-empty does NOT inject a spurious barrier
        // (atomic 4 KiB FUA does not flush volatile ops), whereas multi-page (8 KiB) FUA captures both:
        store.write(16384, &[0x33; 4096], false).unwrap();
        store.write(20480, &[0x44; 4096], true).unwrap();
        assert_eq!(store.barriers().len(), 1);
        store.write(24576, &[0x55; 8192], true).unwrap();
        assert_eq!(store.barriers().len(), 2);
        assert!(store.barriers()[1].is_fua);
        assert_eq!(store.barriers()[1].volatile_before_flush.len(), 2);
        // reset_to_durable must clear stale recorded barriers alongside barrier_bytes:
        let snap = store.durable_snapshot().clone();
        store.reset_to_durable(snap);
        assert!(store.barriers().is_empty());
        assert_eq!(store.trace_events_dropped(), 0);
    }

    #[test]
    fn superblock_health_reads_ext4_xfs_and_corrupt_magic() {
        let mut raw = vec![0u8; 4096];
        // Corrupt/empty disk -> None
        assert_eq!(
            DurableSnapshot::from_base(BaseDisk::from_bytes(raw.clone()).unwrap())
                .read_fs_superblock_health(),
            None
        );
        // XFS magic `XFSB` at sector 0 + 0x00
        raw[0..4].copy_from_slice(b"XFSB");
        let xfs_h = DurableSnapshot::from_base(BaseDisk::from_bytes(raw.clone()).unwrap())
            .read_fs_superblock_health()
            .unwrap();
        assert_eq!(xfs_h.fs_type, "xfs");
        assert_eq!(xfs_h.error_count, 0);

        // Ext4 magic `0xEF53` at sector 2 (offset 1024 + 0x38) and `s_error_count = 7` at +0x194
        let mut ext4 = vec![0u8; 4096];
        ext4[1024 + 0x38..1024 + 0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
        ext4[1024 + 0x194..1024 + 0x198].copy_from_slice(&7u32.to_le_bytes());
        let ext4_h = DurableSnapshot::from_base(BaseDisk::from_bytes(ext4).unwrap())
            .read_fs_superblock_health()
            .unwrap();
        assert_eq!(ext4_h.fs_type, "ext4");
        assert_eq!(ext4_h.error_count, 7);
    }

    #[tokio::test]
    async fn causal_fault_matchers_read_eio_and_sticky_isolation() -> Result<()> {
        let sock = std::env::temp_dir().join(format!(
            "nemesis-w2-matchers-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = BaseDisk::zeroed(256 * 1024)?;
        let store = BlockStore::new(base).with_barrier_recording(true);
        let schedule = NbdFaultSchedule {
            rules: vec![
                // Rule 0: WriteShape matching in-place 8 KiB write AFTER marker "m2"
                NbdFaultRule {
                    matcher: NbdFaultMatcher::WriteShape {
                        after_marker: Some("m2".into()),
                        before_marker: Some("m3".into()),
                        min_len: Some(8192),
                        max_len: Some(8192),
                        inplace: Some(true),
                        fua: Some(false),
                        nth: 1,
                    },
                    action: NbdFaultAction::Error,
                    error: NbdErrKind::Eio,
                    count: 1,
                    sticky: false,
                    label: Some("inplace-8k".into()),
                },
                // Rule 1: ContentMagic on 4 KiB page-aligned offset +0x10 ("DEADBEEF")
                NbdFaultRule {
                    matcher: NbdFaultMatcher::ContentMagic {
                        cmd: NbdFaultCmd::Write,
                        after_marker: Some("m2".into()),
                        before_marker: Some("m3".into()),
                        magic_hex: "deadbeef".into(),
                        within_offset: Some(0x10),
                        page_aligned: true,
                        nth: 1,
                    },
                    action: NbdFaultAction::Error,
                    error: NbdErrKind::Eio,
                    count: 1,
                    sticky: false,
                    label: Some("magic-page".into()),
                },
                // Rule 2: Read EIO on OffsetRange [4096, 8192) after marker "m3"
                NbdFaultRule {
                    matcher: NbdFaultMatcher::OffsetRange {
                        cmd: NbdFaultCmd::Read,
                        after_marker: Some("m3".into()),
                        before_marker: Some("m4".into()),
                        start_byte: 4096,
                        end_byte: 8192,
                        nth: 1,
                    },
                    action: NbdFaultAction::Error,
                    error: NbdErrKind::Eio,
                    count: 1,
                    sticky: false,
                    label: Some("read-eio".into()),
                },
                // Rule 3: Sticky FlushAfterMarker "m4" (MUST NOT fail subsequent reads!)
                NbdFaultRule {
                    matcher: NbdFaultMatcher::FlushAfterMarker {
                        after_marker: "m4".into(),
                        before_marker: None,
                        nth: 1,
                    },
                    action: NbdFaultAction::Error,
                    error: NbdErrKind::Eio,
                    count: 1,
                    sticky: true,
                    label: Some("sticky-flush".into()),
                },
            ],
            ..Default::default()
        };
        schedule.validate()?;

        let srv = NbdServerHandle::start(
            sock.clone(),
            store,
            NbdServerOptions {
                export_name: "main".into(),
                freeze_before_flush: None,
                fault_schedule: Some(schedule),
            },
        )
        .await?;
        let mut client = connect_and_go(&sock, "main").await?;

        // Marker m1: fresh 8 KiB write at 0 -> succeeds (sets written_bitmap for sectors 0..16)
        srv.set_op_marker(Some("m1".into()), Some(1), true);
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 1, 0, 8192, Some(&[0xAA; 8192])).await?;
        assert_eq!(err, NBD_OK);
        let (err, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 2, 0, 0, None).await?;
        assert_eq!(err, NBD_OK);

        // Marker m2: fresh 8 KiB write at 16384 -> inplace=false so Rule 0 skips it
        srv.set_op_marker(Some("m2".into()), Some(2), true);
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 3, 16384, 8192, Some(&[0xBB; 8192])).await?;
        assert_eq!(err, NBD_OK);
        // Now in-place 8 KiB overwrite at 0 -> Rule 0 triggers EIO!
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 4, 0, 8192, Some(&[0xCC; 8192])).await?;
        assert_eq!(err, NBD_EIO);
        // Next in-place write at 0 with ContentMagic at page #1 + 0x10 -> Rule 1 triggers EIO!
        let mut magic_buf = vec![0u8; 8192];
        magic_buf[4096 + 0x10..4096 + 0x14].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 5, 0, 8192, Some(&magic_buf)).await?;
        assert_eq!(err, NBD_EIO);

        // Marker m3: NBD_CMD_READ at 4096 -> Rule 2 returns NBD_EIO with ZERO payload bytes!
        srv.set_op_marker(Some("m3".into()), Some(3), true);
        let mut hdr = [0u8; 28];
        hdr[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        hdr[4..6].copy_from_slice(&0u16.to_be_bytes());
        hdr[6..8].copy_from_slice(&NBD_CMD_READ.to_be_bytes());
        hdr[8..16].copy_from_slice(&6u64.to_be_bytes());
        hdr[16..24].copy_from_slice(&4096u64.to_be_bytes());
        hdr[24..28].copy_from_slice(&4096u32.to_be_bytes());
        client.write_all(&hdr).await?;
        let mut rep = [0u8; 16];
        client.read_exact(&mut rep).await?;
        assert_eq!(u32::from_be_bytes(rep[0..4].try_into().unwrap()), NBD_SIMPLE_REPLY_MAGIC);
        assert_eq!(u32::from_be_bytes(rep[4..8].try_into().unwrap()), NBD_EIO);
        assert_eq!(u64::from_be_bytes(rep[8..16].try_into().unwrap()), 6);

        // Marker m4: flush triggers Rule 3 sticky write fault, then subsequent READ still returns NBD_OK + data!
        srv.set_op_marker(Some("m4".into()), Some(4), true);
        let (err, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 7, 0, 0, None).await?;
        assert_eq!(err, NBD_EIO);
        assert!(srv.is_sticky_write_fault_active());
        // Write now fails due to sticky write fault:
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 8, 32768, 4096, Some(&[0xDD; 4096])).await?;
        assert_eq!(err, NBD_EIO);
        // Read at 0 STILL succeeds (sticky write fault isolated from reads, and stream stayed in sync!):
        hdr[8..16].copy_from_slice(&9u64.to_be_bytes());
        hdr[16..24].copy_from_slice(&0u64.to_be_bytes());
        hdr[24..28].copy_from_slice(&512u32.to_be_bytes());
        client.write_all(&hdr).await?;
        client.read_exact(&mut rep).await?;
        assert_eq!(u32::from_be_bytes(rep[4..8].try_into().unwrap()), NBD_OK);
        let mut sec_buf = [0u8; 512];
        client.read_exact(&mut sec_buf).await?;
        assert_eq!(sec_buf, [0xAA; 512]);

        let final_store = srv.shutdown().await?;
        assert_eq!(final_store.barriers().len(), 1);
        assert_eq!(final_store.barriers()[0].op_marker_id.as_deref(), Some("m1"));
        assert!(final_store.first_fault_op_seq().is_some());
        assert_eq!(final_store.metrics().faults_injected, 5);
        Ok(())
    }

    #[tokio::test]
    async fn slow_disk_delay_hang_release_freeze_cancel_and_unquiesced_op_marker() -> Result<()> {
        let sock = std::env::temp_dir().join(format!(
            "nemesis-nbd-gray-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = BaseDisk::zeroed(128 * 1024)?;
        let schedule = NbdFaultSchedule {
            rules: vec![
                // Rule 0: Pre-commit 60ms delay on Flush after marker "m1"
                NbdFaultRule {
                    matcher: NbdFaultMatcher::FlushAfterMarker {
                        after_marker: "m1".into(),
                        before_marker: Some("m2".into()),
                        nth: 1,
                    },
                    action: NbdFaultAction::Delay {
                        min_ms: 60,
                        max_ms: 60,
                    },
                    error: NbdErrKind::Eio,
                    count: 1,
                    sticky: false,
                    label: Some("slow-flush".into()),
                },
                // Rule 1: Hang on Flush after marker "m2" until release_hangs()
                NbdFaultRule {
                    matcher: NbdFaultMatcher::FlushAfterMarker {
                        after_marker: "m2".into(),
                        before_marker: None,
                        nth: 1,
                    },
                    action: NbdFaultAction::Hang { max_hang_ms: 10_000 },
                    error: NbdErrKind::Eio,
                    count: 1,
                    sticky: false,
                    label: Some("hang-flush".into()),
                },
            ],
            ..Default::default()
        };
        schedule.validate()?;
        let srv = NbdServerHandle::start(
            sock.clone(),
            BlockStore::new(base),
            NbdServerOptions {
                export_name: "main".into(),
                freeze_before_flush: None,
                fault_schedule: Some(schedule),
            },
        )
        .await?;
        let mut client = connect_and_go(&sock, "main").await?;

        // Even with quiesced=false (e.g. slow-disk timeout on QuiesceInflight), marker MUST activate!
        srv.set_op_marker(Some("m1".into()), Some(1), false);
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 1, 0, 4096, Some(&[0x55; 4096])).await?;
        assert_eq!(err, NBD_OK);
        let t0 = std::time::Instant::now();
        let (err, _) = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 2, 0, 0, None).await?;
        assert_eq!(err, NBD_OK);
        assert!(t0.elapsed() >= Duration::from_millis(50), "expected >=50ms delay");
        assert_eq!(srv.delays_injected(), 1);

        // Stamp m2 with quiesced=false: triggers Rule 1 Hang!
        srv.set_op_marker(Some("m2".into()), Some(2), false);
        let (err, _) = send_cmd(&mut client, NBD_CMD_WRITE, 0, 3, 4096, 4096, Some(&[0x66; 4096])).await?;
        assert_eq!(err, NBD_OK);

        // Send FLUSH in background task, wait until active_hangs == 1, then release_hangs()!
        let flush_task = tokio::spawn(async move {
            let res = send_cmd(&mut client, NBD_CMD_FLUSH, 0, 4, 0, 0, None).await;
            (client, res)
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while srv.active_hangs() == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(srv.active_hangs(), 1, "expected 1 active hung op");
        srv.release_hangs();
        let (mut _client, res) = flush_task.await.unwrap();
        assert_eq!(res?.0, NBD_OK);
        assert_eq!(srv.active_hangs(), 0);
        assert_eq!(srv.delays_injected(), 2);

        let final_store = srv.shutdown().await?;
        assert_eq!(final_store.metrics().delays_injected, 2);
        Ok(())
    }
}
