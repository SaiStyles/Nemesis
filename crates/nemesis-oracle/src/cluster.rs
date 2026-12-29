//! Multi-node rootless distributed cluster chaos orchestrator (`nemesis cluster`).
//!
//! Boots `N` server microVMs (`10.77.0.1..=N`) — each backed by an independent CoW `nemesis-nbd`
//! Unix socket sharing a single `Arc<BaseDisk>` and connected via `nemesis-net` — plus 1
//! lightweight Client microVM (`node_id = 10`, `10.77.0.10`, 96–128 MiB) driven concurrently
//! over `id`-multiplexed `virtio-serial` (`MultiplexedVm`).
//!
//! Supports coordinated asymmetric partitions, per-link drop/dup/delay, single/dual-node `SIGKILL`
//! power-cuts with per-node NBD crash-amnesia (`DropAllUnflushed` / `TornWrite4K` / live `EIO`),
//! node restarts, pure-Rust Wing-Gong/Porcupine linearizability verification, `<5 KB` `cluster.seed`
//! emission, and 3 replay modes (live end-to-end, `--exact-disks`, and zero-VM `--check-history`).

use crate::engine::{compute_file_sha256, resolve_confined_rel_path, TempDirGuard};
use crate::linearizability::{
    check_linearizability, HistoryOp, KvOp, KvOutput, LinearizabilityVerdict, OpOutcome,
};
use crate::oracle::{Violation, ViolationKind};
use crate::properties::{PropertyConfig, PropertyLedger};
use crate::redact::Redactor;
use crate::artifacts::ArtifactResolver;
use crate::schema::{FsType, MIN_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION};
use crate::verdict::{
    write_verdict_json_atomic, ArtifactPaths, CoverageProof, CoverageRequirements, TrialVerdict,
};
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashPolicy, DurableSnapshot,
    NbdFaultSchedule, NbdServerHandle, NbdServerOptions,
};
use nemesis_net::{LinkImpairment, NetSwitchConfig, NetSwitchHandle, NetSwitchStats};
use nemesis_vm::{GuestAssets, MultiplexedVm, RunningVm, VmAccel, VmConfig, VmNetConfig};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

const MAX_CLUSTER_OPS: usize = 10_000;
const MAX_CLUSTER_KEY_SPACE: usize = 1_000;
const MAX_FAULT_WAIT_MS: u64 = 600_000;

fn default_true() -> bool {
    true
}

fn default_client_node() -> u8 {
    10
}

fn default_server_mem() -> u32 {
    256
}

fn default_client_mem() -> u32 {
    128
}

fn default_server_vcpus() -> u8 {
    1
}

fn is_default_server_vcpus(v: &u8) -> bool {
    *v <= 1
}

fn default_op_timeout_ms() -> u64 {
    2_500
}

fn default_num_clients() -> usize {
    3
}

fn default_key_space() -> usize {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterTopologySpec {
    pub server_nodes: Vec<u8>,
    #[serde(default = "default_client_node")]
    pub client_node: u8,
    #[serde(default = "default_server_mem")]
    pub server_memory_mb: u32,
    #[serde(default = "default_client_mem")]
    pub client_memory_mb: u32,
    /// Guest vCPU count per server node (`1..=4`, default `1`; unlocks multi-core KVM concurrency).
    #[serde(default = "default_server_vcpus", skip_serializing_if = "is_default_server_vcpus")]
    pub server_vcpus: u8,
}

impl Default for ClusterTopologySpec {
    fn default() -> Self {
        Self {
            server_nodes: vec![1, 2, 3],
            client_node: 10,
            server_memory_mb: 256,
            client_memory_mb: 128,
            server_vcpus: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterTargetSpec {
    pub name: String,
    pub tools_img: String,
    #[serde(default = "default_adapter")]
    pub adapter: String,
    /// Optional server-side JSON config passed to `<adapter> open --config`.
    #[serde(default)]
    pub server_config_json: String,
    /// Client adapter path (`"@http"` or relative `/mnt/tools/<adapter>` run as `<adapter> client`).
    #[serde(default = "default_adapter")]
    pub client_adapter: String,
    /// Milliseconds to wait after booting all server nodes for initial Raft election / readiness.
    #[serde(default = "default_settle_ms")]
    pub cluster_settle_ms: u64,
    /// Optional post-recovery PackVerify check on each server node after client traffic finishes.
    #[serde(default)]
    pub run_pack_verify: bool,
    /// Optional override for the per-node ext4 data disk image (defaults to `base-ext4-32m.img`).
    /// Useful for targets like `etcd` that fallocate a 64 MiB WAL segment on startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_disk_img: Option<String>,
}

fn default_adapter() -> String {
    "bin/nemesis-adapter".to_string()
}

fn default_settle_ms() -> u64 {
    2_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterWorkloadSpec {
    #[serde(default = "default_seed_one")]
    pub workload_seed: u64,
    #[serde(default = "default_num_clients")]
    pub num_clients: usize,
    #[serde(default = "default_total_ops")]
    pub total_ops: usize,
    #[serde(default = "default_key_space")]
    pub key_space: usize,
    #[serde(default = "default_op_timeout_ms")]
    pub op_timeout_ms: u64,
    /// Percentage of ops that are Writes (0..=100; remainder split across Read/CAS/Delete).
    #[serde(default = "default_write_pct")]
    pub write_pct: u8,
    /// Optional percentage of ops that are CAS (0..=100).
    #[serde(default)]
    pub cas_pct: u8,
}

fn default_seed_one() -> u64 {
    1
}

fn default_total_ops() -> usize {
    30
}

fn default_write_pct() -> u8 {
    45
}

impl Default for ClusterWorkloadSpec {
    fn default() -> Self {
        Self {
            workload_seed: 1,
            num_clients: 3,
            total_ops: 30,
            key_space: 3,
            op_timeout_ms: 2_500,
            write_pct: 45,
            cas_pct: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "when", rename_all = "snake_case")]
pub enum FaultTrigger {
    AfterOpsCompleted { ops: u64 },
    AfterNodeFlushes { node: u8, flushes: u64 },
    AtElapsedMs { ms: u64 },
    AfterPrevMs { ms: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ClusterFaultAction {
    SetPartition {
        blocked_links: Vec<(u8, u8)>,
        #[serde(default)]
        replace: bool,
    },
    SetNetImpairment {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        links: Option<Vec<(u8, u8)>>,
        drop_pct: u8,
        duplicate_pct: u8,
        delay_ms: u64,
    },
    HealNetwork,
    PowerCut {
        nodes: Vec<u8>,
        policy: CrashPolicy,
        crash_seed: u64,
        #[serde(default = "default_true")]
        trigger_writeback: bool,
    },
    RestartNodes {
        nodes: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fault_schedule: Option<NbdFaultSchedule>,
    },
    InjectDiskFault {
        node: u8,
        schedule: NbdFaultSchedule,
    },
    /// Fill node's `/mnt/data` ext4 via `fallocate` spacer leaving `leave_bytes` free (true Linux `-ENOSPC`!).
    FillDisk {
        node: u8,
        leave_bytes: u64,
    },
    /// Remove `/mnt/data/.nemesis-enospc-filler` and sync dir to restore free space on node.
    ReleaseDisk {
        node: u8,
    },
    /// Armed TCP-payload asymmetric blackhole: once a TCP payload frame flows `trigger_src -> trigger_dst`,
    /// atomically drop all `block_src -> block_dst` traffic.
    BlockAfterTcpPayload {
        trigger_src: u8,
        trigger_dst: u8,
        block_src: u8,
        block_dst: u8,
    },
    /// Arm `freeze_before_flush` (`relative_flushes` 1-based from live flush counter) on `node`, wait up to
    /// `timeout_ms` for the exact pre-flush barrier freeze, then kill & snapshot with `policy`.
    PowerCutOnFlush {
        node: u8,
        relative_flushes: u64,
        policy: CrashPolicy,
        crash_seed: u64,
        #[serde(default = "default_power_cut_flush_timeout_ms")]
        timeout_ms: u64,
    },
    /// v0.5 Clock chaos: step guest `CLOCK_REALTIME` on `node` by `delta_ms` (+/-).
    ClockStep {
        node: u8,
        delta_ms: i64,
    },
    /// v0.5 Clock chaos: apply simultaneous asymmetric wall-clock offsets across cluster nodes.
    ClockSkew {
        #[serde(deserialize_with = "de_u8_i64_map")]
        offsets_ms: BTreeMap<u8, i64>,
    },
    /// v0.5 CPU / process freeze-stall: pause `node` via guest cgroup v2 `cgroup.freeze` (`use_qmp = false`,
    /// modeling JVM/Go GC pauses) or QEMU QMP `stop`/`cont` (`use_qmp = true`, freezing `kvmclock` + TCP
    /// stack to model hypervisor blackout / monotonic lease-expiry split-brain), then auto-thaw after `duration_ms`.
    FreezeNode {
        node: u8,
        #[serde(default)]
        use_qmp: bool,
        duration_ms: u64,
    },
    /// v0.5 CPU starvation: throttle `node` target cgroup to `quota_pct` (`1..=100`, `None` restores `"max"`).
    ThrottleCpu {
        node: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quota_pct: Option<u8>,
    },
    /// v0.5 Gray failure: inject pre-commit slow-disk NBD latency `[min_ms..=max_ms]` on `node`.
    SlowDisk {
        node: u8,
        min_ms: u64,
        max_ms: u64,
        #[serde(default = "default_true")]
        flushes_only: bool,
    },
    /// Clear active slow-disk NBD delays/hangs on `node`.
    ClearSlowDisk {
        node: u8,
    },
    /// v0.5 Guest cgroup v2 memory pressure (`high_pct` of unreclaimable RAM) or OOMKill (`headroom_mb`).
    MemoryPressure {
        node: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        high_pct: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headroom_mb: Option<u64>,
        #[serde(default)]
        oom_group: bool,
        #[serde(default)]
        clear: bool,
    },
    /// v0.5 Directed link gray-failure / L4 TCP chaos (`base_delay_ms`, `jitter_ms`, `burst_loss_pct`,
    /// `rate_kbps`, `port_filter`, `mss_clamp`, RFC-5961 `rst_after_payload_pct`).
    SetLinkGrayFailure {
        src: u8,
        dst: u8,
        impairment: LinkImpairment,
    },
}

fn default_power_cut_flush_timeout_ms() -> u64 {
    5_000
}

fn de_u8_i64_map<'de, D>(deserializer: D) -> std::result::Result<BTreeMap<u8, i64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MapVisitor;
    impl<'de> serde::de::Visitor<'de> for MapVisitor {
        type Value = BTreeMap<u8, i64>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map of node IDs (u8 or decimal string) to i64 millisecond offsets")
        }
        fn visit_map<A>(self, mut access: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            #[derive(Deserialize)]
            #[serde(untagged)]
            enum NodeKey {
                Int(u8),
                Str(String),
            }
            let mut out = BTreeMap::new();
            while let Some((k, v)) = access.next_entry::<NodeKey, i64>()? {
                let id = match k {
                    NodeKey::Int(n) => n,
                    NodeKey::Str(s) => {
                        if s.is_empty()
                            || !s.bytes().all(|b| b.is_ascii_digit())
                            || (s.len() > 1 && s.starts_with('0'))
                        {
                            return Err(serde::de::Error::custom(format!(
                                "invalid node ID key {s:?} (expected canonical decimal integer in 1..=254)"
                            )));
                        }
                        s.parse::<u8>().map_err(|_| {
                            serde::de::Error::custom(format!(
                                "invalid node ID key {s:?} (expected 1..=254)"
                            ))
                        })?
                    }
                };
                if !(1..=254).contains(&id) {
                    return Err(serde::de::Error::custom(format!(
                        "node ID {id} out of range (expected 1..=254)"
                    )));
                }
                if out.insert(id, v).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate node ID key {id} in ClockSkew offsets_ms"
                    )));
                }
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(MapVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledFault {
    pub trigger: FaultTrigger,
    pub action: ClusterFaultAction,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClusterFaultSchedule {
    #[serde(default = "default_net_seed")]
    pub net_seed: u64,
    #[serde(default)]
    pub faults: Vec<ScheduledFault>,
}

fn default_net_seed() -> u64 {
    42
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterFailureSignature {
    pub violation_kinds: Vec<ViolationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offending_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_op_ids: Vec<u64>,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterRunDigest {
    pub ops_attempted: usize,
    pub ops_ok: usize,
    pub ops_indeterminate: usize,
    pub ops_err: usize,
    pub boot_wall_ms: u64,
    pub total_wall_ms: u64,
    pub switch_stats: NetSwitchStats,
    pub node_crash_disk_sha_prefixes: BTreeMap<u8, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frozen_by_barrier_nodes: Vec<u8>,
}

/// Self-contained `<5 KB` reproducible multi-node cluster failure artifact (`cluster.seed`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSeed {
    pub schema_version: u32,
    pub kind: String,
    pub nemesis_version: String,
    pub topology: ClusterTopologySpec,
    pub target: ClusterTargetSpec,
    pub workload: ClusterWorkloadSpec,
    pub fault_schedule: ClusterFaultSchedule,
    pub accel: VmAccel,
    pub base_disk_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_sha256: Option<String>,
    pub expected_failure: ClusterFailureSignature,
    pub summary: ClusterRunDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_disks_patch_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_history_file: Option<String>,
    #[serde(default, skip_serializing_if = "FsType::is_default")]
    pub fs_type: FsType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_sha256: Option<String>,
}

impl ClusterSeed {
    pub fn compute_workload_sha256(&self) -> Result<String> {
        let payload = serde_json::json!({
            "topology": &self.topology,
            "target_invariant": {
                "name": &self.target.name,
                "adapter": &self.target.adapter,
                "server_config_json": &self.target.server_config_json,
                "client_adapter": &self.target.client_adapter,
                "cluster_settle_ms": self.target.cluster_settle_ms,
                "run_pack_verify": self.target.run_pack_verify,
            },
            "workload": &self.workload,
            "fault_schedule": &self.fault_schedule,
            "accel": &self.accel,
            "fs_type": &self.fs_type,
            "base_disk_sha256": &self.base_disk_sha256,
            "tools_sha256": &self.tools_sha256,
            "expected_failure": &self.expected_failure,
        });
        let bytes = serde_json::to_vec(&payload)?;
        let digest = Sha256::digest(&bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(hex)
    }

    pub fn verify_workload_integrity(&self) -> Result<()> {
        if let Some(expected) = &self.workload_sha256 {
            let actual = self.compute_workload_sha256()?;
            anyhow::ensure!(
                actual == *expected,
                "WORKLOAD_HASH_MISMATCH: cluster_seed tampered (expected {expected}, got {actual})"
            );
        }
        Ok(())
    }
}

/// Sidecar holding exact post-crash `CowDiskPatch`es per server node (`cluster.seed.disks.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterDisksSidecar {
    pub schema_version: u32,
    pub node_patches: BTreeMap<u8, CowDiskPatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterTrialReport {
    pub passed: bool,
    #[serde(default)]
    pub budget_exceeded: bool,
    pub target_name: String,
    pub accel: VmAccel,
    pub violations: Vec<Violation>,
    pub linearizability: LinearizabilityVerdict,
    pub summary: ClusterRunDigest,
    pub failure_signature: Option<ClusterFailureSignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_seed: Option<String>,
    /// Canonical sealed v2 verdict (`RC-B`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

#[derive(Debug, Clone)]
pub struct ClusterTrialConfig {
    pub topology: ClusterTopologySpec,
    pub target: ClusterTargetSpec,
    pub workload: ClusterWorkloadSpec,
    pub fault_schedule: ClusterFaultSchedule,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub properties: PropertyConfig,
    pub strict_properties: bool,
    pub out_dir: Option<PathBuf>,
}

#[derive(Debug, Default)]
struct ClusterV05Counters {
    clock_steps_applied: u64,
    cpu_freezes_verified: u64,
    cpu_throttles_applied: u64,
    /// Per `(node_id, gen)` peak cumulative cgroup v2 `(high_events, oom_kill_events)` — prevents
    /// double/triple-counting cumulative kernel counters across arm, clear, and convergence polls!
    node_mem_events: BTreeMap<(u8, u32), (u64, u64)>,
    nbd_delays_injected: u64,
    properties: PropertyLedger,
}

impl ClusterV05Counters {
    fn record_mem_events(&mut self, node_id: u8, gen: u32, high: u64, oom_kill: u64) {
        let entry = self.node_mem_events.entry((node_id, gen)).or_insert((0, 0));
        entry.0 = entry.0.max(high);
        entry.1 = entry.1.max(oom_kill);
    }

    fn total_mem_high(&self) -> u64 {
        self.node_mem_events
            .values()
            .fold(0u64, |acc, (h, _)| acc.saturating_add(*h))
    }

    fn total_oom_kills(&self) -> u64 {
        self.node_mem_events
            .values()
            .fold(0u64, |acc, (_, o)| acc.saturating_add(*o))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClusterReplayMode {
    LiveEndToEnd,
    ExactDisks,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterReplayResult {
    pub reproduced_failure: bool,
    pub kinds_match: bool,
    #[serde(default)]
    pub inconclusive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inconclusive_reason: Option<String>,
    pub wall_ms: u64,
    pub attempts_run: usize,
    pub violations: Vec<Violation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

struct LiveServerNode {
    node_id: u8,
    gen: u32,
    // Drop `vm` BEFORE `nbd` so QEMU is always terminated before its NBD socket tears down.
    vm: Option<RunningVm>,
    nbd: Option<NbdServerHandle>,
    boot_ext4_errors: u64,
    allow_preexisting_ext4_errors: bool,
    disk_filled: bool,
    frozen_by_barrier: bool,
    crashed_snapshot: Option<DurableSnapshot>,
    last_crash_patch: Option<CowDiskPatch>,
}

impl LiveServerNode {
    async fn stop_and_shutdown(&mut self) {
        if let Some(nbd) = self.nbd.as_ref() {
            nbd.freeze();
        }
        if let Some(vm) = self.vm.take() {
            let _ = vm.kill_hard().await;
        }
        if let Some(nbd) = self.nbd.take() {
            let _ = nbd.shutdown().await;
        }
    }
}

struct ClusterGuard {
    servers: BTreeMap<u8, LiveServerNode>,
    client_vm: Option<Arc<MultiplexedVm>>,
    client_nbd: Option<NbdServerHandle>,
    switch: Option<NetSwitchHandle>,
    _tmp: TempDirGuard,
}

impl ClusterGuard {
    async fn teardown(mut self) -> NetSwitchStats {
        if let Some(cvm) = self.client_vm.take() {
            let _ = cvm.kill_hard().await;
        }
        if let Some(cnbd) = self.client_nbd.take() {
            let _ = cnbd.shutdown().await;
        }
        for node in self.servers.values_mut() {
            node.stop_and_shutdown().await;
        }
        if let Some(sw) = self.switch.take() {
            let stats = sw.stats();
            sw.shutdown().await;
            stats
        } else {
            NetSwitchStats::default()
        }
    }
}

/// Build a canonical preset `ClusterFaultSchedule` for quick CLI runs (`nemesis cluster --preset ...`).
pub fn preset_cluster_schedule(preset: &str, seed: u64, total_ops: usize) -> Result<ClusterFaultSchedule> {
    let mid = ((total_ops as u64) / 3).max(4);
    let mid2 = ((total_ops as u64) * 2 / 3).max(mid + 3);
    match preset {
        "none" | "clean" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![],
        }),
        "split-brain" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::SetPartition {
                        // Isolate node 1 from {2, 3} while keeping client 10 connected to ALL 3!
                        blocked_links: vec![(1, 2), (2, 1), (1, 3), (3, 1)],
                        replace: true,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid2 },
                    action: ClusterFaultAction::HealNetwork,
                },
            ],
        }),
        "asym-partition" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::SetPartition {
                        // Non-transitive asymmetric partition: 1 <-> 2 and 2 <-> 3 work, 1 <-/-> 3!
                        blocked_links: vec![(1, 3), (3, 1)],
                        replace: true,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 1500 },
                    action: ClusterFaultAction::HealNetwork,
                },
            ],
        }),
        "power-cut-leader" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::PowerCut {
                        nodes: vec![1],
                        policy: CrashPolicy::DropAllUnflushed,
                        crash_seed: seed ^ 0xA11CE,
                        trigger_writeback: true,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 1200 },
                    action: ClusterFaultAction::RestartNodes {
                        nodes: vec![1],
                        fault_schedule: None,
                    },
                },
            ],
        }),
        "partition-and-cut" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::SetPartition {
                        blocked_links: vec![(1, 2), (2, 1), (1, 3), (3, 1)],
                        replace: true,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 800 },
                    action: ClusterFaultAction::PowerCut {
                        nodes: vec![1, 2],
                        policy: CrashPolicy::TornWrite4K {
                            keep_prob_pct: 60,
                            tear_prob_pct: 70,
                            pattern: nemesis_nbd::Tear4kPattern::Random,
                        },
                        crash_seed: seed ^ 0xBEEF,
                        trigger_writeback: true,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 400 },
                    action: ClusterFaultAction::HealNetwork,
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 100 },
                    action: ClusterFaultAction::RestartNodes {
                        nodes: vec![1, 2],
                        fault_schedule: None,
                    },
                },
            ],
        }),
        "fsyncgate-eio" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::InjectDiskFault {
                        node: 1,
                        schedule: NbdFaultSchedule {
                            fail_write_at: None,
                            fail_flush_at: Some(1), // relative +1 when applied dynamically!
                            fail_read_at: None,
                            error: nemesis_nbd::NbdErrKind::Eio,
                            sticky: false,
                            rules: Vec::new(),
                        },
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid2 },
                    action: ClusterFaultAction::PowerCut {
                        nodes: vec![1],
                        policy: CrashPolicy::DropAllUnflushed,
                        crash_seed: seed ^ 0xE10,
                        trigger_writeback: false,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 400 },
                    action: ClusterFaultAction::RestartNodes {
                        nodes: vec![1],
                        fault_schedule: None,
                    },
                },
            ],
        }),
        "clock-skew" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: (mid / 2).max(1) },
                    action: ClusterFaultAction::ClockSkew {
                        offsets_ms: BTreeMap::from([(1, 15_000), (2, 0), (3, -15_000)]),
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::ClockStep {
                        node: 1,
                        delta_ms: -30_000,
                    },
                },
            ],
        }),
        "gc-pause-leader" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![ScheduledFault {
                trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                action: ClusterFaultAction::FreezeNode {
                    node: 1,
                    use_qmp: false,
                    duration_ms: 3_000,
                },
            }],
        }),
        "vm-pause-leader" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![ScheduledFault {
                trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                action: ClusterFaultAction::FreezeNode {
                    node: 1,
                    use_qmp: true,
                    duration_ms: 3_000,
                },
            }],
        }),
        "slow-disk-leader" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::SlowDisk {
                        node: 1,
                        min_ms: 1_200,
                        max_ms: 1_800,
                        flushes_only: true,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 3_000 },
                    action: ClusterFaultAction::ClearSlowDisk { node: 1 },
                },
            ],
        }),
        "gray-link-quorum" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::SetLinkGrayFailure {
                        src: 1,
                        dst: 2,
                        impairment: LinkImpairment {
                            base_delay_ms: 350,
                            jitter_ms: 75,
                            burst_loss_pct: 15,
                            burst_len_frames: 4,
                            rate_kbps: 512,
                            ..Default::default()
                        },
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 2_500 },
                    action: ClusterFaultAction::HealNetwork,
                },
            ],
        }),
        "oom-node" => Ok(ClusterFaultSchedule {
            net_seed: seed,
            faults: vec![
                ScheduledFault {
                    trigger: FaultTrigger::AfterOpsCompleted { ops: mid },
                    action: ClusterFaultAction::MemoryPressure {
                        node: 1,
                        high_pct: Some(80),
                        headroom_mb: Some(4),
                        oom_group: true,
                        clear: false,
                    },
                },
                ScheduledFault {
                    trigger: FaultTrigger::AfterPrevMs { ms: 2_000 },
                    action: ClusterFaultAction::MemoryPressure {
                        node: 1,
                        high_pct: None,
                        headroom_mb: None,
                        oom_group: false,
                        clear: true,
                    },
                },
            ],
        }),
        "tcp-rst-storm" => {
            let early = ((total_ops as u64) / 4).max(2);
            let imp = LinkImpairment {
                mss_clamp: Some(88),
                rst_after_payload_pct: 25,
                ..Default::default()
            };
            let mut faults = Vec::with_capacity(11);
            for (idx, (src, dst)) in [
                (1u8, 2u8),
                (2, 1),
                (1, 3),
                (3, 1),
                (2, 3),
                (3, 2),
                (10, 1),
                (1, 10),
                (10, 2),
                (2, 10),
            ]
            .into_iter()
            .enumerate()
            {
                faults.push(ScheduledFault {
                    trigger: if idx == 0 {
                        FaultTrigger::AfterOpsCompleted { ops: early }
                    } else {
                        FaultTrigger::AfterPrevMs { ms: 0 }
                    },
                    action: ClusterFaultAction::SetLinkGrayFailure {
                        src,
                        dst,
                        impairment: imp,
                    },
                });
            }
            faults.push(ScheduledFault {
                trigger: FaultTrigger::AfterPrevMs { ms: 2_000 },
                action: ClusterFaultAction::HealNetwork,
            });
            Ok(ClusterFaultSchedule {
                net_seed: seed,
                faults,
            })
        }
        other => bail!(
            "unknown cluster fault preset {other:?} (expected: none, split-brain, asym-partition, power-cut-leader, partition-and-cut, fsyncgate-eio, clock-skew, gc-pause-leader, vm-pause-leader, slow-disk-leader, gray-link-quorum, oom-node, tcp-rst-storm)"
        ),
    }
}

fn validate_topology(topo: &ClusterTopologySpec) -> Result<()> {
    anyhow::ensure!(
        !topo.server_nodes.is_empty(),
        "ClusterTopologySpec.server_nodes cannot be empty"
    );
    anyhow::ensure!(
        (1..=4).contains(&topo.server_vcpus),
        "ClusterTopologySpec.server_vcpus must be in 1..=4 (got {})",
        topo.server_vcpus
    );
    let mut seen = BTreeSet::new();
    for &n in &topo.server_nodes {
        anyhow::ensure!(
            (1..=254).contains(&n),
            "invalid server node_id {n}: must be in 1..=254"
        );
        anyhow::ensure!(seen.insert(n), "duplicate server node_id {n}");
    }
    anyhow::ensure!(
        (1..=254).contains(&topo.client_node) && !seen.contains(&topo.client_node),
        "client_node {} must be in 1..=254 and distinct from server_nodes {:?}",
        topo.client_node,
        topo.server_nodes
    );
    Ok(())
}

fn validate_cluster_fault_schedule(
    topo: &ClusterTopologySpec,
    sched: &ClusterFaultSchedule,
) -> Result<()> {
    let servers: BTreeSet<u8> = topo.server_nodes.iter().copied().collect();
    let mut all_nodes = servers.clone();
    all_nodes.insert(topo.client_node);

    for (idx, sf) in sched.faults.iter().enumerate() {
        if let FaultTrigger::AfterNodeFlushes { node, flushes } = sf.trigger {
            anyhow::ensure!(
                servers.contains(&node),
                "cluster fault #{idx}: AfterNodeFlushes references unknown server node {node} (known: {:?})",
                topo.server_nodes
            );
            anyhow::ensure!(
                flushes >= 1,
                "cluster fault #{idx}: AfterNodeFlushes flushes must be >= 1"
            );
        }
        match &sf.action {
            ClusterFaultAction::SetPartition { blocked_links, .. } => {
                for &(a, b) in blocked_links {
                    anyhow::ensure!(
                        all_nodes.contains(&a) && all_nodes.contains(&b),
                        "cluster fault #{idx}: SetPartition link ({a}, {b}) references unknown node"
                    );
                }
            }
            ClusterFaultAction::SetNetImpairment { links: Some(list), .. } => {
                for &(a, b) in list {
                    anyhow::ensure!(
                        all_nodes.contains(&a) && all_nodes.contains(&b),
                        "cluster fault #{idx}: SetNetImpairment link ({a}, {b}) references unknown node"
                    );
                }
            }
            ClusterFaultAction::InjectDiskFault { node, schedule } => {
                anyhow::ensure!(
                    servers.contains(node),
                    "cluster fault #{idx}: InjectDiskFault references unknown server node {node}"
                );
                anyhow::ensure!(
                    schedule.fail_write_at != Some(0) && schedule.fail_flush_at != Some(0),
                    "cluster fault #{idx}: InjectDiskFault fail_write_at/fail_flush_at are 1-based and cannot be 0"
                );
            }
            ClusterFaultAction::FillDisk { node, .. }
            | ClusterFaultAction::ReleaseDisk { node } => {
                anyhow::ensure!(
                    servers.contains(node),
                    "cluster fault #{idx}: FillDisk/ReleaseDisk references unknown server node {node}"
                );
            }
            ClusterFaultAction::BlockAfterTcpPayload {
                trigger_src,
                trigger_dst,
                block_src,
                block_dst,
            } => {
                for n in [*trigger_src, *trigger_dst, *block_src, *block_dst] {
                    anyhow::ensure!(
                        all_nodes.contains(&n),
                        "cluster fault #{idx}: BlockAfterTcpPayload references unknown node {n}"
                    );
                }
            }
            ClusterFaultAction::PowerCutOnFlush {
                node,
                relative_flushes,
                ..
            } => {
                anyhow::ensure!(
                    servers.contains(node),
                    "cluster fault #{idx}: PowerCutOnFlush references unknown server node {node}"
                );
                anyhow::ensure!(
                    *relative_flushes >= 1,
                    "cluster fault #{idx}: PowerCutOnFlush relative_flushes is 1-based and cannot be 0"
                );
            }
            ClusterFaultAction::PowerCut { nodes, .. }
            | ClusterFaultAction::RestartNodes { nodes, .. } => {
                for n in nodes {
                    anyhow::ensure!(
                        servers.contains(n),
                        "cluster fault #{idx}: PowerCut/RestartNodes references unknown server node {n}"
                    );
                }
            }
            ClusterFaultAction::SetNetImpairment { links: None, .. }
            | ClusterFaultAction::HealNetwork => {}
            ClusterFaultAction::ClockStep { node, .. }
            | ClusterFaultAction::FreezeNode { node, .. }
            | ClusterFaultAction::ThrottleCpu { node, .. }
            | ClusterFaultAction::SlowDisk { node, .. }
            | ClusterFaultAction::ClearSlowDisk { node }
            | ClusterFaultAction::MemoryPressure { node, .. } => {
                anyhow::ensure!(
                    servers.contains(node),
                    "cluster fault #{idx}: action references unknown server node {node}"
                );
            }
            ClusterFaultAction::ClockSkew { offsets_ms } => {
                for n in offsets_ms.keys() {
                    anyhow::ensure!(
                        servers.contains(n),
                        "cluster fault #{idx}: ClockSkew references unknown server node {n}"
                    );
                }
            }
            ClusterFaultAction::SetLinkGrayFailure { src, dst, .. } => {
                anyhow::ensure!(
                    all_nodes.contains(src) && all_nodes.contains(dst),
                    "cluster fault #{idx}: SetLinkGrayFailure ({src}, {dst}) references unknown node"
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn boot_server_node(
    node_id: u8,
    gen: u32,
    base_disk: BaseDisk,
    initial_snapshot: Option<DurableSnapshot>,
    fault_schedule: Option<NbdFaultSchedule>,
    assets: GuestAssets,
    tools_path: PathBuf,
    adapter: String,
    server_config_json: String,
    sw_sock: PathBuf,
    work_root: PathBuf,
    accel: VmAccel,
    fs_type: FsType,
    memory_mb: u32,
    vcpus: u8,
    require_mount_ok: bool,
) -> Result<LiveServerNode> {
    let dir = work_root.join(format!("n{node_id}-g{gen}"));
    std::fs::create_dir_all(&dir)?;
    let nbd_sock = dir.join("nbd.sock");

    let store = match initial_snapshot {
        Some(snap) => BlockStore::from_durable_snapshot(snap.normalize_for_reboot()),
        None => BlockStore::new(base_disk),
    };
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        store,
        NbdServerOptions {
            export_name: "main".to_string(),
            freeze_before_flush: None,
            fault_schedule,
        },
    )
    .await?;

    let mut cfg = VmConfig::new(assets, nbd_sock, &dir, accel)
        .enable_qmp(&dir)
        .enable_props_stream(&dir);
    cfg.memory_mb = memory_mb;
    cfg.vcpus = vcpus.clamp(1, 4);
    cfg.fs_type = fs_type.as_str().to_string();
    cfg.tools_disk = Some(tools_path);
    cfg.require_mount_ok = require_mount_ok;
    cfg.net = Some(VmNetConfig {
        node_id,
        socket: sw_sock,
        mac: NetSwitchHandle::mac_for_node(node_id),
    });

    let mut vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).with_context(|| format!("failed to boot server node {node_id} gen {gen}"));
        }
    };
    let boot_ext4_errors = vm.ready_info().fs_health.fs_errors_count;

    if vm.ready_info().mount_ok {
        // Remove any leftover `.nemesis-enospc-filler` from a prior FillDisk crash so
        // restarted nodes do not fail pack_open with synthetic ENOSPC.
        let _ = vm.release_disk().await;
        if let Err(e) = vm.pack_open(&adapter, &server_config_json).await {
            let _ = vm.kill_hard().await;
            let _ = nbd.shutdown().await;
            return Err(e).with_context(|| {
                format!("server node {node_id} gen {gen} pack_open({adapter}) failed")
            });
        }
    }

    Ok(LiveServerNode {
        node_id,
        gen,
        nbd: Some(nbd),
        vm: Some(vm),
        boot_ext4_errors,
        allow_preexisting_ext4_errors: false,
        disk_filled: false,
        frozen_by_barrier: false,
        crashed_snapshot: None,
        last_crash_patch: None,
    })
}

#[allow(clippy::too_many_arguments)]
async fn boot_client_vm(
    client_node: u8,
    base_disk: &Arc<BaseDisk>,
    assets: &GuestAssets,
    tools_path: Option<&Path>,
    sw_sock: &Path,
    work_root: &Path,
    accel: VmAccel,
    fs_type: FsType,
    memory_mb: u32,
) -> Result<(Arc<MultiplexedVm>, NbdServerHandle)> {
    let dir = work_root.join(format!("c{client_node}"));
    std::fs::create_dir_all(&dir)?;
    let nbd_sock = dir.join("nbd.sock");
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::new(base_disk.as_ref().clone()),
        NbdServerOptions::default(),
    )
    .await?;

    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, &dir, accel);
    cfg.memory_mb = memory_mb;
    cfg.fs_type = fs_type.as_str().to_string();
    cfg.tools_disk = tools_path.map(|p| p.to_path_buf());
    cfg.net = Some(VmNetConfig {
        node_id: client_node,
        socket: sw_sock.to_path_buf(),
        mac: NetSwitchHandle::mac_for_node(client_node),
    });

    let vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).context("failed to boot cluster client microVM");
        }
    };
    let mux = vm.into_multiplexed()?;
    Ok((Arc::new(mux), nbd))
}

#[derive(Debug, Deserialize)]
struct ClientAdapterReply {
    #[serde(default)]
    status: String, // "ok" | "err" | "indeterminate"
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    swapped: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

fn parse_client_kv_outcome(
    op: &KvOp,
    outcome: &nemesis_vm::ClientOpOutcome,
) -> OpOutcome {
    if outcome.timed_out || !outcome.ok {
        return OpOutcome::Indeterminate {
            reason: outcome
                .error
                .clone()
                .unwrap_or_else(|| "client op failed or timed out".to_string()),
        };
    }
    let parsed: ClientAdapterReply = match serde_json::from_str(&outcome.result_json) {
        Ok(p) => p,
        Err(e) => {
            return OpOutcome::Indeterminate {
                reason: format!("malformed client adapter reply ({e}): {:?}", outcome.result_json),
            };
        }
    };
    match parsed.status.as_str() {
        "ok" => {
            let output = match op {
                KvOp::Read { .. } => KvOutput::ReadVal {
                    value: parsed.value,
                },
                KvOp::Write { .. } => KvOutput::WriteOk,
                KvOp::Cas { .. } => match parsed.swapped {
                    Some(swapped) => KvOutput::CasResult { swapped },
                    None => {
                        return OpOutcome::Indeterminate {
                            reason: format!(
                                "CAS ok reply missing explicit boolean `swapped` field: {:?}",
                                outcome.result_json
                            ),
                        };
                    }
                },
                KvOp::Delete { .. } => KvOutput::DeleteOk,
            };
            OpOutcome::Ok { output }
        }
        "err" => OpOutcome::Err {
            reason: parsed
                .reason
                .unwrap_or_else(|| "pre-commit rejection".to_string()),
        },
        _ => OpOutcome::Indeterminate {
            reason: parsed
                .reason
                .unwrap_or_else(|| "indeterminate client outcome".to_string()),
        },
    }
}

fn encode_kv_op_json(op: &KvOp, target_node: u8, op_id: u64, timeout_ms: u64) -> String {
    let target_ip = format!("10.77.0.{target_node}");
    match op {
        KvOp::Read { key } => serde_json::json!({
            "op_id": op_id,
            "op": "read",
            "key": key,
            "target_node": target_node,
            "target_ip": target_ip,
            "timeout_ms": timeout_ms,
        })
        .to_string(),
        KvOp::Write { key, value } => serde_json::json!({
            "op_id": op_id,
            "op": "write",
            "key": key,
            "value": value,
            "target_node": target_node,
            "target_ip": target_ip,
            "timeout_ms": timeout_ms,
        })
        .to_string(),
        KvOp::Cas {
            key,
            expected,
            new_value,
        } => serde_json::json!({
            "op_id": op_id,
            "op": "cas",
            "key": key,
            "expected": expected,
            "new_value": new_value,
            "target_node": target_node,
            "target_ip": target_ip,
            "timeout_ms": timeout_ms,
        })
        .to_string(),
        KvOp::Delete { key } => serde_json::json!({
            "op_id": op_id,
            "op": "delete",
            "key": key,
            "target_node": target_node,
            "target_ip": target_ip,
            "timeout_ms": timeout_ms,
        })
        .to_string(),
    }
}

fn build_cluster_workload(spec: &ClusterWorkloadSpec, server_nodes: &[u8]) -> Vec<(u8, KvOp)> {
    let mut rng = ChaCha8Rng::seed_from_u64(spec.workload_seed ^ 0xC105_7E41);
    let keys: Vec<String> = (1..=spec.key_space.max(1))
        .map(|i| format!("k{i:02}"))
        .collect();
    let mut last_written: BTreeMap<String, String> = BTreeMap::new();
    let mut ops = Vec::with_capacity(spec.total_ops);

    for i in 0..spec.total_ops {
        let key = keys[rng.gen_range(0..keys.len())].clone();
        let node = server_nodes[rng.gen_range(0..server_nodes.len())];
        let roll: u8 = rng.gen_range(0..100);
        // Ensure first op per key is a Write so reads observe real committed values early.
        let op = if i < keys.len() || roll < spec.write_pct {
            let value = format!("v{}_{}", i + 1, spec.workload_seed);
            last_written.insert(key.clone(), value.clone());
            KvOp::Write { key, value }
        } else if roll < spec.write_pct.saturating_add(spec.cas_pct) {
            let expected = last_written.get(&key).cloned();
            let new_value = format!("cas{}_{}", i + 1, spec.workload_seed);
            last_written.insert(key.clone(), new_value.clone());
            KvOp::Cas {
                key,
                expected,
                new_value,
            }
        } else {
            KvOp::Read { key }
        };
        ops.push((node, op));
    }
    ops
}

fn compute_cluster_digest(
    kinds: &[ViolationKind],
    offending_key: Option<&str>,
    witness_ops: &[u64],
) -> String {
    let mut h = Sha256::new();
    for k in kinds {
        h.update(format!("{k:?}|").as_bytes());
    }
    if let Some(key) = offending_key {
        h.update(format!("key={key}|").as_bytes());
    }
    for &id in witness_ops.iter().take(8) {
        h.update(format!("op={id}|").as_bytes());
    }
    let bytes = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Run a live multi-node cluster chaos trial (`nemesis cluster`).
pub async fn run_cluster_trial(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &ClusterTrialConfig,
) -> Result<ClusterTrialReport> {
    validate_topology(&cfg.topology)?;
    validate_cluster_fault_schedule(&cfg.topology, &cfg.fault_schedule)?;
    anyhow::ensure!(
        cfg.workload.total_ops > 0 && cfg.workload.total_ops <= MAX_CLUSTER_OPS,
        "cluster total_ops {} must be in 1..={MAX_CLUSTER_OPS}",
        cfg.workload.total_ops
    );
    anyhow::ensure!(
        cfg.workload.key_space > 0 && cfg.workload.key_space <= MAX_CLUSTER_KEY_SPACE,
        "cluster key_space {} must be in 1..={MAX_CLUSTER_KEY_SPACE}",
        cfg.workload.key_space
    );
    anyhow::ensure!(
        cfg.workload.num_clients >= 1,
        "cluster num_clients must be >= 1"
    );
    anyhow::ensure!(
        cfg.workload.write_pct.saturating_add(cfg.workload.cas_pct) <= 100,
        "cluster write_pct ({}) + cas_pct ({}) cannot exceed 100",
        cfg.workload.write_pct,
        cfg.workload.cas_pct
    );
    assets.validate()?;

    let tools_path = PathBuf::from(&cfg.target.tools_img);
    if !tools_path.is_file() {
        bail!(
            "missing cluster target pack tools_img at {}",
            tools_path.display()
        );
    }
    let tools_sha256 = compute_file_sha256(&tools_path)?;
    let effective_base_disk: Arc<BaseDisk> = match &cfg.target.data_disk_img {
        Some(p) => Arc::new(
            BaseDisk::from_file(Path::new(p))
                .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
        ),
        None => Arc::clone(base_disk),
    };
    let base_disk = &effective_base_disk;

    let total_start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-cluster")?;
    let work_root = tmp.path().to_path_buf();

    let mut all_nodes = cfg.topology.server_nodes.clone();
    all_nodes.push(cfg.topology.client_node);
    let sw_dir = work_root.join("net");
    let sw = NetSwitchHandle::start(NetSwitchConfig {
        nodes: all_nodes,
        socket_dir: sw_dir,
        seed: cfg.fault_schedule.net_seed,
    })
    .await?;

    // Boot ALL server nodes + Client VM concurrently via join! (never cancelling sibling QEMU boots).
    let boot_start = Instant::now();
    let mut server_futs = Vec::with_capacity(cfg.topology.server_nodes.len());
    for &nid in &cfg.topology.server_nodes {
        let sw_sock = sw.socket_path(nid).unwrap().to_path_buf();
        server_futs.push(boot_server_node(
            nid,
            0,
            base_disk.as_ref().clone(),
            None,
            None,
            assets.clone(),
            tools_path.clone(),
            cfg.target.adapter.clone(),
            cfg.target.server_config_json.clone(),
            sw_sock,
            work_root.clone(),
            cfg.accel,
            cfg.fs_type,
            cfg.topology.server_memory_mb,
            cfg.topology.server_vcpus,
            true,
        ));
    }
    let client_sw_sock = sw
        .socket_path(cfg.topology.client_node)
        .unwrap()
        .to_path_buf();
    let client_fut = boot_client_vm(
        cfg.topology.client_node,
        base_disk,
        assets,
        if cfg.target.client_adapter == "@http" {
            None
        } else {
            Some(tools_path.as_path())
        },
        &client_sw_sock,
        &work_root,
        cfg.accel,
        cfg.fs_type,
        cfg.topology.client_memory_mb,
    );

    let (server_results, client_result) = tokio::join!(
        futures_join_all_vec(server_futs),
        client_fut
    );
    let boot_wall_ms = boot_start.elapsed().as_millis() as u64;

    let mut guard = ClusterGuard {
        servers: BTreeMap::new(),
        client_vm: None,
        client_nbd: None,
        switch: Some(sw),
        _tmp: tmp,
    };

    let mut boot_err: Option<anyhow::Error> = None;
    for res in server_results {
        match res {
            Ok(node) => {
                guard.servers.insert(node.node_id, node);
            }
            Err(e) => {
                if boot_err.is_none() {
                    boot_err = Some(e);
                }
            }
        }
    }
    match client_result {
        Ok((cvm, cnbd)) => {
            guard.client_vm = Some(cvm);
            guard.client_nbd = Some(cnbd);
        }
        Err(e) => {
            if boot_err.is_none() {
                boot_err = Some(e);
            }
        }
    }
    if let Some(e) = boot_err {
        let _ = guard.teardown().await;
        return Err(e);
    }

    // Wait for Raft/cluster initial election settle.
    if cfg.target.cluster_settle_ms > 0 {
        tokio::time::sleep(Duration::from_millis(cfg.target.cluster_settle_ms)).await;
    }

    // Launch concurrent client worker tasks over MultiplexedVm.
    let work_queue = Arc::new(Mutex::new(
        build_cluster_workload(&cfg.workload, &cfg.topology.server_nodes)
            .into_iter()
            .enumerate()
            .map(|(idx, (node, op))| ((idx + 1) as u64, node, op))
            .collect::<std::collections::VecDeque<_>>(),
    ));
    let history: Arc<Mutex<Vec<HistoryOp>>> = Arc::new(Mutex::new(Vec::new()));
    let ops_completed = Arc::new(AtomicU64::new(0));
    let workload_done = Arc::new(AtomicBool::new(false));
    let clock_origin = Instant::now();

    let num_clients = cfg.workload.num_clients.clamp(1, 8);
    let active_clients = Arc::new(AtomicU64::new(num_clients as u64));
    let ops_notify = Arc::new(tokio::sync::Notify::new());
    let cvm_shared = Arc::clone(guard.client_vm.as_ref().unwrap());
    let mut client_set: JoinSet<()> = JoinSet::new();

    for cid in 0..num_clients {
        let q = Arc::clone(&work_queue);
        let hist = Arc::clone(&history);
        let done_cnt = Arc::clone(&ops_completed);
        let active_c = Arc::clone(&active_clients);
        let notify_c = Arc::clone(&ops_notify);
        let cvm = Arc::clone(&cvm_shared);
        let adapter = cfg.target.client_adapter.clone();
        let timeout_ms = cfg.workload.op_timeout_ms;
        client_set.spawn(async move {
            struct ActiveClientDrop(Arc<AtomicU64>, Arc<tokio::sync::Notify>);
            impl Drop for ActiveClientDrop {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::AcqRel);
                    self.1.notify_waiters();
                }
            }
            let _active_guard = ActiveClientDrop(active_c, Arc::clone(&notify_c));
            loop {
                let next_item = { q.lock().unwrap_or_else(|e| e.into_inner()).pop_front() };
                let Some((op_id, target_node, op)) = next_item else {
                    break;
                };
                let wire = encode_kv_op_json(&op, target_node, op_id, timeout_ms);
                let invoke_ns = clock_origin.elapsed().as_nanos() as u64;
                let res = cvm.client_op(cid as u8, &adapter, &wire, timeout_ms).await;
                let return_ns = clock_origin.elapsed().as_nanos() as u64;
                let outcome = match res {
                    Ok(out) => parse_client_kv_outcome(&op, &out),
                    Err(e) => OpOutcome::Indeterminate {
                        reason: format!("client_op transport err: {e:#}"),
                    },
                };
                hist.lock().unwrap_or_else(|e| e.into_inner()).push(HistoryOp {
                    op_id,
                    client_id: (cid + 1) as u8,
                    target_node,
                    invoke_ns,
                    return_ns,
                    op,
                    outcome,
                });
                done_cnt.fetch_add(1, Ordering::Release);
                notify_c.notify_waiters();
            }
        });
    }

    // Drive the ClusterFaultSchedule concurrently while client workers execute!
    let fault_start = Instant::now();
    let mut prev_fault_time = fault_start;
    let mut recovery_errors: Vec<String> = Vec::new();
    let mut harness_error: Option<anyhow::Error> = None;
    let redactor = Redactor::default();
    let mut v05 = ClusterV05Counters {
        properties: PropertyLedger::from_config(&cfg.properties),
        ..Default::default()
    };

    for sf in &cfg.fault_schedule.faults {
        // Wait for trigger; skip an unreachable single trigger (e.g. dead node flush) without dropping later Heal/Restart!
        match wait_for_fault_trigger(
            &sf.trigger,
            &ops_completed,
            &active_clients,
            &ops_notify,
            &guard.servers,
            fault_start,
            prev_fault_time,
        )
        .await
        {
            TriggerWait::Met => {}
            TriggerWait::Unreachable => continue,
            TriggerWait::WorkloadDone => break,
        }
        prev_fault_time = Instant::now();

        if let Err(e) = execute_cluster_fault_action(
            &sf.action,
            &mut guard,
            &active_clients,
            base_disk,
            assets,
            &tools_path,
            &cfg.target,
            &work_root,
            cfg.accel,
            cfg.fs_type,
            cfg.topology.server_memory_mb,
            cfg.topology.server_vcpus,
            &mut v05,
            &redactor,
        )
        .await
        {
            if matches!(sf.action, ClusterFaultAction::RestartNodes { .. }) {
                recovery_errors.push(format!("{e:#}"));
            } else {
                harness_error = Some(e.context("cluster fault action failed"));
                break;
            }
        }
    }

    // Wait for all client tasks to complete.
    while let Some(res) = client_set.join_next().await {
        if let Err(je) = res {
            if harness_error.is_none() {
                harness_error = Some(anyhow::anyhow!("cluster client task failed: {je}"));
            }
        }
    }
    workload_done.store(true, Ordering::Release);

    if let Some(err) = harness_error {
        let _ = guard.teardown().await;
        return Err(err);
    }

    // Post-workload convergence: heal network, release any filled disks (even if workload
    // finished before a scheduled ReleaseDisk fired), restart any still-crashed server nodes,
    // wait briefly for quorum recovery, and run final read verification on every key!
    if let Some(sw) = guard.switch.as_ref() {
        sw.heal_all();
    }
    for srv in guard.servers.values_mut() {
        if let Some(nbd) = srv.nbd.as_ref() {
            nbd.release_hangs();
            let _ = nbd.set_fault_schedule(None);
        }
        if let Some(vm) = srv.vm.as_mut() {
            if vm.is_vcpu_paused() {
                let _ = vm.qmp_cont().await;
            }
            if let Ok(ms) = vm.memory_stats(None).await {
                v05.record_mem_events(srv.node_id, srv.gen, ms.high_events, ms.oom_kill_events);
            }
            let _ = vm.process_freeze(None, false, 5_000).await;
            let _ = vm.cpu_throttle(None, None, 100_000).await;
            let _ = vm
                .memory_limit(None, None, None, None, None, false, true)
                .await;
        }
        if srv.disk_filled {
            if let Some(vm) = srv.vm.as_mut() {
                let _ = vm.release_disk().await;
            }
            srv.disk_filled = false;
        }
    }
    let dead_nodes: Vec<u8> = guard
        .servers
        .iter()
        .filter(|(_, n)| n.vm.is_none())
        .map(|(&id, _)| id)
        .collect();
    if !dead_nodes.is_empty() {
        if let Err(e) = execute_cluster_fault_action(
            &ClusterFaultAction::RestartNodes {
                nodes: dead_nodes,
                fault_schedule: None,
            },
            &mut guard,
            &active_clients,
            base_disk,
            assets,
            &tools_path,
            &cfg.target,
            &work_root,
            cfg.accel,
            cfg.fs_type,
            cfg.topology.server_memory_mb,
            cfg.topology.server_vcpus,
            &mut v05,
            &redactor,
        )
        .await
        {
            recovery_errors.push(format!("post-workload node restart failed: {e:#}"));
        }
        tokio::time::sleep(Duration::from_millis(cfg.target.cluster_settle_ms.min(2_500))).await;
    } else if !cfg.fault_schedule.faults.is_empty() {
        // Brief settle after healing network partitions even when no nodes were power-cut.
        tokio::time::sleep(Duration::from_millis(cfg.target.cluster_settle_ms.clamp(150, 500))).await;
    }

    // Final linearizable read sweep across every key against a live server node!
    let mut violations = Vec::new();
    let mut next_op_id = (cfg.workload.total_ops as u64) + 1;
    let keys: Vec<String> = (1..=cfg.workload.key_space.max(1))
        .map(|i| format!("k{i:02}"))
        .collect();
    let mut final_reads_ok = 0usize;
    let live_server_ids: Vec<u8> = guard
        .servers
        .iter()
        .filter(|(_, n)| n.vm.is_some())
        .map(|(&id, _)| id)
        .collect();

    if !live_server_ids.is_empty() {
        for (idx, k) in keys.iter().enumerate() {
            let target_node = live_server_ids[idx % live_server_ids.len()];
            let op = KvOp::Read { key: k.clone() };
            let wire = encode_kv_op_json(&op, target_node, next_op_id, cfg.workload.op_timeout_ms);
            let invoke_ns = clock_origin.elapsed().as_nanos() as u64;
            let res = cvm_shared
                .client_op(0, &cfg.target.client_adapter, &wire, cfg.workload.op_timeout_ms)
                .await;
            let return_ns = clock_origin.elapsed().as_nanos() as u64;
            let outcome = match res {
                Ok(out) => parse_client_kv_outcome(&op, &out),
                Err(e) => OpOutcome::Indeterminate {
                    reason: format!("final read err: {e:#}"),
                },
            };
            if matches!(outcome, OpOutcome::Ok { .. }) {
                final_reads_ok += 1;
            }
            history.lock().unwrap().push(HistoryOp {
                op_id: next_op_id,
                client_id: 0,
                target_node,
                invoke_ns,
                return_ns,
                op,
                outcome,
            });
            next_op_id += 1;
        }
    }

    // Check quorum availability & per-node ext4 health / optional PackVerify.
    for err in recovery_errors {
        violations.push(Violation {
            kind: ViolationKind::RecoveryHealthViolation,
            message: err,
        });
    }
    if !keys.is_empty() && final_reads_ok == 0 {
        violations.push(Violation {
            kind: ViolationKind::QuorumUnavailable,
            message: format!(
                "cluster failed to serve any final verification reads after healing (0/{} keys readable)",
                keys.len()
            ),
        });
    }

    let mut node_crash_disk_sha_prefixes = BTreeMap::new();
    let mut node_patches = BTreeMap::new();
    let mut frozen_by_barrier_nodes = Vec::new();
    for (&nid, node) in &mut guard.servers {
        if node.frozen_by_barrier {
            frozen_by_barrier_nodes.push(nid);
        }
        if let Some(patch) = &node.last_crash_patch {
            node_crash_disk_sha_prefixes.insert(
                nid,
                patch.post_crash_sha256.chars().take(16).collect(),
            );
            node_patches.insert(nid, patch.clone());
        }
        if let Some(vm) = node.vm.as_mut() {
            if !vm.ready_info().mount_ok {
                violations.push(Violation {
                    kind: ViolationKind::MountFailure,
                    message: format!(
                        "node {nid} failed data fs mount after crash: {:?}",
                        vm.ready_info().mount_err
                    ),
                });
                continue;
            }
            if cfg.target.run_pack_verify {
                match vm
                    .pack_verify(&cfg.target.adapter, &cfg.target.server_config_json)
                    .await
                {
                    Ok(pv) => {
                        let fh = &pv.fs_health;
                        let baseline = if node.allow_preexisting_ext4_errors {
                            node.boot_ext4_errors
                        } else {
                            0
                        };
                        let bad_fs = fh.degraded_reason(baseline);
                        if !pv.integrity_ok || bad_fs.is_some() {
                            violations.push(Violation {
                                kind: ViolationKind::IntegrityCorruption,
                                message: format!(
                                    "node {nid} pack_verify failed: {} (fs_health={:?})",
                                    pv.integrity_output, bad_fs
                                ),
                            });
                        }
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::IntegrityCorruption,
                            message: format!("node {nid} pack_verify RPC failed: {e:#}"),
                        });
                    }
                }
            } else {
                match vm.fs_health().await {
                    Ok(fh) => {
                        let baseline = if node.allow_preexisting_ext4_errors {
                            node.boot_ext4_errors
                        } else {
                            0
                        };
                        if let Some(reason) = fh.degraded_reason(baseline) {
                            violations.push(Violation {
                                kind: ViolationKind::IntegrityCorruption,
                                message: format!("node {nid} {reason}"),
                            });
                        }
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("node {nid} fs_health RPC failed: {e:#}"),
                        });
                    }
                }
            }
        }
    }

    // Collect aggregate NBD eviction/drop/delay counters and drain Antithesis-style property
    // assertions across all live server nodes BEFORE tearing down.
    let mut cluster_evicted_bytes: u64 = 0;
    let mut cluster_barriers_dropped: u64 = 0;
    let mut cluster_trace_dropped: u64 = 0;
    let mut cluster_nbd_writes: u64 = 0;
    for node in guard.servers.values_mut() {
        if let Some(nbd) = &node.nbd {
            cluster_evicted_bytes = cluster_evicted_bytes.saturating_add(nbd.volatile_bytes_evicted());
            cluster_barriers_dropped = cluster_barriers_dropped.saturating_add(nbd.barriers_dropped());
            cluster_trace_dropped = cluster_trace_dropped.saturating_add(nbd.trace_events_dropped());
            cluster_nbd_writes = cluster_nbd_writes.saturating_add(nbd.writes_seen());
            v05.nbd_delays_injected = v05.nbd_delays_injected.saturating_add(nbd.delays_injected());
        }
        if let Some(vm) = node.vm.as_mut() {
            let streamed = vm.take_streamed_properties();
            v05.properties.ingest_lines(&streamed.lines, &redactor);
            v05.properties.record_dropped(streamed.dropped, false);
            if !vm.is_vcpu_paused() {
                if let Ok((lines, dropped, truncated)) = vm.drain_properties(false).await {
                    v05.properties.ingest_lines(&lines, &redactor);
                    v05.properties.record_dropped(dropped, truncated);
                }
            }
        }
    }

    let switch_stats = guard.teardown().await;

    let prop_eval = v05.properties.evaluate(true, cfg.strict_properties);
    violations.extend(prop_eval.violations.clone());

    // Run pure-Rust Porcupine / Wing-Gong Linearizability Oracle on full recorded history!
    let hist_vec = std::mem::take(&mut *history.lock().unwrap_or_else(|e| e.into_inner()));
    let ops_attempted = hist_vec.len();
    let ops_ok = hist_vec
        .iter()
        .filter(|h| matches!(h.outcome, OpOutcome::Ok { .. }))
        .count();
    let ops_indeterminate = hist_vec
        .iter()
        .filter(|h| matches!(h.outcome, OpOutcome::Indeterminate { .. }))
        .count();
    let ops_err = hist_vec
        .iter()
        .filter(|h| matches!(h.outcome, OpOutcome::Err { .. }))
        .count();

    let lin_verdict = check_linearizability(&hist_vec);
    let mut offending_key = None;
    let mut witness_op_ids = Vec::new();
    let mut budget_exceeded = false;
    match &lin_verdict {
        LinearizabilityVerdict::NonLinearizable {
            offending_key: k,
            reason,
            conflicting_ops,
            ..
        } => {
            offending_key = Some(k.clone());
            witness_op_ids = conflicting_ops.clone();
            violations.push(Violation {
                kind: ViolationKind::LinearizabilityViolation,
                message: reason.clone(),
            });
        }
        LinearizabilityVerdict::BudgetExceeded { .. } => {
            budget_exceeded = true;
        }
        LinearizabilityVerdict::Linearizable { .. } => {}
    }

    // Derive exact v0.5 CoverageRequirements from the armed ClusterFaultSchedule so zero-fire
    // schedules cannot silently mint Pass!
    let mut reqs = CoverageRequirements {
        min_committed_ops: 0,
        require_nbd_writes: false,
        require_crash_states_evaluated: true,
        ..Default::default()
    };
    for sf in &cfg.fault_schedule.faults {
        match &sf.action {
            ClusterFaultAction::ClockStep { delta_ms, .. } if *delta_ms != 0 => {
                reqs.require_clock_chaos_fired = true;
            }
            ClusterFaultAction::ClockSkew { offsets_ms }
                if offsets_ms.values().any(|&d| d != 0) =>
            {
                reqs.require_clock_chaos_fired = true;
            }
            ClusterFaultAction::FreezeNode { .. } => {
                reqs.require_cpu_chaos_fired = true;
            }
            ClusterFaultAction::ThrottleCpu {
                quota_pct: Some(_), ..
            } => {
                reqs.require_cpu_chaos_fired = true;
            }
            ClusterFaultAction::SlowDisk { .. } => {
                reqs.require_slow_disk_fired = true;
            }
            ClusterFaultAction::MemoryPressure {
                high_pct,
                headroom_mb,
                clear: false,
                ..
            } => {
                if high_pct.is_some() {
                    reqs.require_memory_pressure_fired = true;
                }
                if headroom_mb.is_some() {
                    reqs.require_memory_oom_fired = true;
                }
            }
            ClusterFaultAction::SetLinkGrayFailure { impairment, .. } => {
                if impairment.base_delay_ms > 0
                    || impairment.jitter_ms > 0
                    || impairment.burst_loss_pct > 0
                    || impairment.rate_kbps > 0
                {
                    reqs.require_net_gray_fired = true;
                }
                if impairment.mss_clamp.is_some() || impairment.rst_after_payload_pct > 0 {
                    reqs.require_tcp_chaos_fired = true;
                }
            }
            _ => {}
        }
    }

    let mut cov = CoverageProof {
        ops_attempted: ops_attempted as u64,
        ops_committed: ops_ok as u64,
        nbd_writes_workload: cluster_nbd_writes,
        barriers_dropped: cluster_barriers_dropped,
        volatile_bytes_evicted: cluster_evicted_bytes,
        trace_events_dropped: cluster_trace_dropped,
        crash_states_evaluated: 1,
        crash_states_failed: usize::from(!violations.is_empty()),
        oracle_budget_exceeded: budget_exceeded,
        clock_steps_applied: v05.clock_steps_applied,
        cpu_freezes_verified: v05.cpu_freezes_verified,
        cpu_throttles_applied: v05.cpu_throttles_applied,
        memory_high_events: v05.total_mem_high(),
        memory_oom_kills: v05.total_oom_kills(),
        nbd_delays_injected: v05.nbd_delays_injected,
        net_gray_frames_affected: switch_stats.gray_frames_affected,
        tcp_mss_clamped: switch_stats.tcp_mss_clamped,
        tcp_rsts_injected: switch_stats.tcp_rsts_injected,
        ..Default::default()
    };
    v05.properties
        .apply_to_coverage(&prop_eval, true, &mut cov, &mut reqs);

    let total_wall_ms = total_start.elapsed().as_millis() as u64;
    let (cluster_verdict, _) = TrialVerdict::finalize(
        cfg.target.name.clone(),
        cfg.accel,
        cfg.fs_type,
        total_wall_ms,
        Some("cluster".to_string()),
        violations.clone(),
        None,
        cov,
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    let passed = cluster_verdict.is_pass();
    let budget_exceeded = budget_exceeded || cluster_verdict.is_inconclusive();
    let summary = ClusterRunDigest {
        ops_attempted,
        ops_ok,
        ops_indeterminate,
        ops_err,
        boot_wall_ms,
        total_wall_ms,
        switch_stats,
        node_crash_disk_sha_prefixes,
        frozen_by_barrier_nodes,
    };

    let failure_signature = if violations.is_empty() {
        None
    } else {
        let mut kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
        kinds.sort();
        kinds.dedup();
        let digest_sha256 =
            compute_cluster_digest(&kinds, offending_key.as_deref(), &witness_op_ids);
        Some(ClusterFailureSignature {
            violation_kinds: kinds,
            offending_key,
            witness_op_ids,
            digest_sha256,
        })
    };

    let mut saved_seed = None;
    if let Some(out_dir) = &cfg.out_dir {
        std::fs::create_dir_all(out_dir)?;
        if !v05.properties.records.is_empty() || v05.properties.dropped_events > 0 {
            std::fs::write(
                out_dir.join("properties.json"),
                serde_json::to_string_pretty(&v05.properties)?,
            )?;
        }
        // Always write history NDJSON so `--check-history` works offline in <5ms!
        let hist_name = "cluster-history.jsonl".to_string();
        let hist_path = out_dir.join(&hist_name);
        let mut hist_buf = String::new();
        for h in &hist_vec {
            hist_buf.push_str(&serde_json::to_string(h)?);
            hist_buf.push('\n');
        }
        std::fs::write(&hist_path, hist_buf)?;

        if let Some(sig) = &failure_signature {
            let seed_path = out_dir.join("cluster.seed");
            let sidecar_name = if !node_patches.is_empty() {
                let name = "cluster.seed.disks.json".to_string();
                let sidecar = ClusterDisksSidecar {
                    schema_version: SCHEMA_VERSION,
                    node_patches,
                };
                std::fs::write(out_dir.join(&name), serde_json::to_string(&sidecar)?)?;
                Some(name)
            } else {
                None
            };
            let mut sanitized_target = cfg.target.clone();
            if !sanitized_target.server_config_json.trim().is_empty() {
                sanitized_target.server_config_json =
                    crate::redact::redact_json_string_secrets(&sanitized_target.server_config_json);
            }
            let mut seed = ClusterSeed {
                schema_version: SCHEMA_VERSION,
                kind: "cluster_seed".to_string(),
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                topology: cfg.topology.clone(),
                target: sanitized_target,
                workload: cfg.workload.clone(),
                fault_schedule: cfg.fault_schedule.clone(),
                accel: cfg.accel,
                base_disk_sha256: base_disk.sha256().to_string(),
                tools_sha256: Some(tools_sha256),
                expected_failure: sig.clone(),
                summary: summary.clone(),
                exact_disks_patch_file: sidecar_name,
                recorded_history_file: Some(hist_name),
                fs_type: cfg.fs_type,
                workload_sha256: None,
            };
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
            std::fs::write(&seed_path, serde_json::to_string_pretty(&seed)?)?;
            saved_seed = Some(seed_path.display().to_string());
        }
    }

    let mut cluster_verdict = cluster_verdict;
    cluster_verdict.artifacts.bug_seed = saved_seed.clone();
    if let Some(out_dir) = &cfg.out_dir {
        let _ = write_verdict_json_atomic(&out_dir.join("verdict.json"), &cluster_verdict, &redactor);
    }
    Ok(ClusterTrialReport {
        passed,
        budget_exceeded,
        target_name: cfg.target.name.clone(),
        accel: cfg.accel,
        violations,
        linearizability: lin_verdict,
        summary,
        failure_signature,
        saved_seed,
        trial_verdict: Some(cluster_verdict),
    })
}

enum TriggerWait {
    Met,
    Unreachable,
    WorkloadDone,
}

async fn wait_for_fault_trigger(
    trigger: &FaultTrigger,
    ops_completed: &Arc<AtomicU64>,
    active_clients: &Arc<AtomicU64>,
    ops_notify: &Arc<tokio::sync::Notify>,
    servers: &BTreeMap<u8, LiveServerNode>,
    fault_start: Instant,
    prev_fault_time: Instant,
) -> TriggerWait {
    let all_clients_done = || active_clients.load(Ordering::Acquire) == 0;
    match *trigger {
        FaultTrigger::AfterOpsCompleted { ops } => {
            loop {
                // Register waiter BEFORE checking atomic state to prevent any lost wakeup!
                let notified = ops_notify.notified();
                if ops_completed.load(Ordering::Acquire) >= ops {
                    return TriggerWait::Met;
                }
                if all_clients_done() {
                    return TriggerWait::WorkloadDone;
                }
                notified.await;
            }
        }
        FaultTrigger::AfterNodeFlushes { node, flushes } => {
            let Some(srv) = servers.get(&node) else {
                return TriggerWait::Unreachable;
            };
            let Some(nbd) = srv.nbd.as_ref() else {
                return TriggerWait::Unreachable;
            };
            if nbd.flushes_seen() >= flushes {
                return TriggerWait::Met;
            }
            if nbd.is_frozen() {
                return TriggerWait::Unreachable;
            }
            loop {
                if all_clients_done() {
                    return TriggerWait::WorkloadDone;
                }
                tokio::select! {
                    biased;
                    reached = nbd.wait_for_flush(flushes) => {
                        return if reached { TriggerWait::Met } else { TriggerWait::Unreachable };
                    }
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        }
        FaultTrigger::AtElapsedMs { ms } => {
            let dur = Duration::from_millis(ms.min(MAX_FAULT_WAIT_MS));
            let Some(target) = fault_start.checked_add(dur) else {
                return TriggerWait::Unreachable;
            };
            while Instant::now() < target {
                if all_clients_done() {
                    return TriggerWait::WorkloadDone;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            TriggerWait::Met
        }
        FaultTrigger::AfterPrevMs { ms } => {
            let dur = Duration::from_millis(ms.min(MAX_FAULT_WAIT_MS));
            let Some(target) = prev_fault_time.checked_add(dur) else {
                return TriggerWait::Unreachable;
            };
            while Instant::now() < target {
                if all_clients_done() {
                    return TriggerWait::WorkloadDone;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            TriggerWait::Met
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_cluster_fault_action(
    action: &ClusterFaultAction,
    guard: &mut ClusterGuard,
    active_clients: &Arc<AtomicU64>,
    base_disk: &Arc<BaseDisk>,
    assets: &GuestAssets,
    tools_path: &Path,
    target: &ClusterTargetSpec,
    work_root: &Path,
    accel: VmAccel,
    fs_type: FsType,
    server_memory_mb: u32,
    server_vcpus: u8,
    v05: &mut ClusterV05Counters,
    redactor: &Redactor,
) -> Result<()> {
    match action {
        ClusterFaultAction::SetPartition {
            blocked_links,
            replace,
        } => {
            if let Some(sw) = guard.switch.as_ref() {
                if *replace {
                    sw.set_partition(blocked_links.iter().copied().collect());
                } else {
                    sw.add_blocked_links(blocked_links.iter().copied());
                }
            }
        }
        ClusterFaultAction::SetNetImpairment {
            links,
            drop_pct,
            duplicate_pct,
            delay_ms,
        } => {
            if let Some(sw) = guard.switch.as_ref() {
                if let Some(list) = links {
                    let imp = LinkImpairment {
                        drop_pct: *drop_pct,
                        duplicate_pct: *duplicate_pct,
                        delay_ms: *delay_ms,
                        ..Default::default()
                    };
                    for &(src, dst) in list {
                        sw.set_link_impairment(src, dst, imp);
                    }
                } else {
                    sw.set_drop_pct(*drop_pct);
                    sw.set_duplicate_pct(*duplicate_pct);
                    sw.set_delay_ms(*delay_ms);
                }
            }
        }
        ClusterFaultAction::HealNetwork => {
            if let Some(sw) = guard.switch.as_ref() {
                sw.heal_all();
            }
        }
        ClusterFaultAction::InjectDiskFault { node, schedule } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(nbd) = srv.nbd.as_ref() {
                    // Atomically compute absolute trigger against live server counters under state lock.
                    nbd.set_relative_fault_schedule(schedule.clone())?;
                    srv.allow_preexisting_ext4_errors = true;
                }
            }
        }
        ClusterFaultAction::FillDisk { node, leave_bytes } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    // Use RunningVm's accel-scaled rpc_timeout directly (no outer cancellation timeout
                    // that would drop RunningVm::call mid-flight and poison virtio-serial).
                    let _ = vm
                        .fill_disk(*leave_bytes)
                        .await
                        .with_context(|| format!("FillDisk failed on node {node}"))?;
                    srv.disk_filled = true;
                }
            }
        }
        ClusterFaultAction::ReleaseDisk { node } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    let _ = vm
                        .release_disk()
                        .await
                        .with_context(|| format!("ReleaseDisk failed on node {node}"))?;
                    srv.disk_filled = false;
                }
            }
        }
        ClusterFaultAction::BlockAfterTcpPayload {
            trigger_src,
            trigger_dst,
            block_src,
            block_dst,
        } => {
            if let Some(sw) = guard.switch.as_ref() {
                sw.block_after_tcp_payload(*trigger_src, *trigger_dst, *block_src, *block_dst);
            }
        }
        ClusterFaultAction::ClockStep { node, delta_ms } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    let _ = vm
                        .clock_step(*delta_ms)
                        .await
                        .with_context(|| format!("ClockStep failed on node {node}"))?;
                    v05.clock_steps_applied = v05.clock_steps_applied.saturating_add(1);
                }
            }
        }
        ClusterFaultAction::ClockSkew { offsets_ms } => {
            for (&node, &delta_ms) in offsets_ms {
                if delta_ms == 0 {
                    continue;
                }
                if let Some(srv) = guard.servers.get_mut(&node) {
                    if let Some(vm) = srv.vm.as_mut() {
                        let _ = vm
                            .clock_step(delta_ms)
                            .await
                            .with_context(|| format!("ClockSkew failed on node {node}"))?;
                        v05.clock_steps_applied = v05.clock_steps_applied.saturating_add(1);
                    }
                }
            }
        }
        ClusterFaultAction::FreezeNode {
            node,
            use_qmp,
            duration_ms,
        } => {
            let dur = (*duration_ms).clamp(50, 30_000);
            if let Some(srv) = guard.servers.get_mut(node) {
                if *use_qmp {
                    // Deadlock guard: release any active NBD hangs before QMP `stop` (`bdrv_drain_all`).
                    if let Some(nbd) = srv.nbd.as_ref() {
                        if nbd.active_hangs() > 0 {
                            nbd.release_hangs();
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                    if let Some(vm) = srv.vm.as_mut() {
                        vm.qmp_stop()
                            .await
                            .with_context(|| format!("QMP stop failed on node {node}"))?;
                        v05.cpu_freezes_verified = v05.cpu_freezes_verified.saturating_add(1);
                        tokio::time::sleep(Duration::from_millis(dur)).await;
                        vm.qmp_cont()
                            .await
                            .with_context(|| format!("QMP cont failed on node {node}"))?;
                    }
                } else if let Some(vm) = srv.vm.as_mut() {
                    let frz = vm
                        .process_freeze(None, true, dur.saturating_add(5_000))
                        .await
                        .with_context(|| format!("cgroup freeze failed on node {node}"))?;
                    if frz.frozen_verified {
                        v05.cpu_freezes_verified = v05.cpu_freezes_verified.saturating_add(1);
                    }
                    tokio::time::sleep(Duration::from_millis(dur)).await;
                    let _ = vm
                        .process_freeze(None, false, 5_000)
                        .await
                        .with_context(|| format!("cgroup thaw failed on node {node}"))?;
                }
            }
        }
        ClusterFaultAction::ThrottleCpu { node, quota_pct } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    let _ = vm
                        .cpu_throttle(None, *quota_pct, 100_000)
                        .await
                        .with_context(|| format!("ThrottleCpu failed on node {node}"))?;
                    if quota_pct.is_some() {
                        v05.cpu_throttles_applied = v05.cpu_throttles_applied.saturating_add(1);
                    }
                }
            }
        }
        ClusterFaultAction::SlowDisk {
            node,
            min_ms,
            max_ms,
            flushes_only,
        } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(nbd) = srv.nbd.as_ref() {
                    let cmd = if *flushes_only {
                        nemesis_nbd::NbdFaultCmd::Flush
                    } else {
                        nemesis_nbd::NbdFaultCmd::Write
                    };
                    let sched = NbdFaultSchedule {
                        rules: vec![nemesis_nbd::NbdFaultRule {
                            matcher: nemesis_nbd::NbdFaultMatcher::NthCmd { cmd, nth: 1 },
                            action: nemesis_nbd::NbdFaultAction::Delay {
                                min_ms: *min_ms,
                                max_ms: (*max_ms).max(*min_ms),
                            },
                            error: nemesis_nbd::NbdErrKind::Eio,
                            count: 1000,
                            sticky: true,
                            label: Some(format!("cluster-slow-disk-node-{node}")),
                        }],
                        ..Default::default()
                    };
                    nbd.set_fault_schedule(Some(sched))?;
                }
            }
        }
        ClusterFaultAction::ClearSlowDisk { node } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(nbd) = srv.nbd.as_ref() {
                    nbd.release_hangs();
                    nbd.set_fault_schedule(None)?;
                }
            }
        }
        ClusterFaultAction::MemoryPressure {
            node,
            high_pct,
            headroom_mb,
            oom_group,
            clear,
        } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    if *clear {
                        if let Ok(ms) = vm.memory_stats(None).await {
                            v05.record_mem_events(
                                srv.node_id,
                                srv.gen,
                                ms.high_events,
                                ms.oom_kill_events,
                            );
                        }
                    }
                    let headroom_bytes = headroom_mb.map(|mb| mb.saturating_mul(1024 * 1024));
                    let ms = vm
                        .memory_limit(
                            None,
                            None,
                            None,
                            *high_pct,
                            headroom_bytes,
                            *oom_group,
                            *clear,
                        )
                        .await
                        .with_context(|| format!("MemoryPressure failed on node {node}"))?;
                    v05.record_mem_events(
                        srv.node_id,
                        srv.gen,
                        ms.high_events,
                        ms.oom_kill_events,
                    );
                }
            }
        }
        ClusterFaultAction::SetLinkGrayFailure {
            src,
            dst,
            impairment,
        } => {
            if let Some(sw) = guard.switch.as_ref() {
                sw.set_link_impairment(*src, *dst, *impairment);
            }
        }
        ClusterFaultAction::PowerCutOnFlush {
            node,
            relative_flushes,
            policy,
            crash_seed,
            timeout_ms,
        } => {
            if let Some(srv) = guard.servers.get_mut(node) {
                if let Some(nbd) = srv.nbd.as_ref() {
                    let _ = nbd.arm_relative_freeze_before_flush(*relative_flushes)?;
                    let base_ms = (*timeout_ms).clamp(200, 15_000);
                    let wait_ms = if accel.is_tcg() {
                        base_ms.saturating_mul(3)
                    } else {
                        base_ms
                    };
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
                    loop {
                        if nbd.is_frozen() || active_clients.load(Ordering::Acquire) == 0 {
                            break;
                        }
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let slice = rem.min(Duration::from_millis(50));
                        tokio::select! {
                            biased;
                            _ = nbd.wait_until_frozen() => break,
                            _ = tokio::time::sleep(slice) => {}
                        }
                    }
                    srv.frozen_by_barrier |= nbd.was_frozen_by_barrier();
                    nbd.freeze();
                }
                if let Some(vm) = srv.vm.take() {
                    let streamed = vm.take_streamed_properties();
                    v05.properties.ingest_lines(&streamed.lines, redactor);
                    v05.properties.record_dropped(streamed.dropped, false);
                    let _ = vm.kill_hard().await;
                }
                if let Some(nbd) = srv.nbd.take() {
                    v05.nbd_delays_injected =
                        v05.nbd_delays_injected.saturating_add(nbd.delays_injected());
                    let had_faults = nbd.faults_injected() > 0;
                    let store = nbd.shutdown().await?;
                    let outcome = apply_crash(
                        store.durable_snapshot(),
                        store.volatile_ops(),
                        policy,
                        crash_seed ^ ((*node as u64) << 40),
                    );
                    let patch = CowDiskPatch::from_snapshot(&outcome.snapshot)?;
                    srv.crashed_snapshot = Some(outcome.snapshot);
                    srv.last_crash_patch = Some(patch);
                    if had_faults {
                        srv.allow_preexisting_ext4_errors = true;
                    }
                }
            }
        }
        ClusterFaultAction::PowerCut {
            nodes,
            policy,
            crash_seed,
            trigger_writeback,
        } => {
            if *trigger_writeback {
                for &nid in nodes {
                    if let Some(srv) = guard.servers.get_mut(&nid) {
                        if let Some(vm) = srv.vm.as_mut() {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(1),
                                vm.trigger_writeback(),
                            )
                            .await;
                        }
                    }
                }
            }
            for &nid in nodes {
                if let Some(srv) = guard.servers.get_mut(&nid) {
                    if let Some(nbd) = srv.nbd.as_ref() {
                        nbd.freeze();
                    }
                    if let Some(vm) = srv.vm.take() {
                        let _ = vm.kill_hard().await;
                    }
                    if let Some(nbd) = srv.nbd.take() {
                        let had_faults = nbd.faults_injected() > 0;
                        let store = nbd.shutdown().await?;
                        let outcome = apply_crash(
                            store.durable_snapshot(),
                            store.volatile_ops(),
                            policy,
                            crash_seed ^ ((nid as u64) << 40),
                        );
                        let patch = CowDiskPatch::from_snapshot(&outcome.snapshot)?;
                        srv.crashed_snapshot = Some(outcome.snapshot);
                        srv.last_crash_patch = Some(patch);
                        if had_faults {
                            srv.allow_preexisting_ext4_errors = true;
                        }
                    }
                }
            }
        }
        ClusterFaultAction::RestartNodes {
            nodes,
            fault_schedule,
        } => {
            let sw = guard
                .switch
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("switch missing during RestartNodes"))?;
            let mut futs = Vec::new();
            let mut ids = Vec::new();
            let mut allow_flags = Vec::new();
            let unique_nodes: BTreeSet<u8> = nodes.iter().copied().collect();
            for nid in unique_nodes {
                if let Some(srv) = guard.servers.get_mut(&nid) {
                    if srv.vm.is_some() {
                        continue; // Already running.
                    }
                    let next_gen = srv.gen + 1;
                    let snap = srv.crashed_snapshot.clone();
                    let sw_sock = sw.socket_path(nid).unwrap().to_path_buf();
                    allow_flags.push(srv.allow_preexisting_ext4_errors || fault_schedule.is_some());
                    ids.push(nid);
                    futs.push(boot_server_node(
                        nid,
                        next_gen,
                        base_disk.as_ref().clone(),
                        snap,
                        fault_schedule.clone(),
                        assets.clone(),
                        tools_path.to_path_buf(),
                        target.adapter.clone(),
                        target.server_config_json.clone(),
                        sw_sock,
                        work_root.to_path_buf(),
                        accel,
                        fs_type,
                        server_memory_mb,
                        server_vcpus,
                        false,
                    ));
                }
            }
            let results = futures_join_all_vec(futs).await;
            // Insert ALL succeeded nodes into `guard.servers` BEFORE returning any error so none leak!
            let mut first_err: Option<anyhow::Error> = None;
            for ((nid, allow_err), res) in ids.into_iter().zip(allow_flags).zip(results) {
                match res {
                    Ok(mut restarted) => {
                        restarted.allow_preexisting_ext4_errors = allow_err;
                        if let Some(old) = guard.servers.get(&nid) {
                            restarted.last_crash_patch = old.last_crash_patch.clone();
                            restarted.frozen_by_barrier = old.frozen_by_barrier;
                        }
                        guard.servers.insert(nid, restarted);
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err =
                                Some(e.context(format!("failed restarting crashed node {nid}")));
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Replay a saved `cluster.seed` in LiveEndToEnd or ExactDisks mode (`nemesis replay cluster.seed`).
pub async fn replay_cluster_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    mode: ClusterReplayMode,
    accel_override: Option<VmAccel>,
    retries: usize,
) -> Result<ClusterReplayResult> {
    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed to read cluster seed {}", seed_path.display()))?;
    let seed: ClusterSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid cluster.seed JSON at {}", seed_path.display()))?;
    anyhow::ensure!(
        seed.kind == "cluster_seed",
        "expected cluster_seed, got {:?}",
        seed.kind
    );
    anyhow::ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported cluster.seed schema_version {} (supported {}..={})",
        seed.schema_version,
        MIN_SUPPORTED_SCHEMA_VERSION,
        SCHEMA_VERSION
    );
    validate_topology(&seed.topology)?;
    seed.verify_workload_integrity()?;
    let accel = accel_override.unwrap_or(seed.accel);
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let seed_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let resolver = ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        Some(seed_dir.to_path_buf()),
    );
    let tools_path = resolver.resolve_path(
        &seed.target.tools_img,
        seed.tools_sha256.as_deref(),
        None,
    );
    if !tools_path.is_file() {
        bail!(
            "cluster seed references missing tools_img {}",
            tools_path.display()
        );
    }
    if let Some(expected_sha) = &seed.tools_sha256 {
        let actual = compute_file_sha256(&tools_path)?;
        anyhow::ensure!(
            &actual == expected_sha,
            "tools_sha256 mismatch for {}: expected {expected_sha}, got {actual}",
            tools_path.display()
        );
    }
    let effective_base_disk: Arc<BaseDisk> = match &seed.target.data_disk_img {
        Some(p) => {
            let resolved = resolver.resolve_path(p, Some(&seed.base_disk_sha256), None);
            Arc::new(
                BaseDisk::from_file(&resolved)
                    .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
            )
        }
        None => Arc::new(crate::engine::select_base_disk_for_fs(
            assets,
            base_disk.as_ref(),
            seed.fs_type,
            Some(&seed.base_disk_sha256),
        )?),
    };
    if !seed.base_disk_sha256.is_empty() && effective_base_disk.sha256() != seed.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: cluster.seed expects {}, local disk is {}",
            seed.base_disk_sha256,
            effective_base_disk.sha256()
        );
    }

    let start = Instant::now();
    match mode {
        ClusterReplayMode::LiveEndToEnd => {
            let max_tries = retries.max(1);
            let mut last_violations = Vec::new();
            let mut last_inconclusive = false;
            let mut last_inconclusive_reason = None;
            let mut last_tv = None;
            for attempt in 1..=max_tries {
                let mut target = seed.target.clone();
                target.tools_img = tools_path.display().to_string();
                target.data_disk_img = None;
                let cfg = ClusterTrialConfig {
                    topology: seed.topology.clone(),
                    target,
                    workload: seed.workload.clone(),
                    fault_schedule: seed.fault_schedule.clone(),
                    accel,
                    fs_type: seed.fs_type,
                    properties: PropertyConfig::default(),
                    strict_properties: false,
                    out_dir: None,
                };
                let report = run_cluster_trial(assets, &effective_base_disk, &cfg).await?;
                if !report.passed && !report.violations.is_empty() {
                    let actual_kinds = report
                        .failure_signature
                        .as_ref()
                        .map(|s| s.violation_kinds.clone())
                        .unwrap_or_default();
                    let kinds_match = actual_kinds == seed.expected_failure.violation_kinds;
                    if kinds_match || attempt == max_tries {
                        return Ok(ClusterReplayResult {
                            reproduced_failure: true,
                            kinds_match,
                            inconclusive: false,
                            inconclusive_reason: None,
                            wall_ms: start.elapsed().as_millis() as u64,
                            attempts_run: attempt,
                            violations: report.violations,
                            trial_verdict: report.trial_verdict,
                        });
                    }
                }
                last_inconclusive = report.budget_exceeded
                    || report
                        .trial_verdict
                        .as_ref()
                        .is_some_and(|tv| tv.is_inconclusive());
                last_inconclusive_reason = report
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.clone())
                    .or_else(|| {
                        report.budget_exceeded.then(|| {
                            "Porcupine linearizability search budget exceeded during cluster replay"
                                .to_string()
                        })
                    });
                last_violations = report.violations;
                last_tv = report.trial_verdict;
            }
            Ok(ClusterReplayResult {
                reproduced_failure: false,
                kinds_match: false,
                inconclusive: last_inconclusive,
                inconclusive_reason: last_inconclusive_reason,
                wall_ms: start.elapsed().as_millis() as u64,
                attempts_run: max_tries,
                violations: last_violations,
                trial_verdict: last_tv,
            })
        }
        ClusterReplayMode::ExactDisks => {
            let sidecar_rel = seed.exact_disks_patch_file.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "cluster seed {} has no exact_disks_patch_file sidecar",
                    seed_path.display()
                )
            })?;
            let seed_dir = seed_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let sidecar_path = resolve_confined_rel_path(seed_dir, sidecar_rel)?;
            let sidecar: ClusterDisksSidecar =
                serde_json::from_str(&std::fs::read_to_string(&sidecar_path)?)?;

            let tmp = TempDirGuard::new("nemesis-cluster-exact")?;
            let work_root = tmp.path().to_path_buf();
            let mut all_nodes = seed.topology.server_nodes.clone();
            all_nodes.push(seed.topology.client_node);
            let sw = NetSwitchHandle::start(NetSwitchConfig {
                nodes: all_nodes,
                socket_dir: work_root.join("net"),
                seed: seed.fault_schedule.net_seed,
            })
            .await?;

            let base_disk = &effective_base_disk;

            let mut futs = Vec::new();
            for &nid in &seed.topology.server_nodes {
                let snap = match sidecar.node_patches.get(&nid) {
                    Some(p) => Some(p.apply_to_base(base_disk.as_ref().clone())?),
                    None => None,
                };
                let sw_sock = sw.socket_path(nid).unwrap().to_path_buf();
                futs.push(boot_server_node(
                    nid,
                    1,
                    base_disk.as_ref().clone(),
                    snap,
                    None,
                    assets.clone(),
                    tools_path.clone(),
                    seed.target.adapter.clone(),
                    seed.target.server_config_json.clone(),
                    sw_sock,
                    work_root.clone(),
                    accel,
                    seed.fs_type,
                    seed.topology.server_memory_mb,
                    seed.topology.server_vcpus,
                    false,
                ));
            }
            let results = futures_join_all_vec(futs).await;
            let mut guard = ClusterGuard {
                servers: BTreeMap::new(),
                client_vm: None,
                client_nbd: None,
                switch: Some(sw),
                _tmp: tmp,
            };
            let mut violations = Vec::new();
            for (nid, res) in seed.topology.server_nodes.iter().zip(results) {
                match res {
                    Ok(node) => {
                        guard.servers.insert(*nid, node);
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("exact-disk boot node {nid} failed: {e:#}"),
                        });
                    }
                }
            }
            for (&nid, node) in &mut guard.servers {
                if let Some(vm) = node.vm.as_mut() {
                    if !vm.ready_info().mount_ok {
                        violations.push(Violation {
                            kind: ViolationKind::MountFailure,
                            message: format!(
                                "node {nid} exact-disk mount failed: {:?}",
                                vm.ready_info().mount_err
                            ),
                        });
                    } else if seed.target.run_pack_verify {
                        match vm
                            .pack_verify(&seed.target.adapter, &seed.target.server_config_json)
                            .await
                        {
                            Ok(pv) if !pv.integrity_ok || pv.fs_health.degraded_reason(0).is_some() => {
                                violations.push(Violation {
                                    kind: ViolationKind::IntegrityCorruption,
                                    message: format!(
                                        "node {nid} exact-disk pack_verify failed: {} (fs_health={:?})",
                                        pv.integrity_output,
                                        pv.fs_health.degraded_reason(0)
                                    ),
                                });
                            }
                            Err(e) => {
                                violations.push(Violation {
                                    kind: ViolationKind::IntegrityCorruption,
                                    message: format!("node {nid} exact-disk pack_verify err: {e:#}"),
                                });
                            }
                            _ => {}
                        }
                    } else {
                        match vm.fs_health().await {
                            Ok(fh) if fh.degraded_reason(0).is_some() => {
                                violations.push(Violation {
                                    kind: ViolationKind::IntegrityCorruption,
                                    message: format!(
                                        "node {nid} exact-disk {}",
                                        fh.degraded_reason(0).unwrap_or_default()
                                    ),
                                });
                            }
                            Err(e) => {
                                violations.push(Violation {
                                    kind: ViolationKind::RecoveryHealthViolation,
                                    message: format!("node {nid} exact-disk fs_health err: {e:#}"),
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            let _ = guard.teardown().await;
            let reproduced = !violations.is_empty();
            let mut kinds: Vec<ViolationKind> = violations.iter().map(|v| v.kind).collect();
            kinds.sort();
            kinds.dedup();
            let kinds_match = reproduced && kinds == seed.expected_failure.violation_kinds;
            Ok(ClusterReplayResult {
                reproduced_failure: reproduced,
                kinds_match,
                inconclusive: false,
                inconclusive_reason: None,
                wall_ms: start.elapsed().as_millis() as u64,
                attempts_run: 1,
                violations,
                trial_verdict: None,
            })
        }
    }
}

/// Hash-locked `nemesis verify-fix` for legacy KV linearizability `cluster_seed`.
pub async fn verify_fix_cluster_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    cfg: &crate::verify_fix::VerifyFixConfig,
    tools_img_override: Option<PathBuf>,
) -> Result<crate::verify_fix::VerifyFixReport> {
    let start = Instant::now();
    let seed_sha256 = compute_file_sha256(seed_path)?;
    if let Some(exp) = &cfg.expect_seed_sha256 {
        anyhow::ensure!(
            seed_sha256.eq_ignore_ascii_case(exp.trim()),
            "SEED_SHA_MISMATCH: cluster_seed SHA-256 ({seed_sha256}) does not match --expect-seed-sha256 ({exp})"
        );
    }
    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed reading cluster seed {}", seed_path.display()))?;
    let seed: ClusterSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid cluster_seed JSON in {}", seed_path.display()))?;
    anyhow::ensure!(
        seed.kind == "cluster_seed",
        "expected cluster_seed, got {:?}",
        seed.kind
    );
    anyhow::ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported cluster_seed schema_version {}",
        seed.schema_version
    );
    validate_topology(&seed.topology)?;
    seed.verify_workload_integrity()?;
    anyhow::ensure!(
        !cfg.allow_env_fix,
        "--allow-env-fix is not supported for cluster_seed (rebuild the target tools_img instead)"
    );

    let accel = cfg.accel_override.unwrap_or(seed.accel);
    anyhow::ensure!(
        seed.accel.is_tcg() == accel.is_tcg(),
        "ACCEL_PARITY_MISMATCH: cluster_seed was captured under {:?} and cannot be verified under {:?}",
        seed.accel,
        accel
    );
    anyhow::ensure!(
        !(seed.topology.server_vcpus > 1 && accel == VmAccel::TcgIcount),
        "ACCEL_PARITY_MISMATCH: multi-vCPU cluster_seed (vcpus={}) cannot be verified under single-vCPU TcgIcount",
        seed.topology.server_vcpus
    );

    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let seed_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let resolver = ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        Some(seed_dir.to_path_buf()),
    );
    let candidate_tools = match &tools_img_override {
        Some(p) => p.clone(),
        None => resolver.resolve_path(&seed.target.tools_img, seed.tools_sha256.as_deref(), None),
    };
    if !candidate_tools.is_file() {
        bail!(
            "verify-fix cluster_seed references missing tools_img {}",
            candidate_tools.display()
        );
    }
    let candidate_sha = compute_file_sha256(&candidate_tools)?;
    let artifact_changed = match (&seed.tools_sha256, &tools_img_override) {
        (Some(orig), _) => orig != &candidate_sha,
        (None, Some(_)) => true,
        (None, None) => false,
    };

    let effective_base_disk: Arc<BaseDisk> = match &seed.target.data_disk_img {
        Some(p) => {
            let resolved = resolver.resolve_path(p, Some(&seed.base_disk_sha256), None);
            Arc::new(
                BaseDisk::from_file(&resolved)
                    .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
            )
        }
        None => Arc::new(crate::engine::select_base_disk_for_fs(
            assets,
            base_disk.as_ref(),
            seed.fs_type,
            Some(&seed.base_disk_sha256),
        )?),
    };
    if !seed.base_disk_sha256.is_empty() && effective_base_disk.sha256() != seed.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: cluster_seed expects {}, local disk is {}",
            seed.base_disk_sha256,
            effective_base_disk.sha256()
        );
    }

    let mut target = seed.target.clone();
    target.tools_img = candidate_tools.display().to_string();
    target.data_disk_img = None;
    let trial_cfg = ClusterTrialConfig {
        topology: seed.topology.clone(),
        target,
        workload: seed.workload.clone(),
        fault_schedule: seed.fault_schedule.clone(),
        accel,
        fs_type: seed.fs_type,
        properties: PropertyConfig::default(),
        strict_properties: false,
        out_dir: None,
    };

    // Multi-attempt anti-flake loop for live distributed chaos (3 consecutive passes required).
    let attempts = if accel.is_tcg() { 1 } else { 3 };
    let mut last_report: Option<ClusterTrialReport> = None;
    for _ in 0..attempts {
        let rep = run_cluster_trial(assets, &effective_base_disk, &trial_cfg).await?;
        let passed = rep.passed;
        last_report = Some(rep);
        if !passed {
            break;
        }
    }
    let report = last_report.expect("at least 1 verify-fix attempt");
    let mut trial_verdict = report.trial_verdict.unwrap_or_else(|| {
        let (tv, _) = TrialVerdict::finalize(
            seed.target.name.clone(),
            accel,
            seed.fs_type,
            start.elapsed().as_millis() as u64,
            Some("verify_fix_cluster".to_string()),
            report.violations.clone(),
            None,
            CoverageProof::default(),
            &CoverageRequirements::default(),
            ArtifactPaths::default(),
            None,
        );
        tv
    });

    if trial_verdict.is_pass() && !artifact_changed {
        let cov = trial_verdict.coverage.clone();
        let (inc, _) = TrialVerdict::finalize(
            seed.target.name.clone(),
            accel,
            seed.fs_type,
            start.elapsed().as_millis() as u64,
            Some("verify_fix_cluster".to_string()),
            Vec::new(),
            Some(
                "candidate cluster tools_img is byte-identical to failing seed (refusing flaky PASS)"
                    .to_string(),
            ),
            cov,
            &CoverageRequirements::default(),
            ArtifactPaths::default(),
            None,
        );
        trial_verdict = inc;
    }

    let mut observed_kinds: Vec<ViolationKind> = report.violations.iter().map(|v| v.kind).collect();
    observed_kinds.sort();
    observed_kinds.dedup();
    let original_kinds_match =
        !observed_kinds.is_empty() && observed_kinds == seed.expected_failure.violation_kinds;
    let fix_verified = trial_verdict.is_pass();

    if let Some(out_dir) = &cfg.out_dir {
        std::fs::create_dir_all(out_dir)?;
        let redactor = Redactor::default();
        let _ = write_verdict_json_atomic(&out_dir.join("verdict.json"), &trial_verdict, &redactor);
        let _ = crate::verdict::write_check_md_atomic(
            &out_dir.join("check.md"),
            &trial_verdict,
            &redactor,
        );
    }

    Ok(crate::verify_fix::VerifyFixReport {
        schema_version: SCHEMA_VERSION,
        seed_kind: "cluster_seed".to_string(),
        seed_sha256,
        config_sha256: None,
        candidate_artifact_sha256: Some(candidate_sha),
        artifact_changed: Some(artifact_changed),
        fix_verified,
        original_kinds_match,
        anchored_window_captured: 1,
        anchored_window_evaluated: 1,
        wall_ms: start.elapsed().as_millis() as u64,
        expected_kinds: seed.expected_failure.violation_kinds,
        observed_kinds,
        violations: report.violations,
        trial_verdict,
    })
}

/// Zero-VM offline linearizability check on a saved `cluster-history.jsonl` (`<5ms`).
pub fn check_cluster_history_file(history_path: &Path) -> Result<LinearizabilityVerdict> {
    const MAX_HISTORY_FILE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_HISTORY_OPS: usize = 100_000;
    let raw = crate::engine::read_file_capped(history_path, MAX_HISTORY_FILE_BYTES)
        .with_context(|| format!("failed to read history file {}", history_path.display()))?;
    let mut ops = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if ops.len() >= MAX_HISTORY_OPS {
            bail!(
                "history file {} exceeds maximum allowed operations ({MAX_HISTORY_OPS})",
                history_path.display()
            );
        }
        let op: HistoryOp = serde_json::from_str(trimmed)
            .with_context(|| format!("invalid HistoryOp JSON on line {}", idx + 1))?;
        ops.push(op);
    }
    Ok(check_linearizability(&ops))
}

/// Concurrently poll a Vec of `Result<T>` futures via `JoinSet` (auto-aborts on drop; panics return `Err`).
async fn futures_join_all_vec<F, T>(futs: Vec<F>) -> Vec<Result<T>>
where
    F: std::future::Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let n = futs.len();
    let mut set = JoinSet::new();
    for (idx, fut) in futs.into_iter().enumerate() {
        set.spawn(async move { (idx, fut.await) });
    }
    let mut slots: Vec<Option<Result<T>>> = (0..n).map(|_| None).collect();
    while let Some(res) = set.join_next().await {
        match res {
            Ok((idx, val)) => slots[idx] = Some(val),
            Err(je) => {
                if let Some(slot) = slots.iter_mut().find(|s| s.is_none()) {
                    *slot = Some(Err(anyhow::anyhow!("cluster boot task panicked: {je}")));
                }
            }
        }
    }
    slots
        .into_iter()
        .map(|s| s.unwrap_or_else(|| Err(anyhow::anyhow!("cluster boot task missing result"))))
        .collect()
}
