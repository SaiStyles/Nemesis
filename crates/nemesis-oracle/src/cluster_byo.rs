//! Zero-Adapter Multi-Node BYO & OCI Cluster Chaos Engine (`[[cluster.nodes]]`).
//!
//! Lets any project drop `N` unmodified static/musl Linux binaries or OCI container images into a
//! declarative `nemesis.toml` (`[cluster]` + `[[cluster.nodes]]` + `[workload.byo]`) and run
//! multi-node network partitions, gray links, multi-step wall-clock spikes (`+Δ -> -Δ`),
//! target-scoped `CLONE_NEWTIME` monotonic clock skew, cgroup/QMP freezes, OOMKills, NBD slow-disk
//! / EIO / ENOSPC, and power-cut amnesia across isolated KVM microVMs — with zero custom Rust
//! adapters, `<5 KB` `cluster.seed` replay (`--exact-disks` + live), and hash-locked `verify-fix`.

use crate::artifacts::{
    compute_file_sha256, normalize_artifact_path_for_seed, ArtifactResolver,
};
use crate::cluster::{
    ClusterDisksSidecar, ClusterFailureSignature, ClusterFaultAction, ClusterReplayMode,
    ClusterReplayResult,
};
use crate::engine::{
    read_file_capped, resolve_confined_rel_path, select_base_disk_for_fs, write_bytes_atomic,
    TempDirGuard,
};
use crate::http_gate::{
    build_container_volume_mounts, build_phantom_receipt_content, cap_jobs_for_memory,
    format_byo_receipts, parse_method_path, redact_fuzz_for_seed, sanitize_history_op_for_seed,
    ByoReceipt, ByoWorkloadSpec, GuestHttpResp,
};
use crate::http_stateful::{
    classify_http_stateful_outcome_for_driver, compact_fuzz_history_for_seed,
    evaluate_http_stateful_history, generate_http_stateful_plan, insert_header_ci,
    set_default_header_ci, HttpStatefulFuzzSpec, PlannedHttpFuzzOp,
};
use crate::linearizability::{HistoryOp, KvOp, KvOutput, LinearizabilityVerdict, OpOutcome};
use crate::multiverse::{MultiverseBranchRecord, MultiverseTreeSummary};
use crate::oracle::{Violation, ViolationKind};
use crate::properties::{PropertyConfig, PropertyLedger};
use crate::redact::{
    redact_args_vec, redact_env_map_with_keys, redact_query_string_secrets, redact_raw_text_secrets,
    Redactor,
};
use crate::report_html::{write_html_report_atomic, HtmlReportInput, TimelineEvent};
use crate::schema::{FsType, MIN_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION};
use crate::verdict::{
    write_check_md_atomic, write_verdict_json_atomic, ArtifactPaths, CoverageProof,
    CoverageRequirements, TrialVerdict,
};
use crate::verify_fix::{VerifyFixConfig, VerifyFixReport};
use anyhow::{bail, ensure, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashPolicy, DurableSnapshot,
    NbdFaultSchedule, NbdServerHandle, NbdServerOptions,
};
use nemesis_net::{LinkImpairment, NetSwitchConfig, NetSwitchHandle, NetSwitchStats};
use nemesis_protocol::{
    CmdStreamEventKind, CommandExecTarget, ContainerSpec, MockFaultSpec, MockServerSpec,
};
use nemesis_search::Ucb1Scheduler;
use nemesis_vm::{GuestAssets, MultiplexedVm, RunningVm, VmAccel, VmConfig, VmNetConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

const MAX_CLUSTER_BYO_NODES: usize = 16;
const MAX_FAULT_WAIT_MS: u64 = 600_000;
const MIN_CLUSTER_LIVE_VERIFY_ATTEMPTS: usize = 3;
const MAX_CLUSTER_SEED_BYTES: usize = 5120;

fn default_node_mem() -> u32 {
    256
}

fn default_node_vcpus() -> u8 {
    1
}

fn is_default_vcpus(v: &u8) -> bool {
    *v <= 1
}

fn default_client_node() -> u8 {
    10
}

fn default_client_mem() -> u32 {
    192
}

fn default_settle_ms() -> u64 {
    2_000
}

fn default_net_seed() -> u64 {
    42
}

fn scale_timeout_for_accel(ms: u64, accel: VmAccel) -> u64 {
    if accel.is_tcg() {
        ms.saturating_mul(3).min(300_000)
    } else {
        ms
    }
}

/// Declarative per-node target specification inside `[[cluster.nodes]]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterNodeSpec {
    pub id: u8,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tools_img: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_img: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub working_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_mounts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_cmd: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_timeout_ms: Option<u64>,
    #[serde(default = "default_node_mem")]
    pub memory_mb: u32,
    #[serde(default = "default_node_vcpus", skip_serializing_if = "is_default_vcpus")]
    pub vcpus: u8,
    /// Optional target-scoped Linux `CLONE_NEWTIME` monotonic/boottime clock offset (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monotonic_offset_ms: Option<i64>,
    /// Optional per-node guest loopback HTTP/1.1 + SSE chaos mock servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mocks: Vec<MockServerSpec>,
}

/// Trigger for a scheduled fault in a zero-adapter BYO multi-node cluster run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "when", rename_all = "snake_case")]
pub enum ClusterByoFaultTrigger {
    /// Fires when `workload_cmd` emits `NEMESIS_MARKER <marker>` or `NEMESIS_MARKER_SYNC <marker>`.
    /// Consumes one occurrence per trigger so reused marker names wait for a fresh emission.
    AfterMarker { marker: String },
    /// Fires once `workload_cmd` has emitted at least `count` `NEMESIS_RECEIPT` lines.
    AfterReceipts { count: u64 },
    /// Fires once `node`'s NBD server has observed at least `flushes` `FLUSH`/`FUA` barriers.
    AfterNodeFlushes { node: u8, flushes: u64 },
    /// Fires `ms` milliseconds after `workload_cmd` begins.
    AtElapsedMs { ms: u64 },
    /// Fires `ms` milliseconds after the previous scheduled fault completed.
    AfterPrevMs { ms: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterByoScheduledFault {
    pub trigger: ClusterByoFaultTrigger,
    pub action: ClusterFaultAction,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClusterByoFaultSchedule {
    #[serde(default = "default_net_seed")]
    pub net_seed: u64,
    #[serde(default)]
    pub faults: Vec<ClusterByoScheduledFault>,
}

/// Build a canonical preset `ClusterByoFaultSchedule` for `[cluster].preset = "..."`.
pub fn preset_cluster_byo_schedule(
    preset: &str,
    seed: u64,
    server_nodes: &[u8],
) -> Result<ClusterByoFaultSchedule> {
    ensure!(
        !server_nodes.is_empty(),
        "preset_cluster_byo_schedule requires at least 1 server node"
    );
    let n1 = server_nodes[0];
    match preset {
        "none" | "clean" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![],
        }),
        "split-brain" => {
            ensure!(
                server_nodes.len() >= 2,
                "preset \"split-brain\" requires at least 2 server nodes (got {})",
                server_nodes.len()
            );
            let mut blocked = Vec::new();
            for &peer in server_nodes {
                if peer != n1 {
                    blocked.push((n1, peer));
                    blocked.push((peer, n1));
                }
            }
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults: vec![
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                        action: ClusterFaultAction::SetPartition {
                            blocked_links: blocked,
                            replace: true,
                        },
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 1_500 },
                        action: ClusterFaultAction::HealNetwork,
                    },
                ],
            })
        }
        "asym-partition" => {
            ensure!(
                server_nodes.len() >= 3,
                "preset \"asym-partition\" requires at least 3 server nodes (got {})",
                server_nodes.len()
            );
            let n3 = server_nodes[2];
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults: vec![
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                        action: ClusterFaultAction::SetPartition {
                            blocked_links: vec![(n1, n3), (n3, n1)],
                            replace: true,
                        },
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 1_500 },
                        action: ClusterFaultAction::HealNetwork,
                    },
                ],
            })
        }
        "power-cut-leader" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                    action: ClusterFaultAction::PowerCut {
                        nodes: vec![n1],
                        policy: CrashPolicy::DropAllUnflushed,
                        crash_seed: seed ^ 0xA11CE,
                        trigger_writeback: true,
                    },
                },
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 1_200 },
                    action: ClusterFaultAction::RestartNodes {
                        nodes: vec![n1],
                        fault_schedule: None,
                    },
                },
            ],
        }),
        "partition-and-cut" => {
            ensure!(
                server_nodes.len() >= 2,
                "preset \"partition-and-cut\" requires at least 2 server nodes (got {})",
                server_nodes.len()
            );
            let n2 = server_nodes[1];
            let mut blocked = Vec::new();
            for &peer in server_nodes {
                if peer != n1 {
                    blocked.push((n1, peer));
                    blocked.push((peer, n1));
                }
            }
            let cut_nodes = vec![n1, n2];
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults: vec![
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                        action: ClusterFaultAction::SetPartition {
                            blocked_links: blocked,
                            replace: true,
                        },
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 800 },
                        action: ClusterFaultAction::PowerCut {
                            nodes: cut_nodes.clone(),
                            policy: CrashPolicy::TornWrite4K {
                                keep_prob_pct: 60,
                                tear_prob_pct: 70,
                                pattern: nemesis_nbd::Tear4kPattern::Random,
                            },
                            crash_seed: seed ^ 0xBEEF,
                            trigger_writeback: true,
                        },
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 400 },
                        action: ClusterFaultAction::HealNetwork,
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 100 },
                        action: ClusterFaultAction::RestartNodes {
                            nodes: cut_nodes,
                            fault_schedule: None,
                        },
                    },
                ],
            })
        }
        "clock-skew" => {
            let mut offsets = BTreeMap::new();
            offsets.insert(n1, 15_000);
            if let Some(&n2) = server_nodes.get(1) {
                offsets.insert(n2, 0);
            }
            if let Some(&n3) = server_nodes.get(2) {
                offsets.insert(n3, -15_000);
            }
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults: vec![
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                        action: ClusterFaultAction::ClockSkew { offsets_ms: offsets },
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 1_000 },
                        action: ClusterFaultAction::ClockStep {
                            node: n1,
                            delta_ms: -30_000,
                        },
                    },
                ],
            })
        }
        "clock-spike-360s" => {
            let mut fwd = BTreeMap::new();
            let mut rev = BTreeMap::new();
            for &nid in server_nodes {
                fwd.insert(nid, 360_000);
                rev.insert(nid, -360_000);
            }
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults: vec![
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                        action: ClusterFaultAction::ClockSkew { offsets_ms: fwd },
                    },
                    ClusterByoScheduledFault {
                        trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 1_500 },
                        action: ClusterFaultAction::ClockSkew { offsets_ms: rev },
                    },
                ],
            })
        }
        "gc-pause-leader" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![ClusterByoScheduledFault {
                trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                action: ClusterFaultAction::FreezeNode {
                    node: n1,
                    use_qmp: false,
                    duration_ms: 3_000,
                },
            }],
        }),
        "vm-pause-leader" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![ClusterByoScheduledFault {
                trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                action: ClusterFaultAction::FreezeNode {
                    node: n1,
                    use_qmp: true,
                    duration_ms: 3_000,
                },
            }],
        }),
        "slow-disk-leader" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                    action: ClusterFaultAction::SlowDisk {
                        node: n1,
                        min_ms: 1_200,
                        max_ms: 1_800,
                        flushes_only: true,
                    },
                },
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 3_000 },
                    action: ClusterFaultAction::ClearSlowDisk { node: n1 },
                },
            ],
        }),
        "gray-link-quorum" => {
            ensure!(
                server_nodes.len() >= 2,
                "preset \"gray-link-quorum\" requires at least 2 server nodes (got {})",
                server_nodes.len()
            );
            let imp = LinkImpairment {
                base_delay_ms: 350,
                jitter_ms: 75,
                burst_loss_pct: 15,
                burst_len_frames: 4,
                rate_kbps: 512,
                ..Default::default()
            };
            let mut faults = Vec::new();
            for (idx_i, &src) in server_nodes.iter().enumerate() {
                for (idx_j, &dst) in server_nodes.iter().enumerate() {
                    if idx_i == idx_j {
                        continue;
                    }
                    let trigger = if faults.is_empty() {
                        ClusterByoFaultTrigger::AfterReceipts { count: 1 }
                    } else {
                        ClusterByoFaultTrigger::AfterPrevMs { ms: 0 }
                    };
                    faults.push(ClusterByoScheduledFault {
                        trigger,
                        action: ClusterFaultAction::SetLinkGrayFailure {
                            src,
                            dst,
                            impairment: imp,
                        },
                    });
                }
            }
            faults.push(ClusterByoScheduledFault {
                trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 2_500 },
                action: ClusterFaultAction::HealNetwork,
            });
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults,
            })
        }
        "oom-node" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                    action: ClusterFaultAction::MemoryPressure {
                        node: n1,
                        high_pct: Some(80),
                        headroom_mb: Some(4),
                        oom_group: true,
                        clear: false,
                    },
                },
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 2_000 },
                    action: ClusterFaultAction::MemoryPressure {
                        node: n1,
                        high_pct: None,
                        headroom_mb: None,
                        oom_group: false,
                        clear: true,
                    },
                },
            ],
        }),
        "tcp-rst-storm" => {
            ensure!(
                server_nodes.len() >= 2,
                "preset \"tcp-rst-storm\" requires at least 2 server nodes (got {})",
                server_nodes.len()
            );
            let imp = LinkImpairment {
                mss_clamp: Some(536),
                rst_after_payload_pct: 40,
                ..Default::default()
            };
            let mut faults = Vec::new();
            for (idx_i, &src) in server_nodes.iter().enumerate() {
                for (idx_j, &dst) in server_nodes.iter().enumerate() {
                    if idx_i == idx_j {
                        continue;
                    }
                    let trigger = if faults.is_empty() {
                        ClusterByoFaultTrigger::AfterReceipts { count: 1 }
                    } else {
                        ClusterByoFaultTrigger::AfterPrevMs { ms: 0 }
                    };
                    faults.push(ClusterByoScheduledFault {
                        trigger,
                        action: ClusterFaultAction::SetLinkGrayFailure {
                            src,
                            dst,
                            impairment: imp,
                        },
                    });
                }
            }
            faults.push(ClusterByoScheduledFault {
                trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 2_000 },
                action: ClusterFaultAction::HealNetwork,
            });
            Ok(ClusterByoFaultSchedule {
                net_seed: seed,
                faults,
            })
        }
        "fsyncgate-eio" => Ok(ClusterByoFaultSchedule {
            net_seed: seed,
            faults: vec![
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterReceipts { count: 1 },
                    action: ClusterFaultAction::InjectDiskFault {
                        node: n1,
                        schedule: NbdFaultSchedule {
                            fail_write_at: None,
                            fail_flush_at: Some(1),
                            fail_read_at: None,
                            error: nemesis_nbd::NbdErrKind::Eio,
                            sticky: false,
                            rules: Vec::new(),
                        },
                    },
                },
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 1_000 },
                    action: ClusterFaultAction::PowerCut {
                        nodes: vec![n1],
                        policy: CrashPolicy::DropAllUnflushed,
                        crash_seed: seed ^ 0xE10,
                        trigger_writeback: false,
                    },
                },
                ClusterByoScheduledFault {
                    trigger: ClusterByoFaultTrigger::AfterPrevMs { ms: 400 },
                    action: ClusterFaultAction::RestartNodes {
                        nodes: vec![n1],
                        fault_schedule: None,
                    },
                },
            ],
        }),
        other => bail!(
            "unknown [cluster].preset {other:?} (expected: none, split-brain, asym-partition, power-cut-leader, partition-and-cut, fsyncgate-eio, clock-skew, clock-spike-360s, gc-pause-leader, vm-pause-leader, slow-disk-leader, gray-link-quorum, oom-node, tcp-rst-storm)"
        ),
    }
}

#[derive(Debug, Clone)]
pub struct ClusterByoConfig {
    pub name: String,
    pub nodes: Vec<ClusterNodeSpec>,
    pub client_node: u8,
    pub client_memory_mb: u32,
    pub client_tools_img: Option<String>,
    pub client_tools_sha256: Option<String>,
    pub client_erofs_img: Option<String>,
    pub client_erofs_sha256: Option<String>,
    pub client_working_dir: String,
    pub client_user: String,
    pub settle_ms: u64,
    pub data_disk_img: Option<String>,
    pub byo: Option<ByoWorkloadSpec>,
    pub fuzz: Option<HttpStatefulFuzzSpec>,
    pub byo_scripts_sha256: Option<String>,
    pub fault_schedule: ClusterByoFaultSchedule,
    pub properties: PropertyConfig,
    pub strict_properties: bool,
    pub accel: VmAccel,
    pub fs_type: FsType,
    pub config_sha256: Option<String>,
    pub out_dir: Option<PathBuf>,
    /// Optional minimum committed-ops floor enforced by `verify_fix_cluster_byo_seed` for fuzz seeds.
    pub min_committed_ops_override: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterByoRunDigest {
    pub receipts_captured: usize,
    pub ambiguous_captured: usize,
    pub markers_seen: usize,
    pub faults_executed: usize,
    #[serde(default)]
    pub fuzz_ops_executed: usize,
    #[serde(default)]
    pub fuzz_ops_committed: usize,
    pub boot_wall_ms: u64,
    pub total_wall_ms: u64,
    pub switch_stats: NetSwitchStats,
    pub node_crash_disk_sha_prefixes: BTreeMap<u8, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frozen_by_barrier_nodes: Vec<u8>,
}

/// Self-contained `<5 KB` reproducible zero-adapter multi-node BYO/OCI/Fuzz cluster failure seed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterByoSeed {
    pub schema_version: u32,
    pub kind: String, // "cluster_byo_seed"
    pub nemesis_version: String,
    pub name: String,
    pub nodes: Vec<ClusterNodeSpec>,
    #[serde(default = "default_client_node")]
    pub client_node: u8,
    #[serde(default = "default_client_mem")]
    pub client_memory_mb: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_tools_img: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_tools_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_erofs_img: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_erofs_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_working_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_user: String,
    #[serde(default = "default_settle_ms")]
    pub settle_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_disk_img: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byo: Option<ByoWorkloadSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz: Option<HttpStatefulFuzzSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byo_scripts_sha256: Option<String>,
    pub fault_schedule: ClusterByoFaultSchedule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<PropertyConfig>,
    pub accel: VmAccel,
    #[serde(default, skip_serializing_if = "FsType::is_default")]
    pub fs_type: FsType,
    pub base_disk_sha256: String,
    pub expected_failure: ClusterFailureSignature,
    pub summary: ClusterByoRunDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_disks_patch_file: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_byo_receipts: Vec<ByoReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_disk_byo_ambiguous: Vec<ByoReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fuzz_history: Vec<HistoryOp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_committed_count: Option<u64>,
}

fn sha256_hex_str(raw: &[u8]) -> String {
    let digest = Sha256::digest(raw);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

impl ClusterByoSeed {
    pub fn compute_workload_sha256(&self) -> Result<String> {
        let nodes_inv: Vec<serde_json::Value> = self
            .nodes
            .iter()
            .map(|n| {
                let mut env_hashes: BTreeMap<&str, String> = BTreeMap::new();
                for (k, v) in &n.env {
                    env_hashes.insert(k.as_str(), sha256_hex_str(v.as_bytes()));
                }
                serde_json::json!({
                    "id": n.id,
                    "name": &n.name,
                    "tools_sha256": &n.tools_sha256,
                    "erofs_sha256": &n.erofs_sha256,
                    "program": &n.program,
                    "args": &n.args,
                    "working_dir": &n.working_dir,
                    "user": &n.user,
                    "data_mounts": &n.data_mounts,
                    "port": n.port,
                    "health": &n.health,
                    "ready_cmd": &n.ready_cmd,
                    "ready_timeout_ms": n.ready_timeout_ms,
                    "memory_mb": n.memory_mb,
                    "vcpus": n.vcpus,
                    "monotonic_offset_ms": n.monotonic_offset_ms.filter(|&m| m != 0),
                    "mocks": &n.mocks,
                    "env_hashes": env_hashes,
                })
            })
            .collect();
        let mut payload = serde_json::json!({
            "name": &self.name,
            "nodes": nodes_inv,
            "client_node": self.client_node,
            "client_memory_mb": self.client_memory_mb,
            "client_tools_sha256": &self.client_tools_sha256,
            "client_erofs_sha256": &self.client_erofs_sha256,
            "client_working_dir": &self.client_working_dir,
            "client_user": &self.client_user,
            "settle_ms": self.settle_ms,
            "byo": &self.byo,
            "byo_scripts_sha256": &self.byo_scripts_sha256,
            "fault_schedule": &self.fault_schedule,
            "properties": &self.properties,
            "accel": &self.accel,
            "fs_type": &self.fs_type,
            "base_disk_sha256": &self.base_disk_sha256,
            "needs_env": &self.needs_env,
            "config_sha256": &self.config_sha256,
            "live_committed_count": self.live_committed_count,
            "expected_failure": &self.expected_failure,
        });
        if let Some(fuzz) = &self.fuzz {
            if let Some(map) = payload.as_object_mut() {
                map.insert("fuzz".to_string(), serde_json::to_value(fuzz)?);
            }
        }
        let bytes = serde_json::to_vec(&payload)?;
        Ok(sha256_hex_str(&bytes))
    }

    pub fn verify_workload_integrity(&self) -> Result<()> {
        let Some(expected) = &self.workload_sha256 else {
            bail!("WORKLOAD_HASH_MISSING: cluster_byo_seed must carry workload_sha256 (anti-tamper guard)");
        };
        let actual = self.compute_workload_sha256()?;
        ensure!(
            actual == *expected,
            "WORKLOAD_HASH_MISMATCH: cluster_byo_seed tampered (expected {expected}, computed {actual})"
        );
        Ok(())
    }

    /// Composite SHA-256 over every server node's packed binary/EROFS artifact so `verify-fix`
    /// detects whether the candidate cluster actually changed vs the failing capture.
    pub fn composite_nodes_artifact_sha256(nodes: &[ClusterNodeSpec]) -> String {
        let mut h = Sha256::new();
        for n in nodes {
            h.update(n.id.to_le_bytes());
            h.update(b":");
            if let Some(t) = &n.tools_sha256 {
                h.update(t.as_bytes());
            }
            h.update(b":");
            if let Some(e) = &n.erofs_sha256 {
                h.update(e.as_bytes());
            }
            h.update(b"\n");
        }
        let d = h.finalize();
        let mut hex = String::with_capacity(64);
        for b in d {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterByoReport {
    pub passed: bool,
    pub target_name: String,
    pub accel: VmAccel,
    pub violations: Vec<Violation>,
    pub summary: ClusterByoRunDigest,
    pub failure_signature: Option<ClusterFailureSignature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trial_verdict: Option<TrialVerdict>,
}

struct LiveByoServerNode {
    spec: ClusterNodeSpec,
    gen: u32,
    vm: Option<RunningVm>,
    nbd: Option<NbdServerHandle>,
    boot_fs_errors: u64,
    allow_preexisting_fs_errors: bool,
    disk_filled: bool,
    frozen_by_barrier: bool,
    restart_failed: bool,
    crashed_snapshot: Option<DurableSnapshot>,
    last_crash_patch: Option<CowDiskPatch>,
}

impl LiveByoServerNode {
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

struct ClusterByoGuard {
    servers: BTreeMap<u8, LiveByoServerNode>,
    client_vm: Option<RunningVm>,
    client_mux: Option<Arc<MultiplexedVm>>,
    client_nbd: Option<NbdServerHandle>,
    switch: Option<NetSwitchHandle>,
    _tmp: TempDirGuard,
}

impl ClusterByoGuard {
    async fn teardown(mut self) -> NetSwitchStats {
        if let Some(cmux) = self.client_mux.take() {
            let _ = cmux.kill_hard().await;
        }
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

#[derive(Debug, Default)]
struct ClusterByoV05Counters {
    clock_steps_applied: u64,
    cpu_freezes_verified: u64,
    cpu_throttles_applied: u64,
    node_mem_events: BTreeMap<(u8, u32), (u64, u64)>,
    nbd_delays_injected: u64,
    nbd_writes_accum: u64,
    nbd_faults_injected_accum: u64,
    volatile_bytes_evicted_accum: u64,
    barriers_dropped_accum: u64,
    trace_events_dropped_accum: u64,
    mock_requests_total: u64,
    mock_faults_fired: u64,
    mock_log_dropped: u64,
    faults_executed: usize,
    properties: PropertyLedger,
    timeline: Vec<TimelineEvent>,
}

impl ClusterByoV05Counters {
    fn record_mem_events(&mut self, node_id: u8, gen: u32, high: u64, oom_kill: u64) {
        let entry = self.node_mem_events.entry((node_id, gen)).or_insert((0, 0));
        entry.0 = entry.0.max(high);
        entry.1 = entry.1.max(oom_kill);
    }

    fn record_nbd_counters(&mut self, nbd: &NbdServerHandle) {
        self.nbd_writes_accum = self.nbd_writes_accum.saturating_add(nbd.writes_seen());
        self.nbd_faults_injected_accum = self
            .nbd_faults_injected_accum
            .saturating_add(nbd.faults_injected());
        self.nbd_delays_injected = self
            .nbd_delays_injected
            .saturating_add(nbd.delays_injected());
        self.volatile_bytes_evicted_accum = self
            .volatile_bytes_evicted_accum
            .saturating_add(nbd.volatile_bytes_evicted());
        self.barriers_dropped_accum = self
            .barriers_dropped_accum
            .saturating_add(nbd.barriers_dropped());
        self.trace_events_dropped_accum = self
            .trace_events_dropped_accum
            .saturating_add(nbd.trace_events_dropped());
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

struct PendingThaw {
    deadline: Instant,
    node: u8,
    use_qmp: bool,
}

struct PendingFlushCut {
    node: u8,
    policy: CrashPolicy,
    crash_seed: u64,
    deadline: Instant,
}

pub fn render_node_template(
    raw: &str,
    node: &ClusterNodeSpec,
    all_nodes: &[ClusterNodeSpec],
) -> String {
    let cluster_ips: String = all_nodes
        .iter()
        .map(|n| format!("10.77.0.{}", n.id))
        .collect::<Vec<_>>()
        .join(",");
    let peer_ips: String = all_nodes
        .iter()
        .filter(|n| n.id != node.id)
        .map(|n| format!("10.77.0.{}", n.id))
        .collect::<Vec<_>>()
        .join(",");
    raw.replace("{{node_id}}", &node.id.to_string())
        .replace("{{node_name}}", &node.name)
        .replace("{{node_ip}}", &format!("10.77.0.{}", node.id))
        .replace("{{cluster_ips}}", &cluster_ips)
        .replace("{{peer_ips}}", &peer_ips)
        .replace("{{node_count}}", &all_nodes.len().to_string())
}

fn validate_cluster_byo_config(cfg: &ClusterByoConfig) -> Result<()> {
    ensure!(
        !cfg.nodes.is_empty() && cfg.nodes.len() <= MAX_CLUSTER_BYO_NODES,
        "cluster must define 1..={MAX_CLUSTER_BYO_NODES} server nodes (got {})",
        cfg.nodes.len()
    );
    match (&cfg.byo, &cfg.fuzz) {
        (Some(byo), None) => {
            ensure!(
                !byo.workload_cmd.is_empty() && !byo.workload_cmd[0].is_empty(),
                "[workload.byo].workload_cmd must not be empty"
            );
            ensure!(
                !byo.verify_cmd.is_empty() && !byo.verify_cmd[0].is_empty(),
                "[workload.byo].verify_cmd must not be empty"
            );
            ensure!(
                byo.min_receipts >= 1,
                "[workload.byo].min_receipts must be >= 1 for cluster gates (got 0)"
            );
            ensure!(
                byo.min_nbd_writes >= 1,
                "[workload.byo].min_nbd_writes must be >= 1 for cluster gates (got 0)"
            );
        }
        (None, Some(fuzz)) => {
            fuzz.validate()?;
            ensure!(fuzz.ops >= 1, "[workload.fuzz].ops must be >= 1");
            for node in &cfg.nodes {
                ensure!(
                    node.port.is_some_and(|p| p > 0),
                    "cluster node {:?} (id={}) must set `port` when using [workload.fuzz]",
                    node.name,
                    node.id
                );
            }
        }
        (Some(_), Some(_)) => {
            bail!("[cluster] cannot combine [workload.byo] and [workload.fuzz] — pick one");
        }
        (None, None) => {
            bail!("[cluster] requires either [workload.byo] or [workload.fuzz]");
        }
    }

    let mut seen_ids = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    for node in &cfg.nodes {
        ensure!(
            (1..=254).contains(&node.id),
            "invalid cluster node id {}: must be in 1..=254",
            node.id
        );
        ensure!(seen_ids.insert(node.id), "duplicate cluster node id {}", node.id);
        ensure!(
            !node.name.trim().is_empty(),
            "cluster node {} must have a non-empty name",
            node.id
        );
        ensure!(
            seen_names.insert(node.name.clone()),
            "duplicate cluster node name {:?}",
            node.name
        );
        ensure!(
            (1..=4).contains(&node.vcpus),
            "cluster node {} vcpus must be in 1..=4 (got {})",
            node.id,
            node.vcpus
        );
        ensure!(
            !node.tools_img.trim().is_empty() || node.erofs_img.is_some(),
            "cluster node {:?} (id={}) must specify a binary/pack tools_img or OCI erofs_img",
            node.name,
            node.id
        );
        if node.erofs_img.is_none() {
            ensure!(
                !node.program.trim().is_empty(),
                "cluster node {:?} (id={}) missing program path inside /mnt/tools",
                node.name,
                node.id
            );
        }
        if let Some(h) = node.health.as_deref() {
            if !h.trim().is_empty() {
                let _ = parse_method_path(h).with_context(|| {
                    format!("invalid health endpoint {h:?} on cluster node {:?}", node.name)
                })?;
            }
        }
    }
    ensure!(
        (1..=254).contains(&cfg.client_node) && !seen_ids.contains(&cfg.client_node),
        "client_node {} must be in 1..=254 and distinct from server node ids {:?}",
        cfg.client_node,
        seen_ids
    );

    let mut all_nodes = seen_ids.clone();
    all_nodes.insert(cfg.client_node);

    for (idx, sf) in cfg.fault_schedule.faults.iter().enumerate() {
        match &sf.trigger {
            ClusterByoFaultTrigger::AfterMarker { marker } => {
                ensure!(
                    cfg.byo.is_some(),
                    "cluster fault #{idx}: AfterMarker trigger is only supported with [workload.byo] (use AfterReceipts / AtElapsedMs / AfterPrevMs with [workload.fuzz])"
                );
                ensure!(
                    !marker.trim().is_empty(),
                    "cluster fault #{idx}: AfterMarker marker cannot be empty"
                );
            }
            ClusterByoFaultTrigger::AfterReceipts { count } => {
                ensure!(
                    *count >= 1,
                    "cluster fault #{idx}: AfterReceipts count must be >= 1"
                );
            }
            ClusterByoFaultTrigger::AfterNodeFlushes { node, flushes } => {
                ensure!(
                    seen_ids.contains(node),
                    "cluster fault #{idx}: AfterNodeFlushes references unknown server node {node}"
                );
                ensure!(
                    *flushes >= 1,
                    "cluster fault #{idx}: AfterNodeFlushes flushes must be >= 1"
                );
            }
            ClusterByoFaultTrigger::AtElapsedMs { .. }
            | ClusterByoFaultTrigger::AfterPrevMs { .. } => {}
        }
        validate_fault_action_nodes(idx, &sf.action, &seen_ids, &all_nodes)?;
    }

    Ok(())
}

fn validate_fault_action_nodes(
    idx: usize,
    action: &ClusterFaultAction,
    servers: &BTreeSet<u8>,
    all_nodes: &BTreeSet<u8>,
) -> Result<()> {
    match action {
        ClusterFaultAction::SetPartition { blocked_links, .. } => {
            for &(a, b) in blocked_links {
                ensure!(
                    all_nodes.contains(&a) && all_nodes.contains(&b),
                    "cluster fault #{idx}: SetPartition link ({a}, {b}) references unknown node"
                );
            }
        }
        ClusterFaultAction::SetNetImpairment {
            links: Some(list), ..
        } => {
            for &(a, b) in list {
                ensure!(
                    all_nodes.contains(&a) && all_nodes.contains(&b),
                    "cluster fault #{idx}: SetNetImpairment link ({a}, {b}) references unknown node"
                );
            }
        }
        ClusterFaultAction::InjectDiskFault { node, schedule } => {
            ensure!(
                servers.contains(node),
                "cluster fault #{idx}: InjectDiskFault references unknown server node {node}"
            );
            ensure!(
                schedule.fail_write_at != Some(0) && schedule.fail_flush_at != Some(0),
                "cluster fault #{idx}: InjectDiskFault fail_write_at/fail_flush_at are 1-based"
            );
        }
        ClusterFaultAction::FillDisk { node, .. }
        | ClusterFaultAction::ReleaseDisk { node }
        | ClusterFaultAction::ClockStep { node, .. }
        | ClusterFaultAction::FreezeNode { node, .. }
        | ClusterFaultAction::ThrottleCpu { node, .. }
        | ClusterFaultAction::SlowDisk { node, .. }
        | ClusterFaultAction::ClearSlowDisk { node }
        | ClusterFaultAction::MemoryPressure { node, .. } => {
            ensure!(
                servers.contains(node),
                "cluster fault #{idx}: action references unknown server node {node}"
            );
        }
        ClusterFaultAction::BlockAfterTcpPayload {
            trigger_src,
            trigger_dst,
            block_src,
            block_dst,
        } => {
            for n in [*trigger_src, *trigger_dst, *block_src, *block_dst] {
                ensure!(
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
            ensure!(
                servers.contains(node),
                "cluster fault #{idx}: PowerCutOnFlush references unknown server node {node}"
            );
            ensure!(
                *relative_flushes >= 1,
                "cluster fault #{idx}: PowerCutOnFlush relative_flushes must be >= 1"
            );
        }
        ClusterFaultAction::PowerCut { nodes, .. }
        | ClusterFaultAction::RestartNodes { nodes, .. } => {
            for n in nodes {
                ensure!(
                    servers.contains(n),
                    "cluster fault #{idx}: PowerCut/RestartNodes references unknown server node {n}"
                );
            }
        }
        ClusterFaultAction::ClockSkew { offsets_ms } => {
            for n in offsets_ms.keys() {
                ensure!(
                    servers.contains(n),
                    "cluster fault #{idx}: ClockSkew references unknown server node {n}"
                );
            }
        }
        ClusterFaultAction::SetLinkGrayFailure { src, dst, .. } => {
            ensure!(
                all_nodes.contains(src) && all_nodes.contains(dst),
                "cluster fault #{idx}: SetLinkGrayFailure ({src}, {dst}) references unknown node"
            );
        }
        ClusterFaultAction::SetNetImpairment { links: None, .. }
        | ClusterFaultAction::HealNetwork => {}
    }
    Ok(())
}

fn build_cluster_byo_client_env(
    cfg: &ClusterByoConfig,
    has_scripts_tools: bool,
) -> BTreeMap<String, String> {
    let mut env = cfg
        .byo
        .as_ref()
        .map(|b| b.env.clone())
        .unwrap_or_default();
    let ips: Vec<String> = cfg
        .nodes
        .iter()
        .map(|n| format!("10.77.0.{}", n.id))
        .collect();
    let ids: Vec<String> = cfg.nodes.iter().map(|n| n.id.to_string()).collect();
    env.insert("NEMESIS_NODE_IPS".to_string(), ips.join(","));
    env.insert("NEMESIS_NODE_IDS".to_string(), ids.join(","));
    env.insert("NEMESIS_NODE_COUNT".to_string(), cfg.nodes.len().to_string());
    env.insert(
        "NEMESIS_SEED".to_string(),
        cfg.fault_schedule.net_seed.to_string(),
    );
    if let Some(first) = cfg.nodes.first() {
        env.insert(
            "NEMESIS_TARGET_HOST".to_string(),
            format!("10.77.0.{}", first.id),
        );
        if let Some(p) = first.port {
            env.insert("NEMESIS_TARGET_PORT".to_string(), p.to_string());
        }
    }
    for n in &cfg.nodes {
        let ip = format!("10.77.0.{}", n.id);
        env.insert(format!("NEMESIS_NODE_{}_IP", n.id), ip.clone());
        let upper_name: String = n
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        if !upper_name.is_empty() {
            env.insert(format!("NEMESIS_NODE_{upper_name}_IP"), ip);
        }
        if let Some(p) = n.port {
            env.insert(format!("NEMESIS_NODE_{}_PORT", n.id), p.to_string());
        }
    }
    if has_scripts_tools {
        env.insert(
            "NEMESIS_SCRIPTS".to_string(),
            "/mnt/tools/scripts".to_string(),
        );
    }
    env
}

#[allow(clippy::too_many_arguments)]
async fn boot_byo_server_node(
    node: ClusterNodeSpec,
    all_nodes: Vec<ClusterNodeSpec>,
    gen: u32,
    base_disk: BaseDisk,
    initial_snapshot: Option<DurableSnapshot>,
    fault_schedule: Option<NbdFaultSchedule>,
    assets: GuestAssets,
    sw_sock: PathBuf,
    work_root: PathBuf,
    accel: VmAccel,
    fs_type: FsType,
    require_mount_ok: bool,
) -> Result<LiveByoServerNode> {
    let ready_addr = node.port.map(|p| format!("10.77.0.{}:{p}", node.id));
    let ready_http_path = match (ready_addr.as_ref(), node.health.as_deref()) {
        (Some(_), Some(h)) if !h.trim().is_empty() => Some(parse_method_path(h)?.1),
        _ => None,
    };

    let dir = work_root.join(format!("n{}-g{gen}", node.id));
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
    cfg.memory_mb = node.memory_mb.max(if node.erofs_img.is_some() { 384 } else { 192 });
    cfg.vcpus = node.vcpus.clamp(1, 4);
    cfg.fs_type = fs_type.as_str().to_string();
    if !node.tools_img.trim().is_empty() {
        cfg.tools_disk = Some(PathBuf::from(&node.tools_img));
    }
    if let Some(erofs) = &node.erofs_img {
        cfg.container_disks = vec![PathBuf::from(erofs)];
    }
    cfg.require_mount_ok = require_mount_ok;
    cfg.net = Some(VmNetConfig {
        node_id: node.id,
        socket: sw_sock,
        mac: NetSwitchHandle::mac_for_node(node.id),
    });

    let mut vm = match RunningVm::boot(cfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).with_context(|| {
                format!("failed to boot cluster node {} ({}) gen {gen}", node.id, node.name)
            });
        }
    };
    let boot_fs_errors = vm.ready_info().fs_health.fs_errors_count;

    if vm.ready_info().mount_ok {
        let _ = vm.release_disk().await;

        let mut pod_hosts = Vec::new();
        let mut mock_endpoints = BTreeMap::new();
        if !node.mocks.is_empty() {
            match vm.mock_start(node.mocks.clone(), Vec::new()).await {
                Ok(started) => {
                    mock_endpoints = started;
                    for m in &node.mocks {
                        for h in &m.hosts {
                            if !pod_hosts.contains(h) {
                                pod_hosts.push(h.clone());
                            }
                        }
                    }
                }
                Err(e) => {
                    let _ = vm.kill_hard().await;
                    let _ = nbd.shutdown().await;
                    return Err(e).with_context(|| {
                        format!("cluster node {} mock_start failed", node.id)
                    });
                }
            }
        }

        let rendered_args: Vec<String> = node
            .args
            .iter()
            .map(|a| render_node_template(a, &node, &all_nodes))
            .collect();
        let mut rendered_env = BTreeMap::new();
        let cluster_ips: String = all_nodes
            .iter()
            .map(|n| format!("10.77.0.{}", n.id))
            .collect::<Vec<_>>()
            .join(",");
        let peer_ips: String = all_nodes
            .iter()
            .filter(|n| n.id != node.id)
            .map(|n| format!("10.77.0.{}", n.id))
            .collect::<Vec<_>>()
            .join(",");
        rendered_env.insert("NEMESIS_NODE_ID".to_string(), node.id.to_string());
        rendered_env.insert("NEMESIS_NODE_NAME".to_string(), node.name.clone());
        rendered_env.insert("NEMESIS_NODE_IP".to_string(), format!("10.77.0.{}", node.id));
        rendered_env.insert("NEMESIS_CLUSTER_IPS".to_string(), cluster_ips);
        rendered_env.insert("NEMESIS_PEER_IPS".to_string(), peer_ips);
        rendered_env.insert("NEMESIS_NODE_COUNT".to_string(), all_nodes.len().to_string());
        for (mname, murl) in &mock_endpoints {
            let key: String = mname
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_uppercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            rendered_env.insert(format!("NEMESIS_MOCK_{key}_URL"), murl.clone());
        }
        for (k, v) in &node.env {
            rendered_env.insert(k.clone(), render_node_template(v, &node, &all_nodes));
        }

        let default_ready_ms = if accel.is_tcg() { 45_000 } else { 20_000 };
        let ready_timeout_ms = node.ready_timeout_ms.unwrap_or(default_ready_ms);

        let start_res = if node.erofs_img.is_some() {
            let mut argv = Vec::new();
            if !node.program.is_empty() {
                argv.push(node.program.clone());
            }
            argv.extend(rendered_args);
            let upper_mb = (node.memory_mb / 3).clamp(32, 256);
            let spec = ContainerSpec {
                name: node.name.clone(),
                disk_slot: "c0".to_string(),
                argv,
                env: rendered_env,
                working_dir: node.working_dir.clone(),
                user: node.user.clone(),
                volume_mounts: build_container_volume_mounts(&node.name, &node.data_mounts),
                pod_hosts,
                upper_tmpfs_mb: upper_mb,
                ready_tcp: ready_addr,
                ready_http_path,
                ready_cmd: node.ready_cmd.clone(),
                ready_timeout_ms,
                idle_init: false,
                monotonic_offset_ms: node.monotonic_offset_ms,
            };
            vm.container_start(spec).await
        } else {
            vm.service_start_with_options(
                Some(node.name.clone()),
                &node.program,
                rendered_args,
                rendered_env,
                ready_addr,
                ready_http_path,
                ready_timeout_ms,
                node.monotonic_offset_ms,
            )
            .await
        };

        if let Err(e) = start_res {
            let _ = vm.kill_hard().await;
            let _ = nbd.shutdown().await;
            return Err(e).with_context(|| {
                format!(
                    "cluster node {} ({}) gen {gen} failed to start service/container",
                    node.id, node.name
                )
            });
        }
    }

    Ok(LiveByoServerNode {
        spec: node,
        gen,
        vm: Some(vm),
        nbd: Some(nbd),
        boot_fs_errors,
        allow_preexisting_fs_errors: false,
        disk_filled: false,
        frozen_by_barrier: false,
        restart_failed: false,
        crashed_snapshot: None,
        last_crash_patch: None,
    })
}

#[allow(clippy::too_many_arguments)]
async fn boot_byo_client_vm(
    cfg: &ClusterByoConfig,
    base_disk: &Arc<BaseDisk>,
    assets: &GuestAssets,
    sw_sock: &Path,
    work_root: &Path,
    dir_suffix: &str,
) -> Result<(RunningVm, NbdServerHandle, CommandExecTarget)> {
    let dir = work_root.join(format!("c{}{dir_suffix}", cfg.client_node));
    std::fs::create_dir_all(&dir)?;
    let nbd_sock = dir.join("nbd.sock");
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::new(base_disk.as_ref().clone()),
        NbdServerOptions::default(),
    )
    .await?;

    let mut vcfg = VmConfig::new(assets.clone(), nbd_sock, &dir, cfg.accel);
    vcfg.memory_mb = cfg
        .client_memory_mb
        .max(if cfg.client_erofs_img.is_some() { 384 } else { 192 });
    vcfg.fs_type = cfg.fs_type.as_str().to_string();
    if let Some(t) = &cfg.client_tools_img {
        vcfg.tools_disk = Some(PathBuf::from(t));
    }
    if let Some(e) = &cfg.client_erofs_img {
        vcfg.container_disks = vec![PathBuf::from(e)];
    }
    vcfg.net = Some(VmNetConfig {
        node_id: cfg.client_node,
        socket: sw_sock.to_path_buf(),
        mac: NetSwitchHandle::mac_for_node(cfg.client_node),
    });

    let mut vm = match RunningVm::boot(vcfg).await {
        Ok(v) => v,
        Err(e) => {
            let _ = nbd.shutdown().await;
            return Err(e).context("failed to boot cluster BYO client microVM");
        }
    };

    let exec_target = if cfg.client_erofs_img.is_some() {
        let upper_mb = (cfg.client_memory_mb / 3).clamp(32, 128);
        let spec = ContainerSpec {
            name: "client".to_string(),
            disk_slot: "c0".to_string(),
            argv: Vec::new(),
            env: BTreeMap::new(),
            working_dir: cfg.client_working_dir.clone(),
            user: cfg.client_user.clone(),
            volume_mounts: build_container_volume_mounts("client", &[]),
            pod_hosts: Vec::new(),
            upper_tmpfs_mb: upper_mb,
            ready_tcp: None,
            ready_http_path: None,
            ready_cmd: None,
            ready_timeout_ms: if cfg.accel.is_tcg() { 45_000 } else { 15_000 },
            idle_init: true,
            monotonic_offset_ms: None,
        };
        if let Err(e) = vm.container_start(spec).await {
            let _ = vm.kill_hard().await;
            let _ = nbd.shutdown().await;
            return Err(e).context("failed starting idle OCI container on cluster client VM");
        }
        CommandExecTarget::Container {
            name: "client".to_string(),
        }
    } else {
        CommandExecTarget::Guest
    };

    Ok((vm, nbd, exec_target))
}

enum CoordinatorMsg {
    Event {
        event: CmdStreamEventKind,
        sync_ack: Option<oneshot::Sender<()>>,
    },
    WorkloadDone,
}

fn trigger_is_ready(
    trigger: &ClusterByoFaultTrigger,
    marker_counts: &BTreeMap<String, u64>,
    consumed_markers: &BTreeMap<String, u64>,
    receipts_count: u64,
    servers: &BTreeMap<u8, LiveByoServerNode>,
    fault_start: Instant,
    prev_fault_time: Instant,
) -> Option<bool> {
    match trigger {
        ClusterByoFaultTrigger::AfterMarker { marker } => {
            let seen = marker_counts.get(marker).copied().unwrap_or(0);
            let used = consumed_markers.get(marker).copied().unwrap_or(0);
            Some(seen > used)
        }
        ClusterByoFaultTrigger::AfterReceipts { count } => Some(receipts_count >= *count),
        ClusterByoFaultTrigger::AfterNodeFlushes { node, flushes } => {
            let srv = servers.get(node)?;
            let nbd = srv.nbd.as_ref()?;
            if nbd.flushes_seen() >= *flushes {
                Some(true)
            } else if nbd.is_frozen() {
                None
            } else {
                Some(false)
            }
        }
        ClusterByoFaultTrigger::AtElapsedMs { ms } => {
            let dur = Duration::from_millis((*ms).min(MAX_FAULT_WAIT_MS));
            Some(fault_start.elapsed() >= dur)
        }
        ClusterByoFaultTrigger::AfterPrevMs { ms } => {
            let dur = Duration::from_millis((*ms).min(MAX_FAULT_WAIT_MS));
            Some(prev_fault_time.elapsed() >= dur)
        }
    }
}

fn describe_fault_action(action: &ClusterFaultAction) -> String {
    match action {
        ClusterFaultAction::SetPartition { blocked_links, .. } => {
            format!("SetPartition({} links)", blocked_links.len())
        }
        ClusterFaultAction::SetNetImpairment {
            drop_pct,
            duplicate_pct,
            delay_ms,
            ..
        } => format!("SetNetImpairment(drop={drop_pct}%, dup={duplicate_pct}%, delay={delay_ms}ms)"),
        ClusterFaultAction::HealNetwork => "HealNetwork".to_string(),
        ClusterFaultAction::PowerCut { nodes, policy, .. } => {
            format!("PowerCut(nodes={nodes:?}, policy={policy:?})")
        }
        ClusterFaultAction::PowerCutOnFlush {
            node,
            relative_flushes,
            ..
        } => format!("PowerCutOnFlush(node={node}, +{relative_flushes} flushes)"),
        ClusterFaultAction::RestartNodes { nodes, .. } => format!("RestartNodes({nodes:?})"),
        ClusterFaultAction::InjectDiskFault { node, .. } => format!("InjectDiskFault(node={node})"),
        ClusterFaultAction::FillDisk { node, leave_bytes } => {
            format!("FillDisk(node={node}, leave={leave_bytes}B)")
        }
        ClusterFaultAction::ReleaseDisk { node } => format!("ReleaseDisk(node={node})"),
        ClusterFaultAction::BlockAfterTcpPayload {
            trigger_src,
            trigger_dst,
            block_src,
            block_dst,
        } => format!("BlockAfterTcpPayload({trigger_src}->{trigger_dst} blocks {block_src}->{block_dst})"),
        ClusterFaultAction::ClockStep { node, delta_ms } => {
            format!("ClockStep(node={node}, delta={delta_ms:+}ms)")
        }
        ClusterFaultAction::ClockSkew { offsets_ms } => format!("ClockSkew({offsets_ms:?})"),
        ClusterFaultAction::FreezeNode {
            node,
            use_qmp,
            duration_ms,
        } => format!(
            "FreezeNode(node={node}, {}, {duration_ms}ms)",
            if *use_qmp { "qmp" } else { "cgroup" }
        ),
        ClusterFaultAction::ThrottleCpu { node, quota_pct } => {
            format!("ThrottleCpu(node={node}, quota={quota_pct:?}%)")
        }
        ClusterFaultAction::SlowDisk {
            node,
            min_ms,
            max_ms,
            ..
        } => format!("SlowDisk(node={node}, {min_ms}..={max_ms}ms)"),
        ClusterFaultAction::ClearSlowDisk { node } => format!("ClearSlowDisk(node={node})"),
        ClusterFaultAction::MemoryPressure {
            node,
            high_pct,
            headroom_mb,
            clear,
            ..
        } => format!(
            "MemoryPressure(node={node}, high={high_pct:?}%, headroom={headroom_mb:?}MiB, clear={clear})"
        ),
        ClusterFaultAction::SetLinkGrayFailure { src, dst, .. } => {
            format!("SetLinkGrayFailure({src}->{dst})")
        }
    }
}

async fn finish_node_crash_snapshot(
    srv: &mut LiveByoServerNode,
    policy: &CrashPolicy,
    crash_seed: u64,
    v05: &mut ClusterByoV05Counters,
    redactor: &Redactor,
) -> Result<()> {
    if let Some(vm) = srv.vm.as_mut() {
        if !vm.is_vcpu_paused() {
            if let Ok(Ok(ms)) =
                tokio::time::timeout(Duration::from_millis(400), vm.memory_stats(None)).await
            {
                v05.record_mem_events(srv.spec.id, srv.gen, ms.high_events, ms.oom_kill_events);
            }
            if !srv.spec.mocks.is_empty() {
                if let Ok(Ok((records, dropped))) =
                    tokio::time::timeout(Duration::from_millis(400), vm.mock_drain(false)).await
                {
                    let faults = records.iter().filter(|r| r.fault_fired).count() as u64;
                    v05.mock_requests_total = v05
                        .mock_requests_total
                        .saturating_add(records.len() as u64);
                    v05.mock_faults_fired = v05.mock_faults_fired.saturating_add(faults);
                    v05.mock_log_dropped = v05.mock_log_dropped.saturating_add(dropped);
                }
            }
        }
    }
    if let Some(nbd) = srv.nbd.as_ref() {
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
        v05.record_nbd_counters(&nbd);
        let had_faults = nbd.faults_injected() > 0;
        let store = nbd.shutdown().await?;
        let outcome = apply_crash(
            store.durable_snapshot(),
            store.volatile_ops(),
            policy,
            crash_seed ^ ((srv.spec.id as u64) << 40),
        );
        let patch = CowDiskPatch::from_snapshot(&outcome.snapshot)?;
        srv.crashed_snapshot = Some(outcome.snapshot);
        srv.last_crash_patch = Some(patch);
        if had_faults {
            srv.allow_preexisting_fs_errors = true;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_byo_fault_action(
    action: &ClusterFaultAction,
    servers: &mut BTreeMap<u8, LiveByoServerNode>,
    switch: &Option<NetSwitchHandle>,
    all_nodes: &[ClusterNodeSpec],
    base_disk: &Arc<BaseDisk>,
    assets: &GuestAssets,
    work_root: &Path,
    accel: VmAccel,
    fs_type: FsType,
    v05: &mut ClusterByoV05Counters,
    pending_thaws: &mut Vec<PendingThaw>,
    pending_flush_cuts: &mut Vec<PendingFlushCut>,
    redactor: &Redactor,
    run_start: Instant,
) -> Result<()> {
    let seq = (v05.timeline.len() as u64) + 1;
    let lane = match action {
        ClusterFaultAction::SetPartition { .. }
        | ClusterFaultAction::SetNetImpairment { .. }
        | ClusterFaultAction::HealNetwork
        | ClusterFaultAction::BlockAfterTcpPayload { .. }
        | ClusterFaultAction::SetLinkGrayFailure { .. } => "net",
        ClusterFaultAction::PowerCut { .. }
        | ClusterFaultAction::PowerCutOnFlush { .. }
        | ClusterFaultAction::InjectDiskFault { .. }
        | ClusterFaultAction::FillDisk { .. }
        | ClusterFaultAction::ReleaseDisk { .. }
        | ClusterFaultAction::SlowDisk { .. }
        | ClusterFaultAction::ClearSlowDisk { .. } => "nbd",
        _ => "client",
    };
    v05.timeline.push(TimelineEvent {
        seq,
        lane: lane.to_string(),
        label: format!(
            "{} (+{}ms)",
            describe_fault_action(action),
            run_start.elapsed().as_millis()
        ),
        severity: "fault".to_string(),
    });
    match action {
        ClusterFaultAction::SetPartition {
            blocked_links,
            replace,
        } => {
            if let Some(sw) = switch.as_ref() {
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
            if let Some(sw) = switch.as_ref() {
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
            if let Some(sw) = switch.as_ref() {
                sw.heal_all();
            }
        }
        ClusterFaultAction::InjectDiskFault { node, schedule } => {
            if let Some(srv) = servers.get_mut(node) {
                if let Some(nbd) = srv.nbd.as_ref() {
                    nbd.set_relative_fault_schedule(schedule.clone())?;
                    srv.allow_preexisting_fs_errors = true;
                }
            }
        }
        ClusterFaultAction::FillDisk { node, leave_bytes } => {
            if let Some(srv) = servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    let _ = vm
                        .fill_disk(*leave_bytes)
                        .await
                        .with_context(|| format!("FillDisk failed on node {node}"))?;
                    srv.disk_filled = true;
                }
            }
        }
        ClusterFaultAction::ReleaseDisk { node } => {
            if let Some(srv) = servers.get_mut(node) {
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
            if let Some(sw) = switch.as_ref() {
                sw.block_after_tcp_payload(*trigger_src, *trigger_dst, *block_src, *block_dst);
            }
        }
        ClusterFaultAction::ClockStep { node, delta_ms } => {
            if let Some(srv) = servers.get_mut(node) {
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
                if let Some(srv) = servers.get_mut(&node) {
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
            // Non-blocking freeze arming: freeze immediately and schedule async thaw deadline
            // so `NEMESIS_MARKER_SYNC` unblocks workload traffic DURING the freeze window!
            let dur = (*duration_ms).clamp(50, 30_000);
            if let Some(srv) = servers.get_mut(node) {
                if *use_qmp {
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
                        pending_thaws.push(PendingThaw {
                            deadline: Instant::now() + Duration::from_millis(dur),
                            node: *node,
                            use_qmp: true,
                        });
                    }
                } else if let Some(vm) = srv.vm.as_mut() {
                    let frz = vm
                        .process_freeze(None, true, dur.saturating_add(5_000))
                        .await
                        .with_context(|| format!("cgroup freeze failed on node {node}"))?;
                    if frz.frozen_verified {
                        v05.cpu_freezes_verified = v05.cpu_freezes_verified.saturating_add(1);
                    }
                    pending_thaws.push(PendingThaw {
                        deadline: Instant::now() + Duration::from_millis(dur),
                        node: *node,
                        use_qmp: false,
                    });
                }
            }
        }
        ClusterFaultAction::ThrottleCpu { node, quota_pct } => {
            if let Some(srv) = servers.get_mut(node) {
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
            if let Some(srv) = servers.get_mut(node) {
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
                            label: Some(format!("cluster-byo-slow-disk-node-{node}")),
                        }],
                        ..Default::default()
                    };
                    nbd.set_fault_schedule(Some(sched))?;
                }
            }
        }
        ClusterFaultAction::ClearSlowDisk { node } => {
            if let Some(srv) = servers.get_mut(node) {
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
            if let Some(srv) = servers.get_mut(node) {
                if let Some(vm) = srv.vm.as_mut() {
                    if *clear {
                        if let Ok(ms) = vm.memory_stats(None).await {
                            v05.record_mem_events(
                                srv.spec.id,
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
                        srv.spec.id,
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
            if let Some(sw) = switch.as_ref() {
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
            // Non-blocking arming so `NEMESIS_MARKER_SYNC` can immediately release `workload_cmd`
            // to issue the write that hits the pre-flush barrier!
            if let Some(srv) = servers.get_mut(node) {
                if let Some(nbd) = srv.nbd.as_ref() {
                    let _ = nbd.arm_relative_freeze_before_flush(*relative_flushes)?;
                    let base_ms = (*timeout_ms).clamp(200, 15_000);
                    let wait_ms = scale_timeout_for_accel(base_ms, accel);
                    pending_flush_cuts.push(PendingFlushCut {
                        node: *node,
                        policy: policy.clone(),
                        crash_seed: *crash_seed,
                        deadline: Instant::now() + Duration::from_millis(wait_ms),
                    });
                }
            }
        }
        ClusterFaultAction::PowerCut {
            nodes,
            policy,
            crash_seed,
            trigger_writeback,
        } => {
            let unique_nodes: BTreeSet<u8> = nodes.iter().copied().collect();
            if *trigger_writeback {
                for &nid in &unique_nodes {
                    if let Some(srv) = servers.get_mut(&nid) {
                        if let Some(vm) = srv.vm.as_mut() {
                            if !vm.is_vcpu_paused() {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(1),
                                    vm.trigger_writeback(),
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            for nid in unique_nodes {
                if let Some(srv) = servers.get_mut(&nid) {
                    finish_node_crash_snapshot(srv, policy, *crash_seed, v05, redactor).await?;
                }
            }
        }
        ClusterFaultAction::RestartNodes {
            nodes,
            fault_schedule,
        } => {
            let sw = switch
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("switch missing during RestartNodes"))?;
            let mut futs = Vec::new();
            let mut ids = Vec::new();
            let mut allow_flags = Vec::new();
            let unique_nodes: BTreeSet<u8> = nodes.iter().copied().collect();
            for nid in unique_nodes {
                if let Some(srv) = servers.get_mut(&nid) {
                    if srv.vm.is_some() {
                        continue;
                    }
                    srv.gen = srv.gen.saturating_add(1);
                    let next_gen = srv.gen;
                    let snap = srv.crashed_snapshot.clone();
                    let sw_sock = sw.socket_path(nid).unwrap().to_path_buf();
                    allow_flags
                        .push(srv.allow_preexisting_fs_errors || fault_schedule.is_some());
                    ids.push(nid);
                    futs.push(boot_byo_server_node(
                        srv.spec.clone(),
                        all_nodes.to_vec(),
                        next_gen,
                        base_disk.as_ref().clone(),
                        snap,
                        fault_schedule.clone(),
                        assets.clone(),
                        sw_sock,
                        work_root.to_path_buf(),
                        accel,
                        fs_type,
                        false,
                    ));
                }
            }
            let results = join_all_vec(futs).await;
            let mut first_err: Option<anyhow::Error> = None;
            for ((nid, allow_err), res) in ids.into_iter().zip(allow_flags).zip(results) {
                match res {
                    Ok(mut restarted) => {
                        restarted.allow_preexisting_fs_errors = allow_err;
                        if let Some(old) = servers.get(&nid) {
                            restarted.last_crash_patch = old.last_crash_patch.clone();
                            restarted.frozen_by_barrier = old.frozen_by_barrier;
                        }
                        servers.insert(nid, restarted);
                    }
                    Err(e) => {
                        if let Some(old) = servers.get_mut(&nid) {
                            old.restart_failed = true;
                        }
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

fn ingest_mocks_into_redactor(r: &mut Redactor, mocks: &[MockServerSpec]) {
    for m in mocks {
        for rule in &m.rules {
            r.ingest_kv_map(&rule.headers);
            r.ingest_kv_map(&rule.response_headers);
            r.ingest_kv_map(&rule.json_match);
        }
    }
}

fn build_cluster_byo_redactor(cfg: &ClusterByoConfig) -> Redactor {
    let mut r = Redactor::new();
    for n in &cfg.nodes {
        r.ingest_kv_map(&n.env);
        r.ingest_args(&n.args);
        if let Some(rc) = &n.ready_cmd {
            r.ingest_args(rc);
        }
        ingest_mocks_into_redactor(&mut r, &n.mocks);
    }
    if let Some(byo) = &cfg.byo {
        r.ingest_kv_map(&byo.env);
        r.ingest_args(&byo.workload_cmd);
        r.ingest_args(&byo.verify_cmd);
    }
    if let Some(fuzz) = &cfg.fuzz {
        r.ingest_kv_map(&fuzz.headers);
    }
    r
}

fn redact_mocks_for_seed(mocks: &[MockServerSpec], redactor: &Redactor) -> Vec<MockServerSpec> {
    let mut dummy = BTreeSet::new();
    mocks
        .iter()
        .map(|m| {
            let mut cm = m.clone();
            for rule in &mut cm.rules {
                rule.path = redact_query_string_secrets(&redactor.apply_taint(&rule.path));
                rule.headers = redact_env_map_with_keys(&rule.headers, &mut dummy);
                for v in rule.headers.values_mut() {
                    *v = redactor.scrub_text(v);
                }
                rule.response_headers = redact_env_map_with_keys(&rule.response_headers, &mut dummy);
                for v in rule.response_headers.values_mut() {
                    *v = redactor.scrub_text(v);
                }
                rule.json_match = redact_env_map_with_keys(&rule.json_match, &mut dummy);
                for v in rule.json_match.values_mut() {
                    *v = redactor.scrub_text(v);
                }
                rule.body = redactor.scrub_json_string(&rule.body);
                for chunk in &mut rule.sse_chunks {
                    *chunk = redactor.scrub_text(chunk);
                }
            }
            cm
        })
        .collect()
}

fn redact_cluster_nodes_for_seed(
    nodes: &[ClusterNodeSpec],
    cache_dir: Option<&Path>,
    redactor: &Redactor,
) -> (Vec<ClusterNodeSpec>, Vec<String>) {
    let mut redacted_keys = BTreeSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        let mut copy = n.clone();
        if !copy.tools_img.trim().is_empty() {
            copy.tools_img = normalize_artifact_path_for_seed(&copy.tools_img, cache_dir);
        }
        if let Some(ep) = &copy.erofs_img {
            copy.erofs_img = Some(normalize_artifact_path_for_seed(ep, cache_dir));
        }
        copy.env = redact_env_map_with_keys(&copy.env, &mut redacted_keys);
        for (k, v) in &mut copy.env {
            let scrubbed = redactor.scrub_text(v);
            if scrubbed != *v || scrubbed.contains("<REDACTED>") {
                redacted_keys.insert(k.clone());
            }
            *v = scrubbed;
        }
        copy.args = redact_args_vec(&copy.args)
            .into_iter()
            .map(|a| redactor.apply_taint(&a))
            .collect();
        if let Some(h) = &copy.health {
            copy.health = Some(redact_query_string_secrets(&redactor.apply_taint(h)));
        }
        copy.program = redact_raw_text_secrets(&redactor.apply_taint(&copy.program));
        if let Some(rc) = &copy.ready_cmd {
            copy.ready_cmd = Some(
                redact_args_vec(rc)
                    .into_iter()
                    .map(|a| redactor.apply_taint(&a))
                    .collect(),
            );
        }
        copy.mocks = redact_mocks_for_seed(&copy.mocks, redactor);
        out.push(copy);
    }
    (out, redacted_keys.into_iter().collect())
}

fn redact_byo_spec_for_seed(
    byo: &ByoWorkloadSpec,
    redactor: &Redactor,
) -> (ByoWorkloadSpec, Vec<String>) {
    let mut copy = byo.clone();
    copy.workload_cmd = redact_args_vec(&copy.workload_cmd)
        .into_iter()
        .map(|a| redactor.apply_taint(&a))
        .collect();
    copy.verify_cmd = redact_args_vec(&copy.verify_cmd)
        .into_iter()
        .map(|a| redactor.apply_taint(&a))
        .collect();
    let mut keys = BTreeSet::new();
    copy.env = redact_env_map_with_keys(&copy.env, &mut keys);
    for (k, v) in &mut copy.env {
        let scrubbed = redactor.scrub_text(v);
        if scrubbed != *v || scrubbed.contains("<REDACTED>") {
            keys.insert(k.clone());
        }
        *v = scrubbed;
    }
    (copy, keys.into_iter().collect())
}

fn redact_fuzz_spec_for_cluster_seed(
    fuzz: &HttpStatefulFuzzSpec,
    redactor: &Redactor,
) -> (HttpStatefulFuzzSpec, Vec<String>) {
    let mut keys = BTreeSet::new();
    let mut rf = redact_fuzz_for_seed(fuzz, redactor);
    rf.headers = redact_env_map_with_keys(&fuzz.headers, &mut keys);
    for (k, v) in &mut rf.headers {
        let scrubbed = redactor.scrub_text(v);
        if scrubbed != *v || scrubbed.contains("<REDACTED>") {
            keys.insert(k.clone());
        }
        *v = scrubbed;
    }
    (rf, keys.into_iter().collect())
}

fn redact_receipts_for_seed(receipts: &[ByoReceipt], redactor: &Redactor) -> Vec<ByoReceipt> {
    receipts
        .iter()
        .map(|r| ByoReceipt {
            id: redactor.scrub_text(&r.id),
            payload: redactor.scrub_text(&r.payload),
            trace_before: r.trace_before,
            trace_seq: r.trace_seq,
            op_ordinal: r.op_ordinal,
        })
        .collect()
}

fn assert_no_redacted_placeholders(
    nodes: &[ClusterNodeSpec],
    byo: Option<&ByoWorkloadSpec>,
    fuzz: Option<&HttpStatefulFuzzSpec>,
    needs_env: &[String],
) -> Result<()> {
    for n in nodes {
        for (k, v) in &n.env {
            if v.contains("<REDACTED>") {
                bail!(
                    "node {:?} env {k:?} contains literal \"<REDACTED>\" — pass `--env {k}=<value>` (required secrets: {needs_env:?})",
                    n.name
                );
            }
        }
        for a in &n.args {
            if a.contains("<REDACTED>") {
                bail!(
                    "node {:?} args contain literal \"<REDACTED>\" which cannot be re-injected via `--env`",
                    n.name
                );
            }
        }
    }
    if let Some(byo) = byo {
        for (k, v) in &byo.env {
            if v.contains("<REDACTED>") {
                bail!(
                    "[workload.byo].env {k:?} contains literal \"<REDACTED>\" — pass `--env {k}=<value>` (required secrets: {needs_env:?})"
                );
            }
        }
    }
    if let Some(fuzz) = fuzz {
        if fuzz.path_template.contains("<REDACTED>") {
            bail!(
                "[workload.fuzz].path_template contains literal \"<REDACTED>\" which cannot be re-injected via `--env`"
            );
        }
        for (k, v) in &fuzz.headers {
            if v.contains("<REDACTED>") {
                bail!(
                    "[workload.fuzz].headers {k:?} contains literal \"<REDACTED>\" — pass `--env {k}=<value>` (required secrets: {needs_env:?})"
                );
            }
        }
    }
    Ok(())
}

fn compute_cluster_byo_digest(kinds: &[ViolationKind], name: &str) -> String {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"|");
    for k in kinds {
        h.update(format!("{k:?}|").as_bytes());
    }
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Serialize `ClusterByoSeed` strictly within `MAX_CLUSTER_SEED_BYTES` (5120 B) without ever
/// head-truncating a key's history (which would drop a `Write` while keeping a `Read` of its value
/// and fabricate a synthetic phantom read!).
/// Returns `(serialized_json, fuzz_history_was_cleared)`.
fn serialize_cluster_seed_under_budget(
    seed: &mut ClusterByoSeed,
    offending_keys: &BTreeSet<String>,
) -> Result<(String, bool)> {
    let mut json = serde_json::to_string_pretty(seed)?;
    if json.len() <= MAX_CLUSTER_SEED_BYTES {
        return Ok((json, false));
    }
    json = serde_json::to_string(seed)?;
    if json.len() <= MAX_CLUSTER_SEED_BYTES || seed.fuzz_history.is_empty() {
        return Ok((json, false));
    }
    // Step 2: Filter to offending key(s) only (preserving 100% of ops on those keys).
    if !offending_keys.is_empty() {
        let filtered: Vec<HistoryOp> = seed
            .fuzz_history
            .iter()
            .filter(|h| {
                let k = match &h.op {
                    KvOp::Write { key, .. }
                    | KvOp::Read { key }
                    | KvOp::Cas { key, .. }
                    | KvOp::Delete { key } => key,
                };
                offending_keys.contains(k)
            })
            .cloned()
            .collect();
        if !filtered.is_empty() {
            seed.fuzz_history = filtered;
            json = serde_json::to_string(seed)?;
            if json.len() <= MAX_CLUSTER_SEED_BYTES {
                return Ok((json, false));
            }
        }
    }
    // Step 3: Sound closed-prefix trim at the witness horizon (drop ONLY ops whose `invoke_ns`
    // is strictly after the latest witness op's `return_ns` — never drops any earlier Write!).
    if !seed.expected_failure.witness_op_ids.is_empty() {
        let witness_ids: BTreeSet<u64> = seed
            .expected_failure
            .witness_op_ids
            .iter()
            .copied()
            .collect();
        if let Some(max_w_ret) = seed
            .fuzz_history
            .iter()
            .filter(|h| witness_ids.contains(&h.op_id))
            .map(|h| h.return_ns)
            .max()
        {
            let prefix: Vec<HistoryOp> = seed
                .fuzz_history
                .iter()
                .filter(|h| h.invoke_ns <= max_w_ret)
                .cloned()
                .collect();
            if !prefix.is_empty() && prefix.len() < seed.fuzz_history.len() {
                let expects_hist_fail = seed.expected_failure.violation_kinds.iter().any(|k| {
                    matches!(
                        k,
                        ViolationKind::LinearizabilityViolation
                            | ViolationKind::CorruptedWriteValue
                    )
                });
                let still_reproduces = if expects_hist_fail {
                    let (_, v, _) = evaluate_http_stateful_history(&prefix);
                    !v.is_empty()
                } else {
                    true
                };
                if still_reproduces {
                    seed.fuzz_history = prefix;
                    json = serde_json::to_string(seed)?;
                    if json.len() <= MAX_CLUSTER_SEED_BYTES {
                        return Ok((json, false));
                    }
                }
            }
        }
    }
    // Step 4: Sound Herlihy-Wing compaction (only accepted if it still preserves failure when
    // linearizability/corruption was the expected failure).
    let compacted = compact_fuzz_history_for_seed(&seed.fuzz_history);
    if compacted.len() < seed.fuzz_history.len() {
        let expects_hist_fail = seed.expected_failure.violation_kinds.iter().any(|k| {
            matches!(
                k,
                ViolationKind::LinearizabilityViolation | ViolationKind::CorruptedWriteValue
            )
        });
        let still_reproduces = if expects_hist_fail {
            let (_, v, _) = evaluate_http_stateful_history(&compacted);
            !v.is_empty()
        } else {
            true
        };
        if still_reproduces {
            seed.fuzz_history = compacted;
            json = serde_json::to_string(seed)?;
            if json.len() <= MAX_CLUSTER_SEED_BYTES {
                return Ok((json, false));
            }
        }
    }
    // Step 5: If even the compacted offending-key history exceeds 5120 B, clear `fuzz_history`
    // completely (and clear `exact_disks_patch_file` for fuzz seeds so ExactDisks never runs
    // read-only Porcupine against zero writes!).
    seed.fuzz_history.clear();
    if seed.fuzz.is_some() {
        seed.exact_disks_patch_file = None;
    }
    json = serde_json::to_string_pretty(seed)?;
    if json.len() > MAX_CLUSTER_SEED_BYTES {
        json = serde_json::to_string(seed)?;
    }
    Ok((json, true))
}

/// Run a live zero-adapter multi-node BYO / OCI / Stateful Fuzz cluster chaos gate (`[[cluster.nodes]]`).
pub async fn run_cluster_byo_gate(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &ClusterByoConfig,
) -> Result<ClusterByoReport> {
    run_cluster_byo_gate_inner(assets, base_disk, cfg, false, false, None, false).await
}

/// Same as [`run_cluster_byo_gate`], merging `extra_redactor` (e.g. CLI `--env` raw taints)
/// so every emitted artifact (`cluster.seed`, `verdict.json`, `check.md`, `report.html`) scrubs them.
pub async fn run_cluster_byo_gate_with_redactor(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &ClusterByoConfig,
    extra_redactor: &Redactor,
) -> Result<ClusterByoReport> {
    run_cluster_byo_gate_inner(assets, base_disk, cfg, false, false, Some(extra_redactor), false)
        .await
}

async fn run_cluster_byo_gate_inner(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &ClusterByoConfig,
    skip_canary: bool,
    is_hunt_branch: bool,
    extra_redactor: Option<&Redactor>,
    base_disk_already_resolved: bool,
) -> Result<ClusterByoReport> {
    validate_cluster_byo_config(cfg)?;
    assets.validate()?;
    if cfg.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let mut redactor = build_cluster_byo_redactor(cfg);
    if let Some(er) = extra_redactor {
        redactor.merge_from(er);
    }
    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let resolver = ArtifactResolver::new(cache_dir.map(Path::to_path_buf), None);

    // Resolve and verify every server node's binary/pack/EROFS artifacts upfront.
    let mut resolved_nodes = Vec::with_capacity(cfg.nodes.len());
    for n in &cfg.nodes {
        let mut rn = n.clone();
        if !rn.tools_img.trim().is_empty() {
            let (tp, sha) = resolver.resolve_and_verify(
                &format!("cluster node {:?} tools_img", rn.name),
                &rn.tools_img,
                rn.tools_sha256.as_deref(),
                None,
                rn.tools_sha256.is_some(),
            )?;
            rn.tools_img = tp.to_string_lossy().into_owned();
            rn.tools_sha256 = Some(sha);
        }
        if let Some(ep_raw) = &rn.erofs_img {
            let (ep, sha) = resolver.resolve_and_verify(
                &format!("cluster node {:?} erofs_img", rn.name),
                ep_raw,
                rn.erofs_sha256.as_deref(),
                Some(&rn.name),
                rn.erofs_sha256.is_some(),
            )?;
            rn.erofs_img = Some(ep.to_string_lossy().into_owned());
            rn.erofs_sha256 = Some(sha);
        }
        resolved_nodes.push(rn);
    }

    let mut effective_cfg = cfg.clone();
    effective_cfg.nodes = resolved_nodes.clone();

    if let Some(ct_raw) = &effective_cfg.client_tools_img {
        let (tp, sha) = resolver.resolve_and_verify(
            "cluster client tools_img",
            ct_raw,
            effective_cfg.client_tools_sha256.as_deref(),
            None,
            effective_cfg.client_tools_sha256.is_some(),
        )?;
        effective_cfg.client_tools_img = Some(tp.to_string_lossy().into_owned());
        effective_cfg.client_tools_sha256 = Some(sha);
    }
    if let Some(ce_raw) = &effective_cfg.client_erofs_img {
        let (ep, sha) = resolver.resolve_and_verify(
            "cluster client erofs_img",
            ce_raw,
            effective_cfg.client_erofs_sha256.as_deref(),
            Some("client"),
            effective_cfg.client_erofs_sha256.is_some(),
        )?;
        effective_cfg.client_erofs_img = Some(ep.to_string_lossy().into_owned());
        effective_cfg.client_erofs_sha256 = Some(sha);
    }

    let effective_base_disk: Arc<BaseDisk> = if base_disk_already_resolved {
        Arc::clone(base_disk)
    } else {
        match &effective_cfg.data_disk_img {
            Some(p) => Arc::new(
                BaseDisk::from_file(Path::new(p))
                    .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
            ),
            None => Arc::clone(base_disk),
        }
    };
    let base_disk = &effective_base_disk;

    let total_start = Instant::now();
    let tmp = TempDirGuard::new("nemesis-cluster-byo")?;
    let work_root = tmp.path().to_path_buf();

    let mut all_node_ids: Vec<u8> = resolved_nodes.iter().map(|n| n.id).collect();
    all_node_ids.push(effective_cfg.client_node);
    let sw = NetSwitchHandle::start(NetSwitchConfig {
        nodes: all_node_ids,
        socket_dir: work_root.join("net"),
        seed: effective_cfg.fault_schedule.net_seed,
    })
    .await?;

    // Boot ALL server nodes + Client VM concurrently without cancelling sibling boots.
    let boot_start = Instant::now();
    let mut server_futs = Vec::with_capacity(resolved_nodes.len());
    for node in &resolved_nodes {
        let sw_sock = sw.socket_path(node.id).unwrap().to_path_buf();
        server_futs.push(boot_byo_server_node(
            node.clone(),
            resolved_nodes.clone(),
            0,
            base_disk.as_ref().clone(),
            None,
            None,
            assets.clone(),
            sw_sock,
            work_root.clone(),
            effective_cfg.accel,
            effective_cfg.fs_type,
            true,
        ));
    }
    let client_sw_sock = sw
        .socket_path(effective_cfg.client_node)
        .unwrap()
        .to_path_buf();
    let client_fut = boot_byo_client_vm(
        &effective_cfg,
        base_disk,
        assets,
        &client_sw_sock,
        &work_root,
        "",
    );

    let (server_results, client_result) = tokio::join!(join_all_vec(server_futs), client_fut);
    let boot_wall_ms = boot_start.elapsed().as_millis() as u64;

    let mut guard = ClusterByoGuard {
        servers: BTreeMap::new(),
        client_vm: None,
        client_mux: None,
        client_nbd: None,
        switch: Some(sw),
        _tmp: tmp,
    };

    let mut boot_err: Option<anyhow::Error> = None;
    for res in server_results {
        match res {
            Ok(node) => {
                guard.servers.insert(node.spec.id, node);
            }
            Err(e) => {
                if boot_err.is_none() {
                    boot_err = Some(e);
                }
            }
        }
    }
    let client_exec_target = match client_result {
        Ok((cvm, cnbd, target)) => {
            guard.client_vm = Some(cvm);
            guard.client_nbd = Some(cnbd);
            target
        }
        Err(e) => {
            if boot_err.is_none() {
                boot_err = Some(e);
            }
            CommandExecTarget::Guest
        }
    };
    if let Some(e) = boot_err {
        let _ = guard.teardown().await;
        return Err(e);
    }

    if effective_cfg.settle_ms > 0 {
        tokio::time::sleep(Duration::from_millis(effective_cfg.settle_ms)).await;
    }

    let client_env = build_cluster_byo_client_env(
        &effective_cfg,
        effective_cfg.client_tools_img.is_some(),
    );
    let wl_timeout_ms = scale_timeout_for_accel(
        effective_cfg
            .byo
            .as_ref()
            .map(|b| b.workload_timeout_ms)
            .unwrap_or(45_000),
        effective_cfg.accel,
    );
    let verify_timeout_ms = scale_timeout_for_accel(
        effective_cfg
            .byo
            .as_ref()
            .map(|b| b.verify_timeout_ms)
            .unwrap_or(20_000),
        effective_cfg.accel,
    );

    // Move server nodes & switch into a single-owner async fault coordinator task so
    // `NEMESIS_MARKER_SYNC`, `NEMESIS_RECEIPT`, and concurrent `[workload.fuzz]` ops execute
    // scheduled faults cleanly with zero deadlocks.
    let (tx, mut rx) = mpsc::unbounded_channel::<CoordinatorMsg>();
    let (abort_tx, mut abort_rx) = oneshot::channel::<()>();
    let mut coord_servers = std::mem::take(&mut guard.servers);
    let coord_switch = guard.switch.take();
    let coord_schedule = effective_cfg.fault_schedule.faults.clone();
    let coord_nodes = resolved_nodes.clone();
    let coord_base_disk = Arc::clone(base_disk);
    let coord_assets = assets.clone();
    let coord_work_root = work_root.clone();
    let coord_accel = effective_cfg.accel;
    let coord_fs = effective_cfg.fs_type;
    let coord_props = effective_cfg.properties.clone();
    let coord_redactor = redactor.clone();

    let coord_handle = tokio::spawn(async move {
        let mut v05 = ClusterByoV05Counters {
            properties: PropertyLedger::from_config(&coord_props),
            ..Default::default()
        };
        let mut recovery_errors: Vec<String> = Vec::new();
        let mut harness_error: Option<anyhow::Error> = None;
        let mut marker_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut consumed_markers: BTreeMap<String, u64> = BTreeMap::new();
        let mut receipts_count: u64 = 0;
        let mut fault_idx: usize = 0;
        let fault_start = Instant::now();
        let mut prev_fault_time = fault_start;
        let mut workload_finished = false;
        let mut post_wl_drain_deadline: Option<Instant> = None;
        let mut pending_thaws: Vec<PendingThaw> = Vec::new();
        let mut pending_flush_cuts: Vec<PendingFlushCut> = Vec::new();
        let mut abort_tx = Some(abort_tx);
        let mut tick = tokio::time::interval(Duration::from_millis(20));

        // Compute realistic remaining drain budget once the workload finishes: sum remaining
        // time-based trigger delays + per-action execution budgets (PowerCut, RestartNodes,
        // FreezeNode, scaled for TCG) so fast BYO/Fuzz workloads never trip `CLUSTER_FAULTS_INCOMPLETE`
        // and armed `FreezeNode` thaws run their full duration.
        let compute_drain_budget =
            |sched: &[ClusterByoScheduledFault],
             start_idx: usize,
             thaws: &[PendingThaw],
             accel: VmAccel|
             -> Duration {
                let mut ms = 2_000u64;
                for sf in sched.iter().skip(start_idx) {
                    match &sf.trigger {
                        ClusterByoFaultTrigger::AfterPrevMs { ms: d }
                        | ClusterByoFaultTrigger::AtElapsedMs { ms: d } => {
                            ms = ms.saturating_add((*d).min(MAX_FAULT_WAIT_MS));
                        }
                        _ => break,
                    }
                    match &sf.action {
                        ClusterFaultAction::PowerCut { nodes, .. } => {
                            ms = ms.saturating_add((nodes.len() as u64).saturating_mul(2_500));
                        }
                        ClusterFaultAction::RestartNodes { nodes, .. } => {
                            let per = if accel.is_tcg() { 45_000 } else { 20_000 };
                            ms = ms.saturating_add((nodes.len() as u64).saturating_mul(per));
                        }
                        ClusterFaultAction::FreezeNode { duration_ms, .. } => {
                            ms = ms.saturating_add((*duration_ms).clamp(50, 30_000));
                        }
                        _ => {
                            ms = ms.saturating_add(500);
                        }
                    }
                }
                let now_t = Instant::now();
                for pt in thaws {
                    let rem = pt.deadline.saturating_duration_since(now_t).as_millis() as u64;
                    ms = ms.saturating_add(rem);
                }
                Duration::from_millis(ms.min(180_000))
            };

        loop {
            // 1. Complete any elapsed non-blocking thaws (`FreezeNode`) and armed `PowerCutOnFlush`.
            let now = Instant::now();
            let mut remaining_thaws = Vec::with_capacity(pending_thaws.len());
            for pt in pending_thaws.drain(..) {
                if now >= pt.deadline {
                    if let Some(srv) = coord_servers.get_mut(&pt.node) {
                        if let Some(vm) = srv.vm.as_mut() {
                            if pt.use_qmp {
                                if vm.is_vcpu_paused() {
                                    let _ = vm.qmp_cont().await;
                                }
                            } else {
                                let _ = vm.process_freeze(None, false, 5_000).await;
                            }
                        }
                    }
                } else {
                    remaining_thaws.push(pt);
                }
            }
            pending_thaws = remaining_thaws;

            let mut remaining_cuts = Vec::with_capacity(pending_flush_cuts.len());
            for pc in pending_flush_cuts.drain(..) {
                let is_ready = coord_servers
                    .get(&pc.node)
                    .and_then(|s| s.nbd.as_ref())
                    .is_none_or(|n| n.is_frozen())
                    || now >= pc.deadline
                    || workload_finished;
                if is_ready {
                    if let Some(srv) = coord_servers.get_mut(&pc.node) {
                        if let Err(e) = finish_node_crash_snapshot(
                            srv,
                            &pc.policy,
                            pc.crash_seed,
                            &mut v05,
                            &coord_redactor,
                        )
                        .await
                        {
                            harness_error = Some(e.context("PowerCutOnFlush snapshot failed"));
                        }
                    }
                } else {
                    remaining_cuts.push(pc);
                }
            }
            pending_flush_cuts = remaining_cuts;

            // 2. Drain consecutive scheduled faults whose triggers are currently satisfied.
            while fault_idx < coord_schedule.len() && harness_error.is_none() {
                let sf = &coord_schedule[fault_idx];
                match trigger_is_ready(
                    &sf.trigger,
                    &marker_counts,
                    &consumed_markers,
                    receipts_count,
                    &coord_servers,
                    fault_start,
                    prev_fault_time,
                ) {
                    Some(true) => {
                        if let ClusterByoFaultTrigger::AfterMarker { marker } = &sf.trigger {
                            *consumed_markers.entry(marker.clone()).or_insert(0) += 1;
                        }
                        fault_idx += 1;
                        v05.faults_executed += 1;
                        if let Err(e) = execute_byo_fault_action(
                            &sf.action,
                            &mut coord_servers,
                            &coord_switch,
                            &coord_nodes,
                            &coord_base_disk,
                            &coord_assets,
                            &coord_work_root,
                            coord_accel,
                            coord_fs,
                            &mut v05,
                            &mut pending_thaws,
                            &mut pending_flush_cuts,
                            &coord_redactor,
                            total_start,
                        )
                        .await
                        {
                            if matches!(sf.action, ClusterFaultAction::RestartNodes { .. }) {
                                recovery_errors.push(format!("{e:#}"));
                            } else {
                                harness_error = Some(e.context("cluster BYO fault action failed"));
                            }
                        }
                        prev_fault_time = Instant::now();
                    }
                    None => {
                        fault_idx += 1;
                    }
                    Some(false) => break,
                }
            }

            if harness_error.is_some() {
                if let Some(tx_ab) = abort_tx.take() {
                    let _ = tx_ab.send(());
                }
                break;
            }
            if workload_finished {
                let next_is_time_based = coord_schedule.get(fault_idx).is_some_and(|sf| {
                    matches!(
                        sf.trigger,
                        ClusterByoFaultTrigger::AfterPrevMs { .. }
                            | ClusterByoFaultTrigger::AtElapsedMs { .. }
                    )
                });
                let drain_expired = post_wl_drain_deadline
                    .is_some_and(|dl| Instant::now() >= dl);
                if (pending_flush_cuts.is_empty()
                    && pending_thaws.is_empty()
                    && !next_is_time_based)
                    || drain_expired
                {
                    break;
                }
            }

            tokio::select! {
                biased;
                msg = rx.recv() => {
                    match msg {
                        Some(CoordinatorMsg::Event { event, sync_ack }) => {
                            match &event {
                                CmdStreamEventKind::Marker { marker_id, .. } => {
                                    *marker_counts.entry(marker_id.clone()).or_insert(0) += 1;
                                    let seq = (v05.timeline.len() as u64) + 1;
                                    v05.timeline.push(TimelineEvent {
                                        seq,
                                        lane: "client".to_string(),
                                        label: format!(
                                            "NEMESIS_MARKER {marker_id} (+{}ms)",
                                            total_start.elapsed().as_millis()
                                        ),
                                        severity: "ok".to_string(),
                                    });
                                }
                                CmdStreamEventKind::Receipt { .. } => {
                                    receipts_count = receipts_count.saturating_add(1);
                                }
                                _ => {}
                            }
                            while fault_idx < coord_schedule.len() && harness_error.is_none() {
                                let sf = &coord_schedule[fault_idx];
                                match trigger_is_ready(
                                    &sf.trigger,
                                    &marker_counts,
                                    &consumed_markers,
                                    receipts_count,
                                    &coord_servers,
                                    fault_start,
                                    prev_fault_time,
                                ) {
                                    Some(true) => {
                                        if let ClusterByoFaultTrigger::AfterMarker { marker } = &sf.trigger {
                                            *consumed_markers.entry(marker.clone()).or_insert(0) += 1;
                                        }
                                        fault_idx += 1;
                                        v05.faults_executed += 1;
                                        if let Err(e) = execute_byo_fault_action(
                                            &sf.action,
                                            &mut coord_servers,
                                            &coord_switch,
                                            &coord_nodes,
                                            &coord_base_disk,
                                            &coord_assets,
                                            &coord_work_root,
                                            coord_accel,
                                            coord_fs,
                                            &mut v05,
                                            &mut pending_thaws,
                                            &mut pending_flush_cuts,
                                            &coord_redactor,
                                            total_start,
                                        )
                                        .await
                                        {
                                            if matches!(sf.action, ClusterFaultAction::RestartNodes { .. }) {
                                                recovery_errors.push(format!("{e:#}"));
                                            } else {
                                                harness_error = Some(e.context("cluster BYO fault action failed"));
                                            }
                                        }
                                        prev_fault_time = Instant::now();
                                    }
                                    None => {
                                        fault_idx += 1;
                                    }
                                    Some(false) => break,
                                }
                            }
                            if let Some(ack) = sync_ack {
                                let _ = ack.send(());
                            }
                            if harness_error.is_some() {
                                if let Some(tx_ab) = abort_tx.take() {
                                    let _ = tx_ab.send(());
                                }
                                break;
                            }
                        }
                        Some(CoordinatorMsg::WorkloadDone) | None => {
                            if !workload_finished {
                                workload_finished = true;
                                let budget = compute_drain_budget(
                                    &coord_schedule,
                                    fault_idx,
                                    &pending_thaws,
                                    coord_accel,
                                );
                                post_wl_drain_deadline = Some(Instant::now() + budget);
                            }
                        }
                    }
                }
                _ = tick.tick() => {}
            }
        }

        // Complete any remaining armed flush cuts on exit before returning ownership.
        for pc in pending_flush_cuts.drain(..) {
            if let Some(srv) = coord_servers.get_mut(&pc.node) {
                if let Err(e) = finish_node_crash_snapshot(
                    srv,
                    &pc.policy,
                    pc.crash_seed,
                    &mut v05,
                    &coord_redactor,
                )
                .await
                {
                    if harness_error.is_none() {
                        harness_error = Some(e.context("final PowerCutOnFlush snapshot failed"));
                    }
                }
            }
        }

        (coord_servers, coord_switch, v05, recovery_errors, harness_error)
    });

    // Drive EITHER `[workload.byo]` streaming command OR `[workload.fuzz]` concurrent
    // multi-node HTTP/S3 stateful fuzzer on Client VM 10 while the fault coordinator runs!
    let mut receipts: Vec<ByoReceipt> = Vec::new();
    let mut ambiguous: Vec<ByoReceipt> = Vec::new();
    let mut markers_seen: usize = 0;
    let mut fuzz_history: Vec<HistoryOp> = Vec::new();
    let mut fuzz_offending_keys: BTreeSet<String> = BTreeSet::new();
    let mut fuzz_witness_ops: Vec<u64> = Vec::new();
    let mut fuzz_ops_executed: usize = 0;
    let mut fuzz_ops_committed: usize = 0;
    let mut fuzz_multipage_committed: usize = 0;
    let mut fuzz_budget_exceeded = false;
    let mut violations: Vec<Violation> = Vec::new();
    let mut inconclusive_reason: Option<String> = None;

    let mut byo_wl_outcome = None;
    let mut fuzz_transport_err: Option<anyhow::Error> = None;

    if let Some(byo_spec) = effective_cfg.byo.as_ref() {
        let wl_res = {
            let cvm = guard.client_vm.as_mut().unwrap();
            let tx_ev = tx.clone();
            let wl_fut = cvm.run_command_streaming_async(
                client_exec_target.clone(),
                byo_spec.workload_cmd.clone(),
                client_env.clone(),
                None,
                None,
                false,
                false,
                true,
                false,
                Vec::new(),
                wl_timeout_ms,
                |seq, event| {
                    match &event {
                        CmdStreamEventKind::Marker { .. } => {
                            markers_seen += 1;
                        }
                        CmdStreamEventKind::Receipt {
                            receipt_id,
                            payload,
                        } => {
                            receipts.push(ByoReceipt {
                                id: receipt_id.clone(),
                                payload: payload.clone(),
                                trace_before: seq,
                                trace_seq: seq,
                                op_ordinal: receipts.len(),
                            });
                        }
                        CmdStreamEventKind::Ambiguous {
                            receipt_id,
                            payload,
                        } => {
                            ambiguous.push(ByoReceipt {
                                id: receipt_id.clone(),
                                payload: payload.clone(),
                                trace_before: seq,
                                trace_seq: seq,
                                op_ordinal: ambiguous.len(),
                            });
                        }
                        _ => {}
                    }
                    // Await coordinator ack on BOTH `NEMESIS_MARKER_SYNC` AND `NEMESIS_RECEIPT`
                    // so `AfterReceipts` faults fire deterministically before the next workload step!
                    let wait_coord = matches!(
                        &event,
                        CmdStreamEventKind::Marker { sync: true, .. }
                            | CmdStreamEventKind::Receipt { .. }
                    );
                    let tx_inner = tx_ev.clone();
                    async move {
                        if wait_coord {
                            let (ack_tx, ack_rx) = oneshot::channel();
                            if tx_inner
                                .send(CoordinatorMsg::Event {
                                    event,
                                    sync_ack: Some(ack_tx),
                                })
                                .is_ok()
                            {
                                let _ = ack_rx.await;
                            }
                        } else {
                            let _ = tx_inner.send(CoordinatorMsg::Event {
                                event,
                                sync_ack: None,
                            });
                        }
                    }
                },
            );
            tokio::select! {
                biased;
                res = wl_fut => Some(res),
                _ = &mut abort_rx => None,
            }
        };
        byo_wl_outcome = Some(wl_res);
    } else if let Some(fuzz_spec) = effective_cfg.fuzz.as_ref() {
        let plan = generate_http_stateful_plan(fuzz_spec);
        let client_mux = match guard.client_vm.take().unwrap().into_multiplexed() {
            Ok(m) => Arc::new(m),
            Err(e) => {
                let _ = tx.send(CoordinatorMsg::WorkloadDone);
                drop(tx);
                if let Ok((s, sw, _, _, _)) = coord_handle.await {
                    guard.servers = s;
                    guard.switch = sw;
                }
                let _ = guard.teardown().await;
                return Err(e.context("failed multiplexing cluster fuzz client microVM"));
            }
        };
        guard.client_mux = Some(Arc::clone(&client_mux));

        let node_endpoints: Vec<(u8, String)> = resolved_nodes
            .iter()
            .map(|n| (n.id, format!("http://10.77.0.{}:{}", n.id, n.port.unwrap_or(80))))
            .collect();
        let base_headers = fuzz_spec.headers.clone();
        let driver = fuzz_spec.driver.clone();
        let workers = fuzz_spec.concurrency.clamp(1, 8);
        let hist_shared: Arc<StdMutex<Vec<HistoryOp>>> =
            Arc::new(StdMutex::new(Vec::with_capacity(plan.len() + 32)));
        let first_receipt_synced = Arc::new(AtomicBool::new(false));
        let committed_atomic = Arc::new(AtomicUsize::new(0));
        let multipage_committed_atomic = Arc::new(AtomicUsize::new(0));

        let execute_fuzz_op = move |cmux: Arc<MultiplexedVm>,
                               wid: u8,
                               target_node: u8,
                               base_url: String,
                               bheaders: BTreeMap<String, String>,
                               drv: String,
                               op: PlannedHttpFuzzOp,
                               tx_ev: mpsc::UnboundedSender<CoordinatorMsg>,
                               synced_flag: Arc<AtomicBool>,
                               comm_cnt: Arc<AtomicUsize>,
                               mp_cnt: Arc<AtomicUsize>,
                               hist: Arc<StdMutex<Vec<HistoryOp>>>| async move {
            let url = format!("{base_url}{}", op.path);
            let mut headers = bheaders;
            if let Some(etag) = &op.if_match {
                insert_header_ci(&mut headers, "If-Match", etag.clone());
            }
            if let Some(ct) = &op.content_type {
                insert_header_ci(&mut headers, "Content-Type", ct.clone());
            } else if op.body.as_ref().is_some_and(|b| !b.is_empty()) {
                set_default_header_ci(
                    &mut headers,
                    "Content-Type",
                    "application/octet-stream".to_string(),
                );
            }
            let body = op.body.as_deref().unwrap_or("");
            let is_mp = body.len() > 4096;
            let op_json = serde_json::json!({
                "method": op.method,
                "url": url,
                "headers": headers,
                "body": body,
                "concurrent": 1,
            })
            .to_string();
            let inv = total_start.elapsed().as_nanos() as u64;
            let rpc_out = cmux.client_op(wid, "@http", &op_json, 4_000).await?;
            let ret = total_start
                .elapsed()
                .as_nanos()
                .max(u128::from(inv.saturating_add(1))) as u64;
            let outcome = if let Ok(resp) = serde_json::from_str::<GuestHttpResp>(&rpc_out.result_json) {
                if let Some(att) = resp.attempts.into_iter().next() {
                    classify_http_stateful_outcome_for_driver(
                        &drv,
                        &op.kv_op,
                        att.status,
                        &att.body,
                        att.timed_out,
                        att.error.as_deref(),
                    )
                } else {
                    OpOutcome::Indeterminate {
                        reason: "empty HTTP attempt list".to_string(),
                    }
                }
            } else {
                OpOutcome::Indeterminate {
                    reason: rpc_out
                        .error
                        .unwrap_or_else(|| "malformed @http reply".to_string()),
                }
            };

            let is_committed_mut = matches!(
                (&op.kv_op, &outcome),
                (KvOp::Write { .. }, OpOutcome::Ok { output: KvOutput::WriteOk })
                    | (
                        KvOp::Cas { .. },
                        OpOutcome::Ok {
                            output: KvOutput::CasResult { swapped: true }
                        }
                    )
                    | (KvOp::Delete { .. }, OpOutcome::Ok { output: KvOutput::DeleteOk })
            );
            if is_committed_mut {
                if is_mp {
                    mp_cnt.fetch_add(1, Ordering::AcqRel);
                }
                let c = comm_cnt.fetch_add(1, Ordering::AcqRel) + 1;
                let ev = CmdStreamEventKind::Receipt {
                    receipt_id: format!("fuzz-op-{}", op.op_id),
                    payload: format!("node={target_node}"),
                };
                if c == 1 && !synced_flag.swap(true, Ordering::AcqRel) {
                    let (ack_tx, ack_rx) = oneshot::channel();
                    if tx_ev
                        .send(CoordinatorMsg::Event {
                            event: ev,
                            sync_ack: Some(ack_tx),
                        })
                        .is_ok()
                    {
                        let _ = ack_rx.await;
                    }
                } else {
                    let _ = tx_ev.send(CoordinatorMsg::Event {
                        event: ev,
                        sync_ack: None,
                    });
                }
            }

            hist.lock().unwrap_or_else(|e| e.into_inner()).push(HistoryOp {
                op_id: op.op_id,
                client_id: wid.saturating_add(1),
                target_node,
                invoke_ns: inv,
                return_ns: ret,
                op: op.kv_op,
                outcome,
            });
            Ok::<(), anyhow::Error>(())
        };

        // Wave 1 (small warm-up): lands baseline writes across nodes & triggers `AfterReceipts { count: 1 }`.
        let wave1_len = (plan.len() / 6).clamp(1, 4).min(plan.len());
        let (wave1, wave2) = plan.split_at(wave1_len);
        let mut aborted = false;
        for (idx, op) in wave1.iter().cloned().enumerate() {
            let (nid, burl) = node_endpoints[idx % node_endpoints.len()].clone();
            let fut = execute_fuzz_op(
                Arc::clone(&client_mux),
                0,
                nid,
                burl,
                base_headers.clone(),
                driver.clone(),
                op,
                tx.clone(),
                Arc::clone(&first_receipt_synced),
                Arc::clone(&committed_atomic),
                Arc::clone(&multipage_committed_atomic),
                Arc::clone(&hist_shared),
            );
            tokio::select! {
                biased;
                res = fut => {
                    if let Err(e) = res {
                        fuzz_transport_err = Some(e);
                        break;
                    }
                }
                _ = &mut abort_rx => {
                    aborted = true;
                    break;
                }
            }
        }

        // Wave 2: true concurrent multi-client fuzzing spread across ALL cluster nodes while
        // partitions / power-cuts / clock-spikes / freezes / gray-links / EIOs execute!
        if fuzz_transport_err.is_none() && !aborted && !wave2.is_empty() {
            let queue: Arc<StdMutex<VecDeque<(usize, PlannedHttpFuzzOp)>>> = Arc::new(StdMutex::new(
                wave2
                    .iter()
                    .cloned()
                    .enumerate()
                    .map(|(i, op)| (i + wave1_len, op))
                    .collect(),
            ));
            let mut set: JoinSet<Result<()>> = JoinSet::new();
            for wid in 0..workers {
                let q = Arc::clone(&queue);
                let cmux = Arc::clone(&client_mux);
                let eps = node_endpoints.clone();
                let bheaders = base_headers.clone();
                let drv = driver.clone();
                let tx_ev = tx.clone();
                let sf = Arc::clone(&first_receipt_synced);
                let cc = Arc::clone(&committed_atomic);
                let mc = Arc::clone(&multipage_committed_atomic);
                let hs = Arc::clone(&hist_shared);
                set.spawn(async move {
                    loop {
                        let next = { q.lock().unwrap_or_else(|e| e.into_inner()).pop_front() };
                        let Some((idx, op)) = next else {
                            break;
                        };
                        let (nid, burl) = eps[(idx + wid) % eps.len()].clone();
                        execute_fuzz_op(
                            Arc::clone(&cmux),
                            wid as u8,
                            nid,
                            burl,
                            bheaders.clone(),
                            drv.clone(),
                            op,
                            tx_ev.clone(),
                            Arc::clone(&sf),
                            Arc::clone(&cc),
                            Arc::clone(&mc),
                            Arc::clone(&hs),
                        )
                        .await?;
                    }
                    Ok(())
                });
            }
            loop {
                tokio::select! {
                    biased;
                    joined = set.join_next() => {
                        match joined {
                            Some(Ok(Ok(()))) => {}
                            Some(Ok(Err(e))) => {
                                fuzz_transport_err = Some(e);
                                set.abort_all();
                                break;
                            }
                            Some(Err(je)) => {
                                fuzz_transport_err = Some(anyhow::anyhow!("cluster fuzz worker panicked: {je}"));
                                set.abort_all();
                                break;
                            }
                            None => break,
                        }
                    }
                    _ = &mut abort_rx => {
                        set.abort_all();
                        break;
                    }
                }
            }
        }

        fuzz_history =
            std::mem::take(&mut *hist_shared.lock().unwrap_or_else(|e| e.into_inner()));
        fuzz_ops_executed = fuzz_history.len();
        fuzz_ops_committed = committed_atomic.load(Ordering::Acquire);
        fuzz_multipage_committed = multipage_committed_atomic.load(Ordering::Acquire);
    }

    let _ = tx.send(CoordinatorMsg::WorkloadDone);
    drop(tx);
    let (returned_servers, returned_switch, mut v05, mut recovery_errors, harness_error) =
        match coord_handle.await {
            Ok(tuple) => tuple,
            Err(je) => {
                let _ = guard.teardown().await;
                bail!("cluster BYO fault coordinator panicked: {je}");
            }
        };
    guard.servers = returned_servers;
    guard.switch = returned_switch;

    if let Some(err) = harness_error {
        let _ = guard.teardown().await;
        return Err(err);
    }
    if let Some(err) = fuzz_transport_err {
        let _ = guard.teardown().await;
        return Err(err.context("cluster fuzz client_op transport failed"));
    }

    if let Some(wl_res) = byo_wl_outcome {
        let wl_outcome = match wl_res {
            Some(Ok(o)) => o,
            Some(Err(e)) => {
                let _ = guard.teardown().await;
                return Err(e.context("cluster BYO workload_cmd transport failed"));
            }
            None => {
                let _ = guard.teardown().await;
                bail!("cluster BYO workload_cmd aborted due to fault coordinator error");
            }
        };

        if let Some(proto_err) = &wl_outcome.protocol_error {
            violations.push(Violation {
                kind: ViolationKind::VerifyCmdFailed,
                message: format!(
                    "cluster workload_cmd protocol error: {}",
                    redactor.scrub_text(proto_err)
                ),
            });
        } else if wl_outcome.timed_out {
            violations.push(Violation {
                kind: ViolationKind::VerifyCmdFailed,
                message: format!(
                    "cluster workload_cmd timed out after {wl_timeout_ms}ms (stderr={:?})",
                    redactor.scrub_text(&wl_outcome.stderr)
                ),
            });
        } else if !wl_outcome.ok {
            violations.push(Violation {
                kind: ViolationKind::VerifyCmdFailed,
                message: format!(
                    "cluster workload_cmd exited with code {:?}: {}",
                    wl_outcome.exit_code,
                    redactor.scrub_text(&wl_outcome.stderr)
                ),
            });
        }
    }

    // Post-workload convergence: heal network, thaw/unthrottle/unlimit, release filled disks,
    // restart any still-crashed nodes that haven't already failed restart!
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
                v05.record_mem_events(srv.spec.id, srv.gen, ms.high_events, ms.oom_kill_events);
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
        .filter(|(_, n)| n.vm.is_none() && !n.restart_failed)
        .map(|(&id, _)| id)
        .collect();
    if !dead_nodes.is_empty() {
        let mut dummy_thaws = Vec::new();
        let mut dummy_cuts = Vec::new();
        if let Err(e) = execute_byo_fault_action(
            &ClusterFaultAction::RestartNodes {
                nodes: dead_nodes,
                fault_schedule: None,
            },
            &mut guard.servers,
            &guard.switch,
            &resolved_nodes,
            base_disk,
            assets,
            &work_root,
            effective_cfg.accel,
            effective_cfg.fs_type,
            &mut v05,
            &mut dummy_thaws,
            &mut dummy_cuts,
            &redactor,
            total_start,
        )
        .await
        {
            recovery_errors.push(format!("post-workload node restart failed: {e:#}"));
        }
        tokio::time::sleep(Duration::from_millis(effective_cfg.settle_ms.min(3_000))).await;
    } else if !effective_cfg.fault_schedule.faults.is_empty() {
        tokio::time::sleep(Duration::from_millis(effective_cfg.settle_ms.clamp(150, 750))).await;
    }

    for err in recovery_errors {
        violations.push(Violation {
            kind: ViolationKind::RecoveryHealthViolation,
            message: err,
        });
    }

    // Check per-node mount & fs_health + collect crash metadata and NBD telemetry!
    let mut node_crash_disk_sha_prefixes = BTreeMap::new();
    let mut node_patches = BTreeMap::new();
    let mut frozen_by_barrier_nodes = Vec::new();
    let mut had_any_power_cut = false;

    for (&nid, node) in &mut guard.servers {
        if node.frozen_by_barrier {
            frozen_by_barrier_nodes.push(nid);
        }
        if let Some(patch) = &node.last_crash_patch {
            had_any_power_cut = true;
            node_crash_disk_sha_prefixes.insert(
                nid,
                patch.post_crash_sha256.chars().take(16).collect(),
            );
            node_patches.insert(nid, patch.clone());
        }
        if let Some(nbd) = &node.nbd {
            v05.record_nbd_counters(nbd);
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
            if !node.spec.mocks.is_empty() {
                if let Ok((records, dropped)) = vm.mock_drain(false).await {
                    let faults = records.iter().filter(|r| r.fault_fired).count() as u64;
                    v05.mock_requests_total = v05
                        .mock_requests_total
                        .saturating_add(records.len() as u64);
                    v05.mock_faults_fired = v05.mock_faults_fired.saturating_add(faults);
                    v05.mock_log_dropped = v05.mock_log_dropped.saturating_add(dropped);
                }
            }
            match vm.fs_health().await {
                Ok(fh) => {
                    let baseline = if node.allow_preexisting_fs_errors {
                        node.boot_fs_errors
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

    // Post-convergence verification:
    // - BYO mode: run `verify_cmd` inside Client VM with 0o444 RAM tmpfs receipts + inotify check
    //   + isolated phantom canary (skipped only on non-baseline cluster hunt branches).
    // - Fuzz mode: Wave 3 reads every touched key across EVERY live cluster node via Client VM 10
    //   and checks Porcupine linearizability + bit-level SHA-256 value integrity!
    let mut receipt_read_verified = false;
    let mut canary_expected = false;
    let mut canary_passed = false;

    if let Some(byo_spec) = effective_cfg.byo.as_ref() {
        let receipts_text = format_byo_receipts(&receipts);
        let ambiguous_text = if ambiguous.is_empty() {
            None
        } else {
            Some(format_byo_receipts(&ambiguous))
        };

        if let Some(cvm) = guard.client_vm.as_mut() {
            let verify_res = cvm
                .run_command_streaming(
                    client_exec_target.clone(),
                    byo_spec.verify_cmd.clone(),
                    client_env.clone(),
                    Some(receipts_text),
                    ambiguous_text.clone(),
                    true,
                    false,
                    false,
                    true, // anti-smuggling: strip candidate /mnt/tools/lib on verify_cmd!
                    Vec::new(),
                    verify_timeout_ms,
                    |_, _| {},
                )
                .await;

            match verify_res {
                Ok(vr) => {
                    receipt_read_verified = vr.receipt_opened;
                    if let Some(pe) = &vr.protocol_error {
                        violations.push(Violation {
                            kind: ViolationKind::VerifyCmdFailed,
                            message: format!(
                                "cluster verify_cmd protocol error: {}",
                                redactor.scrub_text(pe)
                            ),
                        });
                    } else if vr.timed_out {
                        violations.push(Violation {
                            kind: ViolationKind::VerifyCmdFailed,
                            message: format!(
                                "cluster verify_cmd timed out after {verify_timeout_ms}ms: {}",
                                redactor.scrub_text(&vr.stderr)
                            ),
                        });
                    } else if !vr.ok {
                        let detail = if !vr.stderr.trim().is_empty() {
                            redactor.scrub_text(vr.stderr.trim())
                        } else {
                            redactor.scrub_text(vr.stdout.trim())
                        };
                        violations.push(Violation {
                            kind: ViolationKind::VerifyCmdFailed,
                            message: format!(
                                "cluster verify_cmd failed (exit={:?}): {detail}",
                                vr.exit_code
                            ),
                        });
                    } else if !receipts.is_empty() {
                        if !receipt_read_verified && inconclusive_reason.is_none() {
                            inconclusive_reason = Some(
                                "verify_cmd exited 0 without opening $NEMESIS_RECEIPT (anti-cheat inotify check)"
                                    .to_string(),
                            );
                        } else if !skip_canary {
                            // Anti-cheat phantom canary on a FRESH isolated Client microVM so a
                            // stateful script (`/tmp/.ran`) cannot distinguish call #1 from call #2!
                            canary_expected = true;
                            if let Some(old_cvm) = guard.client_vm.take() {
                                let _ = old_cvm.kill_hard().await;
                            }
                            if let Some(old_cnbd) = guard.client_nbd.take() {
                                let _ = old_cnbd.shutdown().await;
                            }
                            let canary_sw_sock = guard
                                .switch
                                .as_ref()
                                .and_then(|s| s.socket_path(effective_cfg.client_node))
                                .map(Path::to_path_buf);
                            match canary_sw_sock {
                                Some(sock) => {
                                    match boot_byo_client_vm(
                                        &effective_cfg,
                                        base_disk,
                                        assets,
                                        &sock,
                                        &work_root,
                                        "-canary",
                                    )
                                    .await
                                    {
                                        Ok((mut canary_vm, canary_nbd, canary_target)) => {
                                            let phantom = build_phantom_receipt_content(&receipts);
                                            let pr_res = canary_vm
                                                .run_command_streaming(
                                                    canary_target,
                                                    byo_spec.verify_cmd.clone(),
                                                    client_env.clone(),
                                                    Some(phantom),
                                                    ambiguous_text,
                                                    true,
                                                    false,
                                                    false,
                                                    true,
                                                    Vec::new(),
                                                    verify_timeout_ms,
                                                    |_, _| {},
                                                )
                                                .await;
                                            let _ = canary_vm.kill_hard().await;
                                            let _ = canary_nbd.shutdown().await;
                                            match pr_res {
                                                Ok(pr)
                                                    if !pr.ok
                                                        && !pr.timed_out
                                                        && pr.receipt_opened
                                                        && !matches!(pr.exit_code, 126 | 127) =>
                                                {
                                                    canary_passed = true;
                                                }
                                                Ok(pr) => {
                                                    if inconclusive_reason.is_none() {
                                                        inconclusive_reason = Some(format!(
                                                            "phantom receipt canary failed: verify_cmd did not validly reject fake receipt (ok={}, exit={:?}, receipt_opened={}, timed_out={})",
                                                            pr.ok, pr.exit_code, pr.receipt_opened, pr.timed_out
                                                        ));
                                                    }
                                                }
                                                Err(e) => {
                                                    if inconclusive_reason.is_none() {
                                                        inconclusive_reason = Some(format!(
                                                            "phantom receipt canary RPC error: {e:#}"
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            if inconclusive_reason.is_none() {
                                                inconclusive_reason = Some(format!(
                                                    "phantom canary client VM boot failed: {e:#}"
                                                ));
                                            }
                                        }
                                    }
                                }
                                None => {
                                    if inconclusive_reason.is_none() {
                                        inconclusive_reason = Some(
                                            "switch unavailable for isolated phantom canary"
                                                .to_string(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    violations.push(Violation {
                        kind: ViolationKind::VerifyCmdFailed,
                        message: format!("cluster verify_cmd RPC failed: {e:#}"),
                    });
                }
            }
        }
    } else if let Some(fuzz_spec) = effective_cfg.fuzz.as_ref() {
        // Wave 3: Post-convergence verification reads across EVERY live server node to catch
        // lost writes, stale followers, resurrected deletes, and split-brain divergence!
        if let Some(cmux) = guard.client_mux.as_ref() {
            let mut touched_keys: BTreeSet<String> = BTreeSet::new();
            for h in &fuzz_history {
                let k = match &h.op {
                    KvOp::Write { key, .. }
                    | KvOp::Read { key }
                    | KvOp::Cas { key, .. }
                    | KvOp::Delete { key } => key.clone(),
                };
                touched_keys.insert(k);
            }
            if touched_keys.is_empty() {
                for k_idx in 1..=fuzz_spec.key_space.clamp(1, 64) {
                    touched_keys.insert(format!("k{k_idx:02}"));
                }
            }
            let mut next_op_id = fuzz_history
                .iter()
                .map(|h| h.op_id)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let base_ns = fuzz_history
                .iter()
                .map(|h| h.return_ns)
                .max()
                .unwrap_or(0)
                .saturating_add(1_000);
            let mut last_ret_ns = base_ns;
            let wave3_t0 = Instant::now();
            for node in &resolved_nodes {
                let is_live = guard
                    .servers
                    .get(&node.id)
                    .and_then(|s| s.vm.as_ref())
                    .is_some_and(|v| v.ready_info().mount_ok);
                if !is_live {
                    continue;
                }
                let port = node.port.unwrap_or(80);
                for key in &touched_keys {
                    let path = fuzz_spec.path_template.replace("{{key}}", key);
                    let url = format!("http://10.77.0.{}:{port}{path}", node.id);
                    let op_json = serde_json::json!({
                        "method": "GET",
                        "url": url,
                        "headers": fuzz_spec.headers,
                        "body": "",
                        "concurrent": 1,
                    })
                    .to_string();
                    let inv = base_ns
                        .saturating_add(wave3_t0.elapsed().as_nanos() as u64)
                        .max(last_ret_ns.saturating_add(1));
                    let rpc_out = cmux.client_op(0, "@http", &op_json, 4_000).await;
                    let ret = base_ns
                        .saturating_add(wave3_t0.elapsed().as_nanos() as u64)
                        .max(inv.saturating_add(1));
                    last_ret_ns = ret;
                    let kv_op = KvOp::Read { key: key.clone() };
                    let outcome = match rpc_out {
                        Ok(o) => {
                            if let Ok(resp) = serde_json::from_str::<GuestHttpResp>(&o.result_json)
                            {
                                if let Some(att) = resp.attempts.into_iter().next() {
                                    classify_http_stateful_outcome_for_driver(
                                        &fuzz_spec.driver,
                                        &kv_op,
                                        att.status,
                                        &att.body,
                                        att.timed_out,
                                        att.error.as_deref(),
                                    )
                                } else {
                                    OpOutcome::Indeterminate {
                                        reason: "post-convergence GET empty attempts".to_string(),
                                    }
                                }
                            } else {
                                OpOutcome::Indeterminate {
                                    reason: o
                                        .error
                                        .unwrap_or_else(|| "post-convergence GET malformed".into()),
                                }
                            }
                        }
                        Err(e) => {
                            let _ = guard.teardown().await;
                            return Err(e.context("cluster fuzz wave-3 client_op transport failed"));
                        }
                    };
                    fuzz_history.push(HistoryOp {
                        op_id: next_op_id,
                        client_id: 99,
                        target_node: node.id,
                        invoke_ns: inv,
                        return_ns: ret,
                        op: kv_op,
                        outcome,
                    });
                    next_op_id += 1;
                }
            }
        }

        let (lin_verdict, fuzz_viols, budget_hit) = evaluate_http_stateful_history(&fuzz_history);
        if let LinearizabilityVerdict::NonLinearizable {
            offending_key,
            conflicting_ops,
            ..
        } = &lin_verdict
        {
            fuzz_offending_keys.insert(offending_key.clone());
            fuzz_witness_ops.extend(conflicting_ops.iter().copied());
        }
        for h in &fuzz_history {
            if let OpOutcome::Ok {
                output: KvOutput::ReadVal { value: Some(v) },
            } = &h.outcome
            {
                if !crate::http_stateful::verify_value_integrity(v) {
                    if let KvOp::Read { key } = &h.op {
                        fuzz_offending_keys.insert(key.clone());
                    }
                    if !fuzz_witness_ops.contains(&h.op_id) {
                        fuzz_witness_ops.push(h.op_id);
                    }
                }
            }
        }
        violations.extend(fuzz_viols);
        fuzz_budget_exceeded = budget_hit;
        if fuzz_ops_committed == 0 && violations.is_empty() && inconclusive_reason.is_none() {
            inconclusive_reason = Some(format!(
                "0/{fuzz_ops_executed} cluster fuzz write/CAS/delete ops committed (check routes/auth/port) — refusing vacuous PASS"
            ));
        } else if fuzz_spec.is_multipage_profile()
            && fuzz_multipage_committed == 0
            && violations.is_empty()
            && inconclusive_reason.is_none()
        {
            inconclusive_reason = Some(format!(
                "0 multipage (>4 KiB) writes committed under payload_profile={:?} — refusing vacuous PASS",
                fuzz_spec.payload_profile
            ));
        }
    }

    // Drain Antithesis-style property assertions from every live server node BEFORE teardown.
    for node in guard.servers.values_mut() {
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

    // For consistent `ExactDisks` replay: if a failure occurred AND any PowerCut happened, snapshot
    // surviving healthy peers cleanly (`trigger_writeback()` + `KeepAllUnflushed` so we never
    // inflict an unscheduled all-nodes `DropAllUnflushed` power cut!) while preserving any crashed
    // node's pre-restart `last_crash_patch` whenever that node suffered a mount/FS/recovery error!
    let has_failures = !violations.is_empty();
    let has_node_fs_or_mount_failure = violations.iter().any(|v| {
        matches!(
            v.kind,
            ViolationKind::MountFailure
                | ViolationKind::IntegrityCorruption
                | ViolationKind::RecoveryHealthViolation
        )
    });
    if has_failures && had_any_power_cut && effective_cfg.out_dir.is_some() {
        for (&nid, node) in &mut guard.servers {
            // Preserve pre-restart crashed disk on any crashed node when mount/FS/recovery failed.
            if node.last_crash_patch.is_some() && has_node_fs_or_mount_failure {
                continue;
            }
            if let Some(vm) = node.vm.as_mut() {
                if vm.ready_info().mount_ok && !vm.is_vcpu_paused() {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(1_000),
                        vm.trigger_writeback(),
                    )
                    .await;
                }
            }
            if node.vm.is_some() {
                if let Some(nbd) = node.nbd.as_ref() {
                    nbd.freeze();
                }
                if let Some(vm) = node.vm.take() {
                    let _ = vm.kill_hard().await;
                }
                if let Some(nbd) = node.nbd.take() {
                    if let Ok(store) = nbd.shutdown().await {
                        let kept = apply_crash(
                            store.durable_snapshot(),
                            store.volatile_ops(),
                            &CrashPolicy::KeepAllUnflushed,
                            0,
                        );
                        if let Ok(patch) = CowDiskPatch::from_snapshot(&kept.snapshot) {
                            node_crash_disk_sha_prefixes.insert(
                                nid,
                                patch.post_crash_sha256.chars().take(16).collect(),
                            );
                            node_patches.insert(nid, patch);
                        }
                    }
                }
            }
        }
    }

    let switch_stats = guard.teardown().await;
    let is_aggregate_props = !is_hunt_branch;
    let prop_eval = v05.properties.evaluate(
        is_aggregate_props,
        is_aggregate_props && effective_cfg.strict_properties,
    );
    violations.extend(prop_eval.violations.clone());

    let is_fuzz_mode = effective_cfg.fuzz.is_some();
    let min_ops_req = effective_cfg
        .min_committed_ops_override
        .unwrap_or(
            effective_cfg
                .byo
                .as_ref()
                .map_or(1u64, |b| b.min_receipts as u64),
        )
        .max(1);
    let min_nbd_req = effective_cfg
        .byo
        .as_ref()
        .map(|b| b.min_nbd_writes)
        .unwrap_or(1);
    let mut reqs = CoverageRequirements {
        min_committed_ops: min_ops_req,
        require_nbd_writes: min_nbd_req > 0,
        min_nbd_writes: min_nbd_req,
        require_crash_states_evaluated: true,
        require_receipt_read: !is_fuzz_mode && !receipts.is_empty(),
        require_canary_passed: canary_expected,
        ..Default::default()
    };

    let mut faults_expected = false;
    let mut freeze_expected = false;
    for sf in &effective_cfg.fault_schedule.faults {
        match &sf.action {
            ClusterFaultAction::InjectDiskFault { .. } => {
                faults_expected = true;
                reqs.require_faults_fired = true;
            }
            ClusterFaultAction::PowerCutOnFlush { .. } => {
                freeze_expected = true;
                reqs.require_freeze_hit = true;
            }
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
    let any_mock_fault_configured = resolved_nodes.iter().any(|n| {
        n.mocks
            .iter()
            .any(|m| m.rules.iter().any(|r| !matches!(r.fault, MockFaultSpec::None)))
    });
    if any_mock_fault_configured {
        reqs.require_mock_faults_fired = true;
    }

    // Fail closed if any scheduled fault never fired when claiming PASS!
    if violations.is_empty()
        && inconclusive_reason.is_none()
        && v05.faults_executed < effective_cfg.fault_schedule.faults.len()
    {
        inconclusive_reason = Some(format!(
            "CLUSTER_FAULTS_INCOMPLETE: executed {}/{} scheduled faults before workload exited (check AfterMarker / AfterReceipts / timing triggers)",
            v05.faults_executed,
            effective_cfg.fault_schedule.faults.len()
        ));
    }

    let committed_total = if is_fuzz_mode {
        fuzz_ops_committed as u64
    } else {
        receipts.len() as u64
    };
    let attempted_total = if is_fuzz_mode {
        fuzz_ops_executed as u64
    } else {
        receipts.len().saturating_add(ambiguous.len()) as u64
    };
    let mut cov = CoverageProof {
        ops_attempted: attempted_total,
        ops_committed: committed_total,
        nbd_writes_workload: v05.nbd_writes_accum,
        barriers_dropped: v05.barriers_dropped_accum,
        volatile_bytes_evicted: v05.volatile_bytes_evicted_accum,
        trace_events_dropped: v05.trace_events_dropped_accum,
        crash_states_evaluated: 1,
        crash_states_failed: usize::from(!violations.is_empty()),
        faults_expected,
        faults_injected: v05.nbd_faults_injected_accum,
        freeze_expected,
        frozen_by_barrier: !frozen_by_barrier_nodes.is_empty(),
        oracle_budget_exceeded: fuzz_budget_exceeded,
        receipt_read_verified,
        canary_expected,
        canary_passed,
        mock_requests_total: v05.mock_requests_total,
        mock_faults_fired: v05.mock_faults_fired,
        mock_log_dropped: v05.mock_log_dropped,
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
        .apply_to_coverage(&prop_eval, is_aggregate_props, &mut cov, &mut reqs);

    let total_wall_ms = total_start.elapsed().as_millis() as u64;
    let phase_name = if is_fuzz_mode {
        "cluster_fuzz"
    } else {
        "cluster_byo"
    };
    let (mut cluster_verdict, _) = TrialVerdict::finalize(
        effective_cfg.name.clone(),
        effective_cfg.accel,
        effective_cfg.fs_type,
        total_wall_ms,
        Some(phase_name.to_string()),
        violations.clone(),
        inconclusive_reason,
        cov,
        &reqs,
        ArtifactPaths::default(),
        None,
    );
    let passed = cluster_verdict.is_pass();

    let summary = ClusterByoRunDigest {
        receipts_captured: receipts.len(),
        ambiguous_captured: ambiguous.len(),
        markers_seen,
        faults_executed: v05.faults_executed,
        fuzz_ops_executed,
        fuzz_ops_committed,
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
        let digest_sha256 = compute_cluster_byo_digest(&kinds, &effective_cfg.name);
        Some(ClusterFailureSignature {
            violation_kinds: kinds,
            offending_key: fuzz_offending_keys.iter().next().cloned(),
            witness_op_ids: fuzz_witness_ops,
            digest_sha256,
        })
    };

    let mut saved_seed = None;
    if let Some(out_dir) = &effective_cfg.out_dir {
        std::fs::create_dir_all(out_dir)?;
        if !v05.properties.records.is_empty() || v05.properties.dropped_events > 0 {
            let mut pv = serde_json::to_value(&v05.properties)?;
            redactor.scrub_json_value(&mut pv);
            write_bytes_atomic(
                &out_dir.join("properties.json"),
                serde_json::to_string_pretty(&pv)?.as_bytes(),
            )?;
        }

        if let Some(sig) = &failure_signature {
            let seed_path = out_dir.join("cluster.seed");
            let candidate_sidecar_name =
                (!node_patches.is_empty()).then(|| "cluster.seed.disks.json".to_string());

            let (redacted_nodes, mut needs_env) =
                redact_cluster_nodes_for_seed(&resolved_nodes, cache_dir, &redactor);
            let (redacted_byo, byo_needs) = match effective_cfg.byo.as_ref() {
                Some(b) => {
                    let (rb, bn) = redact_byo_spec_for_seed(b, &redactor);
                    (Some(rb), bn)
                }
                None => (None, Vec::new()),
            };
            let (redacted_fuzz, fuzz_needs) = match effective_cfg.fuzz.as_ref() {
                Some(f) => {
                    let (rf, fn_) = redact_fuzz_spec_for_cluster_seed(f, &redactor);
                    (Some(rf), fn_)
                }
                None => (None, Vec::new()),
            };
            for k in byo_needs.into_iter().chain(fuzz_needs) {
                if !needs_env.contains(&k) {
                    needs_env.push(k);
                }
            }
            needs_env.sort();

            let sanitized_hist: Vec<HistoryOp> = fuzz_history
                .iter()
                .map(|h| sanitize_history_op_for_seed(h, &redactor))
                .collect();

            let mut seed = ClusterByoSeed {
                schema_version: SCHEMA_VERSION,
                kind: "cluster_byo_seed".to_string(),
                nemesis_version: env!("CARGO_PKG_VERSION").to_string(),
                name: effective_cfg.name.clone(),
                nodes: redacted_nodes,
                client_node: effective_cfg.client_node,
                client_memory_mb: effective_cfg.client_memory_mb,
                client_tools_img: effective_cfg
                    .client_tools_img
                    .as_deref()
                    .map(|p| normalize_artifact_path_for_seed(p, cache_dir)),
                client_tools_sha256: effective_cfg.client_tools_sha256.clone(),
                client_erofs_img: effective_cfg
                    .client_erofs_img
                    .as_deref()
                    .map(|p| normalize_artifact_path_for_seed(p, cache_dir)),
                client_erofs_sha256: effective_cfg.client_erofs_sha256.clone(),
                client_working_dir: effective_cfg.client_working_dir.clone(),
                client_user: effective_cfg.client_user.clone(),
                settle_ms: effective_cfg.settle_ms,
                data_disk_img: effective_cfg
                    .data_disk_img
                    .as_deref()
                    .map(|p| normalize_artifact_path_for_seed(p, cache_dir)),
                byo: redacted_byo,
                fuzz: redacted_fuzz,
                byo_scripts_sha256: effective_cfg.byo_scripts_sha256.clone(),
                fault_schedule: effective_cfg.fault_schedule.clone(),
                properties: (!effective_cfg.properties.expect.is_empty())
                    .then(|| effective_cfg.properties.clone()),
                accel: effective_cfg.accel,
                fs_type: effective_cfg.fs_type,
                base_disk_sha256: base_disk.sha256().to_string(),
                expected_failure: sig.clone(),
                summary: summary.clone(),
                exact_disks_patch_file: candidate_sidecar_name,
                exact_disk_byo_receipts: redact_receipts_for_seed(&receipts, &redactor),
                exact_disk_byo_ambiguous: redact_receipts_for_seed(&ambiguous, &redactor),
                fuzz_history: sanitized_hist,
                needs_env,
                config_sha256: effective_cfg.config_sha256.clone(),
                workload_sha256: None,
                live_committed_count: Some(committed_total),
            };
            seed.workload_sha256 = Some(seed.compute_workload_sha256()?);
            // Enforce `<5 KB` seed budget BEFORE persisting `.disks.json` so a cleared fuzz_history
            // never leaves an orphan sidecar or a broken 0-write ExactDisks seed!
            let (seed_json, _) =
                serialize_cluster_seed_under_budget(&mut seed, &fuzz_offending_keys)?;
            if let Some(sc_name) = &seed.exact_disks_patch_file {
                let sidecar = ClusterDisksSidecar {
                    schema_version: SCHEMA_VERSION,
                    node_patches,
                };
                write_bytes_atomic(
                    &out_dir.join(sc_name),
                    serde_json::to_string(&sidecar)?.as_bytes(),
                )?;
                cluster_verdict.artifacts.exact_disk_patch =
                    Some(out_dir.join(sc_name).display().to_string());
            }
            write_bytes_atomic(&seed_path, seed_json.as_bytes())?;
            saved_seed = Some(seed_path.display().to_string());
            cluster_verdict.artifacts.bug_seed = saved_seed.clone();
        }

        let verdict_path = out_dir.join("verdict.json");
        let _ = write_verdict_json_atomic(&verdict_path, &cluster_verdict, &redactor);
        let check_path = out_dir.join("check.md");
        let _ = write_check_md_atomic(&check_path, &cluster_verdict, &redactor);

        let check_md = std::fs::read_to_string(&check_path).ok();
        let html_input = HtmlReportInput {
            title: format!("Nemesis Cluster Gate — {}", effective_cfg.name),
            verdict: Some(cluster_verdict.clone()),
            multiverse: None,
            properties: (!v05.properties.records.is_empty()).then_some(v05.properties),
            timeline: v05.timeline,
            check_md,
            disk_diff: None,
        };
        let _ = write_html_report_atomic(&out_dir.join("report.html"), &html_input, &redactor);
    }

    Ok(ClusterByoReport {
        passed,
        target_name: effective_cfg.name,
        accel: effective_cfg.accel,
        violations,
        summary,
        failure_signature,
        saved_seed,
        trial_verdict: Some(cluster_verdict),
    })
}

/// Replay a saved `cluster_byo_seed` (`LiveEndToEnd` or `ExactDisks`).
pub async fn replay_cluster_byo_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    mode: ClusterReplayMode,
    accel_override: Option<VmAccel>,
    retries: usize,
    env_overrides: &BTreeMap<String, String>,
) -> Result<ClusterReplayResult> {
    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed to read cluster_byo_seed {}", seed_path.display()))?;
    let mut seed: ClusterByoSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid cluster_byo_seed JSON at {}", seed_path.display()))?;
    ensure!(
        seed.kind == "cluster_byo_seed",
        "expected cluster_byo_seed, got {:?}",
        seed.kind
    );
    ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported cluster_byo_seed schema_version {} (supported {}..={})",
        seed.schema_version,
        MIN_SUPPORTED_SCHEMA_VERSION,
        SCHEMA_VERSION
    );
    seed.verify_workload_integrity()?;

    for (k, v) in env_overrides {
        for n in &mut seed.nodes {
            if n.env.contains_key(k) {
                n.env.insert(k.clone(), v.clone());
            }
        }
        if let Some(byo) = seed.byo.as_mut() {
            if byo.env.contains_key(k) {
                byo.env.insert(k.clone(), v.clone());
            }
        }
        if let Some(fuzz) = seed.fuzz.as_mut() {
            if fuzz.headers.contains_key(k) {
                fuzz.headers.insert(k.clone(), v.clone());
            }
        }
    }
    assert_no_redacted_placeholders(
        &seed.nodes,
        seed.byo.as_ref(),
        seed.fuzz.as_ref(),
        &seed.needs_env,
    )?;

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

    let mut resolved_nodes = Vec::with_capacity(seed.nodes.len());
    for n in &seed.nodes {
        let mut rn = n.clone();
        if !rn.tools_img.trim().is_empty() {
            let (tp, _) = resolver.resolve_and_verify(
                &format!("cluster_byo_seed node {:?} tools_img", rn.name),
                &rn.tools_img,
                rn.tools_sha256.as_deref(),
                None,
                true,
            )?;
            rn.tools_img = tp.to_string_lossy().into_owned();
        }
        if let Some(ep_raw) = &rn.erofs_img {
            let (ep, _) = resolver.resolve_and_verify(
                &format!("cluster_byo_seed node {:?} erofs_img", rn.name),
                ep_raw,
                rn.erofs_sha256.as_deref(),
                Some(&rn.name),
                true,
            )?;
            rn.erofs_img = Some(ep.to_string_lossy().into_owned());
        }
        resolved_nodes.push(rn);
    }

    let client_tools_img = match &seed.client_tools_img {
        Some(raw_p) => {
            let (tp, _) = resolver.resolve_and_verify(
                "cluster_byo_seed client_tools_img",
                raw_p,
                seed.client_tools_sha256.as_deref(),
                None,
                true,
            )?;
            Some(tp.to_string_lossy().into_owned())
        }
        None => None,
    };
    let client_erofs_img = match &seed.client_erofs_img {
        Some(raw_p) => {
            let (ep, _) = resolver.resolve_and_verify(
                "cluster_byo_seed client_erofs_img",
                raw_p,
                seed.client_erofs_sha256.as_deref(),
                Some("client"),
                true,
            )?;
            Some(ep.to_string_lossy().into_owned())
        }
        None => None,
    };

    let effective_base_disk: Arc<BaseDisk> = match &seed.data_disk_img {
        Some(p) => {
            let resolved = resolver.resolve_path(p, Some(&seed.base_disk_sha256), None);
            Arc::new(
                BaseDisk::from_file(&resolved)
                    .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
            )
        }
        None => Arc::new(select_base_disk_for_fs(
            assets,
            base_disk.as_ref(),
            seed.fs_type,
            Some(&seed.base_disk_sha256),
        )?),
    };
    if !seed.base_disk_sha256.is_empty() && effective_base_disk.sha256() != seed.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: cluster_byo_seed expects {}, local disk is {}",
            seed.base_disk_sha256,
            effective_base_disk.sha256()
        );
    }

    let start = Instant::now();
    match mode {
        ClusterReplayMode::LiveEndToEnd => {
            let max_tries = retries.max(1);
            let mut last_violations = Vec::new();
            let mut last_inc = false;
            let mut last_inc_reason = None;
            let mut last_tv = None;
            for attempt in 1..=max_tries {
                let cfg = ClusterByoConfig {
                    name: seed.name.clone(),
                    nodes: resolved_nodes.clone(),
                    client_node: seed.client_node,
                    client_memory_mb: seed.client_memory_mb,
                    client_tools_img: client_tools_img.clone(),
                    client_tools_sha256: seed.client_tools_sha256.clone(),
                    client_erofs_img: client_erofs_img.clone(),
                    client_erofs_sha256: seed.client_erofs_sha256.clone(),
                    client_working_dir: seed.client_working_dir.clone(),
                    client_user: seed.client_user.clone(),
                    settle_ms: seed.settle_ms,
                    data_disk_img: None,
                    byo: seed.byo.clone(),
                    fuzz: seed.fuzz.clone(),
                    byo_scripts_sha256: seed.byo_scripts_sha256.clone(),
                    fault_schedule: seed.fault_schedule.clone(),
                    properties: seed.properties.clone().unwrap_or_default(),
                    strict_properties: false,
                    accel,
                    fs_type: seed.fs_type,
                    config_sha256: seed.config_sha256.clone(),
                    out_dir: None,
                    min_committed_ops_override: None,
                };
                let mut live_redactor = build_cluster_byo_redactor(&cfg);
                live_redactor.ingest_kv_map(env_overrides);
                let report = run_cluster_byo_gate_with_redactor(
                    assets,
                    &effective_base_disk,
                    &cfg,
                    &live_redactor,
                )
                .await?;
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
                last_inc = report
                    .trial_verdict
                    .as_ref()
                    .is_some_and(|tv| tv.is_inconclusive());
                last_inc_reason = report
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.clone());
                last_violations = report.violations;
                last_tv = report.trial_verdict;
            }
            Ok(ClusterReplayResult {
                reproduced_failure: false,
                kinds_match: false,
                inconclusive: last_inc,
                inconclusive_reason: last_inc_reason,
                wall_ms: start.elapsed().as_millis() as u64,
                attempts_run: max_tries,
                violations: last_violations,
                trial_verdict: last_tv,
            })
        }
        ClusterReplayMode::ExactDisks => {
            let sidecar_rel = seed.exact_disks_patch_file.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "cluster_byo_seed {} has no exact_disks_patch_file sidecar (no PowerCut recorded)",
                    seed_path.display()
                )
            })?;
            let sidecar_path = resolve_confined_rel_path(seed_dir, sidecar_rel)?;
            let raw_sidecar = read_file_capped(&sidecar_path, 128 * 1024 * 1024)?;
            let sidecar: ClusterDisksSidecar = serde_json::from_str(&raw_sidecar)
                .with_context(|| format!("invalid cluster disks sidecar {}", sidecar_path.display()))?;
            ensure!(
                (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&sidecar.schema_version),
                "unsupported cluster disks sidecar schema_version {} (supported {}..={})",
                sidecar.schema_version,
                MIN_SUPPORTED_SCHEMA_VERSION,
                SCHEMA_VERSION
            );
            for (nid, patch) in &sidecar.node_patches {
                if let Some(expected_prefix) = seed.summary.node_crash_disk_sha_prefixes.get(nid) {
                    ensure!(
                        patch.post_crash_sha256.starts_with(expected_prefix),
                        "EXACT_DISKS_SHA_MISMATCH: node {nid} patch post_crash_sha256 ({}) does not match seed prefix ({expected_prefix})",
                        patch.post_crash_sha256
                    );
                }
            }

            let tmp = TempDirGuard::new("nemesis-cluster-byo-exact")?;
            let work_root = tmp.path().to_path_buf();
            let mut all_ids: Vec<u8> = resolved_nodes.iter().map(|n| n.id).collect();
            all_ids.push(seed.client_node);
            let sw = NetSwitchHandle::start(NetSwitchConfig {
                nodes: all_ids,
                socket_dir: work_root.join("net"),
                seed: seed.fault_schedule.net_seed,
            })
            .await?;

            let mut futs = Vec::new();
            for node in &resolved_nodes {
                let snap = match sidecar.node_patches.get(&node.id) {
                    Some(p) => Some(p.apply_to_base(effective_base_disk.as_ref().clone())?),
                    None => None,
                };
                let sw_sock = sw.socket_path(node.id).unwrap().to_path_buf();
                futs.push(boot_byo_server_node(
                    node.clone(),
                    resolved_nodes.clone(),
                    1,
                    effective_base_disk.as_ref().clone(),
                    snap,
                    None,
                    assets.clone(),
                    sw_sock,
                    work_root.clone(),
                    accel,
                    seed.fs_type,
                    false,
                ));
            }
            let exact_cfg = ClusterByoConfig {
                name: seed.name.clone(),
                nodes: resolved_nodes.clone(),
                client_node: seed.client_node,
                client_memory_mb: seed.client_memory_mb,
                client_tools_img,
                client_tools_sha256: seed.client_tools_sha256.clone(),
                client_erofs_img,
                client_erofs_sha256: seed.client_erofs_sha256.clone(),
                client_working_dir: seed.client_working_dir.clone(),
                client_user: seed.client_user.clone(),
                settle_ms: seed.settle_ms,
                data_disk_img: None,
                byo: seed.byo.clone(),
                fuzz: seed.fuzz.clone(),
                byo_scripts_sha256: seed.byo_scripts_sha256.clone(),
                fault_schedule: seed.fault_schedule.clone(),
                properties: seed.properties.clone().unwrap_or_default(),
                strict_properties: false,
                accel,
                fs_type: seed.fs_type,
                config_sha256: seed.config_sha256.clone(),
                out_dir: None,
                min_committed_ops_override: None,
            };
            let mut redactor = build_cluster_byo_redactor(&exact_cfg);
            redactor.ingest_kv_map(env_overrides);

            let client_sw = sw.socket_path(seed.client_node).unwrap().to_path_buf();
            let (server_results, client_res) = tokio::join!(
                join_all_vec(futs),
                boot_byo_client_vm(
                    &exact_cfg,
                    &effective_base_disk,
                    assets,
                    &client_sw,
                    &work_root,
                    ""
                )
            );
            let mut guard = ClusterByoGuard {
                servers: BTreeMap::new(),
                client_vm: None,
                client_mux: None,
                client_nbd: None,
                switch: Some(sw),
                _tmp: tmp,
            };
            let mut violations = Vec::new();
            let mut inconclusive = false;
            let mut inconclusive_reason = None;
            for (node, res) in resolved_nodes.iter().zip(server_results) {
                match res {
                    Ok(srv) => {
                        guard.servers.insert(node.id, srv);
                    }
                    Err(e) => {
                        violations.push(Violation {
                            kind: ViolationKind::RecoveryHealthViolation,
                            message: format!("exact-disk boot node {} failed: {e:#}", node.id),
                        });
                    }
                }
            }
            let exec_target = match client_res {
                Ok((cvm, cnbd, tgt)) => {
                    guard.client_vm = Some(cvm);
                    guard.client_nbd = Some(cnbd);
                    tgt
                }
                Err(e) => {
                    let _ = guard.teardown().await;
                    return Err(e);
                }
            };
            if seed.settle_ms > 0 {
                tokio::time::sleep(Duration::from_millis(seed.settle_ms.min(3_000))).await;
            }
            let injected_eio_nodes: BTreeSet<u8> = seed
                .fault_schedule
                .faults
                .iter()
                .filter_map(|f| match &f.action {
                    ClusterFaultAction::InjectDiskFault { node, .. } => Some(*node),
                    _ => None,
                })
                .collect();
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
                    } else {
                        let baseline = if injected_eio_nodes.contains(&nid) {
                            node.boot_fs_errors
                        } else {
                            0
                        };
                        match vm.fs_health().await {
                            Ok(fh) => {
                                if let Some(reason) = fh.degraded_reason(baseline) {
                                    violations.push(Violation {
                                        kind: ViolationKind::IntegrityCorruption,
                                        message: format!("node {nid} exact-disk {reason}"),
                                    });
                                }
                            }
                            Err(e) => {
                                violations.push(Violation {
                                    kind: ViolationKind::RecoveryHealthViolation,
                                    message: format!("node {nid} exact-disk fs_health err: {e:#}"),
                                });
                            }
                        }
                    }
                }
            }
            if let Some(byo_spec) = seed.byo.as_ref() {
                if let Some(cvm) = guard.client_vm.as_mut() {
                    let cenv = build_cluster_byo_client_env(
                        &exact_cfg,
                        exact_cfg.client_tools_img.is_some(),
                    );
                    let receipts_text = format_byo_receipts(&seed.exact_disk_byo_receipts);
                    let ambiguous_text = if seed.exact_disk_byo_ambiguous.is_empty() {
                        None
                    } else {
                        Some(format_byo_receipts(&seed.exact_disk_byo_ambiguous))
                    };
                    let verify_to = scale_timeout_for_accel(byo_spec.verify_timeout_ms, accel);
                    match cvm
                        .run_command_streaming(
                            exec_target,
                            byo_spec.verify_cmd.clone(),
                            cenv,
                            Some(receipts_text),
                            ambiguous_text,
                            true,
                            false,
                            false,
                            true,
                            Vec::new(),
                            verify_to,
                            |_, _| {},
                        )
                        .await
                    {
                        Ok(vr) if vr.protocol_error.is_some() => {
                            violations.push(Violation {
                                kind: ViolationKind::VerifyCmdFailed,
                                message: format!(
                                    "exact-disk verify_cmd protocol error: {}",
                                    redactor.scrub_text(vr.protocol_error.as_deref().unwrap_or(""))
                                ),
                            });
                        }
                        Ok(vr) if !vr.ok || vr.timed_out => {
                            violations.push(Violation {
                                kind: ViolationKind::VerifyCmdFailed,
                                message: format!(
                                    "exact-disk verify_cmd failed (exit={:?}, timed_out={}): {}",
                                    vr.exit_code,
                                    vr.timed_out,
                                    redactor.scrub_text(&vr.stderr)
                                ),
                            });
                        }
                        Ok(vr)
                            if !seed.exact_disk_byo_receipts.is_empty() && !vr.receipt_opened =>
                        {
                            inconclusive = true;
                            inconclusive_reason = Some(
                                "exact-disk verify_cmd exited 0 without opening $NEMESIS_RECEIPT"
                                    .to_string(),
                            );
                        }
                        Err(e) => {
                            violations.push(Violation {
                                kind: ViolationKind::VerifyCmdFailed,
                                message: format!("exact-disk verify_cmd RPC err: {e:#}"),
                            });
                        }
                        _ => {}
                    }
                }
            } else if let Some(fuzz_spec) = seed.fuzz.as_ref() {
                // Exact-disk replay for `[cluster]` + `[workload.fuzz]`: strip prior Wave-3
                // reads (`client_id == 99`), read every touched key across EVERY mounted node,
                // check SHA-256 value integrity, and run Porcupine when pre-crash writes exist.
                if let Some(cvm) = guard.client_vm.take() {
                    let cmux = match cvm.into_multiplexed() {
                        Ok(m) => Arc::new(m),
                        Err(e) => {
                            let _ = guard.teardown().await;
                            return Err(e.context("exact-disk cluster fuzz mux failed"));
                        }
                    };
                    guard.client_mux = Some(Arc::clone(&cmux));
                    let mut combined: Vec<HistoryOp> = seed
                        .fuzz_history
                        .iter()
                        .filter(|h| h.client_id != 99)
                        .cloned()
                        .collect();
                    let has_pre_writes = combined
                        .iter()
                        .any(|h| !matches!(h.op, KvOp::Read { .. }));
                    let mut keys: BTreeSet<String> = BTreeSet::new();
                    for h in &combined {
                        let k = match &h.op {
                            KvOp::Write { key, .. }
                            | KvOp::Read { key }
                            | KvOp::Cas { key, .. }
                            | KvOp::Delete { key } => key.clone(),
                        };
                        keys.insert(k);
                    }
                    if keys.is_empty() {
                        for k_idx in 1..=fuzz_spec.key_space.clamp(1, 64) {
                            keys.insert(format!("k{k_idx:02}"));
                        }
                    }
                    let mut next_id = combined
                        .iter()
                        .map(|h| h.op_id)
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    let base_ns = combined
                        .iter()
                        .map(|h| h.return_ns)
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1_000);
                    let mut last_ret_ns = base_ns;
                    let t0 = Instant::now();
                    let mut fresh_reads: Vec<HistoryOp> = Vec::new();
                    for node in &resolved_nodes {
                        let live = guard
                            .servers
                            .get(&node.id)
                            .and_then(|s| s.vm.as_ref())
                            .is_some_and(|v| v.ready_info().mount_ok);
                        if !live {
                            continue;
                        }
                        let port = node.port.unwrap_or(80);
                        for key in &keys {
                            let path = fuzz_spec.path_template.replace("{{key}}", key);
                            let url = format!("http://10.77.0.{}:{port}{path}", node.id);
                            let op_json = serde_json::json!({
                                "method": "GET",
                                "url": url,
                                "headers": fuzz_spec.headers,
                                "body": "",
                                "concurrent": 1,
                            })
                            .to_string();
                            let inv = base_ns
                                .saturating_add(t0.elapsed().as_nanos() as u64)
                                .max(last_ret_ns.saturating_add(1));
                            let rpc_out = cmux.client_op(0, "@http", &op_json, 4_000).await;
                            let ret = base_ns
                                .saturating_add(t0.elapsed().as_nanos() as u64)
                                .max(inv.saturating_add(1));
                            last_ret_ns = ret;
                            let kv_op = KvOp::Read { key: key.clone() };
                            let outcome = match rpc_out {
                                Ok(o) => serde_json::from_str::<GuestHttpResp>(&o.result_json)
                                    .ok()
                                    .and_then(|r| r.attempts.into_iter().next())
                                    .map(|att| {
                                        classify_http_stateful_outcome_for_driver(
                                            &fuzz_spec.driver,
                                            &kv_op,
                                            att.status,
                                            &att.body,
                                            att.timed_out,
                                            att.error.as_deref(),
                                        )
                                    })
                                    .unwrap_or(OpOutcome::Indeterminate {
                                        reason: "exact-disk GET failed".into(),
                                    }),
                                Err(e) => {
                                    let _ = guard.teardown().await;
                                    return Err(e.context("exact-disk cluster fuzz GET transport err"));
                                }
                            };
                            let hop = HistoryOp {
                                op_id: next_id,
                                client_id: 99,
                                target_node: node.id,
                                invoke_ns: inv,
                                return_ns: ret,
                                op: kv_op,
                                outcome,
                            };
                            fresh_reads.push(hop.clone());
                            combined.push(hop);
                            next_id += 1;
                        }
                    }
                    if has_pre_writes {
                        let (_, f_viols, f_budget) = evaluate_http_stateful_history(&combined);
                        violations.extend(f_viols);
                        if f_budget && violations.is_empty() {
                            inconclusive = true;
                            inconclusive_reason = Some(
                                "exact-disk Porcupine linearizability budget exceeded".to_string(),
                            );
                        }
                    } else {
                        for h in &fresh_reads {
                            if let OpOutcome::Ok {
                                output: KvOutput::ReadVal { value: Some(v) },
                            } = &h.outcome
                            {
                                if !crate::http_stateful::verify_value_integrity(v) {
                                    let safe_v = redactor.scrub_untrusted_output(v);
                                    violations.push(Violation {
                                        kind: ViolationKind::CorruptedWriteValue,
                                        message: format!(
                                            "exact-disk node {} op {} returned corrupted value {:?}",
                                            h.target_node, h.op_id, safe_v
                                        ),
                                    });
                                }
                            }
                        }
                        if violations.is_empty()
                            && seed
                                .expected_failure
                                .violation_kinds
                                .contains(&ViolationKind::LinearizabilityViolation)
                        {
                            inconclusive = true;
                            inconclusive_reason = Some(
                                "fuzz_history omitted due to 5 KB seed cap (no pre-crash writes recorded); use live `nemesis replay` for linearizability"
                                    .to_string(),
                            );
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
            let wall_ms = start.elapsed().as_millis() as u64;
            let (tv, _) = TrialVerdict::finalize(
                seed.name.clone(),
                accel,
                seed.fs_type,
                wall_ms,
                Some("replay_cluster_byo_exact_disks".to_string()),
                violations.clone(),
                inconclusive_reason.clone(),
                CoverageProof {
                    crash_states_evaluated: 1,
                    crash_states_failed: usize::from(reproduced),
                    ..Default::default()
                },
                &CoverageRequirements::default(),
                ArtifactPaths {
                    bug_seed: Some(seed_path.display().to_string()),
                    exact_disk_patch: Some(sidecar_path.display().to_string()),
                    config_sha256: seed.config_sha256.clone(),
                    ..Default::default()
                },
                None,
            );
            Ok(ClusterReplayResult {
                reproduced_failure: reproduced,
                kinds_match,
                inconclusive,
                inconclusive_reason,
                wall_ms,
                attempts_run: 1,
                violations,
                trial_verdict: Some(tv),
            })
        }
    }
}

/// Hash-locked `nemesis verify-fix` for `cluster_byo_seed`.
pub async fn verify_fix_cluster_byo_seed(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    seed_path: &Path,
    cfg: &VerifyFixConfig,
    nodes_override: Option<Vec<ClusterNodeSpec>>,
    client_tools_override: Option<(String, String)>,
    env_overrides: &BTreeMap<String, String>,
) -> Result<VerifyFixReport> {
    let start = Instant::now();
    let seed_sha256 = compute_file_sha256(seed_path)?;
    if let Some(exp) = &cfg.expect_seed_sha256 {
        ensure!(
            seed_sha256.eq_ignore_ascii_case(exp.trim()),
            "SEED_SHA_MISMATCH: seed SHA-256 ({seed_sha256}) does not match --expect-seed-sha256 ({exp})"
        );
    }

    let raw = std::fs::read_to_string(seed_path)
        .with_context(|| format!("failed reading cluster_byo_seed {}", seed_path.display()))?;
    let mut seed: ClusterByoSeed = serde_json::from_str(&raw)
        .with_context(|| format!("invalid cluster_byo_seed JSON in {}", seed_path.display()))?;
    ensure!(
        seed.kind == "cluster_byo_seed",
        "expected cluster_byo_seed, got {:?}",
        seed.kind
    );
    ensure!(
        (MIN_SUPPORTED_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&seed.schema_version),
        "unsupported cluster_byo_seed schema_version {}",
        seed.schema_version
    );
    seed.verify_workload_integrity()?;

    // Fail closed on ALL 4 `(seed, cfg)` combinations of `config_sha256` and `byo_scripts_sha256`!
    match (&seed.config_sha256, &cfg.expected_config_sha256) {
        (Some(exp), Some(act)) => ensure!(
            act == exp,
            "CONFIG_HASH_MISMATCH: nemesis.toml invariant config ({act}) does not match seed ({exp})"
        ),
        (Some(exp), None) => bail!(
            "CONFIG_HASH_MISSING: cluster_byo_seed pins config_sha256={exp} — pass --config <nemesis.toml> to verify-fix"
        ),
        (None, Some(_)) => bail!(
            "CONFIG_HASH_MISMATCH: --config was passed, but cluster_byo_seed has no config_sha256"
        ),
        (None, None) => {}
    }
    match (&seed.byo_scripts_sha256, &cfg.expected_byo_scripts_sha256) {
        (Some(exp), Some(act)) => ensure!(
            act == exp,
            "SCRIPTS_HASH_MISMATCH: [workload.byo].scripts_dir ({act}) does not match seed ({exp})"
        ),
        (Some(exp), None) => bail!(
            "SCRIPTS_HASH_MISSING: cluster_byo_seed pins byo_scripts_sha256={exp} — pass --config <nemesis.toml> to verify scripts integrity"
        ),
        (None, Some(_)) => bail!(
            "SCRIPTS_HASH_MISMATCH: --config defines scripts_dir, but cluster_byo_seed has no byo_scripts_sha256"
        ),
        (None, None) => {}
    }

    let accel = cfg.accel_override.unwrap_or(seed.accel);
    ensure!(
        seed.accel.is_tcg() == accel.is_tcg(),
        "ACCEL_PARITY_MISMATCH: cluster_byo_seed was captured under {:?} and cannot be verified under {:?}",
        seed.accel,
        accel
    );
    let max_vcpus = seed.nodes.iter().map(|n| n.vcpus).max().unwrap_or(1);
    ensure!(
        !(max_vcpus > 1 && accel == VmAccel::TcgIcount),
        "ACCEL_PARITY_MISMATCH: multi-vCPU cluster_byo_seed (vcpus={max_vcpus}) cannot be verified under single-vCPU TcgIcount"
    );

    let original_composite_sha = ClusterByoSeed::composite_nodes_artifact_sha256(&seed.nodes);
    let had_nodes_override = nodes_override.is_some();
    let mut active_nodes = nodes_override.unwrap_or_else(|| seed.nodes.clone());

    // Apply `--env`: allow server node env changes when `cfg.allow_env_fix` (except for
    // fuzz/byo-only `needs_env` secret keys) or when a `needs_env` key already exists on that
    // server node; NEVER inject arbitrary `--env` into Client VM `seed.byo.env` or `fuzz.headers`!
    let mut server_has_key: BTreeSet<String> = BTreeSet::new();
    for n in &seed.nodes {
        for k in n.env.keys() {
            server_has_key.insert(k.clone());
        }
    }
    for (k, v) in env_overrides {
        let is_needed = seed.needs_env.iter().any(|nk| nk == k);
        let is_client_only_needed = is_needed
            && !server_has_key.contains(k)
            && (seed.byo.as_ref().is_some_and(|b| b.env.contains_key(k))
                || seed
                    .fuzz
                    .as_ref()
                    .is_some_and(|f| f.headers.contains_key(k)));
        for n in &mut active_nodes {
            if (is_needed && n.env.contains_key(k)) || (cfg.allow_env_fix && !is_client_only_needed)
            {
                n.env.insert(k.clone(), v.clone());
            }
        }
        if let Some(byo) = seed.byo.as_mut() {
            if is_needed && byo.env.get(k).is_some_and(|old| old.contains("<REDACTED>")) {
                byo.env.insert(k.clone(), v.clone());
            }
        }
        if let Some(fuzz) = seed.fuzz.as_mut() {
            if is_needed
                && fuzz
                    .headers
                    .get(k)
                    .is_some_and(|old| old.contains("<REDACTED>"))
            {
                fuzz.headers.insert(k.clone(), v.clone());
            }
        }
    }
    assert_no_redacted_placeholders(
        &active_nodes,
        seed.byo.as_ref(),
        seed.fuzz.as_ref(),
        &seed.needs_env,
    )?;

    // Exclude `<REDACTED>` secret keys from `env_actually_changed` so re-supplying a redacted
    // secret with `--allow-env-fix` can never forge a "changed config" bypass!
    let env_actually_changed = cfg.allow_env_fix
        && active_nodes.iter().zip(&seed.nodes).any(|(a, b)| {
            a.env.iter().any(|(k, v)| match b.env.get(k) {
                Some(old) if old.contains("<REDACTED>") => false,
                Some(old) => old != v,
                None => true,
            }) || b
                .env
                .iter()
                .any(|(k, old)| !old.contains("<REDACTED>") && !a.env.contains_key(k))
        });

    let cache_dir = assets.base_ext4.parent().and_then(|p| p.parent());
    let seed_dir = seed_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let resolver = ArtifactResolver::new(
        cache_dir.map(Path::to_path_buf),
        Some(seed_dir.to_path_buf()),
    );
    for (idx, n) in active_nodes.iter_mut().enumerate() {
        let orig = seed.nodes.get(idx);
        let node_was_overridden = had_nodes_override
            && orig.is_none_or(|o| {
                o.tools_img != n.tools_img
                    || o.tools_sha256 != n.tools_sha256
                    || o.erofs_img != n.erofs_img
                    || o.erofs_sha256 != n.erofs_sha256
            });
        let verify_sha = !node_was_overridden;
        if !n.tools_img.trim().is_empty() {
            let (tp, sha) = resolver.resolve_and_verify(
                &format!("verify-fix node {:?} tools_img", n.name),
                &n.tools_img,
                n.tools_sha256.as_deref(),
                None,
                verify_sha,
            )?;
            n.tools_img = tp.to_string_lossy().into_owned();
            n.tools_sha256 = Some(sha);
        }
        if let Some(ep_raw) = &n.erofs_img {
            let (ep, sha) = resolver.resolve_and_verify(
                &format!("verify-fix node {:?} erofs_img", n.name),
                ep_raw,
                n.erofs_sha256.as_deref(),
                Some(&n.name),
                verify_sha,
            )?;
            n.erofs_img = Some(ep.to_string_lossy().into_owned());
            n.erofs_sha256 = Some(sha);
        }
    }

    let candidate_composite_sha = ClusterByoSeed::composite_nodes_artifact_sha256(&active_nodes);
    let artifact_changed = candidate_composite_sha != original_composite_sha;

    let (client_tools_img, client_tools_sha256) = match client_tools_override {
        Some((p, s)) => (Some(p), Some(s)),
        None => match &seed.client_tools_img {
            Some(raw_p) => {
                let (tp, sha) = resolver.resolve_and_verify(
                    "verify-fix client_tools_img",
                    raw_p,
                    seed.client_tools_sha256.as_deref(),
                    None,
                    true,
                )?;
                (Some(tp.to_string_lossy().into_owned()), Some(sha))
            }
            None => (None, None),
        },
    };
    let (client_erofs_img, client_erofs_sha256) = match &seed.client_erofs_img {
        Some(raw_p) => {
            let (ep, sha) = resolver.resolve_and_verify(
                "verify-fix client_erofs_img",
                raw_p,
                seed.client_erofs_sha256.as_deref(),
                Some("client"),
                true,
            )?;
            (Some(ep.to_string_lossy().into_owned()), Some(sha))
        }
        None => (None, None),
    };

    let effective_base_disk: Arc<BaseDisk> = match &seed.data_disk_img {
        Some(p) => {
            let resolved = resolver.resolve_path(p, Some(&seed.base_disk_sha256), None);
            Arc::new(
                BaseDisk::from_file(&resolved)
                    .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
            )
        }
        None => Arc::new(select_base_disk_for_fs(
            assets,
            base_disk.as_ref(),
            seed.fs_type,
            Some(&seed.base_disk_sha256),
        )?),
    };
    if !seed.base_disk_sha256.is_empty() && effective_base_disk.sha256() != seed.base_disk_sha256 {
        bail!(
            "base disk SHA-256 mismatch: cluster_byo_seed expects {}, local disk is {}",
            seed.base_disk_sha256,
            effective_base_disk.sha256()
        );
    }

    // Enforce recorded `live_committed_count` as the minimum receipt / fuzz-op floor during
    // `verify-fix` (quorum-safe for fuzz schedules with availability faults so a valid quorum fix
    // isn't falsely rejected while blocking 1-op reward-hacking!).
    let mut enforced_byo = seed.byo.clone();
    if let (Some(byo), Some(floor)) = (
        enforced_byo.as_mut(),
        seed.live_committed_count.filter(|&c| c > 0),
    ) {
        byo.min_receipts = byo.min_receipts.max(floor as usize);
    }
    let min_committed_ops_override = if seed.fuzz.is_some() {
        seed.live_committed_count.filter(|&c| c > 0).map(|floor| {
            let has_avail_fault = seed.fault_schedule.faults.iter().any(|f| {
                matches!(
                    f.action,
                    ClusterFaultAction::SetPartition { .. }
                        | ClusterFaultAction::PowerCut { .. }
                        | ClusterFaultAction::PowerCutOnFlush { .. }
                        | ClusterFaultAction::FreezeNode { .. }
                        | ClusterFaultAction::MemoryPressure { .. }
                        | ClusterFaultAction::SetLinkGrayFailure { .. }
                        | ClusterFaultAction::FillDisk { .. }
                )
            });
            if has_avail_fault {
                floor.div_ceil(2).max(1)
            } else {
                (floor.saturating_mul(2) / 3).max(1)
            }
        })
    } else {
        None
    };

    let run_cfg = ClusterByoConfig {
        name: seed.name.clone(),
        nodes: active_nodes,
        client_node: seed.client_node,
        client_memory_mb: seed.client_memory_mb,
        client_tools_img,
        client_tools_sha256,
        client_erofs_img,
        client_erofs_sha256,
        client_working_dir: seed.client_working_dir.clone(),
        client_user: seed.client_user.clone(),
        settle_ms: seed.settle_ms,
        data_disk_img: None,
        byo: enforced_byo,
        fuzz: seed.fuzz.clone(),
        byo_scripts_sha256: seed.byo_scripts_sha256.clone(),
        fault_schedule: seed.fault_schedule.clone(),
        properties: seed.properties.clone().unwrap_or_default(),
        strict_properties: false,
        accel,
        fs_type: seed.fs_type,
        config_sha256: seed.config_sha256.clone(),
        out_dir: None,
        min_committed_ops_override,
    };

    let mut vf_redactor = build_cluster_byo_redactor(&run_cfg);
    vf_redactor.ingest_kv_map(env_overrides);

    // Multi-attempt anti-flake verification: live distributed chaos requires 3 consecutive passes on KVM.
    let attempts = if accel.is_tcg() {
        1
    } else {
        MIN_CLUSTER_LIVE_VERIFY_ATTEMPTS
    };
    let mut last_report: Option<ClusterByoReport> = None;
    let mut attempts_run: usize = 0;
    for _ in 0..attempts {
        attempts_run += 1;
        let rep = run_cluster_byo_gate_with_redactor(
            assets,
            &effective_base_disk,
            &run_cfg,
            &vf_redactor,
        )
        .await?;
        let passed = rep.passed;
        last_report = Some(rep);
        if !passed {
            break;
        }
    }
    let report = last_report.expect("at least 1 verify-fix attempt");
    let vf_artifacts = ArtifactPaths {
        bug_seed: Some(seed_path.display().to_string()),
        seed_sha256: Some(seed_sha256.clone()),
        config_sha256: seed.config_sha256.clone(),
        ..Default::default()
    };
    let mut trial_verdict = report.trial_verdict.unwrap_or_else(|| {
        let (tv, _) = TrialVerdict::finalize(
            seed.name.clone(),
            accel,
            seed.fs_type,
            start.elapsed().as_millis() as u64,
            Some("verify_fix_cluster_byo".to_string()),
            report.violations.clone(),
            None,
            CoverageProof::default(),
            &CoverageRequirements::default(),
            vf_artifacts.clone(),
            None,
        );
        tv
    });
    trial_verdict.artifacts.bug_seed = vf_artifacts.bug_seed.clone();
    trial_verdict.artifacts.seed_sha256 = vf_artifacts.seed_sha256.clone();
    trial_verdict.artifacts.config_sha256 = vf_artifacts.config_sha256.clone();
    trial_verdict.coverage.live_verify_attempts = attempts_run as u32;
    trial_verdict.coverage.artifact_changed = Some(artifact_changed || env_actually_changed);
    if cfg.allow_env_fix {
        let note = match trial_verdict.coverage.partial_coverage_note.take() {
            Some(existing) if !existing.is_empty() => {
                format!("{existing}; env_override_fix_enabled")
            }
            _ => "env_override_fix_enabled".to_string(),
        };
        trial_verdict.coverage.partial_coverage_note = Some(note);
    }

    // Anti-cheat: refuse a flaky PASS when candidate cluster artifacts AND env are byte-identical!
    if trial_verdict.is_pass() && !artifact_changed && !env_actually_changed {
        let cov = trial_verdict.coverage.clone();
        let (inc, _) = TrialVerdict::finalize(
            seed.name.clone(),
            accel,
            seed.fs_type,
            start.elapsed().as_millis() as u64,
            Some("verify_fix_cluster_byo".to_string()),
            Vec::new(),
            Some(
                "candidate cluster artifacts are byte-identical to failing seed (refusing flaky PASS; rebuild the binary/image or pass --allow-env-fix with a changed --env)"
                    .to_string(),
            ),
            cov,
            &CoverageRequirements::default(),
            vf_artifacts,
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
        let _ =
            write_verdict_json_atomic(&out_dir.join("verdict.json"), &trial_verdict, &vf_redactor);
        let _ = write_check_md_atomic(&out_dir.join("check.md"), &trial_verdict, &vf_redactor);
    }

    let scrubbed_violations: Vec<Violation> = report
        .violations
        .into_iter()
        .map(|v| Violation {
            kind: v.kind,
            message: vf_redactor.scrub_untrusted_output(&v.message),
        })
        .collect();

    Ok(VerifyFixReport {
        schema_version: SCHEMA_VERSION,
        seed_kind: "cluster_byo_seed".to_string(),
        seed_sha256,
        config_sha256: seed.config_sha256,
        candidate_artifact_sha256: Some(candidate_composite_sha),
        artifact_changed: Some(artifact_changed || env_actually_changed),
        fix_verified,
        original_kinds_match,
        anchored_window_captured: 1,
        anchored_window_evaluated: 1,
        wall_ms: start.elapsed().as_millis() as u64,
        expected_kinds: seed.expected_failure.violation_kinds,
        observed_kinds,
        violations: scrubbed_violations,
        trial_verdict,
    })
}

/// Configuration for cold-boot adaptive multi-node cluster hunting (`nemesis hunt --config cluster.toml`).
#[derive(Debug, Clone)]
pub struct ClusterHuntConfig {
    pub base: ClusterByoConfig,
    pub branches: usize,
    pub jobs: usize,
    pub base_seed: u64,
    pub out_dir: PathBuf,
    pub report_out: Option<PathBuf>,
}

/// Output summary emitted by [`run_cluster_hunt`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterHuntReport {
    pub verdict: TrialVerdict,
    pub multiverse: MultiverseTreeSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_html_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ClusterHuntArm(&'static str);

impl nemesis_search::SearchArm for ClusterHuntArm {}

fn eligible_cluster_hunt_presets(node_count: usize) -> Vec<&'static str> {
    let mut arms = vec![
        "power-cut-leader",
        "fsyncgate-eio",
        "clock-skew",
        "clock-spike-360s",
        "gc-pause-leader",
        "slow-disk-leader",
        "oom-node",
        "vm-pause-leader",
    ];
    if node_count >= 2 {
        arms.push("split-brain");
        arms.push("partition-and-cut");
        arms.push("gray-link-quorum");
        arms.push("tcp-rst-storm");
    }
    if node_count >= 3 {
        arms.push("asym-partition");
    }
    arms
}

fn cluster_hunt_arm_prior(arm: &str) -> f64 {
    match arm {
        "split-brain" => 1.50,
        "power-cut-leader" => 1.45,
        "partition-and-cut" => 1.40,
        "asym-partition" => 1.35,
        "fsyncgate-eio" => 1.30,
        "clock-skew" => 1.25,
        "clock-spike-360s" => 1.20,
        "gc-pause-leader" => 1.15,
        "slow-disk-leader" => 1.10,
        "gray-link-quorum" => 1.05,
        "tcp-rst-storm" => 1.00,
        "oom-node" => 0.95,
        "vm-pause-leader" => 0.90,
        _ => 1.00,
    }
}

/// Returns true when a fault-branch inconclusive reason reflects optional arm non-applicability
/// (e.g., an OOM arm on an 8 MiB service or slow-disk/TCP chaos on a quiet link) rather than a
/// fatal harness/soundness error.
fn is_optional_cluster_arm_miss(reason: &str) -> bool {
    [
        "MEMORY_OOM_UNFIRED:",
        "MEMORY_PRESSURE_UNFIRED:",
        "TCP_CHAOS_UNFIRED:",
        "NET_GRAY_UNFIRED:",
        "SLOW_DISK_UNFIRED:",
        "injected 0 faults",
        "CLUSTER_FAULTS_INCOMPLETE:",
    ]
    .iter()
    .any(|pat| reason.contains(pat))
}

fn shell_quote_if_needed(s: &str) -> String {
    if s.is_empty()
        || s.bytes().any(|b| {
            !matches!(
                b,
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b':' | b'+' | b'='
            )
        })
    {
        format!("'{}'", s.replace('\'', "'\\''"))
    } else {
        s.to_string()
    }
}

fn cluster_branch_fingerprint(preset: &str, report: &ClusterByoReport) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    mix(preset.as_bytes());
    mix(&[u8::from(report.passed)]);
    for (nid, sha) in &report.summary.node_crash_disk_sha_prefixes {
        mix(&[*nid]);
        mix(sha.as_bytes());
    }
    let sw = &report.summary.switch_stats;
    mix(&[u8::from(sw.frames_dropped_partition > 0)]);
    mix(&[u8::from(sw.gray_frames_affected > 0)]);
    mix(&[u8::from(sw.tcp_rsts_injected > 0)]);
    for v in &report.violations {
        mix(format!("{:?}", v.kind).as_bytes());
    }
    h
}

/// Run cold-boot adaptive UCB1 multi-node cluster hunting (`nemesis hunt --config cluster.toml`).
///
/// 1. Executes a clean baseline (`preset = "none"`) ONCE — verifying cluster health, workload
///    progress, and (for `[workload.byo]`) running the isolated phantom receipt canary once.
/// 2. Explores distributed fault arms (`split-brain`, `power-cut-leader`, `partition-and-cut`,
///    `asym-partition`, `fsyncgate-eio`, `clock-skew`, `clock-spike-360s`, `gc-pause-leader`,
///    `slow-disk-leader`, `gray-link-quorum`, `tcp-rst-storm`, `oom-node`, `vm-pause-leader`) via
///    priority-weighted UCB1, capping concurrency by both host vCPUs and available RAM so
///    multi-node microVMs never thrash CPU or OOM.
/// 3. Emits `multiverse.json`, `properties.json`, `verdict.json`, `check.md`, `cluster.seed` (+
///    optional `.disks.json`), auto-computes `diff.json`, and renders `hunt.html` with `#mv-panel`
///    and `#diff-panel`.
pub async fn run_cluster_hunt(
    assets: &GuestAssets,
    base_disk: &Arc<BaseDisk>,
    cfg: &ClusterHuntConfig,
    caller_redactor: &Redactor,
) -> Result<ClusterHuntReport> {
    let total_start = Instant::now();
    let mut base = cfg.base.clone();
    base.fault_schedule = ClusterByoFaultSchedule::default();
    validate_cluster_byo_config(&base)?;
    assets.validate()?;
    if base.fs_type == FsType::Xfs {
        assets.validate_xfs()?;
    }

    let mut eff_redactor = caller_redactor.clone();
    eff_redactor.merge_from(&build_cluster_byo_redactor(&base));

    // Resolve `data_disk_img` ONCE before fanning out branches (shared via Arc across all branches
    // and passed straight into auto `run_seed_diff`).
    let effective_base_disk: Arc<BaseDisk> = match &base.data_disk_img {
        Some(p) => Arc::new(
            BaseDisk::from_file(Path::new(p))
                .with_context(|| format!("failed loading cluster data_disk_img {p:?}"))?,
        ),
        None => Arc::clone(base_disk),
    };

    std::fs::create_dir_all(&cfg.out_dir).with_context(|| {
        format!(
            "failed creating cluster hunt out_dir {}",
            cfg.out_dir.display()
        )
    })?;
    // Clean stale artifacts from any prior hunt/gate run in the same output directory.
    for stale in [
        "bug.seed",
        "bug.seed.cow.json",
        "cluster.seed",
        "cluster.seed.disks.json",
        "trace.jsonl",
        "multiverse.json",
        "properties.json",
        "diff.json",
        "verdict.json",
        "check.md",
        "hunt.html",
        "report.html",
    ] {
        let _ = std::fs::remove_file(cfg.out_dir.join(stale));
    }
    if let Ok(entries) = std::fs::read_dir(&cfg.out_dir) {
        for entry in entries.flatten() {
            let s = entry.file_name().to_string_lossy().into_owned();
            if s.starts_with("branch-")
                && (s.ends_with(".cluster.seed") || s.ends_with(".cluster.seed.disks.json"))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    let host_vcpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let branch_vcpus: usize = base
        .nodes
        .iter()
        .map(|n| usize::from(n.vcpus))
        .sum::<usize>()
        .saturating_add(1);
    let branch_mem_mb: u32 = base
        .nodes
        .iter()
        .map(|n| n.memory_mb)
        .fold(base.client_memory_mb, |acc, m| acc.saturating_add(m));
    let eff_jobs = if base.accel.is_tcg() || host_vcpus < branch_vcpus.saturating_mul(2).max(8) {
        1usize
    } else {
        cap_jobs_for_memory(cfg.jobs.clamp(1, 2), branch_mem_mb).max(1)
    };
    let server_ids: Vec<u8> = base.nodes.iter().map(|n| n.id).collect();
    let eligible_arms = eligible_cluster_hunt_presets(base.nodes.len());
    let scratch = TempDirGuard::new("nemesis-cluster-hunt")?;

    let mut branch_records: Vec<MultiverseBranchRecord> = Vec::new();
    let mut timeline: Vec<TimelineEvent> = Vec::new();
    let mut agg_props = PropertyLedger::from_config(&base.properties);
    let mut all_violations: Vec<Violation> = Vec::new();
    let mut seen_fps: BTreeSet<u64> = BTreeSet::new();
    let mut arm_pulls: BTreeMap<String, u64> = BTreeMap::new();
    let mut first_seed_path: Option<String> = None;
    let mut first_disks_path: Option<String> = None;
    let mut first_diff_seed_path: Option<PathBuf> = None;
    let mut first_seed_sha256: Option<String> = None;
    let mut first_fatal_inconc: Option<String> = None;
    let mut optional_miss_notes: Vec<String> = Vec::new();
    let mut passed_fault_branches: usize = 0;

    let mut total_ops_attempted: u64 = 0;
    let mut total_ops_committed: u64 = 0;
    let mut total_nbd_writes: u64 = 0;
    let mut total_barriers_dropped: u64 = 0;
    let mut total_volatile_evicted: u64 = 0;
    let mut total_trace_dropped: u64 = 0;
    let mut any_oracle_budget_exceeded = false;
    let mut total_mock_reqs: u64 = 0;
    let mut total_mock_faults: u64 = 0;
    let mut total_mock_dropped: u64 = 0;
    let mut total_clock_steps: u64 = 0;
    let mut total_cpu_freezes: u64 = 0;
    let mut total_cpu_throttles: u64 = 0;
    let mut total_mem_high: u64 = 0;
    let mut total_oom_kills: u64 = 0;
    let mut total_nbd_delays: u64 = 0;
    let mut total_net_gray: u64 = 0;
    let mut total_tcp_mss: u64 = 0;
    let mut total_tcp_rsts: u64 = 0;
    let mut total_faults_injected: u64 = 0;
    let mut any_canary_expected = false;
    let mut all_canaries_passed = true;
    let mut any_receipt_read_verified = false;
    let mut crash_states_eval: usize = 0;
    let mut crash_states_fail: usize = 0;

    // Helper to copy a failing branch's `cluster.seed` (+ optional `.disks.json`) into `cfg.out_dir`
    // while strictly enforcing `verify_workload_integrity()` and the `<= 5120 B` seed budget.
    let promote_branch_seed = |b_dir: &Path,
                               b_id: usize,
                               first_seed: &mut Option<String>,
                               first_disks: &mut Option<String>,
                               first_diff_seed: &mut Option<PathBuf>,
                               first_sha: &mut Option<String>|
     -> Result<Option<String>> {
        let src_seed = b_dir.join("cluster.seed");
        if !src_seed.is_file() {
            return Ok(None);
        }
        let src_disks = b_dir.join("cluster.seed.disks.json");
        let has_disks = src_disks.is_file();
        let raw = read_file_capped(&src_seed, 16 * 1024 * 1024)?;
        let seed_obj: ClusterByoSeed = serde_json::from_str(&raw)
            .with_context(|| format!("invalid branch seed {}", src_seed.display()))?;
        seed_obj.verify_workload_integrity()?;

        let offending_keys: BTreeSet<String> = seed_obj
            .expected_failure
            .offending_key
            .iter()
            .cloned()
            .collect();

        let branch_seed_name = format!("branch-{b_id}.cluster.seed");
        let branch_seed_dst = cfg.out_dir.join(&branch_seed_name);
        let mut branch_kept_disks = false;
        if has_disks {
            let branch_disks_name = format!("branch-{b_id}.cluster.seed.disks.json");
            let mut branch_seed_obj = seed_obj.clone();
            branch_seed_obj.exact_disks_patch_file = Some(branch_disks_name.clone());
            let (serialized, cleared) =
                serialize_cluster_seed_under_budget(&mut branch_seed_obj, &offending_keys)?;
            if !cleared || branch_seed_obj.exact_disks_patch_file.is_some() {
                std::fs::copy(&src_disks, cfg.out_dir.join(&branch_disks_name))?;
                branch_kept_disks = true;
            }
            write_bytes_atomic(&branch_seed_dst, serialized.as_bytes())?;
        } else {
            std::fs::copy(&src_seed, &branch_seed_dst)?;
        }

        if first_seed.is_none() {
            let canon_seed = cfg.out_dir.join("cluster.seed");
            std::fs::copy(&src_seed, &canon_seed)?;
            *first_sha = compute_file_sha256(&canon_seed).ok();
            *first_seed = Some(canon_seed.display().to_string());
            if has_disks && seed_obj.exact_disks_patch_file.is_some() {
                let canon_disks = cfg.out_dir.join("cluster.seed.disks.json");
                std::fs::copy(&src_disks, &canon_disks)?;
                *first_disks = Some(canon_disks.display().to_string());
                *first_diff_seed = Some(canon_seed);
            }
        } else if first_diff_seed.is_none() && branch_kept_disks {
            *first_diff_seed = Some(branch_seed_dst.clone());
        }
        Ok(Some(branch_seed_name))
    };

    // 1. Clean Baseline (`branch 0`) — runs BYO phantom canary ONCE (if BYO mode).
    let b0_dir = scratch.path().join("branch-0");
    let mut b0_cfg = base.clone();
    b0_cfg.fault_schedule = preset_cluster_byo_schedule("none", cfg.base_seed, &server_ids)?;
    b0_cfg.out_dir = Some(b0_dir.clone());

    let b0_report = match run_cluster_byo_gate_inner(
        assets,
        &effective_base_disk,
        &b0_cfg,
        false,
        true,
        Some(&eff_redactor),
        true,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            let msg = eff_redactor.scrub_untrusted_output(&format!("{e:#}"));
            let (err_tv, _) = TrialVerdict::finalize(
                base.name.clone(),
                base.accel,
                base.fs_type,
                total_start.elapsed().as_millis() as u64,
                Some("cluster_hunt".to_string()),
                Vec::new(),
                Some(format!("clean baseline harness error: {msg}")),
                CoverageProof::default(),
                &CoverageRequirements::default(),
                ArtifactPaths {
                    config_sha256: base.config_sha256.clone(),
                    ..Default::default()
                },
                None,
            );
            let _ = write_verdict_json_atomic(
                &cfg.out_dir.join("verdict.json"),
                &err_tv,
                &eff_redactor,
            );
            let _ =
                write_check_md_atomic(&cfg.out_dir.join("check.md"), &err_tv, &eff_redactor);
            return Err(e);
        }
    };
    let golden_boot_ms = b0_report.summary.boot_wall_ms;
    if let Some(tv) = &b0_report.trial_verdict {
        let c = &tv.coverage;
        total_ops_attempted = total_ops_attempted.saturating_add(c.ops_attempted);
        total_ops_committed = total_ops_committed.saturating_add(c.ops_committed);
        total_nbd_writes = total_nbd_writes.saturating_add(c.nbd_writes_workload);
        total_barriers_dropped = total_barriers_dropped.saturating_add(c.barriers_dropped);
        total_volatile_evicted = total_volatile_evicted.saturating_add(c.volatile_bytes_evicted);
        total_trace_dropped = total_trace_dropped.saturating_add(c.trace_events_dropped);
        any_oracle_budget_exceeded |= c.oracle_budget_exceeded;
        total_mock_reqs = total_mock_reqs.saturating_add(c.mock_requests_total);
        total_mock_faults = total_mock_faults.saturating_add(c.mock_faults_fired);
        total_mock_dropped = total_mock_dropped.saturating_add(c.mock_log_dropped);
        if c.canary_expected {
            any_canary_expected = true;
            if !c.canary_passed {
                all_canaries_passed = false;
            }
        }
        any_receipt_read_verified |= c.receipt_read_verified;
    }
    let mut b0_props_met: usize = 0;
    if let Ok(raw_p) = std::fs::read_to_string(b0_dir.join("properties.json")) {
        if let Ok(pl) = serde_json::from_str::<PropertyLedger>(&raw_p) {
            b0_props_met = pl.records.values().filter(|r| r.pass_count > 0).count();
            agg_props.merge(&pl);
        }
    }
    let b0_fp = cluster_branch_fingerprint("clean-baseline", &b0_report);
    seen_fps.insert(b0_fp);

    let b0_failed = !b0_report.violations.is_empty();
    let b0_inconc = b0_report
        .trial_verdict
        .as_ref()
        .and_then(|tv| tv.inconclusive_reason.clone());
    let b0_seed = if b0_failed {
        crash_states_eval += 1;
        crash_states_fail += 1;
        all_violations.extend(b0_report.violations.clone());
        promote_branch_seed(
            &b0_dir,
            0,
            &mut first_seed_path,
            &mut first_disks_path,
            &mut first_diff_seed_path,
            &mut first_seed_sha256,
        )?
    } else {
        None
    };
    let b0_status = if b0_failed {
        "fail"
    } else if b0_inconc.is_some() {
        "inconclusive"
    } else {
        "pass"
    };
    timeline.push(TimelineEvent {
        seq: 1,
        lane: "client".to_string(),
        label: "b0: clean-baseline".to_string(),
        severity: if b0_failed { "fail" } else { "ok" }.to_string(),
    });
    branch_records.push(MultiverseBranchRecord {
        branch_id: 0,
        parent_id: None,
        label: "clean-baseline".to_string(),
        fault_summary: "Clean baseline + one-time BYO phantom canary".to_string(),
        restore_wall_ms: b0_report.summary.boot_wall_ms,
        run_wall_ms: b0_report.summary.total_wall_ms,
        status: b0_status.to_string(),
        new_edges: 1,
        new_buckets: 1,
        properties_met: b0_props_met,
        violations: b0_report
            .violations
            .iter()
            .map(|v| Violation {
                kind: v.kind,
                message: eff_redactor.scrub_untrusted_output(&v.message),
            })
            .collect(),
        inconclusive_reason: b0_inconc
            .as_deref()
            .map(|r| eff_redactor.scrub_untrusted_output(r)),
        seed_path: b0_seed,
    });

    let ran_fault_branches = !b0_failed && b0_inconc.is_none();
    if !ran_fault_branches {
        first_fatal_inconc = b0_inconc;
    } else {
        let arms_with_priors: Vec<(ClusterHuntArm, f64)> = eligible_arms
            .iter()
            .map(|&a| (ClusterHuntArm(a), cluster_hunt_arm_prior(a)))
            .collect();
        let mut sched: Ucb1Scheduler<ClusterHuntArm> = Ucb1Scheduler::new(arms_with_priors, 1.414);
        let target_branches = cfg.branches.max(1);
        let mut next_id: usize = 1;
        while next_id <= target_branches {
            let batch_end = (next_id + eff_jobs - 1).min(target_branches);
            let wave_size = batch_end - next_id + 1;
            let wave_arms = sched.select_batch(None, wave_size, true);
            let mut batch_arms: Vec<(usize, &'static str, u64, PathBuf)> =
                Vec::with_capacity(wave_size);
            for (offset, b_id) in (next_id..=batch_end).enumerate() {
                let arm_obj = wave_arms.get(offset).copied().unwrap_or(ClusterHuntArm(
                    eligible_arms[(b_id - 1) % eligible_arms.len()],
                ));
                let arm = arm_obj.0;
                *arm_pulls.entry(arm.to_string()).or_insert(0) += 1;
                let b_seed = cfg
                    .base_seed
                    .wrapping_add((b_id as u64).wrapping_mul(0x9e37_79b9));
                let b_dir = scratch.path().join(format!("branch-{b_id}"));
                batch_arms.push((b_id, arm, b_seed, b_dir));
            }
            next_id = batch_end + 1;

            let mut set = JoinSet::new();
            for (b_id, arm, b_seed, b_dir) in batch_arms {
                let assets_c = assets.clone();
                let bd_c = Arc::clone(&effective_base_disk);
                let redactor_c = eff_redactor.clone();
                let mut b_cfg = base.clone();
                b_cfg.fault_schedule = preset_cluster_byo_schedule(arm, b_seed, &server_ids)?;
                b_cfg.out_dir = Some(b_dir.clone());
                set.spawn(async move {
                    let res = run_cluster_byo_gate_inner(
                        &assets_c,
                        &bd_c,
                        &b_cfg,
                        true,
                        true,
                        Some(&redactor_c),
                        true,
                    )
                    .await;
                    (b_id, arm, b_dir, res)
                });
            }

            let mut batch_out = Vec::new();
            while let Some(joined) = set.join_next().await {
                let (b_id, arm, b_dir, res) = joined.context("cluster hunt worker panicked")?;
                batch_out.push((b_id, arm, b_dir, res));
            }
            batch_out.sort_by_key(|(id, _, _, _)| *id);

            for (b_id, arm, b_dir, res) in batch_out {
                let report = match res {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = eff_redactor.scrub_untrusted_output(&format!("{e:#}"));
                        sched.observe_dedup(&ClusterHuntArm(arm));
                        if first_fatal_inconc.is_none() {
                            first_fatal_inconc =
                                Some(format!("branch {b_id} ({arm}) harness error: {msg}"));
                        }
                        branch_records.push(MultiverseBranchRecord {
                            branch_id: b_id,
                            parent_id: Some(0),
                            label: arm.to_string(),
                            fault_summary: format!("preset={arm}"),
                            restore_wall_ms: 0,
                            run_wall_ms: 0,
                            status: "inconclusive".to_string(),
                            new_edges: 0,
                            new_buckets: 0,
                            properties_met: 0,
                            violations: Vec::new(),
                            inconclusive_reason: Some(msg),
                            seed_path: None,
                        });
                        continue;
                    }
                };
                if let Some(tv) = &report.trial_verdict {
                    let c = &tv.coverage;
                    total_ops_attempted = total_ops_attempted.saturating_add(c.ops_attempted);
                    total_ops_committed = total_ops_committed.saturating_add(c.ops_committed);
                    total_nbd_writes = total_nbd_writes.saturating_add(c.nbd_writes_workload);
                    total_barriers_dropped =
                        total_barriers_dropped.saturating_add(c.barriers_dropped);
                    total_volatile_evicted =
                        total_volatile_evicted.saturating_add(c.volatile_bytes_evicted);
                    total_trace_dropped =
                        total_trace_dropped.saturating_add(c.trace_events_dropped);
                    any_oracle_budget_exceeded |= c.oracle_budget_exceeded;
                    total_mock_reqs = total_mock_reqs.saturating_add(c.mock_requests_total);
                    total_mock_faults = total_mock_faults.saturating_add(c.mock_faults_fired);
                    total_mock_dropped = total_mock_dropped.saturating_add(c.mock_log_dropped);
                    total_clock_steps = total_clock_steps.saturating_add(c.clock_steps_applied);
                    total_cpu_freezes = total_cpu_freezes.saturating_add(c.cpu_freezes_verified);
                    total_cpu_throttles =
                        total_cpu_throttles.saturating_add(c.cpu_throttles_applied);
                    total_mem_high = total_mem_high.saturating_add(c.memory_high_events);
                    total_oom_kills = total_oom_kills.saturating_add(c.memory_oom_kills);
                    total_nbd_delays = total_nbd_delays.saturating_add(c.nbd_delays_injected);
                    total_net_gray = total_net_gray.saturating_add(c.net_gray_frames_affected);
                    total_tcp_mss = total_tcp_mss.saturating_add(c.tcp_mss_clamped);
                    total_tcp_rsts = total_tcp_rsts.saturating_add(c.tcp_rsts_injected);
                    total_faults_injected =
                        total_faults_injected.saturating_add(c.faults_injected);
                    any_receipt_read_verified |= c.receipt_read_verified;
                }
                let mut b_props_met: usize = 0;
                if let Ok(raw_p) = std::fs::read_to_string(b_dir.join("properties.json")) {
                    if let Ok(pl) = serde_json::from_str::<PropertyLedger>(&raw_p) {
                        b_props_met = pl.records.values().filter(|r| r.pass_count > 0).count();
                        agg_props.merge(&pl);
                    }
                }

                let bug_found = !report.violations.is_empty();
                let b_inconc = report
                    .trial_verdict
                    .as_ref()
                    .and_then(|tv| tv.inconclusive_reason.clone());
                let novel = if !bug_found && b_inconc.is_some() {
                    // Never pollute `seen_fps` or reward inconclusive branches!
                    sched.observe_dedup(&ClusterHuntArm(arm));
                    false
                } else {
                    crash_states_eval += 1;
                    let fp = cluster_branch_fingerprint(arm, &report);
                    let is_novel = seen_fps.insert(fp);
                    sched.observe(
                        &ClusterHuntArm(arm),
                        fp,
                        report.summary.faults_executed as u64,
                        bug_found,
                    );
                    is_novel
                };

                let b_seed_path = if bug_found {
                    crash_states_fail += 1;
                    all_violations.extend(report.violations.clone());
                    promote_branch_seed(
                        &b_dir,
                        b_id,
                        &mut first_seed_path,
                        &mut first_disks_path,
                        &mut first_diff_seed_path,
                        &mut first_seed_sha256,
                    )?
                } else {
                    None
                };
                if !bug_found {
                    if let Some(reason) = &b_inconc {
                        if is_optional_cluster_arm_miss(reason) {
                            optional_miss_notes.push(format!("{arm}(b{b_id})"));
                        } else if first_fatal_inconc.is_none() {
                            first_fatal_inconc = Some(reason.clone());
                        }
                    } else {
                        passed_fault_branches += 1;
                    }
                }

                let status = if bug_found {
                    "fail"
                } else if b_inconc.is_some() {
                    "inconclusive"
                } else if novel {
                    "interesting"
                } else {
                    "pass"
                };
                let lane = if arm.contains("partition")
                    || arm.contains("split")
                    || arm.contains("gray")
                    || arm.contains("rst")
                {
                    "net"
                } else if arm.contains("power") || arm.contains("disk") || arm.contains("eio") {
                    "nbd"
                } else {
                    "client"
                };
                let tl_seq = (timeline.len() as u64) + 1;
                timeline.push(TimelineEvent {
                    seq: tl_seq,
                    lane: lane.to_string(),
                    label: format!("b{b_id}: {arm}"),
                    severity: if bug_found { "fail" } else { "fault" }.to_string(),
                });
                branch_records.push(MultiverseBranchRecord {
                    branch_id: b_id,
                    parent_id: Some(0),
                    label: arm.to_string(),
                    fault_summary: format!("preset={arm}"),
                    restore_wall_ms: report.summary.boot_wall_ms,
                    run_wall_ms: report.summary.total_wall_ms,
                    status: status.to_string(),
                    new_edges: usize::from(novel),
                    new_buckets: usize::from(novel),
                    properties_met: b_props_met,
                    violations: report
                        .violations
                        .iter()
                        .map(|v| Violation {
                            kind: v.kind,
                            message: eff_redactor.scrub_untrusted_output(&v.message),
                        })
                        .collect(),
                    inconclusive_reason: b_inconc
                        .as_deref()
                        .map(|r| eff_redactor.scrub_untrusted_output(r)),
                    seed_path: b_seed_path,
                });
            }
        }
    }

    let prop_eval = agg_props.evaluate(ran_fault_branches, base.strict_properties);
    all_violations.extend(prop_eval.violations.clone());

    let failed_branches = branch_records.iter().filter(|b| b.status == "fail").count();
    let interesting_branches = branch_records
        .iter()
        .filter(|b| b.status == "interesting")
        .count();

    let multiverse = MultiverseTreeSummary {
        target: base.name.clone(),
        golden_boot_ms,
        snapshot_save_ms: 0,
        vmstate_bytes: 0,
        used_ignore_shared: false,
        total_branches: branch_records.len(),
        failed_branches,
        interesting_branches,
        total_unique_edges: seen_fps.len(),
        scheduler_arm_pulls: arm_pulls,
        branches: branch_records,
        aggregate_properties: agg_props.clone(),
    };

    let partial_coverage_note = if optional_miss_notes.is_empty() {
        None
    } else {
        Some(format!(
            "optional_arms_unfired: {}",
            optional_miss_notes.join(", ")
        ))
    };

    let mut cov = CoverageProof {
        ops_attempted: total_ops_attempted.max(total_ops_committed),
        ops_committed: total_ops_committed,
        nbd_writes_workload: total_nbd_writes,
        barriers_dropped: total_barriers_dropped,
        volatile_bytes_evicted: total_volatile_evicted,
        trace_events_dropped: total_trace_dropped,
        crash_states_evaluated: crash_states_eval,
        crash_states_failed: crash_states_fail,
        faults_injected: total_faults_injected,
        oracle_budget_exceeded: any_oracle_budget_exceeded,
        partial_coverage_note,
        canary_expected: any_canary_expected,
        canary_passed: any_canary_expected && all_canaries_passed,
        receipt_read_verified: any_receipt_read_verified,
        mock_requests_total: total_mock_reqs,
        mock_faults_fired: total_mock_faults,
        mock_log_dropped: total_mock_dropped,
        clock_steps_applied: total_clock_steps,
        cpu_freezes_verified: total_cpu_freezes,
        cpu_throttles_applied: total_cpu_throttles,
        memory_high_events: total_mem_high,
        memory_oom_kills: total_oom_kills,
        nbd_delays_injected: total_nbd_delays,
        net_gray_frames_affected: total_net_gray,
        tcp_mss_clamped: total_tcp_mss,
        tcp_rsts_injected: total_tcp_rsts,
        ..Default::default()
    };
    let mut reqs = CoverageRequirements {
        min_committed_ops: 1,
        require_nbd_writes: true,
        require_crash_states_evaluated: true,
        ..Default::default()
    };
    agg_props.apply_to_coverage(&prop_eval, ran_fault_branches, &mut cov, &mut reqs);

    let explicit_inconc = if !all_violations.is_empty() {
        None
    } else if let Some(fatal) = first_fatal_inconc {
        Some(fatal)
    } else if ran_fault_branches && passed_fault_branches == 0 {
        Some(
            "0 fault branches completed cleanly (all scheduled cluster hunt arms were inconclusive)"
                .to_string(),
        )
    } else {
        None
    };

    let repro_cmd = first_seed_path.as_ref().map(|p| {
        let qp = shell_quote_if_needed(p);
        if first_disks_path.is_some() {
            format!("nemesis replay {qp} --exact-disk")
        } else {
            format!("nemesis replay {qp}")
        }
    });
    let verify_fix_cmd = first_seed_path.as_ref().map(|p| {
        let qp = shell_quote_if_needed(p);
        if let Some(sha) = &first_seed_sha256 {
            format!("nemesis verify-fix {qp} --config <nemesis.toml> --expect-seed-sha256 {sha}")
        } else {
            format!("nemesis verify-fix {qp} --config <nemesis.toml>")
        }
    });

    let (verdict, _) = TrialVerdict::finalize(
        base.name.clone(),
        base.accel,
        base.fs_type,
        total_start.elapsed().as_millis() as u64,
        Some("cluster_hunt".to_string()),
        all_violations,
        explicit_inconc,
        cov,
        &reqs,
        ArtifactPaths {
            bug_seed: first_seed_path.clone(),
            exact_disk_patch: first_disks_path.clone(),
            seed_sha256: first_seed_sha256,
            config_sha256: base.config_sha256.clone(),
            repro_cmd,
            verify_fix_cmd,
            ..Default::default()
        },
        None,
    );

    let mut mv_val = serde_json::to_value(&multiverse)?;
    eff_redactor.scrub_json_value(&mut mv_val);
    write_bytes_atomic(
        &cfg.out_dir.join("multiverse.json"),
        serde_json::to_string_pretty(&mv_val)?.as_bytes(),
    )?;
    let mut prop_val = serde_json::to_value(&agg_props)?;
    eff_redactor.scrub_json_value(&mut prop_val);
    write_bytes_atomic(
        &cfg.out_dir.join("properties.json"),
        serde_json::to_string_pretty(&prop_val)?.as_bytes(),
    )?;
    write_verdict_json_atomic(&cfg.out_dir.join("verdict.json"), &verdict, &eff_redactor)?;
    write_check_md_atomic(&cfg.out_dir.join("check.md"), &verdict, &eff_redactor)?;

    let disk_diff = if let Some(diff_seed) = first_diff_seed_path.as_deref() {
        match crate::diff::run_seed_diff(
            assets,
            &effective_base_disk,
            diff_seed,
            &crate::diff::DiffOptions {
                accel_override: Some(base.accel),
                crashed_only: false,
            },
            &eff_redactor,
        )
        .await
        {
            Ok(rep) => {
                if let Err(e) = crate::diff::write_diff_json_atomic(
                    &cfg.out_dir.join("diff.json"),
                    &rep,
                    &eff_redactor,
                ) {
                    eprintln!(
                        "nemesis hunt (cluster): warning: failed writing diff.json: {}",
                        eff_redactor.scrub_untrusted_output(&format!("{e:#}"))
                    );
                }
                Some(rep)
            }
            Err(e) => {
                eprintln!(
                    "nemesis hunt (cluster): warning: auto forensic diff skipped: {}",
                    eff_redactor.scrub_untrusted_output(&format!("{e:#}"))
                );
                None
            }
        }
    } else {
        None
    };

    let html_path = cfg
        .report_out
        .clone()
        .unwrap_or_else(|| cfg.out_dir.join("hunt.html"));
    let html_input = HtmlReportInput {
        title: format!("Nemesis Multiverse Hunt — {}", base.name),
        verdict: Some(verdict.clone()),
        multiverse: Some(multiverse.clone()),
        properties: Some(agg_props),
        timeline,
        check_md: Some(verdict.render_check_md(&eff_redactor)),
        disk_diff,
    };
    write_html_report_atomic(&html_path, &html_input, &eff_redactor)?;

    let mut report = ClusterHuntReport {
        verdict,
        multiverse,
        report_html_path: Some(html_path.display().to_string()),
    };
    let mut rep_val = serde_json::to_value(&report)?;
    eff_redactor.scrub_json_value(&mut rep_val);
    if let Ok(scrubbed) = serde_json::from_value::<ClusterHuntReport>(rep_val) {
        report = scrubbed;
    }
    Ok(report)
}

async fn join_all_vec<F, T>(futs: Vec<F>) -> Vec<Result<T>>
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(id: u8) -> ClusterNodeSpec {
        ClusterNodeSpec {
            id,
            name: format!("node{id}"),
            tools_img: "/tmp/app.tools.img".to_string(),
            tools_sha256: Some("aaaa".to_string()),
            erofs_img: None,
            erofs_sha256: None,
            program: "bin/app".to_string(),
            args: vec![
                "--id".to_string(),
                "{{node_id}}".to_string(),
                "--listen".to_string(),
                "{{node_ip}}:8080".to_string(),
                "--peers".to_string(),
                "{{peer_ips}}".to_string(),
            ],
            env: BTreeMap::from([("ALL".to_string(), "{{cluster_ips}}".to_string())]),
            working_dir: String::new(),
            user: String::new(),
            data_mounts: Vec::new(),
            port: Some(8080),
            health: Some("GET /healthz".to_string()),
            ready_cmd: None,
            ready_timeout_ms: None,
            memory_mb: 256,
            vcpus: 1,
            monotonic_offset_ms: None,
            mocks: Vec::new(),
        }
    }

    #[test]
    fn template_expansion_renders_cluster_and_peer_ips() {
        let nodes = vec![sample_node(1), sample_node(2), sample_node(3)];
        assert_eq!(
            render_node_template(
                "{{node_id}}:{{node_ip}}|{{peer_ips}}|{{cluster_ips}}|{{node_count}}",
                &nodes[0],
                &nodes
            ),
            "1:10.77.0.1|10.77.0.2,10.77.0.3|10.77.0.1,10.77.0.2,10.77.0.3|3"
        );
    }

    #[test]
    fn preset_clock_spike_360s_and_node_count_validation() {
        let sched = preset_cluster_byo_schedule("clock-spike-360s", 9360, &[1, 2, 3, 4]).unwrap();
        assert_eq!(sched.net_seed, 9360);
        assert_eq!(sched.faults.len(), 2);
        assert!(preset_cluster_byo_schedule("split-brain", 1, &[1]).is_err());
        assert!(preset_cluster_byo_schedule("asym-partition", 1, &[1, 2]).is_err());
        assert!(preset_cluster_byo_schedule("gray-link-quorum", 1, &[1]).is_err());
    }

    #[test]
    fn seed_workload_hash_fails_closed_and_locks_artifacts_and_env_values() {
        let mut seed = ClusterByoSeed {
            schema_version: SCHEMA_VERSION,
            kind: "cluster_byo_seed".to_string(),
            nemesis_version: "0.6.0".to_string(),
            name: "demo-cluster".to_string(),
            nodes: vec![sample_node(1), sample_node(2)],
            client_node: 10,
            client_memory_mb: 192,
            client_tools_img: None,
            client_tools_sha256: Some("9999".into()),
            client_erofs_img: None,
            client_erofs_sha256: None,
            client_working_dir: String::new(),
            client_user: String::new(),
            settle_ms: 1000,
            data_disk_img: None,
            byo: Some(ByoWorkloadSpec {
                workload_cmd: vec!["sh".into(), "/mnt/tools/scripts/w.sh".into()],
                verify_cmd: vec!["sh".into(), "/mnt/tools/scripts/v.sh".into()],
                exec_in: "auto".into(),
                scripts_dir: Some("scripts".into()),
                min_receipts: 1,
                min_nbd_writes: 1,
                min_barriers: 1,
                pre_crash_verify: false,
                workload_timeout_ms: 30_000,
                verify_timeout_ms: 15_000,
                env: BTreeMap::new(),
            }),
            fuzz: None,
            byo_scripts_sha256: Some("1234".into()),
            fault_schedule: preset_cluster_byo_schedule("split-brain", 7, &[1, 2]).unwrap(),
            properties: None,
            accel: VmAccel::Kvm,
            fs_type: FsType::Ext4,
            base_disk_sha256: "bbbb".into(),
            expected_failure: ClusterFailureSignature {
                violation_kinds: vec![ViolationKind::VerifyCmdFailed],
                offending_key: None,
                witness_op_ids: vec![],
                digest_sha256: "cccc".into(),
            },
            summary: ClusterByoRunDigest {
                receipts_captured: 2,
                ambiguous_captured: 0,
                markers_seen: 1,
                faults_executed: 2,
                fuzz_ops_executed: 0,
                fuzz_ops_committed: 0,
                boot_wall_ms: 400,
                total_wall_ms: 2000,
                switch_stats: NetSwitchStats::default(),
                node_crash_disk_sha_prefixes: BTreeMap::new(),
                frozen_by_barrier_nodes: vec![],
            },
            exact_disks_patch_file: None,
            exact_disk_byo_receipts: vec![],
            exact_disk_byo_ambiguous: vec![],
            fuzz_history: vec![],
            needs_env: vec![],
            config_sha256: Some("dddd".into()),
            workload_sha256: None,
            live_committed_count: Some(2),
        };
        // Missing workload_sha256 MUST fail closed!
        assert!(seed.verify_workload_integrity().is_err());

        let h1 = seed.compute_workload_sha256().unwrap();
        seed.workload_sha256 = Some(h1.clone());
        seed.verify_workload_integrity().unwrap();

        // Tampering tools_sha256 must fail!
        let mut s2 = seed.clone();
        s2.nodes[0].tools_sha256 = Some("0000".into());
        assert!(s2.verify_workload_integrity().is_err());

        // Tampering non-secret env value must fail!
        let mut s3 = seed.clone();
        s3.nodes[0].env.insert("ALL".into(), "tampered".into());
        assert!(s3.verify_workload_integrity().is_err());

        // Tampering client_tools_sha256 must fail!
        let mut s4 = seed.clone();
        s4.client_tools_sha256 = Some("0000".into());
        assert!(s4.verify_workload_integrity().is_err());

        // Normalizing monotonic_offset_ms = Some(0) vs None keeps identical hash!
        let mut s5 = seed.clone();
        s5.nodes[0].monotonic_offset_ms = Some(0);
        assert_eq!(s5.compute_workload_sha256().unwrap(), h1);

        // `tcp-rst-storm` and `gray-link-quorum` presets require >= 2 nodes and impair ALL
        // bidirectional server peer pairs (2 nodes -> 3 faults; 3 nodes -> 7 faults).
        let rst2 = preset_cluster_byo_schedule("tcp-rst-storm", 99, &[1, 2]).unwrap();
        assert_eq!(rst2.faults.len(), 3);
        let rst3 = preset_cluster_byo_schedule("tcp-rst-storm", 99, &[1, 2, 3]).unwrap();
        assert_eq!(rst3.faults.len(), 7);
        let gray3 = preset_cluster_byo_schedule("gray-link-quorum", 99, &[1, 2, 3]).unwrap();
        assert_eq!(gray3.faults.len(), 7);
        assert!(preset_cluster_byo_schedule("tcp-rst-storm", 99, &[1]).is_err());
        assert_eq!(eligible_cluster_hunt_presets(3).len(), 13);
        assert_eq!(eligible_cluster_hunt_presets(2).len(), 12);
        // Priority-ranked UCB1 priors place split-brain & power-cut-leader at the front.
        assert!(cluster_hunt_arm_prior("split-brain") > cluster_hunt_arm_prior("power-cut-leader"));
        assert!(cluster_hunt_arm_prior("power-cut-leader") > cluster_hunt_arm_prior("oom-node"));
    }
}
