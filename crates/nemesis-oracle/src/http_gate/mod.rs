//! Zero-adapter HTTP Service & Payment Ledger Merge Gate (`[service]` in `nemesis.toml`).
//!
//! Runs unmodified HTTP backend binaries inside rootless microVMs with ZERO Nemesis SDKs or
//! custom stdin/stdout adapters:
//! - Phase 1 (Live Network + Idempotency + NBD Barrier Capture): boots Server VM `1` (`10.77.0.1`)
//!   and Client VM `10` (`10.77.0.10`) over `nemesis-net` (or single-VM loopback under TCG),
//!   seeds accounts, runs deterministic transfers with asymmetric `1 -> 10` response blackholes,
//!   fresh-TCP retries, and concurrent duplicate storms, and captures every `PreFlushBarrier`.
//! - Phase 2 (NBD-Barrier CoW Power-Cut Sweep + Post-Crash Retry): evaluates crashed ext4 disk
//!   states (parallel KVM pool or lean TCG smoke), restarts the unmodified HTTP binary on each
//!   crashed disk, checks conservation / non-negativity / durability / ext4 health, and replays
//!   the last acknowledged `Idempotency-Key` after reboot to kill in-memory idempotency caches.

use crate::artifacts::{compute_file_sha256, normalize_artifact_path_for_seed, ArtifactResolver};
use crate::engine::{
    check_post_fs_health, resolve_confined_rel_path, run_forensic_fiemap_attribution,
    select_base_disk_for_fs, TempDirGuard,
};
use crate::ledger::{
    evaluate_ledger_oracle, BalanceSnapshot, LedgerSpec, TransferAttempt, TransferOutcome,
};
use crate::oracle::{FiemapAttribution, Violation, ViolationKind};
use crate::redact::{
    redact_args_vec, redact_env_map_with_keys, redact_query_string_secrets,
    redact_raw_text_secrets, Redactor,
};
use crate::schema::{
    parse_op_marker_id, BarrierAnchor, CausalTarget, FsType, MIN_SUPPORTED_SCHEMA_VERSION,
    SCHEMA_VERSION,
};
use crate::verdict::{
    write_verdict_json_atomic, ArtifactPaths, CoverageProof, CoverageRequirements, TrialVerdict,
};
use crate::verify_fix::{
    match_barrier_window, VerifyFixConfig, VerifyFixReport, MAX_VERIFY_WINDOW_BARRIERS,
};
use crate::webhook::{
    evaluate_webhook_oracle, json_get_path, parse_webhook_list_json, HttpWebhookWorkloadSpec,
    WebhookAttempt, WebhookListObservation, WebhookOutcome,
};
use anyhow::{bail, ensure, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashPolicy, DurableSnapshot, NbdErrKind,
    NbdFaultMatcher, NbdFaultRule, NbdFaultSchedule, NbdServerHandle, NbdServerOptions,
    Tear4kPattern,
};
use nemesis_net::{NetSwitchConfig, NetSwitchHandle};
use nemesis_protocol::{
    CmdStreamEventKind, CommandExecTarget, ContainerSpec, ContainerVolumeMount, GuestMarkerAction,
    MarkerFence, MockEffectRecord, MockServerSpec,
};
use nemesis_search::{analyze_barrier, analyze_volatile_window};
use nemesis_vm::{ClientOpOutcome, GuestAssets, RunningVm, VmAccel, VmConfig, VmNetConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

mod spec;
mod topology;
mod mocks;
mod ledger;
mod byo;
mod fuzz;
mod replay;
mod webhook;
#[cfg(test)]
mod tests;

pub use spec::*;
pub use topology::*;
pub use ledger::*;
pub use replay::*;
pub(crate) use byo::{
    build_byo_env, build_phantom_receipt_content, evaluate_byo_recovery_candidate,
    format_byo_receipts, resolve_byo_exec_target,
};
pub(crate) use fuzz::evaluate_fuzz_recovery_candidate;
pub(crate) use ledger::evaluate_http_recovery_candidate;
pub(crate) use topology::{
    apply_http_recovery_crash_stage2, build_container_volume_mounts, build_service_redactor,
    build_service_redactor_with_fuzz, classify_http_attempt,
    classify_webhook_attempt,
    clear_http_v05_live_chaos, drain_vm_properties, has_redacted_request_fields,
    parse_method_path, plan_transfers, query_ledger_snapshot, query_ledger_snapshot_via_mux,
    redact_byo_for_seed, redact_fuzz_for_seed, redact_ledger_workload_for_seed,
    redact_service_for_seed, redact_webhook_for_seed, render_template,
    resolve_and_verify_service_disks, sanitize_history_op_for_seed,
    sanitize_transfer_attempt_for_seed, sanitize_webhook_attempt_for_seed, send_http_via_mux,
    send_http_via_vm, start_service_stack_with_mocks, GuestHttpResp, HttpV05Evidence,
    ResolvedServiceDisks,
};
pub(crate) use webhook::{
    evaluate_webhook_recovery_candidate, plan_webhook_events, query_webhook_observation,
};
use byo::*;
use fuzz::*;
use mocks::*;
use webhook::*;
