//! Sealed `TrialVerdict` / `CoverageProof` contract (`RC-B`) & native ICM `check.md` emitter.
//!
//! No execution path can mint `VerdictStatus::Pass` without passing EVERY soundness precondition
//! (zero NBD volatile evictions, zero dropped barriers/trace events, non-zero committed ops &
//! disk writes when required, armed faults/freezes actually fired, oracle budget within bounds,
//! and KVM/TCG accelerator parity).

use crate::oracle::Violation;
use crate::redact::{cap_utf8_bytes, Redactor};
use crate::schema::{FsType, SCHEMA_VERSION};
use anyhow::{Context, Result};
use nemesis_vm::VmAccel;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Maximum byte budget for ICM `check.md` (`<= 6144 B` / `< 1.5k` tokens).
pub const MAX_CHECK_MD_BYTES: usize = 6144;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    Pass,
    Fail,
    Inconclusive,
    HarnessError,
}

impl VerdictStatus {
    pub fn exit_code(self) -> u8 {
        match self {
            VerdictStatus::Pass => 0,
            VerdictStatus::HarnessError => 1,
            VerdictStatus::Fail => 2,
            VerdictStatus::Inconclusive => 3,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            VerdictStatus::Pass => "pass",
            VerdictStatus::Fail => "fail",
            VerdictStatus::Inconclusive => "inconclusive",
            VerdictStatus::HarnessError => "harness_error",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageProof {
    pub ops_attempted: u64,
    pub ops_committed: u64,
    pub nbd_writes_workload: u64,
    pub barriers_captured: usize,
    pub barriers_evaluated: usize,
    pub barriers_dropped: u64,
    pub volatile_bytes_evicted: u64,
    pub trace_events_dropped: u64,
    pub crash_states_evaluated: usize,
    pub crash_states_failed: usize,
    #[serde(default)]
    pub faults_expected: bool,
    #[serde(default)]
    pub faults_injected: u64,
    #[serde(default)]
    pub freeze_expected: bool,
    #[serde(default)]
    pub frozen_by_barrier: bool,
    #[serde(default)]
    pub torn_required: bool,
    #[serde(default)]
    pub volatile_ops_torn: usize,
    #[serde(default)]
    pub oracle_budget_exceeded: bool,
    #[serde(default)]
    pub fiemap_quirk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_coverage_note: Option<String>,
    /// Number of barriers in the anchored causal window (verify-fix).
    #[serde(default)]
    pub anchored_window_captured: usize,
    /// Number of barriers actually evaluated from the anchored causal window.
    #[serde(default)]
    pub anchored_window_evaluated: usize,
    /// Number of multi-page (>4 KiB) volatile ops observed in the evaluated window (`None` = legacy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_multipage_ops: Option<usize>,
    /// Number of FUA writes observed inside the evaluated window.
    #[serde(default)]
    pub fua_writes_in_window: u64,
    /// Whether the candidate artifact SHA-256 differs from the failing seed (`Some(false)` = identical binary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_changed: Option<bool>,
    /// Whether a BYO Anti-Tautology Blank-Disk / Phantom-Receipt Canary was required on this run.
    #[serde(default)]
    pub canary_expected: bool,
    /// Whether the BYO Anti-Tautology Canary passed (blank disk + phantom receipt rejected).
    #[serde(default)]
    pub canary_passed: bool,
    /// Whether `verify_cmd` actually opened `$NEMESIS_RECEIPT` (`inotify IN_OPEN`).
    #[serde(default)]
    pub receipt_read_verified: bool,
    /// Total requests received by declarative `[[service.mocks]]` servers during workload.
    #[serde(default)]
    pub mock_requests_total: u64,
    /// Total fault rules fired by declarative `[[service.mocks]]` servers during workload.
    #[serde(default)]
    pub mock_faults_fired: u64,
    /// Number of mock effect records dropped past the 4096-entry log cap.
    #[serde(default)]
    pub mock_log_dropped: u64,
    // --- v0.5 (Schema v3) Property Assertions & Live Chaos Coverage ---
    /// Total declared properties (`[[properties.expect]]` + runtime `catalog` declarations).
    #[serde(default)]
    pub properties_declared: usize,
    /// Number of `always` / `always_or_unreachable` properties that failed at least once.
    #[serde(default)]
    pub properties_always_failed: usize,
    /// Number of declared `always` properties evaluated 0 times across the entire campaign.
    #[serde(default)]
    pub properties_always_unevaluated: usize,
    /// Number of `sometimes` / `reachable` properties satisfied at least once.
    #[serde(default)]
    pub properties_sometimes_met: usize,
    /// Number of `sometimes` properties never satisfied across the aggregate campaign.
    #[serde(default)]
    pub properties_sometimes_unmet: usize,
    /// Number of declared `reachable` properties never reached across the aggregate campaign.
    #[serde(default)]
    pub properties_reachable_missed: usize,
    /// Number of property events dropped due to cap overflow, malformed JSONL, or file truncation.
    #[serde(default)]
    pub properties_dropped: u64,
    /// Identifiers of unmet `sometimes` / `reachable` or unevaluated `always` properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmet_property_ids: Vec<String>,
    /// Number of wall-clock steps/skews applied inside guests.
    #[serde(default)]
    pub clock_steps_applied: u64,
    /// Number of verified cgroup freezes (`frozen 1`) or QMP vCPU pauses executed.
    #[serde(default)]
    pub cpu_freezes_verified: u64,
    /// Number of cgroup v2 `cpu.max` CPU throttles applied.
    #[serde(default)]
    pub cpu_throttles_applied: u64,
    /// Number of kernel `memory.events` `high` throttle events observed.
    #[serde(default)]
    pub memory_high_events: u64,
    /// Number of kernel `memory.events` `oom_kill` events observed.
    #[serde(default)]
    pub memory_oom_kills: u64,
    /// Number of NBD operations delayed/hung/throttled by slow-disk gray chaos.
    #[serde(default)]
    pub nbd_delays_injected: u64,
    /// Number of Ethernet frames delayed/burst-dropped/rate-limited by `nemesis-net` gray links.
    #[serde(default)]
    pub net_gray_frames_affected: u64,
    /// Number of TCP SYN/SYN-ACK frames rewritten by `mss_clamp`.
    #[serde(default)]
    pub tcp_mss_clamped: u64,
    /// Number of synthetic RFC-5961 mid-flight TCP RSTs injected.
    #[serde(default)]
    pub tcp_rsts_injected: u64,
    /// Number of independent live-chaos verification attempts executed (`verify-fix` anti-flake).
    #[serde(default)]
    pub live_verify_attempts: u32,
}

#[derive(Debug, Clone, Default)]
pub struct CoverageRequirements {
    pub min_committed_ops: u64,
    pub require_nbd_writes: bool,
    /// Optional higher floor on workload NBD writes (defaults to 1 when `require_nbd_writes` is true).
    pub min_nbd_writes: u64,
    /// Optional minimum NBD pre-flush barriers required for `Pass`.
    pub min_barriers: usize,
    pub require_crash_states_evaluated: bool,
    pub require_faults_fired: bool,
    pub require_freeze_hit: bool,
    pub require_torn_ops: bool,
    /// Require 100% of `anchored_window_captured` barriers to be evaluated (zero subsampling).
    pub require_exhaustive_window: bool,
    /// Refuse flaky `Pass` when `artifact_changed == Some(false)` (identical binary SHA-256).
    pub require_artifact_changed: bool,
    /// Require BYO Anti-Tautology Blank-Disk + Phantom-Receipt Canaries to pass.
    pub require_canary_passed: bool,
    /// Require `verify_cmd` to have opened `$NEMESIS_RECEIPT` (`inotify IN_OPEN`).
    pub require_receipt_read: bool,
    /// Require configured `[[service.mocks]]` servers to have received at least 1 request.
    pub require_mock_exercised: bool,
    /// Require configured `[[service.mocks]]` fault rules to have fired at least once.
    pub require_mock_faults_fired: bool,
    /// Optional `(seed_accel, replay_accel, phase_label)` parity check refusing silent KVM↔TCG downgrades.
    pub accel_parity: Option<(VmAccel, VmAccel, String)>,
    // --- v0.5 (Schema v3) Property & Live Chaos Soundness Gates ---
    /// Aggregate-campaign gate: refuse `Pass` if any declared `always` property was evaluated 0 times.
    pub require_all_always_evaluated: bool,
    /// Aggregate-campaign gate: refuse `Pass` if any `sometimes` or `reachable` property was never met.
    pub require_all_sometimes_met: bool,
    /// Refuse `Pass` if clock chaos was armed but applied 0 times.
    pub require_clock_chaos_fired: bool,
    /// Refuse `Pass` if CPU freeze/throttle chaos was armed but verified 0 times.
    pub require_cpu_chaos_fired: bool,
    /// Refuse `Pass` if memory soft-pressure was armed but kernel recorded 0 `high` events.
    pub require_memory_pressure_fired: bool,
    /// Refuse `Pass` if OOMKill chaos was armed but kernel recorded 0 `oom_kill` events.
    pub require_memory_oom_fired: bool,
    /// Refuse `Pass` if slow-disk NBD chaos was armed but delayed 0 ops.
    pub require_slow_disk_fired: bool,
    /// Refuse `Pass` if `nemesis-net` gray-link chaos was armed but affected 0 frames.
    pub require_net_gray_fired: bool,
    /// Refuse `Pass` if L4 TCP `mss_clamp` / `midflight_rst` was armed but fired 0 times.
    pub require_tcp_chaos_fired: bool,
    /// Live-chaos `verify-fix` anti-flake gate: minimum independent live attempts required (`0` = disabled).
    pub min_live_verify_attempts: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArtifactPaths {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bug_seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_disk_patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_jsonl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_fix_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
}

/// Sealed proof token — private field ensures `PassProof` can ONLY be minted inside `TrialVerdict::finalize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassProof {
    _sealed: (),
}

/// Canonical machine-readable verdict shared across every Nemesis command and serialized as `verdict.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialVerdict {
    pub schema_version: u32,
    pub status: VerdictStatus,
    pub exit_code: u8,
    pub target: String,
    pub accel: VmAccel,
    #[serde(default)]
    pub fs_type: FsType,
    pub wall_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_phase: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<Violation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inconclusive_reason: Option<String>,
    pub coverage: CoverageProof,
    #[serde(default)]
    pub artifacts: ArtifactPaths,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_tail: Option<String>,
}

impl TrialVerdict {
    /// Single sealed constructor evaluating violations AND all soundness preconditions (`RC-B`).
    /// Returns `(TrialVerdict, Option<PassProof>)` where `PassProof` is `Some` iff `status == Pass`.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize(
        target: impl Into<String>,
        accel: VmAccel,
        fs_type: FsType,
        wall_ms: u64,
        failing_phase: Option<String>,
        violations: Vec<Violation>,
        explicit_inconclusive: Option<String>,
        coverage: CoverageProof,
        reqs: &CoverageRequirements,
        artifacts: ArtifactPaths,
        stderr_tail: Option<String>,
    ) -> (Self, Option<PassProof>) {
        let target = target.into();

        // 1. Genuine application/storage violations ALWAYS fail (`VerdictStatus::Fail`, exit 2).
        // `explicit_inconclusive` (e.g. MisconfiguredDataMount or sampling shortfall) can NEVER
        // downgrade or hide real application violations.
        if !violations.is_empty() {
            let v = Self {
                schema_version: SCHEMA_VERSION,
                status: VerdictStatus::Fail,
                exit_code: VerdictStatus::Fail.exit_code(),
                target,
                accel,
                fs_type,
                wall_ms,
                failing_phase,
                violations,
                inconclusive_reason: None,
                coverage,
                artifacts,
                stderr_tail,
            };
            return (v, None);
        }

        // 2. Enforce EVERY soundness precondition before allowing `VerdictStatus::Pass`.
        let inconclusive_reason = explicit_inconclusive
            .or_else(|| check_preconditions(&coverage, reqs));

        if let Some(reason) = inconclusive_reason {
            let v = Self {
                schema_version: SCHEMA_VERSION,
                status: VerdictStatus::Inconclusive,
                exit_code: VerdictStatus::Inconclusive.exit_code(),
                target,
                accel,
                fs_type,
                wall_ms,
                failing_phase,
                violations,
                inconclusive_reason: Some(reason),
                coverage,
                artifacts,
                stderr_tail,
            };
            return (v, None);
        }

        let v = Self {
            schema_version: SCHEMA_VERSION,
            status: VerdictStatus::Pass,
            exit_code: VerdictStatus::Pass.exit_code(),
            target,
            accel,
            fs_type,
            wall_ms,
            failing_phase: None,
            violations: Vec::new(),
            inconclusive_reason: None,
            coverage,
            artifacts,
            stderr_tail,
        };
        (v, Some(PassProof { _sealed: () }))
    }

    /// Construct a `HarnessError` (`exit 1`) verdict for QEMU/asset/TOML/runtime errors.
    pub fn harness_error(
        target: impl Into<String>,
        accel: VmAccel,
        wall_ms: u64,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            status: VerdictStatus::HarnessError,
            exit_code: VerdictStatus::HarnessError.exit_code(),
            target: target.into(),
            accel,
            fs_type: FsType::Ext4,
            wall_ms,
            failing_phase: None,
            violations: Vec::new(),
            inconclusive_reason: Some(reason.into()),
            coverage: CoverageProof::default(),
            artifacts: ArtifactPaths::default(),
            stderr_tail: None,
        }
    }

    pub fn is_pass(&self) -> bool {
        self.status == VerdictStatus::Pass
    }

    pub fn is_inconclusive(&self) -> bool {
        self.status == VerdictStatus::Inconclusive
    }

    /// Render a compact, scrubbed ICM `check.md` (`<= 6144 B`, `< 1.5k` tokens).
    /// Line 1 obeys the strict ICM `## Check` grammar:
    /// - `pass`
    /// - `fail: violation: <ViolationKind> @ <phase> (<msg <=140B>)`
    /// - `fail: inconclusive: <reason <=140B>`
    /// - `fail: harness_error: <reason <=140B>`
    pub fn render_check_md(&self, redactor: &Redactor) -> String {
        let line1 = match self.status {
            VerdictStatus::Pass => "pass".to_string(),
            VerdictStatus::Fail => {
                let (kind, msg) = self
                    .violations
                    .first()
                    .map(|v| (format!("{:?}", v.kind), v.message.as_str()))
                    .unwrap_or_else(|| ("Violation".to_string(), "durability violation detected"));
                let phase = self.failing_phase.as_deref().unwrap_or("recovery");
                let clean_msg = single_line(&redactor.scrub_untrusted_output(msg));
                format!(
                    "fail: violation: {kind} @ {phase} ({})",
                    cap_utf8_bytes(&clean_msg, 140)
                )
            }
            VerdictStatus::Inconclusive => {
                let reason = self
                    .inconclusive_reason
                    .as_deref()
                    .unwrap_or("coverage precondition not met");
                let clean = single_line(&redactor.scrub_untrusted_output(reason));
                format!("fail: inconclusive: {}", cap_utf8_bytes(&clean, 140))
            }
            VerdictStatus::HarnessError => {
                let reason = self
                    .inconclusive_reason
                    .as_deref()
                    .unwrap_or("harness execution failed");
                let clean = single_line(&redactor.scrub_untrusted_output(reason));
                format!("fail: harness_error: {}", cap_utf8_bytes(&clean, 140))
            }
        };

        let mut md = String::with_capacity(2048);
        md.push_str(&line1);
        if let Some(seed_sha) = &self.artifacts.seed_sha256 {
            md.push_str("\nseed_sha256: ");
            md.push_str(&single_line(&redactor.scrub_text(seed_sha)));
        }
        md.push_str("\n\n## Verdict\n");
        md.push_str(&format!(
            "- status: {} | exit_code: {} | schema: {} | target: {} | accel: {:?} | fs: {:?} | wall_ms: {}\n",
            self.status.as_str(),
            self.exit_code,
            self.schema_version,
            redactor.scrub_text(&self.target),
            self.accel,
            self.fs_type,
            self.wall_ms
        ));
        md.push_str(&format!(
            "- coverage: committed={}/{} nbd_writes={} barriers={}/{} dropped={} evicted_bytes={} trace_dropped={} crash_states={} failed={} fiemap_quirk={}\n",
            self.coverage.ops_committed,
            self.coverage.ops_attempted,
            self.coverage.nbd_writes_workload,
            self.coverage.barriers_evaluated,
            self.coverage.barriers_captured,
            self.coverage.barriers_dropped,
            self.coverage.volatile_bytes_evicted,
            self.coverage.trace_events_dropped,
            self.coverage.crash_states_evaluated,
            self.coverage.crash_states_failed,
            self.coverage.fiemap_quirk
        ));
        if let Some(note) = &self.coverage.partial_coverage_note {
            md.push_str(&format!(
                "- partial_coverage: {}\n",
                single_line(&redactor.scrub_text(note))
            ));
        }
        if let Some(reason) = &self.inconclusive_reason {
            md.push_str(&format!(
                "- reason: {}\n",
                cap_utf8_bytes(&single_line(&redactor.scrub_untrusted_output(reason)), 300)
            ));
        }

        if !self.violations.is_empty() {
            md.push_str("\n## Violations\n");
            let phase = self.failing_phase.as_deref().unwrap_or("recovery");
            for v in self.violations.iter().take(6) {
                let clean = single_line(&redactor.scrub_untrusted_output(&v.message));
                md.push_str(&format!(
                    "- `{:?}` [{}]: {}\n",
                    v.kind,
                    phase,
                    cap_utf8_bytes(&clean, 480)
                ));
            }
        }

        let has_artifacts = self.artifacts.bug_seed.is_some()
            || self.artifacts.exact_disk_patch.is_some()
            || self.artifacts.trace_jsonl.is_some()
            || self.artifacts.repro_cmd.is_some()
            || self.artifacts.verify_fix_cmd.is_some();
        if has_artifacts {
            md.push_str("\n## Artifacts\n");
            if let Some(p) = &self.artifacts.bug_seed {
                md.push_str(&format!("- bug_seed: `{}`\n", redactor.scrub_text(p)));
            }
            if let Some(p) = &self.artifacts.exact_disk_patch {
                md.push_str(&format!("- exact_disk_patch: `{}`\n", redactor.scrub_text(p)));
            }
            if let Some(p) = &self.artifacts.trace_jsonl {
                md.push_str(&format!("- trace_jsonl: `{}`\n", redactor.scrub_text(p)));
            }
            if let Some(c) = &self.artifacts.repro_cmd {
                md.push_str(&format!("- repro: `{}`\n", redactor.scrub_text(c)));
            }
            if let Some(c) = &self.artifacts.verify_fix_cmd {
                md.push_str(&format!("- verify_fix: `{}`\n", redactor.scrub_text(c)));
            }
        }

        if let Some(stderr) = &self.stderr_tail {
            let clean = redactor.scrub_untrusted_output(stderr);
            let lines: Vec<&str> = clean.lines().collect();
            let start = lines.len().saturating_sub(25);
            let tail = cap_utf8_bytes(&lines[start..].join("\n"), 1500);
            if !tail.trim().is_empty() {
                md.push_str("\n## Stderr Tail\n```text\n");
                md.push_str(&tail);
                if !tail.ends_with('\n') {
                    md.push('\n');
                }
                md.push_str("```\n");
            }
        }

        if md.len() > MAX_CHECK_MD_BYTES {
            let mut capped = cap_utf8_bytes(&md, MAX_CHECK_MD_BYTES - 1);
            capped.push('\n');
            return capped;
        }
        md
    }
}

fn check_preconditions(cov: &CoverageProof, reqs: &CoverageRequirements) -> Option<String> {
    if let Some((seed_accel, run_accel, phase)) = &reqs.accel_parity {
        if seed_accel.is_tcg() != run_accel.is_tcg() {
            return Some(format!(
                "seed failed at {phase} under {seed_accel:?} but replay is running under {run_accel:?} (KVM vs TCG parity mismatch); re-run on matching accelerator or use --exact-disk"
            ));
        }
    }
    if cov.volatile_bytes_evicted > 0 {
        return Some(format!(
            "volatile writeback cache exceeded 128 MiB cap ({} bytes evicted into durable before flush); reduce workload size so unflushed loss cannot be masked",
            cov.volatile_bytes_evicted
        ));
    }
    if cov.barriers_dropped > 0 {
        return Some(format!(
            "{} NBD pre-flush barriers were dropped due to memory cap; reduce workload size so crash coverage is complete",
            cov.barriers_dropped
        ));
    }
    if cov.trace_events_dropped > 0 {
        return Some(format!(
            "{} NBD trace events were dropped past 100,000 cap; reduce workload length for complete forensics",
            cov.trace_events_dropped
        ));
    }
    if cov.oracle_budget_exceeded {
        return Some(
            "oracle search budget exceeded (e.g. Porcupine linearizability state cap); result is inconclusive"
                .to_string(),
        );
    }
    if cov.ops_committed < reqs.min_committed_ops {
        return Some(format!(
            "only {}/{} minimum committed ops completed before crash",
            cov.ops_committed, reqs.min_committed_ops
        ));
    }
    if reqs.require_nbd_writes {
        let floor = reqs.min_nbd_writes.max(1);
        if cov.nbd_writes_workload < floor {
            return Some(format!(
                "MisconfiguredDataMount: service committed {} ops but wrote only {}/{} required NBD writes to the data disk (ensure data lives under /mnt/data)",
                cov.ops_committed, cov.nbd_writes_workload, floor
            ));
        }
    }
    if reqs.min_barriers > 0 && cov.barriers_captured < reqs.min_barriers {
        return Some(format!(
            "only {}/{} minimum NBD pre-flush barriers captured during workload (target may never call fsync/fdatasync)",
            cov.barriers_captured, reqs.min_barriers
        ));
    }
    if reqs.require_canary_passed && cov.canary_expected && !cov.canary_passed {
        return Some(
            "TAUTOLOGICAL_VERIFY_CMD: anti-tautology blank-disk or phantom-receipt canary did not pass"
                .to_string(),
        );
    }
    if reqs.require_receipt_read && !cov.receipt_read_verified {
        return Some(
            "RECEIPT_NOT_READ: verify_cmd never opened $NEMESIS_RECEIPT (inotify IN_OPEN=false)"
                .to_string(),
        );
    }
    if cov.mock_log_dropped > 0 {
        return Some(format!(
            "MOCK_LOG_OVERFLOW: {} mock effect records were dropped past the 4096-entry cap",
            cov.mock_log_dropped
        ));
    }
    if reqs.require_mock_exercised && cov.mock_requests_total == 0 {
        return Some(
            "MOCK_UNUSED: [[service.mocks]] configured but received 0 requests during workload"
                .to_string(),
        );
    }
    if reqs.require_mock_faults_fired && cov.mock_faults_fired == 0 {
        return Some(
            "MOCK_FAULT_NEVER_FIRED: [[service.mocks]] fault rule never fired during workload"
                .to_string(),
        );
    }
    if reqs.require_crash_states_evaluated
        && cov.crash_states_evaluated == 0
        && cov.barriers_evaluated == 0
    {
        return Some("0 crash states or NBD barriers were evaluated".to_string());
    }
    if reqs.require_faults_fired && cov.faults_expected && cov.faults_injected == 0 {
        return Some(
            "armed NBD fault_schedule injected 0 faults during workload (write/flush target never reached)"
                .to_string(),
        );
    }
    if reqs.require_freeze_hit && cov.freeze_expected && !cov.frozen_by_barrier {
        return Some(
            "armed freeze_before_flush barrier never fired before workload completed".to_string(),
        );
    }
    if reqs.require_torn_ops
        && cov.torn_required
        && cov.window_multipage_ops.is_none_or(|n| n > 0)
        && cov.volatile_ops_torn == 0
    {
        return Some(
            "required TornWrite4K policy tore 0 volatile ops during crash evaluation".to_string(),
        );
    }
    if reqs.require_exhaustive_window
        && cov.anchored_window_evaluated < cov.anchored_window_captured
    {
        return Some(format!(
            "anchored causal barrier window incomplete ({}/{} evaluated); refusing partial-window PASS",
            cov.anchored_window_evaluated, cov.anchored_window_captured
        ));
    }
    if reqs.require_artifact_changed && cov.artifact_changed == Some(false) {
        return Some(
            "candidate artifact SHA-256 matches failing seed — refusing flaky PASS".to_string(),
        );
    }
    if cov.properties_dropped > 0 {
        return Some(format!(
            "PROPERTIES_DROPPED: {} property events were dropped, malformed, or truncated past cap",
            cov.properties_dropped
        ));
    }
    if reqs.require_all_always_evaluated && cov.properties_always_unevaluated > 0 {
        return Some(format!(
            "PROPERTY_NEVER_EVALUATED: {} declared `always` properties were evaluated 0 times ({:?})",
            cov.properties_always_unevaluated, cov.unmet_property_ids
        ));
    }
    if reqs.require_all_sometimes_met
        && (cov.properties_sometimes_unmet > 0 || cov.properties_reachable_missed > 0)
    {
        return Some(format!(
            "PROPERTY_SOMETIMES_UNMET: {} `sometimes` and {} `reachable` properties never triggered ({:?})",
            cov.properties_sometimes_unmet, cov.properties_reachable_missed, cov.unmet_property_ids
        ));
    }
    if reqs.require_clock_chaos_fired && cov.clock_steps_applied == 0 {
        return Some("CLOCK_CHAOS_UNFIRED: armed clock chaos applied 0 steps".to_string());
    }
    if reqs.require_cpu_chaos_fired
        && cov.cpu_freezes_verified == 0
        && cov.cpu_throttles_applied == 0
    {
        return Some(
            "CPU_CHAOS_UNFIRED: armed CPU freeze/throttle chaos verified 0 events".to_string(),
        );
    }
    if reqs.require_memory_pressure_fired
        && cov.memory_high_events == 0
        && cov.memory_oom_kills == 0
    {
        return Some(
            "MEMORY_PRESSURE_UNFIRED: armed memory pressure recorded 0 kernel high/oom events"
                .to_string(),
        );
    }
    if reqs.require_memory_oom_fired && cov.memory_oom_kills == 0 {
        return Some(
            "MEMORY_OOM_UNFIRED: armed OOMKill chaos recorded 0 kernel oom_kill events".to_string(),
        );
    }
    if reqs.require_slow_disk_fired && cov.nbd_delays_injected == 0 {
        return Some(
            "SLOW_DISK_UNFIRED: armed NBD slow-disk/hang/throttle chaos delayed 0 ops".to_string(),
        );
    }
    if reqs.require_net_gray_fired && cov.net_gray_frames_affected == 0 {
        return Some(
            "NET_GRAY_UNFIRED: armed nemesis-net gray-link chaos affected 0 frames".to_string(),
        );
    }
    if reqs.require_tcp_chaos_fired && cov.tcp_mss_clamped == 0 && cov.tcp_rsts_injected == 0 {
        return Some(
            "TCP_CHAOS_UNFIRED: armed L4 TCP mss_clamp/midflight_rst affected 0 packets (single-VM loopback does not traverse nemesis-net)"
                .to_string(),
        );
    }
    if reqs.min_live_verify_attempts > 1 && cov.live_verify_attempts < reqs.min_live_verify_attempts
    {
        return Some(format!(
            "LIVE_VERIFY_ATTEMPTS_INSUFFICIENT: live non-storage verify-fix ran {}/{} required independent attempts",
            cov.live_verify_attempts, reqs.min_live_verify_attempts
        ));
    }
    None
}

fn single_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ").trim().to_string()
}

/// Atomically write ICM `check.md` (tmp file + rename in same directory) so downstream stages
/// never read a partial or stale verdict.
pub fn write_check_md_atomic(path: &Path, verdict: &TrialVerdict, redactor: &Redactor) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create dir {}", parent.display()))?;
        }
    }
    let body = verdict.render_check_md(redactor);
    let tmp = path.with_extension(format!("md.tmp.{}", std::process::id()));
    std::fs::write(&tmp, body.as_bytes())
        .with_context(|| format!("failed to write temporary check file {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("failed to atomically rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

/// Atomically write `verdict.json` scrubbed through `Redactor`.
pub fn write_verdict_json_atomic(
    path: &Path,
    verdict: &TrialVerdict,
    redactor: &Redactor,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut val = serde_json::to_value(verdict)?;
    redactor.scrub_json_value(&mut val);
    let body = serde_json::to_string_pretty(&val)?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::ViolationKind;

    #[test]
    fn sealed_verdict_blocks_false_pass_on_every_precondition() {
        let base_cov = CoverageProof {
            ops_attempted: 8,
            ops_committed: 8,
            nbd_writes_workload: 42,
            barriers_captured: 4,
            barriers_evaluated: 4,
            crash_states_evaluated: 8,
            ..Default::default()
        };
        let base_reqs = CoverageRequirements {
            min_committed_ops: 1,
            require_nbd_writes: true,
            require_crash_states_evaluated: true,
            require_faults_fired: true,
            require_freeze_hit: true,
            require_torn_ops: true,
            ..Default::default()
        };

        // Clean run -> Pass + PassProof
        let (ok, proof) = TrialVerdict::finalize(
            "api",
            VmAccel::Kvm,
            FsType::Ext4,
            1000,
            None,
            vec![],
            None,
            base_cov.clone(),
            &base_reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(ok.status, VerdictStatus::Pass);
        assert_eq!(ok.exit_code, 0);
        assert!(proof.is_some());
        assert_eq!(ok.render_check_md(&Redactor::default()).lines().next(), Some("pass"));

        // Volatile eviction -> Inconclusive (exit 3)
        let mut ev = base_cov.clone();
        ev.volatile_bytes_evicted = 4096;
        let (v, p) = TrialVerdict::finalize(
            "api",
            VmAccel::Kvm,
            FsType::Ext4,
            1000,
            None,
            vec![],
            None,
            ev,
            &base_reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(v.status, VerdictStatus::Inconclusive);
        assert_eq!(v.exit_code, 3);
        assert!(p.is_none());

        // Armed fault never fired -> Inconclusive (exit 3)
        let mut unfired = base_cov.clone();
        unfired.faults_expected = true;
        unfired.faults_injected = 0;
        let (v, p) = TrialVerdict::finalize(
            "api",
            VmAccel::Kvm,
            FsType::Ext4,
            1000,
            None,
            vec![],
            None,
            unfired,
            &base_reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(v.status, VerdictStatus::Inconclusive);
        assert!(p.is_none());

        // Zero NBD writes -> Inconclusive MisconfiguredDataMount (exit 3, NOT exit 2!)
        let mut zero_wr = base_cov.clone();
        zero_wr.nbd_writes_workload = 0;
        let (v, _) = TrialVerdict::finalize(
            "api",
            VmAccel::Kvm,
            FsType::Ext4,
            1000,
            None,
            vec![],
            None,
            zero_wr,
            &base_reqs,
            ArtifactPaths::default(),
            None,
        );
        assert_eq!(v.status, VerdictStatus::Inconclusive);
        assert!(v.inconclusive_reason.unwrap().contains("MisconfiguredDataMount"));

        // Violation -> Fail (exit 2) and line-1 matches ICM grammar + redacts secrets
        let mut redactor = Redactor::new();
        redactor.taint_value("ultra_secret_token_999");
        let (fail_v, fail_p) = TrialVerdict::finalize(
            "api",
            VmAccel::Kvm,
            FsType::Ext4,
            1200,
            Some("live_network".into()),
            vec![Violation {
                kind: ViolationKind::IdempotencyViolation,
                message: "duplicate charge with ultra_secret_token_999".into(),
            }],
            None,
            base_cov,
            &base_reqs,
            ArtifactPaths {
                bug_seed: Some("out/bug.seed".into()),
                ..Default::default()
            },
            Some("stderr leaked Bearer supersecret99".into()),
        );
        assert_eq!(fail_v.status, VerdictStatus::Fail);
        assert_eq!(fail_v.exit_code, 2);
        assert!(fail_p.is_none());
        let md = fail_v.render_check_md(&redactor);
        assert!(md.len() <= MAX_CHECK_MD_BYTES);
        assert!(md.starts_with("fail: violation: IdempotencyViolation @ live_network ("));
        assert!(!md.contains("ultra_secret_token_999"));
        assert!(!md.contains("supersecret99"));
    }
}
