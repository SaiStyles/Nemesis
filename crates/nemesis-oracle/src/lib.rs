pub mod artifacts;
pub mod cluster;
pub mod cluster_byo;
pub mod diff;
pub mod engine;
pub mod http_gate;
pub mod http_stateful;
pub mod hunt;
pub mod ledger;
pub mod linearizability;
pub mod multiverse;
pub mod oracle;
pub mod properties;
pub mod redact;
pub mod report_html;
pub mod schema;
pub mod shrink;
pub mod verdict;
pub mod verify_fix;
pub mod webhook;

pub use artifacts::{
    compute_file_sha256, normalize_artifact_path_for_seed, strip_any_cache_prefix, ArtifactResolver,
};
pub use cluster::{
    check_cluster_history_file, preset_cluster_schedule, replay_cluster_seed, run_cluster_trial,
    verify_fix_cluster_seed, ClusterDisksSidecar, ClusterFailureSignature, ClusterFaultAction,
    ClusterFaultSchedule, ClusterReplayMode, ClusterReplayResult, ClusterRunDigest, ClusterSeed,
    ClusterTargetSpec, ClusterTopologySpec, ClusterTrialConfig, ClusterTrialReport,
    ClusterWorkloadSpec, FaultTrigger, ScheduledFault,
};
pub use cluster_byo::{
    preset_cluster_byo_schedule, render_node_template, replay_cluster_byo_seed,
    run_cluster_byo_gate, run_cluster_byo_gate_with_redactor, run_cluster_hunt,
    verify_fix_cluster_byo_seed, ClusterByoConfig, ClusterByoFaultSchedule,
    ClusterByoFaultTrigger, ClusterByoReport, ClusterByoRunDigest, ClusterByoScheduledFault,
    ClusterByoSeed, ClusterHuntConfig, ClusterHuntReport, ClusterNodeSpec,
};
pub use diff::{
    build_seed_redactor_for_file, build_seed_redactor_from_value, format_disk_diff_human,
    run_seed_diff, write_diff_json_atomic, ClusterNodeDiskSummary, DiffOptions, DiskDiffReport,
    FileDiffEntry,
};
pub use engine::{
    read_file_capped, replay_seed, replay_seed_with_overrides, resolve_confined_rel_path,
    run_barrier_sweep, run_campaign, run_guided_search, run_trial, select_base_disk_for_fs,
    validate_target_assets, write_bytes_atomic, CampaignConfig, CampaignSummary,
    GuidedSearchConfig, GuidedSearchReport, ReplayMode, ReplayResult, SearchMode, SweepConfig,
    TrialArtifacts,
};
pub use http_gate::{
    cap_jobs_for_memory, replay_http_service_seed, replay_http_service_seed_with_sidecars,
    run_http_service_gate, verify_fix_http_service_seed, ByoReceipt, ByoWorkloadSpec,
    HttpEndpointsSpec, HttpFailureSignature, HttpFaultsSpec, HttpGateConfig, HttpGateReport,
    HttpLedgerWorkloadSpec, HttpReplayResult, HttpServiceSeed, HttpServiceSpec, HttpSidecarSpec,
};
pub use http_stateful::{
    classify_http_stateful_outcome, classify_http_stateful_outcome_for_driver,
    evaluate_http_stateful_history, generate_http_stateful_plan, make_verifiable_value,
    verify_value_integrity, HttpStatefulFuzzSpec, PlannedHttpFuzzOp,
};
pub use hunt::{run_autonomous_hunt, HuntArmFamily, HuntConfig, HuntFaultArm, HuntReport};
pub use ledger::{
    evaluate_ledger_oracle, BalanceSnapshot, LedgerOracleVerdict, LedgerSpec, TransferAttempt,
    TransferOutcome,
};
pub use linearizability::{
    check_linearizability, check_linearizability_with_initial, HistoryOp, KvOp, KvOutput,
    LinearizabilityConfig, LinearizabilityVerdict, OpOutcome,
};
pub use multiverse::{
    available_fs_bytes, select_ram_snapshot_dir, MultiverseBranchRecord, MultiverseConfig,
    MultiverseTreeSummary, MIN_DEV_SHM_HEADROOM_BYTES,
};
pub use oracle::{
    attribute_fiemap_quirk, evaluate_oracles, evaluate_oracles_full,
    evaluate_oracles_with_ambiguous, FiemapAttribution, FiemapEvidence, InFlightTx, OracleVerdict,
    ValueMismatch, Violation, ViolationKind,
};
pub use properties::{
    PropertyConfig, PropertyEvalResult, PropertyExpectation, PropertyKind, PropertyLedger,
    PropertyRecord, PropertySeverity,
};
pub use redact::{
    redact_args_vec, redact_env_map_with_keys, redact_json_string_secrets,
    redact_query_string_secrets, redact_raw_text_secrets, redact_uri_userinfo, strip_control_chars,
    Redactor,
};
pub use report_html::{
    load_report_input_from_dir, render_interactive_html_report, write_html_report_atomic,
    HtmlReportInput, TimelineEvent,
};
pub use schema::{
    parse_op_marker_id, ArtifactRef, BarrierAnchor, BugSeed, CausalTarget, CrashSpec,
    FailureSignature, FsType, NbdSummary, NestedCrashSpec, NestedCrashSummary, RunReport,
    SweepSummary, TargetSpec, TraceRecord, WorkloadSpec, MIN_SUPPORTED_SCHEMA_VERSION,
    SCHEMA_VERSION,
};
pub use shrink::{shrink_crash, ShrinkReport};
pub use verdict::{
    write_check_md_atomic, write_verdict_json_atomic, ArtifactPaths, CoverageProof,
    CoverageRequirements, PassProof, TrialVerdict, VerdictStatus, MAX_CHECK_MD_BYTES,
};
pub use verify_fix::{
    match_barrier_window, verify_fix_bug_seed, VerifyFixConfig, VerifyFixReport,
    MAX_VERIFY_WINDOW_BARRIERS,
};
pub use webhook::{
    evaluate_webhook_oracle, parse_webhook_list_json, HttpWebhookWorkloadSpec, WebhookAttempt,
    WebhookListObservation, WebhookOracleVerdict, WebhookOutcome,
};
