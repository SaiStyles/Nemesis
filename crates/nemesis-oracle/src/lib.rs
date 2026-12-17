pub mod engine;
pub mod oracle;
pub mod schema;
pub mod shrink;

pub use engine::{
    compute_file_sha256, replay_seed, replay_seed_with_overrides, run_barrier_sweep, run_campaign,
    run_guided_search, run_trial, validate_target_assets, CampaignConfig, CampaignSummary,
    GuidedSearchConfig, GuidedSearchReport, ReplayMode, ReplayResult, SweepConfig, TrialArtifacts,
};
pub use oracle::{
    evaluate_oracles, evaluate_oracles_full, InFlightTx, OracleVerdict, ValueMismatch, Violation,
    ViolationKind,
};
pub use schema::{
    BugSeed, CrashSpec, FailureSignature, NbdSummary, NestedCrashSpec, NestedCrashSummary,
    RunReport, SweepSummary, TargetSpec, TraceRecord, WorkloadSpec, SCHEMA_VERSION,
};
pub use shrink::{shrink_crash, ShrinkReport};
