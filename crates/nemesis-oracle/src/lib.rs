pub mod engine;
pub mod oracle;
pub mod schema;
pub mod shrink;

pub use engine::{
    replay_seed, run_campaign, run_trial, CampaignConfig, CampaignSummary, ReplayMode,
    ReplayResult, TrialArtifacts,
};
pub use oracle::{evaluate_oracles, OracleVerdict, ValueMismatch, Violation, ViolationKind};
pub use schema::{
    BugSeed, CrashSpec, FailureSignature, NbdSummary, RunReport, TargetSpec, TraceRecord,
    WorkloadSpec, SCHEMA_VERSION,
};
pub use shrink::{shrink_crash, ShrinkReport};
