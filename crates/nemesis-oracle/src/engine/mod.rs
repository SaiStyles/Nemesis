pub use crate::artifacts::compute_file_sha256;
use crate::artifacts::ArtifactResolver;
use crate::oracle::{
    attribute_fiemap_quirk, evaluate_oracles_with_ambiguous, FiemapAttribution, InFlightTx,
    OracleVerdict,
};
use crate::schema::{
    parse_op_marker_id, BarrierAnchor, BugSeed, CausalTarget, CrashSpec, FsType, NbdSummary,
    NestedCrashSpec, NestedCrashSummary, RunReport, SweepSummary, TargetSpec, TraceRecord,
    WorkloadSpec, SCHEMA_VERSION,
};
use crate::shrink::ShrinkReport;
use crate::verdict::{ArtifactPaths, CoverageProof, CoverageRequirements, TrialVerdict};
use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CowDiskPatch, CrashDecision, CrashOutcome, CrashPolicy,
    DurableSnapshot, NbdErrKind, NbdFaultCmd, NbdFaultMatcher, NbdFaultRule, NbdFaultSchedule,
    NbdServerHandle, NbdServerOptions, OpCrashAction, PreFlushBarrier, StoreMetrics,
    Tear4kPattern, VolatileOp,
};
use nemesis_protocol::{FsHealthInfo, MarkerFence};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File};
use std::io::{BufWriter, ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

mod common;
mod recovery;
mod trial;
mod replay;
mod sweep;
mod search;
#[cfg(test)]
mod tests;

pub use common::*;
pub use recovery::*;
pub use trial::*;
pub use replay::*;
pub use sweep::*;
pub use search::*;
