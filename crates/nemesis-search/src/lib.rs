pub mod coverage;

pub use coverage::{
    build_tier_c_bitmap, hit_count_to_bucket, merge_sancov_edges, CoverageCorpus, CoverageGain,
    COV_MAP_SIZE,
};

use nemesis_nbd::{CrashPolicy, DurableSnapshot, PreFlushBarrier, Tear4kPattern, VolatileOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;

/// Trait implemented by fault-schedule search arms (disk barrier classes in Week 3,
/// network partition/delay classes in Week 4).
pub trait SearchArm: Clone + Eq + Hash + Ord {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BarrierClass {
    /// Contains a multi-page (>4 KiB) write overwriting ALREADY-durable sectors in-place (highest corruption yield!).
    InPlaceMultiPage,
    /// Contains a multi-page (>4 KiB) write to fresh sectors (checkpoints, SSTables, WAL bursts).
    FreshMultiPage,
    /// Overwrites already-durable <=4 KiB sectors in-place (headers, superblocks, manifests).
    InPlaceSmall,
    /// Appends / fresh small writes (metadata, directory entries, small WAL frames).
    FreshSmall,
}

impl BarrierClass {
    pub fn as_str(self) -> &'static str {
        match self {
            BarrierClass::InPlaceMultiPage => "in_place_multi_page",
            BarrierClass::FreshMultiPage => "fresh_multi_page",
            BarrierClass::InPlaceSmall => "in_place_small",
            BarrierClass::FreshSmall => "fresh_small",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultFamily {
    Torn4kHead,
    Torn4kTail,
    Torn4kPrefix,
    DropAll,
    KeepAll,
    Reorder,
    Torn512,
}

impl FaultFamily {
    /// Returns `false` for `Torn4k*` families on single-page (`Small`) barriers where
    /// `keep_prob_pct=100` would produce a zero-fault `KeepAll` no-op.
    pub fn is_applicable_to(self, class: BarrierClass) -> bool {
        match self {
            FaultFamily::Torn4kHead | FaultFamily::Torn4kTail | FaultFamily::Torn4kPrefix => {
                matches!(
                    class,
                    BarrierClass::InPlaceMultiPage | BarrierClass::FreshMultiPage
                )
            }
            FaultFamily::DropAll
            | FaultFamily::KeepAll
            | FaultFamily::Reorder
            | FaultFamily::Torn512 => true,
        }
    }

    pub fn to_policy(self, seed_mix: u64) -> CrashPolicy {
        let p = 30 + ((seed_mix % 50) as u8);
        match self {
            FaultFamily::Torn4kHead => CrashPolicy::TornWrite4K {
                keep_prob_pct: 100,
                tear_prob_pct: 100,
                pattern: Tear4kPattern::HeadOnly,
            },
            FaultFamily::Torn4kTail => CrashPolicy::TornWrite4K {
                keep_prob_pct: 100,
                tear_prob_pct: 100,
                pattern: Tear4kPattern::TailOnly,
            },
            FaultFamily::Torn4kPrefix => CrashPolicy::TornWrite4K {
                keep_prob_pct: 100,
                tear_prob_pct: 100,
                pattern: Tear4kPattern::InOrderPrefix,
            },
            FaultFamily::DropAll => CrashPolicy::DropAllUnflushed,
            FaultFamily::KeepAll => CrashPolicy::KeepAllUnflushed,
            FaultFamily::Reorder => CrashPolicy::ReorderSubset { keep_prob_pct: p },
            FaultFamily::Torn512 => CrashPolicy::TornWrite {
                keep_prob_pct: 75,
                tear_prob_pct: 75,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DiskFaultArm {
    pub barrier_class: BarrierClass,
    pub fault_family: FaultFamily,
}

impl SearchArm for DiskFaultArm {}

/// Zero-kernel-patch structural risk analyzer over an NBD `PreFlushBarrier`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BarrierFeatures {
    pub flush_epoch_after: u64,
    pub class: BarrierClass,
    pub max_write_bytes: u32,
    pub total_write_bytes: u64,
    pub inplace_sectors: usize,
    pub total_sectors: usize,
    pub prior_score: f64,
    pub extent_hash: u64,
}

pub fn analyze_barrier(barrier: &PreFlushBarrier) -> BarrierFeatures {
    analyze_volatile_window(
        barrier.flush_epoch_after,
        &barrier.durable_before_flush,
        &barrier.volatile_before_flush,
    )
}

/// Analyze any `(durable_snapshot, volatile_ops)` window — works identically for captured
/// `PreFlushBarrier`s and trailing post-workload volatile tails.
pub fn analyze_volatile_window(
    flush_epoch_after: u64,
    durable_snap: &DurableSnapshot,
    volatile_ops: &[VolatileOp],
) -> BarrierFeatures {
    let mut max_write_bytes = 0u32;
    let mut total_write_bytes = 0u64;
    let mut inplace_sectors = 0usize;
    let mut total_sectors = 0usize;
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut has_inplace_multipage = false;
    let mut has_any_multipage = false;
    let mut has_any_inplace = false;

    for op in volatile_ops {
        // Inspect ACTUAL remaining sectors via `for_each_sector` (immune to stale `op.offset`/`op.len`
        // after FUA `prune_range()`!) and evaluate multi-page & in-place properties PER-OP.
        let mut op_sectors = 0usize;
        let mut op_inplace = 0usize;
        let mut op_pages = 0usize;
        let mut prev_blk: Option<u64> = None;
        let mut first_blk: Option<u64> = None;

        op.for_each_sector(|sec, _| {
            op_sectors += 1;
            let blk = sec / 8;
            if first_blk.is_none() {
                first_blk = Some(blk);
            }
            if prev_blk != Some(blk) {
                op_pages += 1;
                prev_blk = Some(blk);
            }
            if durable_snap
                .get_sector(sec)
                .is_some_and(|dur| dur.seq < op.op_seq)
            {
                op_inplace += 1;
            }
        });

        let op_bytes_u64 = (op_sectors as u64) * 512;
        let op_bytes_u32 = u32::try_from(op_bytes_u64).unwrap_or(u32::MAX);
        max_write_bytes = max_write_bytes.max(op_bytes_u32);
        total_write_bytes += op_bytes_u64;
        total_sectors += op_sectors;
        inplace_sectors += op_inplace;

        if op_pages > 1 {
            has_any_multipage = true;
            if op_inplace > 0 {
                has_inplace_multipage = true;
            }
        }
        if op_inplace > 0 {
            has_any_inplace = true;
        }

        // FNV-1a mix over (actual first 4K block, actual remaining byte length)
        let blk_key = first_blk.unwrap_or(0) ^ (op_bytes_u64 << 24);
        hash ^= blk_key;
        hash = hash.wrapping_mul(0x100000001b3);
    }

    // Per-op classification: InPlaceMultiPage requires an op that ITSELF spans >1 4KiB page
    // AND overwrites already-durable sectors; MultiPage guarantees Torn4k* has a real multi-page target.
    let class = if has_inplace_multipage {
        BarrierClass::InPlaceMultiPage
    } else if has_any_multipage {
        BarrierClass::FreshMultiPage
    } else if has_any_inplace {
        BarrierClass::InPlaceSmall
    } else {
        BarrierClass::FreshSmall
    };

    // High structural prior for multi-page in-place overwrites (the #1 crash-corruption pattern!)
    let prior_score = match class {
        BarrierClass::InPlaceMultiPage => 3.0 + ((max_write_bytes as f64) / 65536.0).min(4.0),
        BarrierClass::InPlaceSmall => 1.8,
        BarrierClass::FreshMultiPage => 1.2 + ((total_write_bytes as f64) / 131072.0).min(2.0),
        BarrierClass::FreshSmall => 0.6,
    };

    BarrierFeatures {
        flush_epoch_after,
        class,
        max_write_bytes,
        total_write_bytes,
        inplace_sectors,
        total_sectors,
        prior_score,
        extent_hash: hash,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArmStats {
    pub pulls: u64,
    pub total_reward: f64,
    pub prior: f64,
    pub bugs_found: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchSummary {
    pub total_pulls: u64,
    pub unique_novelties: usize,
    pub bugs_found: u64,
    pub arm_pulls: BTreeMap<String, u64>,
}

/// Deterministic Bayesian-Warm-Started UCB1 Guided Fault Optimizer with novelty tracking.
/// High-prior bug-finding arms can be exploited immediately without mandatory cold-start sweeps
/// over low-yield arms, while finite sanitization + `f64::total_cmp` guarantee NaN-free determinism.
pub struct Ucb1Scheduler<A: SearchArm> {
    arms: Vec<A>,
    stats: HashMap<A, ArmStats>,
    seen_novelties: BTreeSet<u64>,
    exploration_c: f64,
    total_pulls: u64,
    bugs_found: u64,
}

fn sanitize_nonneg_finite(v: f64, fallback: f64) -> f64 {
    if v.is_finite() && v >= 0.0 {
        v
    } else {
        fallback
    }
}

impl<A: SearchArm> Ucb1Scheduler<A> {
    pub fn new(arms_with_priors: Vec<(A, f64)>, exploration_c: f64) -> Self {
        let mut arms = Vec::with_capacity(arms_with_priors.len());
        let mut stats = HashMap::with_capacity(arms_with_priors.len());
        for (arm, raw_prior) in arms_with_priors {
            let prior = sanitize_nonneg_finite(raw_prior, 0.0);
            if let std::collections::hash_map::Entry::Vacant(e) = stats.entry(arm.clone()) {
                arms.push(arm);
                e.insert(ArmStats {
                    pulls: 0,
                    total_reward: 0.0,
                    prior,
                    bugs_found: 0,
                });
            }
        }
        Self {
            arms,
            stats,
            seen_novelties: BTreeSet::new(),
            exploration_c: sanitize_nonneg_finite(exploration_c, 1.414),
            total_pulls: 0,
            bugs_found: 0,
        }
    }

    /// Select the highest Bayesian-UCB1 arm from `available` (or across all arms if `available` is None).
    /// Uses `(prior + total_reward) / (pulls + 1) + c * sqrt(ln(total_pulls + 2) / (pulls + 1))`
    /// with deterministic `f64::total_cmp` and ascending `Ord` tie-breaking.
    pub fn select(&self, available: Option<&[A]>) -> Option<A> {
        let candidates: &[A] = available.unwrap_or(&self.arms);
        if candidates.is_empty() {
            return None;
        }

        let ln_total = ((self.total_pulls + 2) as f64).ln();
        // Scale exploration constant by the max observed/prior reward scale so a single high-reward
        // bug hit cannot starve lower-prior arms across multi-bug campaigns.
        let reward_scale = self
            .stats
            .values()
            .map(|st| {
                let avg = (st.prior + st.total_reward) / ((st.pulls + 1) as f64);
                st.prior.max(avg)
            })
            .fold(1.0_f64, f64::max);
        let scaled_c = self.exploration_c * reward_scale;
        let mut best: Option<(&A, f64)> = None;
        for arm in candidates {
            if let Some(st) = self.stats.get(arm) {
                let denom = (st.pulls + 1) as f64;
                let mean = (st.prior + st.total_reward) / denom;
                let bonus = scaled_c * (ln_total / denom).sqrt();
                let score = mean + bonus;
                if best.is_none_or(|(b_arm, b_s)| match score.total_cmp(&b_s) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Equal => arm < b_arm,
                    std::cmp::Ordering::Less => false,
                }) {
                    best = Some((arm, score));
                }
            }
        }
        best.map(|(a, _)| a.clone())
    }

    /// Select up to `batch_size` arms for parallel wave execution without returning duplicates
    /// within the same wave (as long as enough distinct registered candidates exist).
    ///
    /// When `explore_unpulled_first` is `true`, registered candidates with `pulls == 0` are
    /// selected first (ranked by Bayesian-UCB1 / structural prior) before exploiting already-pulled
    /// arms so an early bug hit never starves untested fault classes on short campaigns.
    /// If `batch_size` exceeds the number of distinct registered candidates, extra slots fall back
    /// to `select` over the full candidate set.
    pub fn select_batch(
        &self,
        available: Option<&[A]>,
        batch_size: usize,
        explore_unpulled_first: bool,
    ) -> Vec<A> {
        if batch_size == 0 {
            return Vec::new();
        }
        let candidates: &[A] = available.unwrap_or(&self.arms);
        if !candidates.iter().any(|a| self.stats.contains_key(a)) {
            return Vec::new();
        }

        let mut chosen: BTreeSet<A> = BTreeSet::new();
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            let picked = if explore_unpulled_first {
                let unpulled: Vec<A> = candidates
                    .iter()
                    .filter(|a| {
                        !chosen.contains(*a)
                            && self.stats.get(*a).is_some_and(|st| st.pulls == 0)
                    })
                    .cloned()
                    .collect();
                if !unpulled.is_empty() {
                    self.select(Some(&unpulled))
                } else {
                    None
                }
            } else {
                None
            }
            .or_else(|| {
                let remaining: Vec<A> = candidates
                    .iter()
                    .filter(|a| !chosen.contains(*a) && self.stats.contains_key(*a))
                    .cloned()
                    .collect();
                if !remaining.is_empty() {
                    self.select(Some(&remaining))
                } else {
                    self.select(Some(candidates))
                }
            });

            match picked {
                Some(arm) => {
                    chosen.insert(arm.clone());
                    batch.push(arm);
                }
                None => break,
            }
        }
        batch
    }

    /// Record an execution outcome and return the computed reward.
    /// Ignores unregistered arms so global counters never drift.
    pub fn observe(
        &mut self,
        arm: &A,
        novelty_hash: u64,
        recovery_flushes: u64,
        bug_found: bool,
    ) -> f64 {
        if !self.stats.contains_key(arm) {
            return 0.0;
        }
        let is_new = self.seen_novelties.insert(novelty_hash);
        let mut reward = 0.0;
        if is_new {
            reward += 1.0;
        }
        if recovery_flushes > 0 {
            reward += ((recovery_flushes as f64).ln_1p() * 0.25).min(1.0);
        }
        if bug_found {
            reward += 10.0;
            self.bugs_found += 1;
        }
        self.total_pulls += 1;
        if let Some(st) = self.stats.get_mut(arm) {
            st.pulls += 1;
            st.total_reward += reward;
            if bug_found {
                st.bugs_found += 1;
            }
        }
        reward
    }

    /// Record an execution outcome with an explicit finite non-negative reward (e.g. combining
    /// 64 KiB coverage novelty, Entropic rarity, `sometimes` guidance progress, and bug discovery).
    pub fn observe_reward(
        &mut self,
        arm: &A,
        novelty_hash: u64,
        explicit_reward: f64,
        bug_found: bool,
    ) -> f64 {
        if !self.stats.contains_key(arm) {
            return 0.0;
        }
        let _ = self.seen_novelties.insert(novelty_hash);
        let reward = sanitize_nonneg_finite(explicit_reward, 0.0);
        if bug_found {
            self.bugs_found += 1;
        }
        self.total_pulls += 1;
        if let Some(st) = self.stats.get_mut(arm) {
            st.pulls += 1;
            st.total_reward += reward;
            if bug_found {
                st.bugs_found += 1;
            }
        }
        reward
    }

    /// Record a zero-reward pull when a candidate snapshot deduplicates against an already-tested state,
    /// preventing duplicate-producing arms from remaining stuck at `pulls == 0`.
    pub fn observe_dedup(&mut self, arm: &A) {
        if let Some(st) = self.stats.get_mut(arm) {
            self.total_pulls += 1;
            st.pulls += 1;
        }
    }

    pub fn summary(&self) -> SearchSummary
    where
        A: std::fmt::Debug,
    {
        let mut arm_pulls = BTreeMap::new();
        for (arm, st) in &self.stats {
            if st.pulls > 0 {
                arm_pulls.insert(format!("{arm:?}"), st.pulls);
            }
        }
        SearchSummary {
            total_pulls: self.total_pulls,
            unique_novelties: self.seen_novelties.len(),
            bugs_found: self.bugs_found,
            arm_pulls,
        }
    }
}

/// Rank candidate `(barrier_class, fault_family)` tuples using structural priors
/// so `Ucb1Scheduler` tests multi-page in-place overwrites with 4 KiB-atomic tears FIRST.
pub fn prior_for_disk_arm(class: BarrierClass, fault: FaultFamily) -> f64 {
    if !fault.is_applicable_to(class) {
        return 0.0;
    }
    let class_w = match class {
        BarrierClass::InPlaceMultiPage => 4.0,
        BarrierClass::InPlaceSmall => 2.2,
        BarrierClass::FreshMultiPage => 1.5,
        BarrierClass::FreshSmall => 0.8,
    };
    let fault_w = match fault {
        FaultFamily::Torn4kHead | FaultFamily::Torn4kTail => 2.5,
        FaultFamily::Torn4kPrefix => 2.0,
        FaultFamily::DropAll => 1.8,
        FaultFamily::KeepAll => 1.5,
        FaultFamily::Reorder => 1.2,
        FaultFamily::Torn512 => 1.0,
    };
    class_w * fault_w
}

// =============================================================================
// Wave 2: Multi-Modal Cost-Aware Bounded-Prior UCB1 Scheduler
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultModality {
    CowAmnesia,
    LiveIoFault,
    Enospc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetSurface {
    InPlaceMultiPage,
    FreshMultiPage,
    InPlaceSmall,
    FreshSmall,
    FiemapWal,
    FiemapManifest,
    FiemapData,
    WorkloadOp,
}

impl From<BarrierClass> for TargetSurface {
    fn from(c: BarrierClass) -> Self {
        match c {
            BarrierClass::InPlaceMultiPage => TargetSurface::InPlaceMultiPage,
            BarrierClass::FreshMultiPage => TargetSurface::FreshMultiPage,
            BarrierClass::InPlaceSmall => TargetSurface::InPlaceSmall,
            BarrierClass::FreshSmall => TargetSurface::FreshSmall,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiModalFaultKind {
    Torn4kHead,
    Torn4kTail,
    Torn4kPrefix,
    DropAll,
    KeepAll,
    Reorder,
    Torn512,
    WriteEio,
    FlushEio,
    ReadEio,
    Enospc,
}

impl MultiModalFaultKind {
    pub fn modality(self) -> FaultModality {
        match self {
            Self::Torn4kHead
            | Self::Torn4kTail
            | Self::Torn4kPrefix
            | Self::DropAll
            | Self::KeepAll
            | Self::Reorder
            | Self::Torn512 => FaultModality::CowAmnesia,
            Self::WriteEio | Self::FlushEio | Self::ReadEio => FaultModality::LiveIoFault,
            Self::Enospc => FaultModality::Enospc,
        }
    }

    /// Expected VM boots consumed by executing a probe of this fault kind.
    pub fn boot_cost(self) -> u64 {
        match self.modality() {
            FaultModality::CowAmnesia => 1,
            FaultModality::LiveIoFault | FaultModality::Enospc => 2,
        }
    }

    pub fn to_cow_family(self) -> Option<FaultFamily> {
        match self {
            Self::Torn4kHead => Some(FaultFamily::Torn4kHead),
            Self::Torn4kTail => Some(FaultFamily::Torn4kTail),
            Self::Torn4kPrefix => Some(FaultFamily::Torn4kPrefix),
            Self::DropAll => Some(FaultFamily::DropAll),
            Self::KeepAll => Some(FaultFamily::KeepAll),
            Self::Reorder => Some(FaultFamily::Reorder),
            Self::Torn512 => Some(FaultFamily::Torn512),
            Self::WriteEio | Self::FlushEio | Self::ReadEio | Self::Enospc => None,
        }
    }

    pub fn is_applicable_to(self, surface: TargetSurface) -> bool {
        match self {
            Self::Torn4kHead | Self::Torn4kTail | Self::Torn4kPrefix => {
                matches!(
                    surface,
                    TargetSurface::InPlaceMultiPage | TargetSurface::FreshMultiPage
                )
            }
            Self::DropAll | Self::KeepAll | Self::Reorder | Self::Torn512 => matches!(
                surface,
                TargetSurface::InPlaceMultiPage
                    | TargetSurface::FreshMultiPage
                    | TargetSurface::InPlaceSmall
                    | TargetSurface::FreshSmall
            ),
            Self::WriteEio | Self::FlushEio => matches!(
                surface,
                TargetSurface::FiemapWal
                    | TargetSurface::FiemapManifest
                    | TargetSurface::FiemapData
                    | TargetSurface::InPlaceMultiPage
                    | TargetSurface::InPlaceSmall
                    | TargetSurface::FreshMultiPage
            ),
            Self::ReadEio => matches!(
                surface,
                TargetSurface::FiemapWal | TargetSurface::FiemapData
            ),
            Self::Enospc => matches!(surface, TargetSurface::WorkloadOp),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MultiModalArm {
    pub surface: TargetSurface,
    pub fault: MultiModalFaultKind,
}

impl SearchArm for MultiModalArm {}

/// Lightweight FIEMAP physical extent hint for classifying Boot-1 writes & reads by file role.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiemapExtentHint {
    pub rel_path: String,
    pub surface: TargetSurface,
    pub logical_offset: u64,
    pub physical_start_sector: u64,
    pub physical_len_sectors: u64,
}

/// Classify a file path inside `/mnt/data` into its semantic storage role.
pub fn classify_file_role(rel_path: &str, size_bytes: u64) -> TargetSurface {
    let lower = rel_path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if lower.contains("pg_wal/")
        || lower.contains("wal")
        || lower.ends_with(".journal")
        || lower.ends_with("-journal")
        || lower.ends_with(".log")
        || lower.contains("/log/")
    {
        return TargetSurface::FiemapWal;
    }
    if base.starts_with("manifest")
        || base == "current"
        || base.ends_with(".meta")
        || base.ends_with(".control")
        || base == "pg_control"
        || base.ends_with("lock")
        || (size_bytes > 0 && size_bytes <= 8192 && base.contains("meta"))
    {
        return TargetSurface::FiemapManifest;
    }
    TargetSurface::FiemapData
}

/// Strictly bounded prior `p_a in [0.25, 0.95]` (returns `0.0` for inapplicable pairs).
pub fn prior_for_multimodal_arm(surface: TargetSurface, fault: MultiModalFaultKind) -> f64 {
    if !fault.is_applicable_to(surface) {
        return 0.0;
    }
    let raw: f64 = match (surface, fault) {
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::Torn4kHead) => 0.95,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::Torn4kTail) => 0.93,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::Torn4kPrefix) => 0.90,
        (TargetSurface::FiemapWal, MultiModalFaultKind::FlushEio) => 0.90,
        (TargetSurface::FiemapManifest, MultiModalFaultKind::FlushEio) => 0.88,
        (TargetSurface::FiemapData, MultiModalFaultKind::WriteEio) => 0.85,
        (TargetSurface::FiemapWal, MultiModalFaultKind::WriteEio) => 0.84,
        (TargetSurface::FiemapManifest, MultiModalFaultKind::WriteEio) => 0.82,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::DropAll) => 0.82,
        (TargetSurface::WorkloadOp, MultiModalFaultKind::Enospc) => 0.80,
        (TargetSurface::InPlaceSmall, MultiModalFaultKind::DropAll) => 0.78,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::KeepAll) => 0.75,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::Torn4kHead) => 0.74,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::Torn4kTail) => 0.72,
        (TargetSurface::FiemapData, MultiModalFaultKind::ReadEio) => 0.70,
        (TargetSurface::FiemapWal, MultiModalFaultKind::ReadEio) => 0.68,
        (TargetSurface::FiemapData, MultiModalFaultKind::FlushEio) => 0.68,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::WriteEio) => 0.75,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::FlushEio) => 0.78,
        (TargetSurface::InPlaceSmall, MultiModalFaultKind::WriteEio) => 0.70,
        (TargetSurface::InPlaceSmall, MultiModalFaultKind::FlushEio) => 0.72,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::WriteEio) => 0.64,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::FlushEio) => 0.66,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::Torn4kPrefix) => 0.65,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::DropAll) => 0.62,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::KeepAll) => 0.58,
        (TargetSurface::InPlaceSmall, MultiModalFaultKind::KeepAll) => 0.55,
        (TargetSurface::InPlaceSmall, MultiModalFaultKind::Torn512) => 0.52,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::Reorder) => 0.50,
        (TargetSurface::InPlaceMultiPage, MultiModalFaultKind::Torn512) => 0.48,
        (TargetSurface::FreshSmall, MultiModalFaultKind::DropAll) => 0.45,
        (TargetSurface::InPlaceSmall, MultiModalFaultKind::Reorder) => 0.42,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::Reorder) => 0.40,
        (TargetSurface::FreshMultiPage, MultiModalFaultKind::Torn512) => 0.38,
        (TargetSurface::FreshSmall, MultiModalFaultKind::KeepAll) => 0.35,
        (TargetSurface::FreshSmall, MultiModalFaultKind::Torn512) => 0.32,
        (TargetSurface::FreshSmall, MultiModalFaultKind::Reorder) => 0.30,
        _ => 0.30,
    };
    raw.clamp(0.25, 0.95)
}

#[derive(Debug, Clone, Copy)]
pub enum ProbeOutcome {
    Evaluated {
        novelty_hash: u64,
        structural_signal: u64,
        bug_found: bool,
        boot_cost: u64,
    },
    Deduped,
    Inconclusive {
        boot_cost: u64,
        is_kernel_quirk: bool,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MultiModalArmStats {
    pub pulls: u64,
    pub total_reward: f64,
    pub prior: f64,
    pub bugs_found: u64,
    pub quirk_hits: u64,
    pub boots_spent: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiModalSearchSummary {
    pub total_pulls: u64,
    pub boots_spent: u64,
    pub live_boots_spent: u64,
    pub unique_novelties: usize,
    pub bugs_found: u64,
    pub quirk_hits: u64,
    pub modality_pulls: BTreeMap<String, u64>,
    pub arm_pulls: BTreeMap<String, u64>,
}

/// Boot-Cost-Aware Bounded-Prior UCB1 Scheduler with live-modality budget cap,
/// anti-starvation cold-start floor, and `KernelFsQuirk` dampening.
pub struct CostAwareUcb1Scheduler {
    arms: Vec<MultiModalArm>,
    stats: HashMap<MultiModalArm, MultiModalArmStats>,
    modality_pulls: HashMap<FaultModality, u64>,
    seen_novelties: BTreeSet<u64>,
    total_budget_boots: u64,
    live_budget_boots: u64,
    live_worst_case_boot_cost: u64,
    boots_spent: u64,
    live_boots_spent: u64,
    total_pulls: u64,
    bugs_found: u64,
    quirk_hits: u64,
    exploration_c: f64,
    kappa: f64,
    cost_alpha: f64,
}

impl CostAwareUcb1Scheduler {
    pub fn new(
        arms_with_priors: Vec<(MultiModalArm, f64)>,
        total_budget_boots: u64,
        live_budget_pct: u8,
        exploration_c: f64,
    ) -> Self {
        let mut arms = Vec::with_capacity(arms_with_priors.len());
        let mut stats = HashMap::with_capacity(arms_with_priors.len());
        for (arm, raw_prior) in arms_with_priors {
            // Respect explicit 0.0 prior as "excluded" (contract in `prior_for_multimodal_arm`).
            if raw_prior.is_finite() && raw_prior <= 0.0 {
                continue;
            }
            let prior = sanitize_nonneg_finite(raw_prior, 0.30).clamp(0.25, 0.95);
            if let std::collections::hash_map::Entry::Vacant(e) = stats.entry(arm) {
                arms.push(arm);
                e.insert(MultiModalArmStats {
                    prior,
                    ..Default::default()
                });
            }
        }
        let has_cow_arms = arms
            .iter()
            .any(|a| a.fault.modality() == FaultModality::CowAmnesia);
        let pct = u64::from(live_budget_pct.min(100));
        // When no CoW arms are registered (e.g. `--modes write-eio` or `--modes enospc`),
        // grant the full total budget to live arms instead of wasting `(100 - pct)%`.
        let live_budget_boots = if has_cow_arms {
            (total_budget_boots * pct) / 100
        } else {
            total_budget_boots
        };
        Self {
            arms,
            stats,
            modality_pulls: HashMap::new(),
            seen_novelties: BTreeSet::new(),
            total_budget_boots,
            live_budget_boots,
            live_worst_case_boot_cost: 2,
            boots_spent: 0,
            live_boots_spent: 0,
            total_pulls: 0,
            bugs_found: 0,
            quirk_hits: 0,
            exploration_c: sanitize_nonneg_finite(exploration_c, 1.414),
            kappa: 2.0,
            cost_alpha: 0.5,
        }
    }

    /// Set worst-case live probe boot cost (`3` on ext4 due to forensic FIEMAP VM, `2` on XFS)
    /// so `select()` never admits a live probe that can exceed `total_budget_boots` or `live_budget_boots`.
    pub fn with_live_worst_case_boot_cost(mut self, boots: u64) -> Self {
        self.live_worst_case_boot_cost = boots.max(2);
        self
    }

    pub fn remaining_boots(&self) -> u64 {
        self.total_budget_boots.saturating_sub(self.boots_spent)
    }

    pub fn remaining_live_boots(&self) -> u64 {
        self.live_budget_boots.saturating_sub(self.live_boots_spent)
    }

    pub fn boots_spent(&self) -> u64 {
        self.boots_spent
    }

    pub fn select(&self, available: Option<&[MultiModalArm]>) -> Option<MultiModalArm> {
        let candidates: &[MultiModalArm] = available.unwrap_or(&self.arms);
        if candidates.is_empty() {
            return None;
        }
        let rem_total = self.remaining_boots();
        if rem_total == 0 {
            return None;
        }
        let rem_live = self.remaining_live_boots();
        let ln_total = ((self.boots_spent + 2) as f64).ln();
        // Activate cold-start modality floor whenever total budget covers at least one probe
        // of every registered modality (no arbitrary `< 10` cutoff).
        let mut mod_min_cost: BTreeMap<FaultModality, u64> = BTreeMap::new();
        for &a in candidates {
            let m = a.fault.modality();
            let c = if m == FaultModality::CowAmnesia {
                a.fault.boot_cost()
            } else {
                a.fault.boot_cost().max(self.live_worst_case_boot_cost)
            };
            mod_min_cost
                .entry(m)
                .and_modify(|cur| *cur = (*cur).min(c))
                .or_insert(c);
        }
        let min_all_mods: u64 = mod_min_cost.values().copied().sum();
        let cold_window_limit = (self.total_budget_boots / 2)
            .max(min_all_mods)
            .min(12)
            .min(self.total_budget_boots);
        let cold_active = self.total_budget_boots >= min_all_mods
            && min_all_mods > 0
            && self.boots_spent < cold_window_limit;

        let mut best: Option<(MultiModalArm, f64)> = None;
        for &arm in candidates {
            let modality = arm.fault.modality();
            let nominal_cost = arm.fault.boot_cost();
            let worst_cost = if modality == FaultModality::CowAmnesia {
                nominal_cost
            } else {
                nominal_cost.max(self.live_worst_case_boot_cost)
            };
            if worst_cost > rem_total {
                continue;
            }
            if modality != FaultModality::CowAmnesia && worst_cost > rem_live {
                continue;
            }
            let Some(st) = self.stats.get(&arm) else {
                continue;
            };
            let denom = (st.pulls as f64) + self.kappa;
            let mu_post = (self.kappa * st.prior + st.total_reward) / denom;
            let ucb = self.exploration_c * (ln_total / denom).sqrt();
            let beta_cold = if cold_active
                && self.modality_pulls.get(&modality).copied().unwrap_or(0) == 0
            {
                1.0
            } else {
                0.0
            };
            let cost_denom = (nominal_cost as f64).powf(self.cost_alpha);
            let quirk_damp = 1.0 / (1.0 + st.quirk_hits as f64);
            let score = ((mu_post + ucb + beta_cold) / cost_denom) * quirk_damp;

            if best.is_none_or(|(b_arm, b_s)| match score.total_cmp(&b_s) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => arm < b_arm,
                std::cmp::Ordering::Less => false,
            }) {
                best = Some((arm, score));
            }
        }
        best.map(|(a, _)| a)
    }

    pub fn observe(&mut self, arm: &MultiModalArm, outcome: ProbeOutcome) -> f64 {
        self.observe_with_guidance(arm, outcome, None, 0.0)
    }

    /// Record a probe outcome together with optional v0.5 `CoverageGain` (Tier-C + live SanCov)
    /// and Antithesis-style `property_distance_delta` (`sometimes` guidance improvement).
    pub fn observe_with_guidance(
        &mut self,
        arm: &MultiModalArm,
        outcome: ProbeOutcome,
        coverage_gain: Option<CoverageGain>,
        property_distance_delta: f64,
    ) -> f64 {
        if !self.stats.contains_key(arm) {
            return 0.0;
        }
        let modality = arm.fault.modality();
        let (reward, boot_cost, bug_found, is_quirk) = match outcome {
            ProbeOutcome::Evaluated {
                novelty_hash,
                structural_signal,
                bug_found,
                boot_cost,
            } => {
                let mut r = 0.0;
                if self.seen_novelties.insert(novelty_hash) {
                    r += 1.0;
                }
                if structural_signal > 0 {
                    r += (0.25 * (structural_signal as f64).ln_1p()).min(0.75);
                }
                if let Some(cg) = coverage_gain {
                    r += cg.reward_score();
                }
                r += sanitize_nonneg_finite(property_distance_delta, 0.0).min(4.0);
                if bug_found {
                    r += 5.0;
                }
                (r, boot_cost, bug_found, false)
            }
            ProbeOutcome::Deduped => (0.0, 0, false, false),
            ProbeOutcome::Inconclusive {
                boot_cost,
                is_kernel_quirk,
            } => (0.0, boot_cost, false, is_kernel_quirk),
        };

        self.total_pulls += 1;
        self.boots_spent += boot_cost;
        if modality != FaultModality::CowAmnesia {
            self.live_boots_spent += boot_cost;
        }
        if boot_cost > 0 {
            *self.modality_pulls.entry(modality).or_insert(0) += 1;
        }
        if bug_found {
            self.bugs_found += 1;
        }
        if is_quirk {
            self.quirk_hits += 1;
        }
        if let Some(st) = self.stats.get_mut(arm) {
            st.pulls += 1;
            st.total_reward += reward;
            st.boots_spent += boot_cost;
            if bug_found {
                st.bugs_found += 1;
            }
            if is_quirk {
                st.quirk_hits += 1;
            }
        }
        reward
    }

    pub fn summary(&self) -> MultiModalSearchSummary {
        let mut arm_pulls = BTreeMap::new();
        for (arm, st) in &self.stats {
            if st.pulls > 0 {
                arm_pulls.insert(format!("{:?}/{:?}", arm.surface, arm.fault), st.pulls);
            }
        }
        let mut modality_pulls = BTreeMap::new();
        for (m, c) in &self.modality_pulls {
            modality_pulls.insert(format!("{m:?}"), *c);
        }
        MultiModalSearchSummary {
            total_pulls: self.total_pulls,
            boots_spent: self.boots_spent,
            live_boots_spent: self.live_boots_spent,
            unique_novelties: self.seen_novelties.len(),
            bugs_found: self.bugs_found,
            quirk_hits: self.quirk_hits,
            modality_pulls,
            arm_pulls,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nemesis_nbd::{BaseDisk, BlockStore, SECTOR_SIZE};

    #[test]
    fn analyze_barrier_classifies_per_op_and_respects_fua_pruning() {
        let base = BaseDisk::zeroed(128 * 4096).unwrap();
        let mut store = BlockStore::new(base).with_barrier_recording(true);
        // Barrier 0: fresh 4K write at offset 0
        store.write(0, &vec![0x11; 4096], false).unwrap();
        store.flush();
        // Barrier 1: fresh 16K write at offset 16384 + UNRELATED in-place 4K write at offset 0!
        // MUST be FreshMultiPage (NOT false InPlaceMultiPage!).
        store.write(16384, &vec![0x22; 16384], false).unwrap();
        store.write(0, &vec![0x12; 4096], false).unwrap();
        store.flush();
        // Barrier 2: IN-PLACE 16K overwrite of offset 16384 (already durable!)
        store.write(16384, &vec![0x33; 16384], false).unwrap();
        store.flush();
        // Barrier 3: non-FUA 8K write spanning durable block 0 + fresh block 1, then FUA overwrites block 0
        // leaving ONLY fresh block 1 (4K) in volatile -> MUST be FreshSmall, NOT InPlaceMultiPage!
        store.write(0, &vec![0x44; 8192], false).unwrap();
        store.write(0, &vec![0x55; 4096], true).unwrap();
        assert_eq!(store.volatile_ops()[0].sector_count(), 8);
        assert_eq!(store.volatile_ops()[0].sector_number_at(0), Some(8));
        store.flush();

        let f0 = analyze_barrier(&store.barriers()[0]);
        let f1 = analyze_barrier(&store.barriers()[1]);
        let f2 = analyze_barrier(&store.barriers()[2]);
        let f3 = analyze_barrier(&store.barriers()[3]);

        assert_eq!(f0.class, BarrierClass::FreshSmall);
        assert_eq!(f1.class, BarrierClass::FreshMultiPage);
        assert_eq!(f2.class, BarrierClass::InPlaceMultiPage);
        assert_eq!(f3.class, BarrierClass::FreshSmall);
        assert_eq!(f3.inplace_sectors, 0);
        assert_eq!(f3.max_write_bytes, 4096);
        assert!(f2.prior_score > f1.prior_score);
        assert!(f2.prior_score > f0.prior_score);
        let _ = SECTOR_SIZE;
    }

    #[test]
    fn small_barriers_exclude_noop_torn4k_families() {
        assert!(!FaultFamily::Torn4kHead.is_applicable_to(BarrierClass::InPlaceSmall));
        assert!(!FaultFamily::Torn4kTail.is_applicable_to(BarrierClass::FreshSmall));
        assert!(!FaultFamily::Torn4kPrefix.is_applicable_to(BarrierClass::InPlaceSmall));
        assert!(FaultFamily::Torn4kHead.is_applicable_to(BarrierClass::InPlaceMultiPage));
        assert!(FaultFamily::DropAll.is_applicable_to(BarrierClass::FreshSmall));
        assert_eq!(prior_for_disk_arm(BarrierClass::InPlaceSmall, FaultFamily::Torn4kHead), 0.0);
    }

    #[test]
    fn ucb1_exploits_bug_arm_immediately_handles_dedup_nan_and_unregistered() {
        let a_high = DiskFaultArm {
            barrier_class: BarrierClass::InPlaceMultiPage,
            fault_family: FaultFamily::Torn4kHead,
        };
        let a_low = DiskFaultArm {
            barrier_class: BarrierClass::FreshSmall,
            fault_family: FaultFamily::Reorder,
        };
        let a_nan = DiskFaultArm {
            barrier_class: BarrierClass::FreshSmall,
            fault_family: FaultFamily::DropAll,
        };
        let a_unreg = DiskFaultArm {
            barrier_class: BarrierClass::InPlaceSmall,
            fault_family: FaultFamily::Torn512,
        };
        let mut sched = Ucb1Scheduler::new(
            vec![
                (a_nan, f64::NAN),
                (a_low, prior_for_disk_arm(a_low.barrier_class, a_low.fault_family)),
                (a_high, prior_for_disk_arm(a_high.barrier_class, a_high.fault_family)),
            ],
            f64::NAN,
        );
        // Unregistered arm must not mutate global counters
        assert_eq!(sched.observe(&a_unreg, 999, 5, true), 0.0);
        assert_eq!(sched.summary().total_pulls, 0);
        assert_eq!(sched.summary().bugs_found, 0);

        // First pull MUST pick highest-prior arm (immune to NaN prior!)
        assert_eq!(sched.select(None), Some(a_high));
        // Bug found on pull #1 -> Bayesian warm-start IMMEDIATELY exploits a_high on pull #2
        // without wasting cold-start pulls on a_low / a_nan!
        sched.observe(&a_high, 100, 3, true);
        assert_eq!(sched.select(None), Some(a_high));

        // Repeated dedup pulls decay an arm so other arms eventually get selected
        for _ in 0..20 {
            sched.observe_dedup(&a_high);
        }
        assert_eq!(sched.select(None), Some(a_low));
    }

    #[test]
    fn ucb1_select_batch_is_distinct_and_explores_unpulled_first() {
        let a1 = DiskFaultArm {
            barrier_class: BarrierClass::InPlaceMultiPage,
            fault_family: FaultFamily::Torn4kHead,
        };
        let a2 = DiskFaultArm {
            barrier_class: BarrierClass::InPlaceMultiPage,
            fault_family: FaultFamily::DropAll,
        };
        let a3 = DiskFaultArm {
            barrier_class: BarrierClass::FreshSmall,
            fault_family: FaultFamily::Reorder,
        };
        let mut sched = Ucb1Scheduler::new(vec![(a1, 10.0), (a2, 6.0), (a3, 1.0)], 1.414);

        // Zero batch returns empty.
        assert!(sched.select_batch(None, 0, true).is_empty());

        // Parallel batch of 2 picks the top 2 distinct arms in priority order.
        let wave1 = sched.select_batch(None, 2, true);
        assert_eq!(wave1, vec![a1, a2]);

        // Even after a1 scores a huge bug hit, explore_unpulled_first=true still picks
        // unpulled a3 first in wave 2, paired with distinct a1 (highest UCB1 among pulled).
        sched.observe(&a1, 1, 5, true);
        sched.observe(&a2, 2, 1, false);
        let wave2 = sched.select_batch(None, 2, true);
        assert_eq!(wave2, vec![a3, a1]);

        // With explore_unpulled_first=false on a fresh bug hit, exploitation picks a1 first
        // while still keeping the wave distinct.
        let mut sched2 = Ucb1Scheduler::new(vec![(a1, 10.0), (a2, 6.0), (a3, 1.0)], 1.414);
        sched2.observe(&a1, 1, 5, true);
        let exploit_wave = sched2.select_batch(None, 2, false);
        assert_eq!(exploit_wave[0], a1);
        assert_ne!(exploit_wave[0], exploit_wave[1]);

        // Batch larger than arm count returns all distinct arms first, then wraps via select().
        let oversized = sched.select_batch(None, 5, true);
        assert_eq!(oversized.len(), 5);
        assert_eq!(oversized[0], a3);
        let first_three: BTreeSet<_> = oversized[..3].iter().copied().collect();
        assert_eq!(first_three.len(), 3);
    }

    #[test]
    fn multimodal_ucb1_cost_budget_antistarvation_and_quirk_dampening() {
        let cow = MultiModalArm {
            surface: TargetSurface::InPlaceMultiPage,
            fault: MultiModalFaultKind::Torn4kHead,
        };
        let eio = MultiModalArm {
            surface: TargetSurface::FiemapWal,
            fault: MultiModalFaultKind::FlushEio,
        };
        let enospc = MultiModalArm {
            surface: TargetSurface::WorkloadOp,
            fault: MultiModalFaultKind::Enospc,
        };
        assert_eq!(
            prior_for_multimodal_arm(TargetSurface::InPlaceSmall, MultiModalFaultKind::Torn4kHead),
            0.0
        );
        assert!(prior_for_multimodal_arm(cow.surface, cow.fault) <= 0.95);
        assert!(prior_for_multimodal_arm(enospc.surface, enospc.fault) >= 0.25);

        let mut sched = CostAwareUcb1Scheduler::new(
            vec![
                (cow, prior_for_multimodal_arm(cow.surface, cow.fault)),
                (eio, prior_for_multimodal_arm(eio.surface, eio.fault)),
                (enospc, prior_for_multimodal_arm(enospc.surface, enospc.fault)),
            ],
            12,
            45, // floor(12 * 45 / 100) = 5 live boots max -> at most 2 two-boot live trials!
            1.414,
        );

        let mut seen_modalities = BTreeSet::new();
        for step in 0..6 {
            let arm = sched.select(None).unwrap();
            seen_modalities.insert(arm.fault.modality());
            if arm == eio {
                // Simulate repeated ext4 KernelFsQuirk on eio -> must dampen and never count as bug
                sched.observe(
                    &arm,
                    ProbeOutcome::Inconclusive {
                        boot_cost: arm.fault.boot_cost(),
                        is_kernel_quirk: true,
                    },
                );
            } else {
                sched.observe(
                    &arm,
                    ProbeOutcome::Evaluated {
                        novelty_hash: 100 + step,
                        structural_signal: 1,
                        bug_found: false,
                        boot_cost: arm.fault.boot_cost(),
                    },
                );
            }
        }
        // All 3 modalities got probed during cold start!
        assert_eq!(seen_modalities.len(), 3);
        let sum = sched.summary();
        assert!(sum.live_boots_spent <= 5);
        assert_eq!(sum.bugs_found, 0);
        assert!(sum.quirk_hits >= 1);
        // Once live budget is exhausted (4 spent, 1 left < 2 boot cost), scheduler only picks CoW arms!
        while let Some(arm) = sched.select(None) {
            assert_eq!(arm.fault.modality(), FaultModality::CowAmnesia);
            sched.observe(
                &arm,
                ProbeOutcome::Evaluated {
                    novelty_hash: 500 + sched.boots_spent(),
                    structural_signal: 0,
                    bug_found: false,
                    boot_cost: 1,
                },
            );
        }
        assert_eq!(sched.remaining_boots(), 0);
    }
}
