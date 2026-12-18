use nemesis_nbd::{CrashPolicy, PreFlushBarrier, Tear4kPattern};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultFamily {
    Torn4kHead,
    Torn4kTail,
    Torn4kPrefix,
    DropAll,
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
            FaultFamily::DropAll | FaultFamily::Reorder | FaultFamily::Torn512 => true,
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
    let mut max_write_bytes = 0u32;
    let mut total_write_bytes = 0u64;
    let mut inplace_sectors = 0usize;
    let mut total_sectors = 0usize;
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut has_inplace_multipage = false;
    let mut has_any_multipage = false;
    let mut has_any_inplace = false;

    let durable_snap = &barrier.durable_before_flush;
    for op in &barrier.volatile_before_flush {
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
        flush_epoch_after: barrier.flush_epoch_after,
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
        FaultFamily::Reorder => 1.2,
        FaultFamily::Torn512 => 1.0,
    };
    class_w * fault_w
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
}
