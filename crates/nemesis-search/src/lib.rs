use nemesis_nbd::{CrashPolicy, PreFlushBarrier, Tear4kPattern, SECTOR_SIZE};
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

    let durable_secs = barrier.durable_before_flush.sectors();
    for op in &barrier.volatile_before_flush {
        max_write_bytes = max_write_bytes.max(op.len);
        total_write_bytes += op.len as u64;
        let sc = op.sector_count();
        total_sectors += sc;

        // FNV-1a mix over (4K-block-aligned offset, len)
        let blk = (op.offset / 4096) ^ ((op.len as u64) << 24);
        hash ^= blk;
        hash = hash.wrapping_mul(0x100000001b3);

        let start_sec = op.offset / (SECTOR_SIZE as u64);
        for i in 0..(sc as u64) {
            if durable_secs.contains_key(&(start_sec + i)) {
                inplace_sectors += 1;
            }
        }
    }

    let is_multipage = max_write_bytes > 4096;
    let is_inplace = inplace_sectors > 0;
    let class = match (is_inplace, is_multipage) {
        (true, true) => BarrierClass::InPlaceMultiPage,
        (false, true) => BarrierClass::FreshMultiPage,
        (true, false) => BarrierClass::InPlaceSmall,
        (false, false) => BarrierClass::FreshSmall,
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

/// Deterministic UCB1 Guided Fault Optimizer with prior warm-starting & novelty tracking.
pub struct Ucb1Scheduler<A: SearchArm> {
    arms: Vec<A>,
    stats: HashMap<A, ArmStats>,
    seen_novelties: BTreeSet<u64>,
    exploration_c: f64,
    total_pulls: u64,
    bugs_found: u64,
}

impl<A: SearchArm> Ucb1Scheduler<A> {
    pub fn new(arms_with_priors: Vec<(A, f64)>, exploration_c: f64) -> Self {
        let mut arms = Vec::with_capacity(arms_with_priors.len());
        let mut stats = HashMap::with_capacity(arms_with_priors.len());
        for (arm, prior) in arms_with_priors {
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
            exploration_c,
            total_pulls: 0,
            bugs_found: 0,
        }
    }

    /// Select the highest-UCB1 arm from `available` (or across all arms if `available` is None).
    /// Unpulled arms are ordered deterministically by descending structural prior (highest-risk first!).
    pub fn select(&self, available: Option<&[A]>) -> Option<A> {
        let candidates: &[A] = available.unwrap_or(&self.arms);
        if candidates.is_empty() {
            return None;
        }

        // First pick highest-prior unpulled arm deterministically
        let mut best_unpulled: Option<(&A, f64)> = None;
        for arm in candidates {
            if let Some(st) = self.stats.get(arm) {
                if st.pulls == 0
                    && best_unpulled.is_none_or(|(b_arm, b_p)| {
                        st.prior > b_p || (st.prior == b_p && arm < b_arm)
                    })
                {
                    best_unpulled = Some((arm, st.prior));
                }
            }
        }
        if let Some((arm, _)) = best_unpulled {
            return Some(arm.clone());
        }

        let ln_total = ((self.total_pulls.max(1)) as f64).ln();
        let mut best: Option<(&A, f64)> = None;
        for arm in candidates {
            if let Some(st) = self.stats.get(arm) {
                let mean = (st.total_reward + st.prior) / ((st.pulls + 1) as f64);
                let bonus = self.exploration_c * (ln_total / (st.pulls as f64)).sqrt();
                let score = mean + bonus;
                if best.is_none_or(|(b_arm, b_s)| score > b_s || (score == b_s && arm < b_arm)) {
                    best = Some((arm, score));
                }
            }
        }
        best.map(|(a, _)| a.clone())
    }

    /// Record an execution outcome and return the computed reward.
    pub fn observe(
        &mut self,
        arm: &A,
        novelty_hash: u64,
        recovery_flushes: u64,
        bug_found: bool,
    ) -> f64 {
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

/// Rank candidate `(barrier_index, features, fault_family)` tuples using structural priors
/// so `Ucb1Scheduler` tests multi-page in-place overwrites with 4 KiB-atomic tears FIRST.
pub fn prior_for_disk_arm(class: BarrierClass, fault: FaultFamily) -> f64 {
    let class_w = match class {
        BarrierClass::InPlaceMultiPage => 4.0,
        BarrierClass::InPlaceSmall => 2.2,
        BarrierClass::FreshMultiPage => 1.5,
        BarrierClass::FreshSmall => 0.8,
    };
    let fault_w = match fault {
        FaultFamily::Torn4kHead | FaultFamily::Torn4kTail => match class {
            BarrierClass::InPlaceMultiPage | BarrierClass::FreshMultiPage => 2.5,
            _ => 0.2,
        },
        FaultFamily::Torn4kPrefix => match class {
            BarrierClass::InPlaceMultiPage | BarrierClass::FreshMultiPage => 2.0,
            _ => 0.2,
        },
        FaultFamily::DropAll => 1.8,
        FaultFamily::Reorder => 1.2,
        FaultFamily::Torn512 => 1.0,
    };
    class_w * fault_w
}

#[cfg(test)]
mod tests {
    use super::*;
    use nemesis_nbd::{BaseDisk, BlockStore};

    #[test]
    fn analyze_barrier_classifies_inplace_multipage_highest() {
        let base = BaseDisk::zeroed(128 * 4096).unwrap();
        let mut store = BlockStore::new(base).with_barrier_recording(true);
        // Barrier 1: fresh 4K write
        store.write(0, &vec![0x11; 4096], false).unwrap();
        store.flush();
        // Barrier 2: fresh 16K write at offset 16384
        store.write(16384, &vec![0x22; 16384], false).unwrap();
        store.flush();
        // Barrier 3: IN-PLACE 16K overwrite of offset 16384 (already durable!)
        store.write(16384, &vec![0x33; 16384], false).unwrap();
        store.flush();

        let f0 = analyze_barrier(&store.barriers()[0]);
        let f1 = analyze_barrier(&store.barriers()[1]);
        let f2 = analyze_barrier(&store.barriers()[2]);

        assert_eq!(f0.class, BarrierClass::FreshSmall);
        assert_eq!(f1.class, BarrierClass::FreshMultiPage);
        assert_eq!(f2.class, BarrierClass::InPlaceMultiPage);
        assert!(f2.prior_score > f1.prior_score);
        assert!(f2.prior_score > f0.prior_score);
    }

    #[test]
    fn ucb1_selects_highest_prior_first_and_converges_on_rewarded_arm() {
        let a_high = DiskFaultArm {
            barrier_class: BarrierClass::InPlaceMultiPage,
            fault_family: FaultFamily::Torn4kHead,
        };
        let a_low = DiskFaultArm {
            barrier_class: BarrierClass::FreshSmall,
            fault_family: FaultFamily::Reorder,
        };
        let mut sched = Ucb1Scheduler::new(
            vec![
                (a_low, prior_for_disk_arm(a_low.barrier_class, a_low.fault_family)),
                (a_high, prior_for_disk_arm(a_high.barrier_class, a_high.fault_family)),
            ],
            1.414,
        );
        // First pull MUST pick InPlaceMultiPage + Torn4kHead
        assert_eq!(sched.select(None), Some(a_high));
        sched.observe(&a_high, 100, 3, true);
        // Second pull explores unpulled arm
        assert_eq!(sched.select(None), Some(a_low));
        sched.observe(&a_low, 100, 0, false);
        // Subsequent pulls strongly exploit the bug-finding arm!
        assert_eq!(sched.select(None), Some(a_high));
    }
}
