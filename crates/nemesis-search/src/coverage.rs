//! Unified 64 KiB AFL-Style Coverage Corpus with 2-Run Anti-Noise Calibration (Nemesis v0.5).
//!
//! Combines:
//! - **Tier C (Always-On, ~0% Overhead, Native KVM)**: NBD I/O transition bigrams + HTTP/mock/exit
//!   status transitions + guest syscall `-errno` novelty, working on 100% unmodified binaries.
//! - **Tier B (Opt-In Live `SanCov`, ~1-3% Overhead, Native KVM)**: Direct mmap bitmap from
//!   `/run/nemesis/cov.shm` (`sdk/cov/nemesis_cov_rt.{rs,c}`), surviving `SIGKILL` and OOM kills.
//!
//! Two clean baseline runs populate `unstable_mask` so background timer/GC jitter never earns fake novelty.

use nemesis_nbd::{NbdEventKind, NbdTraceEvent};
use serde::{Deserialize, Serialize};

pub const COV_MAP_SIZE: usize = 65_536;

/// Map a raw edge hit count `1..=255` into an 8-bit AFL log2 bucket mask.
#[inline]
pub fn hit_count_to_bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4..=7 => 1 << 3,
        8..=15 => 1 << 4,
        16..=31 => 1 << 5,
        32..=127 => 1 << 6,
        128..=255 => 1 << 7,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CoverageGain {
    pub new_edges: usize,
    pub new_buckets: usize,
    pub rare_edge_score: f64,
    pub interesting: bool,
}

impl CoverageGain {
    /// Bounded coverage reward contribution for `CostAwareUcb1Scheduler`.
    pub fn reward_score(self) -> f64 {
        let edge_r = (1.5 * (self.new_edges as f64).ln_1p()).min(3.5);
        let bucket_r = (0.4 * (self.new_buckets as f64).ln_1p()).min(1.0);
        let rare_r = (0.5 * self.rare_edge_score.clamp(0.0, 2.0)).min(1.0);
        edge_r + bucket_r + rare_r
    }
}

/// Global 64 KiB edge-coverage corpus with anti-noise unstable bit masking and Entropic rarity weighting.
#[derive(Debug, Clone)]
pub struct CoverageCorpus {
    virgin_bits: Vec<u8>,
    unstable_mask: Vec<u8>,
    edge_hits: Vec<u32>,
    total_edges: usize,
    calibrated: bool,
    unstable_edges_masked: usize,
}

impl Default for CoverageCorpus {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverageCorpus {
    pub fn new() -> Self {
        Self {
            virgin_bits: vec![0u8; COV_MAP_SIZE],
            unstable_mask: vec![0u8; COV_MAP_SIZE],
            edge_hits: vec![0u32; COV_MAP_SIZE],
            total_edges: 0,
            calibrated: false,
            unstable_edges_masked: 0,
        }
    }

    /// Run 2-run anti-noise calibration: union `run1` and `run2` into `virgin_bits`, and mask out
    /// any edge whose bucket differs between two identical clean runs so timer/GC jitter never
    /// triggers false novelty during chaos exploration.
    pub fn calibrate_baselines(&mut self, run1: &[u8; COV_MAP_SIZE], run2: &[u8; COV_MAP_SIZE]) {
        let mut unstable = 0usize;
        for i in 0..COV_MAP_SIZE {
            let b1 = hit_count_to_bucket(run1[i]);
            let b2 = hit_count_to_bucket(run2[i]);
            if b1 != b2 {
                self.unstable_mask[i] = 0xFF;
                unstable += 1;
            }
            let combined = b1 | b2;
            if combined != 0 {
                if self.virgin_bits[i] == 0 {
                    self.total_edges += 1;
                }
                self.virgin_bits[i] |= combined;
                self.edge_hits[i] = self.edge_hits[i].saturating_add(2);
            }
        }
        self.calibrated = true;
        self.unstable_edges_masked = unstable;
    }

    /// Ingest a branch's 64 KiB coverage bitmap and return its exact novelty and rarity gain.
    pub fn ingest(&mut self, bitmap: &[u8; COV_MAP_SIZE]) -> CoverageGain {
        let mut new_edges = 0usize;
        let mut new_buckets = 0usize;
        let mut rare_score = 0.0f64;

        for (i, &raw) in bitmap.iter().enumerate() {
            if raw == 0 || self.unstable_mask[i] == 0xFF {
                continue;
            }
            let bucket = hit_count_to_bucket(raw) & !self.unstable_mask[i];
            if bucket == 0 {
                continue;
            }
            let prev = self.virgin_bits[i];
            let novel = bucket & !prev;
            if novel != 0 {
                if prev == 0 {
                    new_edges += 1;
                    self.total_edges += 1;
                } else {
                    new_buckets += 1;
                }
                self.virgin_bits[i] = prev | bucket;
            }
            // Entropic-style rarity weight: rarely hit edges contribute higher exploration score.
            let c = self.edge_hits[i];
            if c <= 4 {
                rare_score += 1.0 / (1.0 + f64::from(c));
            }
            self.edge_hits[i] = c.saturating_add(1);
        }

        let rare_edge_score = (rare_score / 8.0).min(2.0);
        let interesting = new_edges > 0 || new_buckets >= 3;
        CoverageGain {
            new_edges,
            new_buckets,
            rare_edge_score,
            interesting,
        }
    }

    pub fn total_edges_covered(&self) -> usize {
        self.total_edges
    }

    pub fn is_calibrated(&self) -> bool {
        self.calibrated
    }

    pub fn unstable_edges_masked(&self) -> usize {
        self.unstable_edges_masked
    }
}

#[inline]
fn bump_edge(bm: &mut [u8; COV_MAP_SIZE], h: u64) {
    let idx = (h as usize) & (COV_MAP_SIZE - 1);
    bm[idx] = bm[idx].saturating_add(1);
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Build an always-on Tier-C behavioral coverage bitmap from NBD I/O transition bigrams,
/// HTTP/exit/mock error codes, and optional guest syscall `-errno` pairs.
pub fn build_tier_c_bitmap(
    nbd_trace: &[NbdTraceEvent],
    status_codes: &[u16],
    syscall_errnos: &[(u32, i32)],
) -> Box<[u8; COV_MAP_SIZE]> {
    let mut bm = Box::new([0u8; COV_MAP_SIZE]);

    let mut prev_io: u64 = 0x101;
    for ev in nbd_trace {
        let cur_io: u64 = match &ev.kind {
            NbdEventKind::Write { len, fua, .. } => {
                let bucket = (u64::from(*len) / 512).leading_zeros() as u64;
                1 | (bucket << 4) | (u64::from(*fua) << 12)
            }
            NbdEventKind::Flush { .. } => 2,
            NbdEventKind::Read { len, .. } => {
                let bucket = (u64::from(*len) / 512).leading_zeros() as u64;
                3 | (bucket << 4)
            }
            NbdEventKind::WriteZeroes { fua, .. } => 4 | (u64::from(*fua) << 12),
            NbdEventKind::Trim { fua, .. } => 5 | (u64::from(*fua) << 12),
            NbdEventKind::FaultInjected { error_code, .. } => 6 | (u64::from(*error_code) << 8),
            NbdEventKind::FaultDelayed { delay_ms, .. } => {
                let db = (*delay_ms).leading_zeros() as u64;
                7 | (db << 8)
            }
            NbdEventKind::OpMarker { .. } => continue,
        };
        let bigram = mix64((prev_io << 24) ^ cur_io);
        bump_edge(&mut bm, bigram);
        prev_io = cur_io;
    }

    let mut prev_st: u64 = 0x202;
    for &code in status_codes {
        let cur = u64::from(code);
        bump_edge(&mut bm, mix64(0x57A7_0000 ^ (prev_st << 16) ^ cur));
        prev_st = cur;
    }

    for &(nr, neg_errno) in syscall_errnos {
        bump_edge(
            &mut bm,
            mix64(0xE000_0000 ^ (u64::from(nr) << 16) ^ (neg_errno as u64)),
        );
    }

    bm
}

/// Overlay Tier-B live `SanCov` `(edge_idx, hit_count)` pairs read from `/run/nemesis/cov.shm`
/// directly into `bm`.
pub fn merge_sancov_edges(bm: &mut [u8; COV_MAP_SIZE], edges: &[(u16, u8)]) {
    for &(idx, count) in edges {
        let slot = &mut bm[idx as usize];
        *slot = slot.saturating_add(count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calibration_masks_noisy_edges_and_detects_real_novelty() {
        let mut corpus = CoverageCorpus::new();
        let mut base1 = Box::new([0u8; COV_MAP_SIZE]);
        let mut base2 = Box::new([0u8; COV_MAP_SIZE]);
        // Stable edge 10 (hits=1 in both), noisy edge 20 (hits=1 vs hits=8)
        base1[10] = 1;
        base2[10] = 1;
        base1[20] = 1;
        base2[20] = 8;

        corpus.calibrate_baselines(&base1, &base2);
        assert!(corpus.is_calibrated());
        assert_eq!(corpus.unstable_edges_masked(), 1);

        // Noisy edge 20 changing to 64 must yield ZERO novelty!
        let mut probe_noise = Box::new([0u8; COV_MAP_SIZE]);
        probe_noise[10] = 1;
        probe_noise[20] = 64;
        let g_noise = corpus.ingest(&probe_noise);
        assert_eq!(g_noise.new_edges, 0);
        assert_eq!(g_noise.new_buckets, 0);
        assert!(!g_noise.interesting);

        // Brand-new error-path edge 42 MUST yield new_edges == 1 and positive reward!
        let mut probe_new = Box::new([0u8; COV_MAP_SIZE]);
        probe_new[10] = 1;
        probe_new[42] = 2;
        let g_new = corpus.ingest(&probe_new);
        assert_eq!(g_new.new_edges, 1);
        assert!(g_new.interesting);
        assert!(g_new.reward_score() > 1.0);
    }

    #[test]
    fn tier_c_and_sancov_merge_into_unified_bitmap() {
        let trace = vec![
            NbdTraceEvent {
                seq: 1,
                kind: NbdEventKind::Write {
                    op_seq: 1,
                    flush_epoch: 0,
                    offset: 0,
                    len: 4096,
                    fua: false,
                    sector_count: 8,
                },
            },
            NbdTraceEvent {
                seq: 2,
                kind: NbdEventKind::Flush {
                    flush_epoch: 1,
                    committed_ops: 1,
                    committed_sectors: 8,
                },
            },
        ];
        let mut bm = build_tier_c_bitmap(&trace, &[200, 503], &[(257, -28)]);
        merge_sancov_edges(&mut bm, &[(1024, 3), (2048, 12)]);
        assert_eq!(bm[1024], 3);
        assert_eq!(bm[2048], 12);
        let non_zero = bm.iter().filter(|&&b| b > 0).count();
        assert!(non_zero >= 6);
    }
}
