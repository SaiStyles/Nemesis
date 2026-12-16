use crate::store::{BaseDisk, DurableSector, DurableSnapshot, VolatileOp, SECTOR_SIZE};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::Rng;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};

/// Deterministic crash-amnesia fault policy applied to the volatile write buffer upon power cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CrashPolicy {
    /// Strictest clean write-cache loss: drop 100% of unflushed volatile ops.
    DropAllUnflushed,
    /// NVMe/SSD volatile write-cache reordering: independently persist each unflushed op with `keep_prob_pct`%.
    ReorderSubset { keep_prob_pct: u8 },
    /// Reordering + 512B torn writes on multi-sector (e.g., 4 KiB) unflushed ops.
    TornWrite {
        keep_prob_pct: u8,
        tear_prob_pct: u8,
    },
    /// Keep only the first `keep_fraction_pct`% of volatile ops in chronological order, drop the rest.
    PrefixCut { keep_fraction_pct: u8 },
    /// Exact per-op crash decision mask (emitted by causal delta-shrinker for minimal reproducers).
    ExplicitMask {
        actions: Vec<ExplicitOpAction>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitOpAction {
    pub op_seq: u64,
    pub action: OpCrashAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum OpCrashAction {
    Drop,
    KeepAll,
    /// Keep only these 0-based indices into `VolatileOp::sector_writes` (models 512B torn write).
    KeepSectors { indices: Vec<usize> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashDecision {
    pub op_seq: u64,
    pub flush_epoch: u64,
    pub offset: u64,
    pub len: u32,
    pub total_sectors: usize,
    pub action: OpCrashAction,
}

/// Compact gzip+base64 CoW patch against `BaseDisk` enabling bit-exact `<1.5s` `--exact-disk` replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CowDiskPatch {
    pub base_sha256: String,
    pub post_crash_sha256: String,
    pub dirty_sector_count: usize,
    /// Base64(Gzip(repeated `[sector_idx: u64 LE][sector_bytes: 512B]`))
    pub payload_gzip_b64: String,
}

impl CowDiskPatch {
    pub fn from_snapshot(snap: &DurableSnapshot) -> Result<Self> {
        let mut raw = Vec::with_capacity(snap.dirty_sector_count() * (8 + SECTOR_SIZE));
        for (&sector, dur) in snap.sectors() {
            raw.extend_from_slice(&sector.to_le_bytes());
            raw.extend_from_slice(&dur.data);
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&raw)?;
        let compressed = encoder.finish()?;
        Ok(Self {
            base_sha256: snap.base().sha256().to_string(),
            post_crash_sha256: snap.disk_sha256(),
            dirty_sector_count: snap.dirty_sector_count(),
            payload_gzip_b64: BASE64.encode(compressed),
        })
    }

    pub fn apply_to_base(&self, base: BaseDisk) -> Result<DurableSnapshot> {
        if base.sha256() != self.base_sha256 {
            bail!(
                "base disk SHA-256 mismatch: patch expects {}, local base disk is {}",
                self.base_sha256,
                base.sha256()
            );
        }
        let compressed = BASE64
            .decode(&self.payload_gzip_b64)
            .context("invalid base64 in CowDiskPatch")?;
        let mut decoder = GzDecoder::new(&compressed[..]);
        let mut raw = Vec::new();
        decoder
            .read_to_end(&mut raw)
            .context("invalid gzip in CowDiskPatch")?;

        let entry_len = 8 + SECTOR_SIZE;
        if raw.len() != self.dirty_sector_count * entry_len {
            bail!(
                "corrupted CowDiskPatch payload length: expected {}, got {}",
                self.dirty_sector_count * entry_len,
                raw.len()
            );
        }

        let mut sectors = BTreeMap::new();
        for chunk in raw.chunks_exact(entry_len) {
            let sec = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let mut data = [0u8; SECTOR_SIZE];
            data.copy_from_slice(&chunk[8..entry_len]);
            sectors.insert(sec, DurableSector { data, seq: 1 });
        }

        let snap = DurableSnapshot::from_sectors(base, sectors);
        let actual_sha = snap.disk_sha256();
        if actual_sha != self.post_crash_sha256 {
            bail!(
                "post-crash disk SHA-256 mismatch after patch apply: expected {}, got {}",
                self.post_crash_sha256,
                actual_sha
            );
        }
        Ok(snap)
    }
}

#[derive(Debug, Clone)]
pub struct CrashOutcome {
    pub snapshot: DurableSnapshot,
    pub pre_crash_durable_sha256: String,
    pub post_crash_disk_sha256: String,
    pub volatile_ops_total: usize,
    pub volatile_ops_kept: usize,
    pub volatile_ops_dropped: usize,
    pub volatile_ops_torn: usize,
    pub decisions: Vec<CrashDecision>,
}

/// Pure, deterministic crash-amnesia simulator.
/// Never mutates the caller's pre-crash `DurableSnapshot`, enabling cheap millisecond CoW branching.
pub fn apply_crash(
    pre_crash_durable: &DurableSnapshot,
    volatile_ops: &[VolatileOp],
    policy: &CrashPolicy,
    seed: u64,
) -> CrashOutcome {
    let pre_sha = pre_crash_durable.disk_sha256();
    let mut crashed = pre_crash_durable.clone();
    let mut rng = ChaCha8Rng::seed_from_u64(seed);

    let mut decisions = Vec::with_capacity(volatile_ops.len());
    let mut kept = 0usize;
    let mut dropped = 0usize;
    let mut torn = 0usize;

    let explicit_map: BTreeMap<u64, OpCrashAction> = match policy {
        CrashPolicy::ExplicitMask { actions } => actions
            .iter()
            .map(|a| (a.op_seq, a.action.clone()))
            .collect(),
        _ => BTreeMap::new(),
    };

    let prefix_keep_count = match policy {
        CrashPolicy::PrefixCut { keep_fraction_pct } => {
            let pct = (*keep_fraction_pct).min(100) as usize;
            (volatile_ops.len() * pct) / 100
        }
        _ => 0,
    };

    for (idx, op) in volatile_ops.iter().enumerate() {
        let total_sectors = op.sector_writes.len();
        let action = match policy {
            CrashPolicy::DropAllUnflushed => OpCrashAction::Drop,
            CrashPolicy::ReorderSubset { keep_prob_pct } => {
                let roll: u8 = rng.gen_range(0..100);
                if roll < (*keep_prob_pct).min(100) {
                    OpCrashAction::KeepAll
                } else {
                    OpCrashAction::Drop
                }
            }
            CrashPolicy::TornWrite {
                keep_prob_pct,
                tear_prob_pct,
            } => {
                let keep_roll: u8 = rng.gen_range(0..100);
                if keep_roll >= (*keep_prob_pct).min(100) {
                    OpCrashAction::Drop
                } else if total_sectors > 1 && rng.gen_range(0..100) < (*tear_prob_pct).min(100) {
                    // Deterministic 512B sector tear across multi-sector write (prefix, suffix, or subset)
                    let pattern: u8 = rng.gen_range(0..3);
                    let split = rng.gen_range(1..total_sectors);
                    let indices: Vec<usize> = match pattern {
                        0 => (0..split).collect(),
                        1 => (split..total_sectors).collect(),
                        _ => {
                            let mut subset = Vec::new();
                            for s in 0..total_sectors {
                                if rng.gen_bool(0.5) {
                                    subset.push(s);
                                }
                            }
                            if subset.is_empty() {
                                subset.push(0);
                            } else if subset.len() == total_sectors {
                                subset.pop();
                            }
                            subset
                        }
                    };
                    OpCrashAction::KeepSectors { indices }
                } else {
                    OpCrashAction::KeepAll
                }
            }
            CrashPolicy::PrefixCut { .. } => {
                if idx < prefix_keep_count {
                    OpCrashAction::KeepAll
                } else {
                    OpCrashAction::Drop
                }
            }
            CrashPolicy::ExplicitMask { .. } => explicit_map
                .get(&op.op_seq)
                .cloned()
                .unwrap_or(OpCrashAction::KeepAll),
        };

        match &action {
            OpCrashAction::Drop => {
                dropped += 1;
            }
            OpCrashAction::KeepAll => {
                kept += 1;
                for &(sec, buf) in &op.sector_writes {
                    crashed.apply_sector_if_newer(sec, buf, op.op_seq);
                }
            }
            OpCrashAction::KeepSectors { indices } => {
                torn += 1;
                for &i in indices {
                    if let Some(&(sec, buf)) = op.sector_writes.get(i) {
                        crashed.apply_sector_if_newer(sec, buf, op.op_seq);
                    }
                }
            }
        }

        decisions.push(CrashDecision {
            op_seq: op.op_seq,
            flush_epoch: op.flush_epoch,
            offset: op.offset,
            len: op.len,
            total_sectors,
            action,
        });
    }

    let post_sha = crashed.disk_sha256();
    CrashOutcome {
        snapshot: crashed,
        pre_crash_durable_sha256: pre_sha,
        post_crash_disk_sha256: post_sha,
        volatile_ops_total: volatile_ops.len(),
        volatile_ops_kept: kept,
        volatile_ops_dropped: dropped,
        volatile_ops_torn: torn,
        decisions,
    }
}
