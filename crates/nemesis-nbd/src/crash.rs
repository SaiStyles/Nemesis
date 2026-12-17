use crate::store::{BaseDisk, DurableSector, DurableSnapshot, VolatileOp, VolatilePayload, SECTOR_SIZE};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::Rng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

/// Tear pattern for strictly 4 KiB-page-atomic partial writes (`CrashPolicy::TornWrite4K`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tear4kPattern {
    /// Strictly in-order 4 KiB prefix cut (pages `0..k` persisted, `k..P` dropped).
    InOrderPrefix,
    /// Out-of-order subset of whole 4 KiB pages persisted before power loss.
    OutOfOrderSubset,
    /// Only the first 4 KiB page (often carrying a block header/checksum) persisted.
    HeadOnly,
    /// Pages `1..P` persisted, first 4 KiB page dropped (classic out-of-order writeback).
    TailOnly,
    /// Deterministic PRNG chooses among all 4 page-atomic tear patterns.
    #[default]
    Random,
}

/// Deterministic crash-amnesia fault policy applied to the volatile write buffer upon power cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CrashPolicy {
    /// Strictest clean write-cache loss: drop 100% of unflushed volatile ops.
    DropAllUnflushed,
    /// Keep 100% of unflushed disk-cache ops (isolates pure guest OS RAM page-cache loss on SIGKILL).
    KeepAllUnflushed,
    /// NVMe/SSD volatile write-cache reordering: independently persist each unflushed op with `keep_prob_pct`%.
    ReorderSubset { keep_prob_pct: u8 },
    /// Reordering + 512B torn writes on multi-sector (e.g., 4 KiB) unflushed ops.
    TornWrite {
        keep_prob_pct: u8,
        tear_prob_pct: u8,
    },
    /// Strictly 4 KiB-page-atomic partial writes (zero 512B sector tearing!):
    /// Ops spanning <= 1 physical 4 KiB block are NEVER torn; multi-page ops (> 4 KiB)
    /// are torn ONLY on physical 4096-byte page boundaries (100% realistic on 4Kn NVMe & EBS).
    TornWrite4K {
        keep_prob_pct: u8,
        tear_prob_pct: u8,
        #[serde(default)]
        pattern: Tear4kPattern,
    },
    /// Keep only the first `keep_fraction_pct`% of volatile ops in chronological order, drop the rest.
    PrefixCut { keep_fraction_pct: u8 },
    /// Exact per-op crash decision mask (emitted by causal delta-shrinker for minimal reproducers).
    ExplicitMask { actions: Vec<ExplicitOpAction> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplicitOpAction {
    pub op_seq: u64,
    /// Optional byte offset/length for resilient matching if global `op_seq` shifts on live replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<u32>,
    pub action: OpCrashAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum OpCrashAction {
    Drop,
    KeepAll,
    /// Keep only these 0-based indices into the op's 512B sectors (models 512B torn write).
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

/// Compact gzip+base64 CoW patch against `BaseDisk` enabling bit-exact `<1s` `--exact-disk` replay.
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

    /// Reconstruct a reboot-ready `DurableSnapshot` (with sector `seq = 0` so new boot writes always win).
    pub fn apply_to_base(&self, base: BaseDisk) -> Result<DurableSnapshot> {
        if base.sha256() != self.base_sha256 {
            bail!(
                "base disk SHA-256 mismatch: patch expects {}, local base disk is {}",
                self.base_sha256,
                base.sha256()
            );
        }
        let num_sectors = base.num_sectors();
        if (self.dirty_sector_count as u64) > num_sectors {
            bail!(
                "CowDiskPatch dirty_sector_count ({}) exceeds base disk sector count ({})",
                self.dirty_sector_count,
                num_sectors
            );
        }

        let entry_len = 8usize + SECTOR_SIZE;
        let expected_len = self
            .dirty_sector_count
            .checked_mul(entry_len)
            .ok_or_else(|| anyhow::anyhow!("CowDiskPatch payload size overflow"))?;

        let compressed = BASE64
            .decode(&self.payload_gzip_b64)
            .context("invalid base64 in CowDiskPatch")?;

        // Bounded decompression prevents zip bombs from OOMing the host.
        let decoder = GzDecoder::new(&compressed[..]);
        let mut raw = Vec::with_capacity(expected_len.min(16 * 1024 * 1024));
        decoder
            .take((expected_len as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .context("invalid gzip in CowDiskPatch")?;

        if raw.len() != expected_len {
            bail!(
                "corrupted CowDiskPatch payload length: expected {}, got {}",
                expected_len,
                raw.len()
            );
        }

        let mut sectors = BTreeMap::new();
        for chunk in raw.chunks_exact(entry_len) {
            let sec = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            if sec >= num_sectors {
                bail!(
                    "CowDiskPatch contains out-of-bounds sector {sec} (disk has {num_sectors} sectors)"
                );
            }
            let mut data = [0u8; SECTOR_SIZE];
            data.copy_from_slice(&chunk[8..entry_len]);
            // Stamp seq = 0 so this rebooted post-crash disk is a clean new boot epoch.
            if sectors
                .insert(sec, DurableSector { data, seq: 0 })
                .is_some()
            {
                bail!("CowDiskPatch contains duplicate sector index {sec}");
            }
        }

        let snap = DurableSnapshot::from_sectors(base, sectors)?;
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
    pub unmatched_explicit_ops: usize,
    pub decisions: Vec<CrashDecision>,
}

fn normalize_action(action: OpCrashAction, total_sectors: usize) -> OpCrashAction {
    match action {
        OpCrashAction::Drop => OpCrashAction::Drop,
        OpCrashAction::KeepAll => OpCrashAction::KeepAll,
        OpCrashAction::KeepSectors { indices } => {
            let valid: BTreeSet<usize> = indices
                .into_iter()
                .filter(|&i| i < total_sectors)
                .collect();
            if valid.is_empty() {
                OpCrashAction::Drop
            } else if valid.len() >= total_sectors {
                OpCrashAction::KeepAll
            } else {
                OpCrashAction::KeepSectors {
                    indices: valid.into_iter().collect(),
                }
            }
        }
    }
}

/// Pure, deterministic crash-amnesia simulator.
/// Never mutates the caller's pre-crash `DurableSnapshot`, enabling millisecond CoW branching.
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

    // For ExplicitMask, prefer exact op_seq match ONLY when optional (offset, len) also agree,
    // falling back to (offset, len) match so live KVM ±1 op_seq shifts never consume the wrong op!
    let mut explicit_by_seq: BTreeMap<u64, ExplicitOpAction> = BTreeMap::new();
    let mut explicit_by_loc: BTreeMap<(u64, u32), Vec<(u64, OpCrashAction)>> = BTreeMap::new();
    let mut matched_seqs: BTreeSet<u64> = BTreeSet::new();
    if let CrashPolicy::ExplicitMask { actions } = policy {
        for a in actions {
            explicit_by_seq.insert(a.op_seq, a.clone());
            if let (Some(off), Some(len)) = (a.offset, a.len) {
                explicit_by_loc
                    .entry((off, len))
                    .or_default()
                    .push((a.op_seq, a.action.clone()));
            }
        }
    }

    let prefix_keep_count = match policy {
        CrashPolicy::PrefixCut { keep_fraction_pct } => {
            let pct = (*keep_fraction_pct).min(100) as usize;
            (volatile_ops.len() * pct) / 100
        }
        _ => 0,
    };

    for (idx, op) in volatile_ops.iter().enumerate() {
        let total_sectors = op.sector_count();
        let raw_action = match policy {
            CrashPolicy::DropAllUnflushed => OpCrashAction::Drop,
            CrashPolicy::KeepAllUnflushed => OpCrashAction::KeepAll,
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
                    let pattern: u8 = rng.gen_range(0..3);
                    let split = rng.gen_range(1..(total_sectors as u64)) as usize;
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
            CrashPolicy::TornWrite4K {
                keep_prob_pct,
                tear_prob_pct,
                pattern,
            } => {
                let keep_roll: u8 = rng.gen_range(0..100);
                if keep_roll >= (*keep_prob_pct).min(100) {
                    OpCrashAction::Drop
                } else {
                    // Group op sectors strictly by their ACTUAL physical 4 KiB block index
                    // (`sector_number / 8`, never stale `op.offset + s_idx`, which drifts after FUA pruning!).
                    // Use an O(1) span calculation for `ZeroSectors` so huge trims don't allocate when untouched.
                    match &op.payload {
                        VolatilePayload::ZeroSectors {
                            start_sector,
                            count,
                        } => {
                            let num_pages = if *count == 0 {
                                0u64
                            } else {
                                let first_blk = *start_sector / 8;
                                let last_blk = (*start_sector + *count - 1) / 8;
                                last_blk - first_blk + 1
                            };
                            if num_pages > 1
                                && rng.gen_range(0..100) < (*tear_prob_pct).min(100)
                            {
                                let first_blk = *start_sector / 8;
                                let op_end = *start_sector + *count;
                                let push_page =
                                    |p_idx: u64, out: &mut Vec<usize>| {
                                        let blk = first_blk + p_idx;
                                        let blk_start = (blk * 8).max(*start_sector);
                                        let blk_end = ((blk + 1) * 8).min(op_end);
                                        for sec in blk_start..blk_end {
                                            out.push((sec - *start_sector) as usize);
                                        }
                                    };
                                let chosen = match pattern {
                                    Tear4kPattern::Random => match rng.gen_range(0..4u8) {
                                        0 => Tear4kPattern::InOrderPrefix,
                                        1 => Tear4kPattern::OutOfOrderSubset,
                                        2 => Tear4kPattern::HeadOnly,
                                        _ => Tear4kPattern::TailOnly,
                                    },
                                    other => *other,
                                };
                                let mut indices = Vec::new();
                                match chosen {
                                    Tear4kPattern::HeadOnly => {
                                        push_page(0, &mut indices);
                                    }
                                    Tear4kPattern::TailOnly => {
                                        for p_idx in 1..num_pages {
                                            push_page(p_idx, &mut indices);
                                        }
                                    }
                                    Tear4kPattern::InOrderPrefix => {
                                        let split = rng.gen_range(1..num_pages);
                                        for p_idx in 0..split {
                                            push_page(p_idx, &mut indices);
                                        }
                                    }
                                    Tear4kPattern::OutOfOrderSubset | Tear4kPattern::Random => {
                                        let mut picked = Vec::new();
                                        for p_idx in 0..num_pages {
                                            if rng.gen_bool(0.5) {
                                                picked.push(p_idx);
                                            }
                                        }
                                        if picked.is_empty() {
                                            picked.push(0);
                                        } else if (picked.len() as u64) == num_pages {
                                            picked.pop();
                                        }
                                        for p_idx in picked {
                                            push_page(p_idx, &mut indices);
                                        }
                                    }
                                }
                                OpCrashAction::KeepSectors { indices }
                            } else {
                                OpCrashAction::KeepAll
                            }
                        }
                        VolatilePayload::SectorData(_) => {
                            let mut groups: Vec<Vec<usize>> = Vec::new();
                            let mut cur_blk: Option<u64> = None;
                            for s_idx in 0..total_sectors {
                                let Some(phys_sec) = op.sector_number_at(s_idx) else {
                                    continue;
                                };
                                let phys_blk = phys_sec / 8;
                                if cur_blk != Some(phys_blk) {
                                    groups.push(Vec::with_capacity(8));
                                    cur_blk = Some(phys_blk);
                                }
                                groups.last_mut().unwrap().push(s_idx);
                            }
                            let num_pages = groups.len() as u64;
                            if num_pages > 1
                                && rng.gen_range(0..100) < (*tear_prob_pct).min(100)
                            {
                                let chosen = match pattern {
                                    Tear4kPattern::Random => match rng.gen_range(0..4u8) {
                                        0 => Tear4kPattern::InOrderPrefix,
                                        1 => Tear4kPattern::OutOfOrderSubset,
                                        2 => Tear4kPattern::HeadOnly,
                                        _ => Tear4kPattern::TailOnly,
                                    },
                                    other => *other,
                                };
                                let mut indices = Vec::new();
                                match chosen {
                                    Tear4kPattern::HeadOnly => {
                                        indices.extend_from_slice(&groups[0]);
                                    }
                                    Tear4kPattern::TailOnly => {
                                        for g in &groups[1..] {
                                            indices.extend_from_slice(g);
                                        }
                                    }
                                    Tear4kPattern::InOrderPrefix => {
                                        let split = rng.gen_range(1..num_pages) as usize;
                                        for g in &groups[..split] {
                                            indices.extend_from_slice(g);
                                        }
                                    }
                                    Tear4kPattern::OutOfOrderSubset | Tear4kPattern::Random => {
                                        let mut picked = Vec::new();
                                        for p_idx in 0..(num_pages as usize) {
                                            if rng.gen_bool(0.5) {
                                                picked.push(p_idx);
                                            }
                                        }
                                        if picked.is_empty() {
                                            picked.push(0);
                                        } else if (picked.len() as u64) == num_pages {
                                            picked.pop();
                                        }
                                        for p_idx in picked {
                                            indices.extend_from_slice(&groups[p_idx]);
                                        }
                                    }
                                }
                                OpCrashAction::KeepSectors { indices }
                            } else {
                                OpCrashAction::KeepAll
                            }
                        }
                    }
                }
            }
            CrashPolicy::PrefixCut { .. } => {
                if idx < prefix_keep_count {
                    OpCrashAction::KeepAll
                } else {
                    OpCrashAction::Drop
                }
            }
            CrashPolicy::ExplicitMask { .. } => {
                let exact_seq_ok = explicit_by_seq.get(&op.op_seq).filter(|a| {
                    !matched_seqs.contains(&a.op_seq)
                        && a.offset.is_none_or(|off| off == op.offset)
                        && a.len.is_none_or(|l| l == op.len)
                });
                if let Some(a) = exact_seq_ok {
                    matched_seqs.insert(a.op_seq);
                    a.action.clone()
                } else if let Some(list) = explicit_by_loc.get_mut(&(op.offset, op.len)) {
                    if let Some(pos) = list.iter().position(|(seq, _)| !matched_seqs.contains(seq))
                    {
                        let (seq, act) = list.remove(pos);
                        matched_seqs.insert(seq);
                        act
                    } else {
                        OpCrashAction::KeepAll
                    }
                } else {
                    OpCrashAction::KeepAll
                }
            }
        };

        let action = normalize_action(raw_action, total_sectors);

        match &action {
            OpCrashAction::Drop => {
                dropped += 1;
            }
            OpCrashAction::KeepAll => {
                kept += 1;
                let seq = op.op_seq;
                op.for_each_sector(|sec, buf| {
                    crashed.apply_sector_if_newer(sec, buf, seq);
                });
            }
            OpCrashAction::KeepSectors { indices } => {
                torn += 1;
                for &i in indices {
                    if let Some((sec, buf)) = op.sector_at(i) {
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

    let unmatched_explicit_ops = explicit_by_seq.len().saturating_sub(matched_seqs.len());
    let post_sha = crashed.disk_sha256();
    CrashOutcome {
        snapshot: crashed,
        pre_crash_durable_sha256: pre_sha,
        post_crash_disk_sha256: post_sha,
        volatile_ops_total: volatile_ops.len(),
        volatile_ops_kept: kept,
        volatile_ops_dropped: dropped,
        volatile_ops_torn: torn,
        unmatched_explicit_ops,
        decisions,
    }
}
