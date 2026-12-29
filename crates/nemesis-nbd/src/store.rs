use crate::protocol::MAX_BLOCK_IO_LEN;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

pub const SECTOR_SIZE: usize = 512;
const ZERO_SECTOR: [u8; SECTOR_SIZE] = [0u8; SECTOR_SIZE];
static ZERO_CHUNK: [u8; 65_536] = [0u8; 65_536];

#[derive(Debug)]
enum DiskBacking {
    Owned(Vec<u8>),
    /// 100% safe read-only `pread(2)` file backing: shares clean reclaimable kernel page cache
    /// across processes with 0 MiB anonymous host heap, zero `unsafe`, zero Rust aliasing UB,
    /// and zero uncatchable `SIGBUS`!
    File {
        file: File,
        len: usize,
    },
}

impl DiskBacking {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Owned(v) => v.len(),
            Self::File { len, .. } => *len,
        }
    }

    fn read_exact_at(&self, offset: u64, dst: &mut [u8]) {
        match self {
            Self::Owned(v) => {
                let start = offset as usize;
                dst.copy_from_slice(&v[start..start + dst.len()]);
            }
            Self::File { file, .. } => {
                let mut pos = 0usize;
                while pos < dst.len() {
                    match file.read_at(&mut dst[pos..], offset + pos as u64) {
                        Ok(0) => panic!(
                            "unexpected EOF reading base disk at offset {} (requested {} bytes)",
                            offset + pos as u64,
                            dst.len() - pos
                        ),
                        Ok(n) => pos += n,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => panic!(
                            "I/O error reading base disk at offset {}: {e}",
                            offset + pos as u64
                        ),
                    }
                }
            }
        }
    }
}

/// Immutable base disk image shared across CoW snapshots.
#[derive(Debug, Clone)]
pub struct BaseDisk {
    backing: Arc<DiskBacking>,
    written_bitmap: Arc<Vec<u64>>,
    sha256: String,
}

impl BaseDisk {
    pub fn from_file(path: &Path) -> Result<Self> {
        let mut file = File::open(path)
            .with_context(|| format!("failed to open base disk {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("failed to stat base disk {}", path.display()))?;
        if !meta.is_file() {
            bail!("base disk path is not a regular file: {}", path.display());
        }
        let file_len_u64 = meta.len();
        let file_len = usize::try_from(file_len_u64).with_context(|| {
            format!(
                "base disk {} size ({file_len_u64} bytes) exceeds platform usize",
                path.display()
            )
        })?;
        if file_len == 0
            || !file_len.is_multiple_of(SECTOR_SIZE)
            || file_len > isize::MAX as usize
        {
            bail!(
                "base disk size ({file_len} bytes) must be a non-zero multiple of {SECTOR_SIZE} bytes"
            );
        }

        // Single streaming pass over a 64 KiB buffer: computes SHA-256 AND precomputes the
        // non-zero sector bitmap (`written_bitmap`, ~80 KiB for a 320 MiB image) with zero
        // anonymous heap copy and EINTR retry!
        let total_secs = file_len / SECTOR_SIZE;
        let mut written_bitmap = vec![0u64; total_secs.div_ceil(64)];
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65_536];
        let mut carry = [0u8; SECTOR_SIZE];
        let mut carry_len = 0usize;
        let mut sec_idx = 0usize;
        let mut total_read = 0usize;
        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed reading base disk {}", path.display())
                    });
                }
            };
            hasher.update(&buf[..n]);
            total_read = total_read.saturating_add(n);
            let mut slice = &buf[..n];
            if carry_len > 0 {
                let need = SECTOR_SIZE - carry_len;
                let take = need.min(slice.len());
                carry[carry_len..carry_len + take].copy_from_slice(&slice[..take]);
                carry_len += take;
                slice = &slice[take..];
                if carry_len == SECTOR_SIZE {
                    if sec_idx < total_secs && carry.iter().any(|&b| b != 0) {
                        written_bitmap[sec_idx / 64] |= 1u64 << (sec_idx % 64);
                    }
                    sec_idx += 1;
                    carry_len = 0;
                }
            }
            while slice.len() >= SECTOR_SIZE {
                let (sec_bytes, rest) = slice.split_at(SECTOR_SIZE);
                if sec_idx < total_secs && sec_bytes.iter().any(|&b| b != 0) {
                    written_bitmap[sec_idx / 64] |= 1u64 << (sec_idx % 64);
                }
                sec_idx += 1;
                slice = rest;
            }
            if !slice.is_empty() {
                carry[..slice.len()].copy_from_slice(slice);
                carry_len = slice.len();
            }
        }
        if total_read != file_len || carry_len != 0 {
            bail!(
                "base disk {} changed size during read (expected {file_len}B, read {total_read}B)",
                path.display()
            );
        }
        let digest = hasher.finalize();
        let mut sha256 = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha256, "{b:02x}");
        }

        Ok(Self {
            backing: Arc::new(DiskBacking::File {
                file,
                len: file_len,
            }),
            written_bitmap: Arc::new(written_bitmap),
            sha256,
        })
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty()
            || !bytes.len().is_multiple_of(SECTOR_SIZE)
            || bytes.len() > isize::MAX as usize
        {
            bail!(
                "base disk size ({} bytes) must be a non-zero multiple of {} bytes",
                bytes.len(),
                SECTOR_SIZE
            );
        }
        let total_secs = bytes.len() / SECTOR_SIZE;
        let mut written_bitmap = vec![0u64; total_secs.div_ceil(64)];
        for sec in 0..total_secs {
            let off = sec * SECTOR_SIZE;
            if bytes[off..off + SECTOR_SIZE].iter().any(|&b| b != 0) {
                written_bitmap[sec / 64] |= 1u64 << (sec % 64);
            }
        }
        let sha256 = sha256_hex(&bytes);
        Ok(Self {
            backing: Arc::new(DiskBacking::Owned(bytes)),
            written_bitmap: Arc::new(written_bitmap),
            sha256,
        })
    }

    pub fn zeroed(size_bytes: usize) -> Result<Self> {
        Self::from_bytes(vec![0u8; size_bytes])
    }

    pub fn size_bytes(&self) -> u64 {
        self.backing.len() as u64
    }

    pub fn num_sectors(&self) -> u64 {
        (self.backing.len() / SECTOR_SIZE) as u64
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    #[inline]
    pub fn sector_is_zero(&self, sector: u64) -> bool {
        let s = sector as usize;
        let word_idx = s / 64;
        self.written_bitmap
            .get(word_idx)
            .is_none_or(|&w| (w & (1u64 << (s % 64))) == 0)
    }

    pub(crate) fn written_bitmap(&self) -> &[u64] {
        &self.written_bitmap
    }

    #[inline]
    pub fn read_sector(&self, sector: u64) -> [u8; SECTOR_SIZE] {
        assert!(
            sector < self.num_sectors(),
            "sector {sector} out of bounds (num_sectors={})",
            self.num_sectors()
        );
        if self.sector_is_zero(sector) {
            return ZERO_SECTOR;
        }
        let mut buf = [0u8; SECTOR_SIZE];
        self.backing
            .read_exact_at(sector * (SECTOR_SIZE as u64), &mut buf);
        buf
    }

    /// Stream sectors `[start_sec, end_sec)` into `hasher` without allocating a full disk copy.
    pub(crate) fn hash_sector_range(&self, start_sec: u64, end_sec: u64, hasher: &mut Sha256) {
        let mut cur = start_sec;
        let mut buf = [0u8; 65_536];
        let secs_per_chunk = (buf.len() / SECTOR_SIZE) as u64;
        while cur < end_sec {
            let chunk_secs = (end_sec - cur).min(secs_per_chunk);
            let byte_len = (chunk_secs as usize) * SECTOR_SIZE;
            // Fast path: if every sector in this chunk is zero in `written_bitmap`, hash ZERO_CHUNK
            // with zero pread syscalls!
            let all_zero = (cur..cur + chunk_secs).all(|s| self.sector_is_zero(s));
            if all_zero {
                hasher.update(&ZERO_CHUNK[..byte_len]);
            } else {
                self.backing
                    .read_exact_at(cur * (SECTOR_SIZE as u64), &mut buf[..byte_len]);
                hasher.update(&buf[..byte_len]);
            }
            cur += chunk_secs;
        }
    }

    /// Materialize the full base disk bytes (only used by `DurableSnapshot::materialize`).
    pub(crate) fn materialize_all(&self) -> Vec<u8> {
        match self.backing.as_ref() {
            DiskBacking::Owned(v) => v.clone(),
            DiskBacking::File { len, .. } => {
                let mut out = vec![0u8; *len];
                let total = self.num_sectors();
                let mut sec = 0u64;
                while sec < total {
                    if self.sector_is_zero(sec) {
                        sec += 1;
                        continue;
                    }
                    let start = sec;
                    while sec < total && !self.sector_is_zero(sec) && (sec - start) < 128 {
                        sec += 1;
                    }
                    let byte_start = (start as usize) * SECTOR_SIZE;
                    let byte_end = (sec as usize) * SECTOR_SIZE;
                    self.backing
                        .read_exact_at(byte_start as u64, &mut out[byte_start..byte_end]);
                }
                out
            }
        }
    }
}

/// A single durable 512-byte sector stamped with the monotonic `op_seq` that persisted it.
/// Tracking `seq` guarantees an older non-FUA write flushed later can NEVER clobber a newer FUA write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableSector {
    pub data: [u8; SECTOR_SIZE],
    pub seq: u64,
}

/// 32 KiB Copy-on-Write chunk (64 x 512B sectors) shared via `Arc` across recorded flush barriers
/// so capturing 100+ barriers over a 256 MiB Postgres `initdb` disk uses ~3 MiB instead of 5+ GiB.
const CHUNK_SECTORS: u64 = 64;

#[derive(Debug, Clone, Default)]
struct DurableChunk {
    sectors: BTreeMap<u8, DurableSector>,
}

/// Copy-on-Write snapshot of durable sectors over an immutable `BaseDisk` with 32 KiB Arc-chunk sharing.
#[derive(Debug, Clone)]
pub struct DurableSnapshot {
    base: BaseDisk,
    chunks: BTreeMap<u64, Arc<DurableChunk>>,
    dirty_count: usize,
}

/// Pre-mount superblock health read directly from raw disk sectors (ext4 or XFS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuperblockHealth {
    pub fs_type: &'static str,
    pub error_count: u32,
}

impl DurableSnapshot {
    pub fn from_base(base: BaseDisk) -> Self {
        Self {
            base,
            chunks: BTreeMap::new(),
            dirty_count: 0,
        }
    }

    /// Construct a validated snapshot, rejecting any out-of-bounds sector index.
    pub fn from_sectors(base: BaseDisk, sectors: BTreeMap<u64, DurableSector>) -> Result<Self> {
        let limit = base.num_sectors();
        if let Some(&max_sec) = sectors.keys().next_back() {
            if max_sec >= limit {
                bail!("sector index {max_sec} out of bounds for base disk ({limit} sectors)");
            }
        }
        let mut chunks: BTreeMap<u64, DurableChunk> = BTreeMap::new();
        let dirty_count = sectors.len();
        for (sec, dur) in sectors {
            let chunk_id = sec / CHUNK_SECTORS;
            let off = (sec % CHUNK_SECTORS) as u8;
            chunks.entry(chunk_id).or_default().sectors.insert(off, dur);
        }
        let arc_chunks = chunks.into_iter().map(|(k, v)| (k, Arc::new(v))).collect();
        Ok(Self {
            base,
            chunks: arc_chunks,
            dirty_count,
        })
    }

    pub fn base(&self) -> &BaseDisk {
        &self.base
    }

    /// Iterate all durable dirty sectors in strictly ascending sector order.
    pub fn iter_sectors(&self) -> impl Iterator<Item = (u64, &DurableSector)> {
        self.chunks.iter().flat_map(|(&chunk_id, chunk)| {
            let base_sec = chunk_id * CHUNK_SECTORS;
            chunk
                .sectors
                .iter()
                .map(move |(&off, dur)| (base_sec + u64::from(off), dur))
        })
    }

    #[inline]
    pub fn get_sector(&self, sector: u64) -> Option<&DurableSector> {
        let chunk_id = sector / CHUNK_SECTORS;
        let off = (sector % CHUNK_SECTORS) as u8;
        self.chunks.get(&chunk_id).and_then(|c| c.sectors.get(&off))
    }

    pub fn dirty_sector_count(&self) -> usize {
        self.dirty_count
    }

    pub fn max_seq(&self) -> u64 {
        self.iter_sectors().map(|(_, s)| s.seq).max().unwrap_or(0)
    }

    /// Reset all durable sector sequences to `0` when starting a fresh VM boot epoch
    /// (ensures any write with `op_seq >= 1` in the rebooted VM cleanly supersedes crashed state).
    pub fn normalize_for_reboot(&self) -> Self {
        let chunks = self
            .chunks
            .iter()
            .map(|(&cid, chunk)| {
                let norm = DurableChunk {
                    sectors: chunk
                        .sectors
                        .iter()
                        .map(|(&off, v)| (off, DurableSector { data: v.data, seq: 0 }))
                        .collect(),
                };
                (cid, Arc::new(norm))
            })
            .collect();
        Self {
            base: self.base.clone(),
            chunks,
            dirty_count: self.dirty_count,
        }
    }

    #[inline]
    pub fn read_sector(&self, sector: u64) -> [u8; SECTOR_SIZE] {
        if let Some(s) = self.get_sector(sector) {
            s.data
        } else {
            self.base.read_sector(sector)
        }
    }

    /// Persist a sector if and only if `seq` is strictly newer than any existing durable write.
    /// Returns `true` if the durable sector was actually updated.
    #[inline]
    pub fn apply_sector_if_newer(&mut self, sector: u64, data: [u8; SECTOR_SIZE], seq: u64) -> bool {
        assert!(
            sector < self.base.num_sectors(),
            "sector {sector} out of bounds (num_sectors={})",
            self.base.num_sectors()
        );
        let chunk_id = sector / CHUNK_SECTORS;
        let off = (sector % CHUNK_SECTORS) as u8;
        let should_write = self
            .chunks
            .get(&chunk_id)
            .and_then(|c| c.sectors.get(&off))
            .is_none_or(|existing| seq > existing.seq);
        if should_write {
            let chunk_arc = self
                .chunks
                .entry(chunk_id)
                .or_insert_with(|| Arc::new(DurableChunk::default()));
            let chunk = Arc::make_mut(chunk_arc);
            if chunk
                .sectors
                .insert(off, DurableSector { data, seq })
                .is_none()
            {
                self.dirty_count += 1;
            }
            true
        } else {
            false
        }
    }

    /// Compute the deterministic SHA-256 of the full logical disk image represented by this snapshot.
    pub fn disk_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        let total = self.base.num_sectors();
        let mut cursor = 0u64;
        for (sector, dur) in self.iter_sectors() {
            if sector >= total {
                break;
            }
            if sector > cursor {
                self.base.hash_sector_range(cursor, sector, &mut hasher);
            }
            hasher.update(dur.data);
            cursor = sector + 1;
        }
        if cursor < total {
            self.base.hash_sector_range(cursor, total, &mut hasher);
        }
        hex_encode(&hasher.finalize())
    }

    /// Materialize the full raw disk bytes.
    pub fn materialize(&self) -> Vec<u8> {
        let mut out = self.base.materialize_all();
        let total = self.base.num_sectors();
        for (sector, dur) in self.iter_sectors() {
            if sector < total {
                let start = (sector as usize) * SECTOR_SIZE;
                out[start..start + SECTOR_SIZE].copy_from_slice(&dur.data);
            }
        }
        out
    }

    /// Read on-disk filesystem superblock health directly BEFORE mounting the image in a recovery VM.
    /// Supports both ext4 (`0xEF53` at sector 2 + `0x38`, returning `s_error_count` at `+0x194`)
    /// and XFS (`b"XFSB"` at sector 0 + `0x00`, returning `error_count = 0`).
    /// Returns `None` if the disk is too small or lacks valid ext4/XFS primary superblock magic.
    pub fn read_fs_superblock_health(&self) -> Option<SuperblockHealth> {
        let num_secs = self.base.num_sectors();
        if num_secs > 2 {
            let sb2 = self.read_sector(2);
            let ext4_magic = u16::from_le_bytes([sb2[0x38], sb2[0x39]]);
            if ext4_magic == 0xEF53 {
                let err_cnt = u32::from_le_bytes([
                    sb2[0x194], sb2[0x195], sb2[0x196], sb2[0x197],
                ]);
                return Some(SuperblockHealth {
                    fs_type: "ext4",
                    error_count: err_cnt,
                });
            }
        }
        if num_secs > 0 {
            let sb0 = self.read_sector(0);
            if &sb0[0..4] == b"XFSB" {
                return Some(SuperblockHealth {
                    fs_type: "xfs",
                    error_count: 0,
                });
            }
        }
        None
    }

    /// Read the on-disk ext4 superblock `s_error_count` directly from sector 2 (byte offset 1024)
    /// BEFORE mounting the image in a recovery VM, closing mount-time corruption blindspots.
    /// Returns `None` if the disk is too small or lacks ext4 superblock magic (`0xEF53` at +0x38).
    pub fn read_ext4_superblock_error_count(&self) -> Option<u32> {
        self.read_fs_superblock_health()
            .filter(|h| h.fs_type == "ext4")
            .map(|h| h.error_count)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolatileOpKind {
    Write,
    WriteZeroes,
    Trim,
}

/// Payload representation for an unflushed 512B-aligned block operation.
/// `ZeroRanges` represents arbitrarily large TRIM/WRITE_ZEROES (including exact middle splits
/// after FUA pruning) in O(1) RAM per contiguous range without allocating sector buffers.
#[derive(Debug, Clone)]
pub enum VolatilePayload {
    SectorData(Vec<(u64, [u8; SECTOR_SIZE])>),
    ZeroRanges(Vec<(u64, u64)>),
}

/// An unflushed 512B-aligned block operation sitting in the simulated volatile disk write-back cache.
#[derive(Debug, Clone)]
pub struct VolatileOp {
    pub op_seq: u64,
    pub flush_epoch: u64,
    pub kind: VolatileOpKind,
    pub offset: u64,
    pub len: u32,
    pub payload: VolatilePayload,
}

impl VolatileOp {
    pub fn sector_count(&self) -> usize {
        match &self.payload {
            VolatilePayload::SectorData(v) => v.len(),
            VolatilePayload::ZeroRanges(ranges) => ranges
                .iter()
                .map(|&(_, c)| c as usize)
                .sum(),
        }
    }

    pub fn sector_number_at(&self, mut idx: usize) -> Option<u64> {
        match &self.payload {
            VolatilePayload::SectorData(v) => v.get(idx).map(|(sec, _)| *sec),
            VolatilePayload::ZeroRanges(ranges) => {
                for &(start, count) in ranges {
                    let c = count as usize;
                    if idx < c {
                        return Some(start + idx as u64);
                    }
                    idx -= c;
                }
                None
            }
        }
    }

    pub fn sector_at(&self, idx: usize) -> Option<(u64, [u8; SECTOR_SIZE])> {
        match &self.payload {
            VolatilePayload::SectorData(v) => v.get(idx).copied(),
            VolatilePayload::ZeroRanges(_) => {
                self.sector_number_at(idx).map(|sec| (sec, ZERO_SECTOR))
            }
        }
    }

    pub fn for_each_sector(&self, mut f: impl FnMut(u64, [u8; SECTOR_SIZE])) {
        match &self.payload {
            VolatilePayload::SectorData(v) => {
                for &(sec, buf) in v {
                    f(sec, buf);
                }
            }
            VolatilePayload::ZeroRanges(ranges) => {
                for &(start, count) in ranges {
                    for i in 0..count {
                        f(start + i, ZERO_SECTOR);
                    }
                }
            }
        }
    }

    /// Re-derive `(offset, len)` from the first and total remaining sectors after FUA pruning.
    fn sync_bounds_from_payload(&mut self) {
        let count = self.sector_count();
        if count == 0 {
            self.len = 0;
            return;
        }
        if let Some(first_sec) = self.sector_number_at(0) {
            self.offset = first_sec.saturating_mul(SECTOR_SIZE as u64);
        }
        self.len = u32::try_from((count as u64).saturating_mul(SECTOR_SIZE as u64))
            .unwrap_or(u32::MAX);
    }

    /// Prune any sector in `[fua_start, fua_end)` that has been superseded by a newer FUA write.
    /// Always exact (including arbitrary middle splits on huge TRIM/WRITE_ZEROES) in O(ranges) RAM.
    /// Returns `true` if this volatile op still has at least one unshadowed sector.
    fn prune_range(&mut self, fua_start: u64, fua_end: u64) -> bool {
        let has_remaining = match &mut self.payload {
            VolatilePayload::SectorData(v) => {
                v.retain(|(sec, _)| *sec < fua_start || *sec >= fua_end);
                !v.is_empty()
            }
            VolatilePayload::ZeroRanges(ranges) => {
                let mut next = Vec::with_capacity(ranges.len() + 1);
                for &(s, c) in ranges.iter() {
                    if c == 0 {
                        continue;
                    }
                    let e = s + c;
                    if fua_end <= s || fua_start >= e {
                        next.push((s, c));
                    } else {
                        if fua_start > s {
                            next.push((s, fua_start - s));
                        }
                        if fua_end < e {
                            next.push((fua_end, e - fua_end));
                        }
                    }
                }
                *ranges = next;
                !ranges.is_empty()
            }
        };
        self.sync_bounds_from_payload();
        has_remaining
    }
}

/// Captured right before an `NBD_CMD_FLUSH` drains volatile writes into durable storage.
/// Powers Week-2 NBD-Barrier CoW Branching across every flush epoch in a single workload trace.
#[derive(Debug, Clone)]
pub struct PreFlushBarrier {
    pub flush_epoch_after: u64,
    pub durable_before_flush: DurableSnapshot,
    pub volatile_before_flush: Vec<VolatileOp>,
    pub metrics_before_flush: StoreMetrics,
    pub trace_seq_before_flush: u64,
    /// `true` when captured immediately prior to a multi-page `NBD_CMD_FLAG_FUA` write.
    pub is_fua: bool,
    /// Active causal `OpMarker` label at barrier capture time (shift-immune anchor for Wave 2).
    pub op_marker_id: Option<String>,
    /// Optional numeric op index paired with `op_marker_id`.
    pub op_index: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NbdEventKind {
    Write {
        op_seq: u64,
        flush_epoch: u64,
        offset: u64,
        len: u32,
        fua: bool,
        sector_count: usize,
    },
    WriteZeroes {
        op_seq: u64,
        flush_epoch: u64,
        offset: u64,
        len: u32,
        fua: bool,
        sector_count: usize,
    },
    Trim {
        op_seq: u64,
        flush_epoch: u64,
        offset: u64,
        len: u32,
        fua: bool,
        sector_count: usize,
    },
    Flush {
        flush_epoch: u64,
        committed_ops: usize,
        committed_sectors: usize,
    },
    Read {
        offset: u64,
        len: u32,
    },
    FaultInjected {
        cmd: String,
        offset: u64,
        len: u32,
        error_code: u32,
        sticky: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_index: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        marker_id: Option<String>,
    },
    OpMarker {
        marker_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        op_index: Option<u64>,
        #[serde(default)]
        quiesced: bool,
    },
    FaultDelayed {
        cmd: String,
        offset: u64,
        len: u32,
        delay_ms: u64,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_index: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        marker_id: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NbdTraceEvent {
    pub seq: u64,
    #[serde(flatten)]
    pub kind: NbdEventKind,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreMetrics {
    pub reads: u64,
    pub writes: u64,
    pub fua_writes: u64,
    pub write_zeroes: u64,
    pub trims: u64,
    pub flushes: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub pending_volatile_ops: usize,
    pub durable_dirty_sectors: usize,
    #[serde(default)]
    pub faults_injected: u64,
    #[serde(default)]
    pub delays_injected: u64,
    #[serde(default)]
    pub barriers_dropped: u64,
    #[serde(default)]
    pub volatile_bytes_evicted: u64,
    #[serde(default)]
    pub trace_events_dropped: u64,
}

const MAX_VOLATILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_RECORDED_BARRIERS: usize = 512;
const MAX_BARRIER_BYTES: usize = 256 * 1024 * 1024;

/// Faithful Linux/NVMe virtual block store with strict 512B sector boundary enforcement,
/// volatile write-back cache, CoW durable layer, and optional pre-flush barrier recording.
#[derive(Debug)]
pub struct BlockStore {
    durable: DurableSnapshot,
    live: HashMap<u64, (u64, [u8; SECTOR_SIZE])>,
    volatile: Vec<VolatileOp>,
    volatile_bytes: usize,
    op_seq: u64,
    flush_epoch: u64,
    trace_seq: u64,
    trace: Vec<NbdTraceEvent>,
    record_reads_in_trace: bool,
    record_barriers: bool,
    barriers: Vec<PreFlushBarrier>,
    barrier_bytes: usize,
    written_bitmap: Vec<u64>,
    current_marker: Option<String>,
    current_op_index: Option<u64>,
    first_fault_op_seq: Option<u64>,
    last_ok_barrier_op_seq: u64,
    read_4k_blocks_by_marker: BTreeMap<String, BTreeSet<u64>>,
    read_4k_blocks_tracked: usize,
    metrics: StoreMetrics,
}

fn build_written_bitmap(durable: &DurableSnapshot) -> Vec<u64> {
    let total_secs = durable.base().num_sectors() as usize;
    let mut bm = durable.base().written_bitmap().to_vec();
    for (sec, _) in durable.iter_sectors() {
        let s = sec as usize;
        if s < total_secs {
            bm[s / 64] |= 1u64 << (s % 64);
        }
    }
    bm
}

/// Coherent live NBD block-store state captured alongside a QMP-stopped VM RAM snapshot
/// so every restored CoW fork sees the exact durable + volatile sectors matching
/// the guest kernel's live ext4/XFS page cache.
///
/// `live` stores ONLY the volatile (unflushed) sector overlay `(op_seq, bytes)` on top of
/// `durable`'s `O(dirty_chunks)`-cloneable 32 KiB `Arc<DurableChunk>` tree, keeping snapshot/fork
/// cloning `O(volatile_sectors + dirty_chunks)` instead of `O(total_dirty_sectors)`.
#[derive(Debug, Clone)]
pub struct LiveBlockState {
    pub durable: DurableSnapshot,
    pub live: HashMap<u64, (u64, [u8; SECTOR_SIZE])>,
    pub volatile: Vec<VolatileOp>,
    pub volatile_bytes: usize,
    pub op_seq: u64,
    pub flush_epoch: u64,
    pub written_bitmap: Vec<u64>,
    pub current_marker: Option<String>,
    pub current_op_index: Option<u64>,
    pub last_ok_barrier_op_seq: u64,
    pub metrics: StoreMetrics,
}

impl BlockStore {
    pub fn new(base: BaseDisk) -> Self {
        Self::from_durable_snapshot(DurableSnapshot::from_base(base))
    }

    /// Capture a coherent clone of live + durable + volatile state for Depth-1 CoW VM forking.
    pub fn snapshot_live_state(&self) -> LiveBlockState {
        let mut metrics = self.metrics.clone();
        metrics.pending_volatile_ops = self.volatile.len();
        metrics.durable_dirty_sectors = self.durable.dirty_sector_count();
        let live = if self.live.is_empty() {
            HashMap::new()
        } else {
            let mut m = HashMap::with_capacity(self.live.len());
            m.extend(self.live.iter().map(|(&k, &v)| (k, v)));
            m
        };
        LiveBlockState {
            durable: self.durable.clone(),
            live,
            volatile: self.volatile.clone(),
            volatile_bytes: self.volatile_bytes,
            op_seq: self.op_seq,
            flush_epoch: self.flush_epoch,
            written_bitmap: self.written_bitmap.clone(),
            current_marker: self.current_marker.clone(),
            current_op_index: self.current_op_index,
            last_ok_barrier_op_seq: self.last_ok_barrier_op_seq,
            metrics,
        }
    }

    /// Restore a fresh `BlockStore` from a captured `LiveBlockState` (clean trace & barriers from fork point).
    pub fn from_live_state(state: LiveBlockState) -> Self {
        Self {
            durable: state.durable,
            live: state.live,
            volatile: state.volatile,
            volatile_bytes: state.volatile_bytes,
            op_seq: state.op_seq,
            flush_epoch: state.flush_epoch,
            trace_seq: 0,
            trace: Vec::new(),
            record_reads_in_trace: false,
            record_barriers: false,
            barriers: Vec::new(),
            barrier_bytes: 0,
            written_bitmap: state.written_bitmap,
            current_marker: state.current_marker,
            current_op_index: state.current_op_index,
            first_fault_op_seq: None,
            last_ok_barrier_op_seq: state.last_ok_barrier_op_seq,
            read_4k_blocks_by_marker: BTreeMap::new(),
            read_4k_blocks_tracked: 0,
            metrics: state.metrics,
        }
    }

    pub fn from_durable_snapshot(durable: DurableSnapshot) -> Self {
        let max_seq = durable.max_seq();
        let durable_dirty = durable.dirty_sector_count();
        let written_bitmap = build_written_bitmap(&durable);
        Self {
            durable,
            live: HashMap::new(),
            volatile: Vec::new(),
            volatile_bytes: 0,
            op_seq: max_seq,
            flush_epoch: 0,
            trace_seq: 0,
            trace: Vec::new(),
            record_reads_in_trace: false,
            record_barriers: false,
            barriers: Vec::new(),
            barrier_bytes: 0,
            written_bitmap,
            current_marker: None,
            current_op_index: None,
            first_fault_op_seq: None,
            last_ok_barrier_op_seq: max_seq,
            read_4k_blocks_by_marker: BTreeMap::new(),
            read_4k_blocks_tracked: 0,
            metrics: StoreMetrics {
                durable_dirty_sectors: durable_dirty,
                ..Default::default()
            },
        }
    }

    pub fn with_barrier_recording(mut self, enabled: bool) -> Self {
        self.record_barriers = enabled;
        self
    }

    pub fn set_barrier_recording(&mut self, enabled: bool) {
        self.record_barriers = enabled;
    }

    pub fn take_barriers(&mut self) -> Vec<PreFlushBarrier> {
        self.barrier_bytes = 0;
        std::mem::take(&mut self.barriers)
    }

    pub fn barriers_dropped(&self) -> u64 {
        self.metrics.barriers_dropped
    }

    pub fn volatile_bytes_evicted(&self) -> u64 {
        self.metrics.volatile_bytes_evicted
    }

    pub fn trace_events_dropped(&self) -> u64 {
        self.metrics.trace_events_dropped
    }

    pub fn size_bytes(&self) -> u64 {
        self.durable.base().size_bytes()
    }

    pub fn durable_snapshot(&self) -> &DurableSnapshot {
        &self.durable
    }

    pub fn volatile_ops(&self) -> &[VolatileOp] {
        &self.volatile
    }

    pub fn barriers(&self) -> &[PreFlushBarrier] {
        &self.barriers
    }

    pub fn flush_epoch(&self) -> u64 {
        self.flush_epoch
    }

    pub fn op_seq(&self) -> u64 {
        self.op_seq
    }

    pub fn trace_seq(&self) -> u64 {
        self.trace_seq
    }

    pub fn current_marker(&self) -> Option<&str> {
        self.current_marker.as_deref()
    }

    pub fn first_fault_op_seq(&self) -> Option<u64> {
        self.first_fault_op_seq
    }

    pub fn last_ok_barrier_op_seq(&self) -> u64 {
        self.last_ok_barrier_op_seq
    }

    pub fn read_4k_blocks_by_marker(&self) -> &BTreeMap<String, BTreeSet<u64>> {
        &self.read_4k_blocks_by_marker
    }

    /// Record a causal operation boundary marker inside `BlockStore` trace and active barrier tagger.
    pub fn set_op_marker(
        &mut self,
        marker_id: Option<String>,
        op_index: Option<u64>,
        quiesced: bool,
    ) {
        self.current_marker = marker_id.clone();
        self.current_op_index = op_index;
        if let Some(id) = marker_id {
            self.push_trace(NbdEventKind::OpMarker {
                marker_id: id,
                op_index,
                quiesced,
            });
        }
    }

    /// O(1)-per-sector in-place overwrite check via `written_bitmap` (true iff ANY sector in
    /// `[start_sec, start_sec + count)` was previously written or non-zero in `BaseDisk`).
    pub fn is_inplace(&self, start_sec: u64, count: u64) -> bool {
        let total_secs = self.durable.base().num_sectors();
        let end = start_sec.saturating_add(count).min(total_secs);
        for sec in start_sec..end {
            let s = sec as usize;
            if (self.written_bitmap[s / 64] & (1u64 << (s % 64))) != 0 {
                return true;
            }
        }
        false
    }

    #[inline]
    fn mark_written_range(&mut self, start_sec: u64, count: u64) {
        let total_secs = self.durable.base().num_sectors();
        let end = start_sec.saturating_add(count).min(total_secs);
        for sec in start_sec..end {
            let s = sec as usize;
            self.written_bitmap[s / 64] |= 1u64 << (s % 64);
        }
    }

    #[inline]
    fn clear_written_range(&mut self, start_sec: u64, count: u64) {
        let total_secs = self.durable.base().num_sectors();
        let end = start_sec.saturating_add(count).min(total_secs);
        for sec in start_sec..end {
            let s = sec as usize;
            self.written_bitmap[s / 64] &= !(1u64 << (s % 64));
        }
    }

    /// Record an NBD slow-disk/hang/throttle gray-failure delay event in the forensic trace.
    #[allow(clippy::too_many_arguments)]
    pub fn record_fault_delayed(
        &mut self,
        cmd: &str,
        offset: u64,
        len: u32,
        delay_ms: u64,
        kind: &str,
        rule_index: Option<usize>,
        label: Option<String>,
    ) {
        self.metrics.delays_injected = self.metrics.delays_injected.saturating_add(1);
        let marker_id = self.current_marker.clone();
        self.push_trace(NbdEventKind::FaultDelayed {
            cmd: cmd.to_string(),
            offset,
            len,
            delay_ms,
            kind: kind.to_string(),
            rule_index,
            label,
            marker_id,
        });
    }

    pub fn trace(&self) -> &[NbdTraceEvent] {
        &self.trace
    }

    pub fn metrics(&self) -> StoreMetrics {
        let mut m = self.metrics.clone();
        m.pending_volatile_ops = self.volatile.len();
        m.durable_dirty_sectors = self.durable.dirty_sector_count();
        m
    }

    fn push_trace(&mut self, kind: NbdEventKind) {
        const MAX_NBD_TRACE_EVENTS: usize = 100_000;
        self.trace_seq += 1;
        if self.trace.len() < MAX_NBD_TRACE_EVENTS {
            self.trace.push(NbdTraceEvent {
                seq: self.trace_seq,
                kind,
            });
        } else {
            self.metrics.trace_events_dropped =
                self.metrics.trace_events_dropped.saturating_add(1);
        }
    }

    /// Validate a write request range (strict 512B alignment, non-zero, <= MAX_BLOCK_IO_LEN, in bounds).
    pub fn validate_write_range(&self, offset: u64, len: u32) -> Result<(u64, u64)> {
        self.validate_sector_range(offset, len, Some(MAX_BLOCK_IO_LEN))
    }

    /// Validate a WRITE_ZEROES or TRIM request range (strict 512B alignment, non-zero, in bounds).
    pub fn validate_zero_range(&self, offset: u64, len: u32) -> Result<(u64, u64)> {
        self.validate_sector_range(offset, len, None)
    }

    /// Record an injected NBD fault (`EIO` / `ENOSPC`) in metrics and `BlockStore::trace()`.
    pub fn record_fault_injected(
        &mut self,
        cmd: &str,
        offset: u64,
        len: u32,
        error_code: u32,
        sticky: bool,
    ) {
        self.record_fault_injected_detailed(cmd, offset, len, error_code, sticky, None, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_fault_injected_detailed(
        &mut self,
        cmd: &str,
        offset: u64,
        len: u32,
        error_code: u32,
        sticky: bool,
        rule_index: Option<usize>,
        label: Option<String>,
    ) {
        if self.first_fault_op_seq.is_none() {
            self.first_fault_op_seq = Some(self.op_seq);
        }
        self.metrics.faults_injected += 1;
        let marker_id = self.current_marker.clone();
        self.push_trace(NbdEventKind::FaultInjected {
            cmd: cmd.to_string(),
            offset,
            len,
            error_code,
            sticky,
            rule_index,
            label,
            marker_id,
        });
    }

    /// Enforce strict 512B sector alignment, non-zero length, bounds, and optional payload cap.
    fn validate_sector_range(&self, offset: u64, len: u32, max_len: Option<u32>) -> Result<(u64, u64)> {
        if len == 0 {
            bail!("zero-length block I/O is invalid");
        }
        if let Some(cap) = max_len {
            if len > cap {
                bail!("block I/O length {len} exceeds maximum {cap}");
            }
        }
        if !offset.is_multiple_of(SECTOR_SIZE as u64) || !(len as usize).is_multiple_of(SECTOR_SIZE) {
            bail!(
                "unaligned block I/O rejected (must be {SECTOR_SIZE}B aligned): offset={offset} len={len}"
            );
        }
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| anyhow::anyhow!("range overflow"))?;
        if end > self.size_bytes() {
            bail!(
                "out of bounds access: offset={offset} len={len} disk_size={}",
                self.size_bytes()
            );
        }
        Ok((offset / SECTOR_SIZE as u64, (len as u64) / SECTOR_SIZE as u64))
    }

    #[inline]
    fn read_live_sector(&self, sector: u64) -> [u8; SECTOR_SIZE] {
        if let Some((_, buf)) = self.live.get(&sector) {
            *buf
        } else if let Some(dur) = self.durable.get_sector(sector) {
            dur.data
        } else {
            self.durable.base().read_sector(sector)
        }
    }

    /// Side-effect-free read of live bytes (used by `ContentMagic` read fault matching
    /// before mutating read metrics or read-block attribution).
    pub fn peek_bytes(&self, offset: u64, len: u32) -> Result<Vec<u8>> {
        let (start_sec, count) = self.validate_sector_range(offset, len, Some(MAX_BLOCK_IO_LEN))?;
        let mut out = vec![0u8; len as usize];
        for i in 0..count {
            let buf = self.read_live_sector(start_sec + i);
            let pos = (i as usize) * SECTOR_SIZE;
            out[pos..pos + SECTOR_SIZE].copy_from_slice(&buf);
        }
        Ok(out)
    }

    pub fn read(&mut self, offset: u64, len: u32) -> Result<Vec<u8>> {
        let (start_sec, count) = self.validate_sector_range(offset, len, Some(MAX_BLOCK_IO_LEN))?;
        let mut out = vec![0u8; len as usize];
        for i in 0..count {
            let buf = self.read_live_sector(start_sec + i);
            let pos = (i as usize) * SECTOR_SIZE;
            out[pos..pos + SECTOR_SIZE].copy_from_slice(&buf);
        }

        self.metrics.reads += 1;
        self.metrics.bytes_read += len as u64;
        const MAX_TRACKED_READ_4K_BLOCKS: usize = 2048;
        if self.read_4k_blocks_tracked < MAX_TRACKED_READ_4K_BLOCKS {
            if let Some(marker) = self.current_marker.as_ref() {
                let first_blk = start_sec / 8;
                let last_blk = (start_sec + count.saturating_sub(1)) / 8;
                let entry = self
                    .read_4k_blocks_by_marker
                    .entry(marker.clone())
                    .or_default();
                for blk in first_blk..=last_blk {
                    if self.read_4k_blocks_tracked >= MAX_TRACKED_READ_4K_BLOCKS {
                        break;
                    }
                    if entry.insert(blk) {
                        self.read_4k_blocks_tracked += 1;
                    }
                }
            }
        }
        if self.record_reads_in_trace {
            self.push_trace(NbdEventKind::Read { offset, len });
        }
        Ok(out)
    }

    pub fn write(&mut self, offset: u64, data: &[u8], fua: bool) -> Result<()> {
        let len: u32 = data
            .len()
            .try_into()
            .map_err(|_| anyhow::anyhow!("write too large"))?;
        let (start_sec, count) = self.validate_sector_range(offset, len, Some(MAX_BLOCK_IO_LEN))?;

        self.op_seq += 1;
        let seq = self.op_seq;

        // Capture a pre-FUA barrier when a FUA write spans >1 4 KiB NVMe page (`count > 8`),
        // because multi-page `O_DIRECT | O_DSYNC` / `FUA` writes bypass `NBD_CMD_FLUSH` yet remain
        // tearable across 4 KiB physical pages on sudden power loss. Single-page (`<= 4 KiB`) FUA
        // writes (such as ext4 `jbd2` commit blocks) are atomic at 4 KiB and do not flush `volatile`.
        if fua && self.record_barriers && count > 8 {
            let mut fua_sectors = Vec::with_capacity(count as usize);
            for (i, &buf) in data.as_chunks::<SECTOR_SIZE>().0.iter().enumerate() {
                fua_sectors.push((start_sec + i as u64, buf));
            }
            let fua_mem = (count as usize).saturating_mul(SECTOR_SIZE);
            let mut vol_snapshot = self.volatile.clone();
            vol_snapshot.push(VolatileOp {
                op_seq: seq,
                flush_epoch: self.flush_epoch,
                kind: VolatileOpKind::Write,
                offset,
                len,
                payload: VolatilePayload::SectorData(fua_sectors),
            });
            let next_bytes = self
                .barrier_bytes
                .saturating_add(self.volatile_bytes)
                .saturating_add(fua_mem);
            if self.barriers.len() < MAX_RECORDED_BARRIERS && next_bytes <= MAX_BARRIER_BYTES {
                let mut m = self.metrics.clone();
                m.pending_volatile_ops = vol_snapshot.len();
                m.durable_dirty_sectors = self.durable.dirty_sector_count();
                self.barriers.push(PreFlushBarrier {
                    flush_epoch_after: self.flush_epoch,
                    durable_before_flush: self.durable.clone(),
                    volatile_before_flush: vol_snapshot,
                    metrics_before_flush: m,
                    trace_seq_before_flush: self.trace_seq,
                    is_fua: true,
                    op_marker_id: self.current_marker.clone(),
                    op_index: self.current_op_index,
                });
                self.barrier_bytes = next_bytes;
            } else {
                self.metrics.barriers_dropped += 1;
            }
        }

        let mut sector_writes = Vec::with_capacity(count as usize);

        for (i, &buf) in data.as_chunks::<SECTOR_SIZE>().0.iter().enumerate() {
            let sec = start_sec + i as u64;
            if fua {
                self.durable.apply_sector_if_newer(sec, buf, seq);
                // Committed straight to durable; drop any older volatile overlay for this sector.
                self.live.remove(&sec);
            } else {
                self.live.insert(sec, (seq, buf));
                sector_writes.push((sec, buf));
            }
        }
        self.mark_written_range(start_sec, count);

        if fua {
            // Prune any older volatile entries shadowed by this FUA write so no zombie ops remain.
            // Note: FUA persists ONLY its own sectors — never bump `last_ok_barrier_op_seq`, which
            // tracks full-disk `NBD_CMD_FLUSH` barriers.
            let end_sec = start_sec + count;
            self.volatile.retain_mut(|op| op.prune_range(start_sec, end_sec));
            self.recompute_volatile_bytes();
            self.metrics.fua_writes += 1;
        } else {
            let op_mem = (count as usize).saturating_mul(SECTOR_SIZE);
            self.volatile.push(VolatileOp {
                op_seq: seq,
                flush_epoch: self.flush_epoch,
                kind: VolatileOpKind::Write,
                offset,
                len,
                payload: VolatilePayload::SectorData(sector_writes),
            });
            self.volatile_bytes = self.volatile_bytes.saturating_add(op_mem);
            self.evict_volatile_if_over_cap();
        }

        self.metrics.writes += 1;
        self.metrics.bytes_written += len as u64;
        self.push_trace(NbdEventKind::Write {
            op_seq: seq,
            flush_epoch: self.flush_epoch,
            offset,
            len,
            fua,
            sector_count: count as usize,
        });
        Ok(())
    }

    pub fn write_zeroes(&mut self, offset: u64, len: u32, fua: bool) -> Result<()> {
        self.apply_zero_op(offset, len, fua, VolatileOpKind::WriteZeroes)
    }

    pub fn trim(&mut self, offset: u64, len: u32, fua: bool) -> Result<()> {
        self.apply_zero_op(offset, len, fua, VolatileOpKind::Trim)
    }

    fn apply_zero_op(
        &mut self,
        offset: u64,
        len: u32,
        fua: bool,
        kind: VolatileOpKind,
    ) -> Result<()> {
        let (start_sec, count) = self.validate_sector_range(offset, len, None)?;

        self.op_seq += 1;
        let seq = self.op_seq;

        let base = self.durable.base().clone();
        for i in 0..count {
            let sec = start_sec + i;
            let base_is_zero = base.sector_is_zero(sec);
            if fua {
                if !base_is_zero || self.durable.get_sector(sec).is_some() {
                    self.durable.apply_sector_if_newer(sec, ZERO_SECTOR, seq);
                }
                self.live.remove(&sec);
            } else {
                // Keep a volatile ZERO_SECTOR overlay whenever an older volatile write OR a
                // non-zero durable/base sector exists for `sec`; otherwise evicting the older
                // volatile write into `durable` would resurrect stale non-zero bytes on read.
                let durable_is_zero = match self.durable.get_sector(sec) {
                    Some(dur) => dur.data.iter().all(|&b| b == 0),
                    None => base_is_zero,
                };
                if !self.live.contains_key(&sec) && durable_is_zero {
                    // Inductively no older volatile op holds non-zero data for `sec`.
                } else {
                    self.live.insert(sec, (seq, ZERO_SECTOR));
                }
            }
        }

        if kind == VolatileOpKind::Trim {
            self.clear_written_range(start_sec, count);
        } else {
            self.mark_written_range(start_sec, count);
        }

        if fua {
            let end_sec = start_sec + count;
            self.volatile.retain_mut(|op| op.prune_range(start_sec, end_sec));
            self.recompute_volatile_bytes();
            self.metrics.fua_writes += 1;
        } else {
            let op = VolatileOp {
                op_seq: seq,
                flush_epoch: self.flush_epoch,
                kind,
                offset,
                len,
                payload: VolatilePayload::ZeroRanges(vec![(start_sec, count)]),
            };
            let op_mem = Self::volatile_op_mem_bytes(&op);
            self.volatile.push(op);
            self.volatile_bytes = self.volatile_bytes.saturating_add(op_mem);
            self.evict_volatile_if_over_cap();
        }

        match kind {
            VolatileOpKind::WriteZeroes => {
                self.metrics.write_zeroes += 1;
                self.push_trace(NbdEventKind::WriteZeroes {
                    op_seq: seq,
                    flush_epoch: self.flush_epoch,
                    offset,
                    len,
                    fua,
                    sector_count: count as usize,
                });
            }
            VolatileOpKind::Trim => {
                self.metrics.trims += 1;
                self.push_trace(NbdEventKind::Trim {
                    op_seq: seq,
                    flush_epoch: self.flush_epoch,
                    offset,
                    len,
                    fua,
                    sector_count: count as usize,
                });
            }
            VolatileOpKind::Write => unreachable!(),
        }
        Ok(())
    }

    fn volatile_op_mem_bytes(op: &VolatileOp) -> usize {
        match &op.payload {
            VolatilePayload::SectorData(v) => v.len().saturating_mul(SECTOR_SIZE),
            VolatilePayload::ZeroRanges(r) => r.len().saturating_mul(16),
        }
    }

    fn recompute_volatile_bytes(&mut self) {
        self.volatile_bytes = self.volatile.iter().map(Self::volatile_op_mem_bytes).sum();
    }

    /// Finite NVMe DRAM write-back cache eviction: if an un-flushed workload (e.g. `fsync=off`)
    /// exceeds `MAX_VOLATILE_BYTES` (or `live` overlay bytes exceed `MAX_VOLATILE_BYTES`), destage
    /// the oldest volatile ops into `durable` respecting `op_seq` so host RAM stays strictly bounded
    /// without ever dropping newer writes or resurrecting zeroed sectors.
    fn evict_volatile_if_over_cap(&mut self) {
        self.evict_volatile_to_cap(MAX_VOLATILE_BYTES);
    }

    fn evict_volatile_to_cap(&mut self, max_bytes: usize) {
        if self.volatile_bytes <= max_bytes
            && self.live.len().saturating_mul(SECTOR_SIZE) <= max_bytes
        {
            return;
        }
        let base = self.durable.base().clone();
        let mut evicted_count = 0usize;
        for op in &self.volatile {
            if self.volatile_bytes <= max_bytes
                && self.live.len().saturating_mul(SECTOR_SIZE) <= max_bytes
            {
                break;
            }
            let op_mem = Self::volatile_op_mem_bytes(op);
            let seq = op.op_seq;
            let is_zero_op = matches!(op.payload, VolatilePayload::ZeroRanges(_));
            op.for_each_sector(|sec, buf| {
                let mut skip_durable = false;
                if is_zero_op
                    && self.durable.get_sector(sec).is_none()
                    && base.sector_is_zero(sec)
                {
                    skip_durable = true;
                }
                if !skip_durable {
                    self.durable.apply_sector_if_newer(sec, buf, seq);
                }
                // Evict from `self.live` iff no newer volatile op has overwritten or zeroed `sec`.
                if self
                    .live
                    .get(&sec)
                    .is_some_and(|&(live_seq, _)| live_seq <= seq)
                {
                    self.live.remove(&sec);
                }
            });
            self.volatile_bytes = self.volatile_bytes.saturating_sub(op_mem);
            self.metrics.volatile_bytes_evicted =
                self.metrics.volatile_bytes_evicted.saturating_add(op_mem as u64);
            evicted_count += 1;
        }
        if evicted_count > 0 {
            self.volatile.drain(..evicted_count);
            if self.volatile.is_empty() {
                self.live = HashMap::new();
            } else if self.live.capacity()
                > self.live.len().saturating_mul(4).saturating_add(1024)
            {
                self.live.shrink_to_fit();
            }
        }
    }

    /// NBD_CMD_FLUSH: commit ALL prior completed volatile operations into durable media.
    /// Respects monotonic `op_seq` so an earlier non-FUA write can never overwrite a newer FUA write.
    pub fn flush(&mut self) {
        self.flush_epoch += 1;
        if self.record_barriers && !self.volatile.is_empty() {
            let next_bytes = self.barrier_bytes.saturating_add(self.volatile_bytes);
            if self.barriers.len() < MAX_RECORDED_BARRIERS && next_bytes <= MAX_BARRIER_BYTES {
                let mut m = self.metrics.clone();
                m.pending_volatile_ops = self.volatile.len();
                m.durable_dirty_sectors = self.durable.dirty_sector_count();
                self.barriers.push(PreFlushBarrier {
                    flush_epoch_after: self.flush_epoch,
                    durable_before_flush: self.durable.clone(),
                    volatile_before_flush: self.volatile.clone(),
                    metrics_before_flush: m,
                    trace_seq_before_flush: self.trace_seq,
                    is_fua: false,
                    op_marker_id: self.current_marker.clone(),
                    op_index: self.current_op_index,
                });
                self.barrier_bytes = next_bytes;
            } else {
                self.metrics.barriers_dropped += 1;
            }
        }

        let committed_ops = self.volatile.len();
        let mut committed_sectors = 0usize;

        let base = self.durable.base().clone();
        for op in self.volatile.drain(..) {
            let seq = op.op_seq;
            let is_zero_op = matches!(op.payload, VolatilePayload::ZeroRanges(_));
            op.for_each_sector(|sec, buf| {
                if is_zero_op
                    && self.durable.get_sector(sec).is_none()
                    && base.sector_is_zero(sec)
                {
                    return;
                }
                if self.durable.apply_sector_if_newer(sec, buf, seq) {
                    committed_sectors += 1;
                }
            });
        }
        self.volatile_bytes = 0;
        // All volatile writes are now committed in `self.durable`; replace `self.live` with an
        // unallocated `HashMap::new()` so `snapshot_live_state()` never clones stale buckets!
        self.live = HashMap::new();

        self.metrics.flushes += 1;
        self.last_ok_barrier_op_seq = self.last_ok_barrier_op_seq.max(self.op_seq);
        self.push_trace(NbdEventKind::Flush {
            flush_epoch: self.flush_epoch,
            committed_ops,
            committed_sectors,
        });
    }

    /// Replace state with a post-crash durable snapshot (reconciling `op_seq` and resetting epoch cleanly).
    pub fn reset_to_durable(&mut self, crashed: DurableSnapshot) {
        self.live = HashMap::new();
        self.volatile.clear();
        self.volatile_bytes = 0;
        self.barriers.clear();
        self.barrier_bytes = 0;
        self.written_bitmap = build_written_bitmap(&crashed);
        self.current_marker = None;
        self.current_op_index = None;
        self.first_fault_op_seq = None;
        self.read_4k_blocks_by_marker.clear();
        self.read_4k_blocks_tracked = 0;
        self.op_seq = crashed.max_seq();
        self.last_ok_barrier_op_seq = self.op_seq;
        self.flush_epoch = 0;
        self.metrics.durable_dirty_sectors = crashed.dirty_sector_count();
        self.durable = crashed;
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod volatile_overlay_tests {
    use super::*;

    #[test]
    fn live_overlay_is_o_volatile_and_preserves_zero_over_durable_semantics() {
        let base = BaseDisk::from_bytes(vec![0u8; 64 * SECTOR_SIZE]).unwrap();
        let mut store = BlockStore::new(base);

        // 1. Write 16 non-FUA sectors -> live overlay holds 16 volatile sectors.
        let payload = vec![0xABu8; 16 * SECTOR_SIZE];
        store.write(0, &payload, false).unwrap();
        assert_eq!(store.snapshot_live_state().live.len(), 16);
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0xAB);

        // 2. Flush commits into durable Arc chunks and releases the volatile overlay bucket table!
        store.flush();
        let post_flush = store.snapshot_live_state();
        assert_eq!(post_flush.live.len(), 0);
        assert_eq!(post_flush.live.capacity(), 0);
        assert_eq!(post_flush.durable.dirty_sector_count(), 16);
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0xAB);

        // 3. Non-FUA write_zeroes over a non-zero durable sector inserts ZERO_SECTOR into live
        // overlay so live reads see zeros while durable still preserves 0xAB across power cut.
        store.write_zeroes(0, SECTOR_SIZE as u32, false).unwrap();
        assert_eq!(store.snapshot_live_state().live.len(), 1);
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0x00);
        assert_eq!(store.durable_snapshot().get_sector(0).unwrap().data[0], 0xAB);

        // 4. FUA overwrite commits straight to durable and removes the volatile overlay entry.
        let fua_sec = vec![0xCDu8; SECTOR_SIZE];
        store.write(0, &fua_sec, true).unwrap();
        assert_eq!(store.snapshot_live_state().live.len(), 0);
        assert_eq!(store.snapshot_live_state().live.capacity(), 0);
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0xCD);
        assert_eq!(store.durable_snapshot().get_sector(0).unwrap().data[0], 0xCD);

        // 5. Restoring from LiveBlockState preserves both durable and volatile overlay reads.
        store.write(SECTOR_SIZE as u64, &vec![0xEFu8; SECTOR_SIZE], false).unwrap();
        let snap = store.snapshot_live_state();
        assert_eq!(snap.live.len(), 1);
        let mut forked = BlockStore::from_live_state(snap);
        assert_eq!(forked.read(0, SECTOR_SIZE as u32).unwrap()[0], 0xCD);
        assert_eq!(forked.read(SECTOR_SIZE as u64, SECTOR_SIZE as u32).unwrap()[0], 0xEF);
        assert_eq!(forked.read(2 * SECTOR_SIZE as u64, SECTOR_SIZE as u32).unwrap()[0], 0xAB);
    }

    #[test]
    fn eviction_reclaims_live_overlay_and_never_resurrects_zeroed_sectors() {
        let base = BaseDisk::from_bytes(vec![0u8; 64 * SECTOR_SIZE]).unwrap();
        let mut store = BlockStore::new(base);

        // Op1: non-FUA write 0xAA to sector 0.
        store.write(0, &[0xAAu8; SECTOR_SIZE], false).unwrap();
        // Op2: non-FUA write 0xBB to sectors 1..4 (3 sectors = 1536 bytes).
        store.write(SECTOR_SIZE as u64, &[0xBBu8; 3 * SECTOR_SIZE], false).unwrap();
        // Op3: non-FUA write_zeroes on sector 0 while durable[0] is still empty (zero).
        store.write_zeroes(0, SECTOR_SIZE as u32, false).unwrap();
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0x00);

        // Evict Op1 (destaging 0xAA into durable[0]) while Op2+Op3 stay volatile (cap = 1600B).
        store.evict_volatile_to_cap(3 * SECTOR_SIZE + 64);
        assert_eq!(store.durable_snapshot().get_sector(0).unwrap().data[0], 0xAA);
        // Critical invariant: sector 0 MUST still read 0x00 (NOT resurrected 0xAA!).
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0x00);

        // Evict Op2 too (cap = 512B, fitting Op3's 1-sector overlay): sectors 1..4 must be
        // reclaimed from `self.live` while sector 0's newer ZERO_SECTOR stays in `self.live`!
        store.evict_volatile_to_cap(SECTOR_SIZE);
        assert_eq!(store.durable_snapshot().get_sector(1).unwrap().data[0], 0xBB);
        assert_eq!(store.read(SECTOR_SIZE as u64, SECTOR_SIZE as u32).unwrap()[0], 0xBB);
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0x00);
        assert_eq!(store.snapshot_live_state().live.len(), 1);

        // Evicting below 1 sector (cap = 64B) also destages Op3 cleanly to durable and frees `live`.
        store.evict_volatile_to_cap(64);
        assert_eq!(store.read(0, SECTOR_SIZE as u32).unwrap()[0], 0x00);
        assert_eq!(store.snapshot_live_state().live.len(), 0);
        assert_eq!(store.snapshot_live_state().live.capacity(), 0);
    }
}
