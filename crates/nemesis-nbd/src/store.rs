use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::Arc;

pub const SECTOR_SIZE: usize = 512;

/// Immutable base disk image shared across CoW snapshots.
#[derive(Debug, Clone)]
pub struct BaseDisk {
    bytes: Arc<Vec<u8>>,
    sha256: String,
}

impl BaseDisk {
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = fs::read(path)
            .with_context(|| format!("failed to read base disk {}", path.display()))?;
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || !bytes.len().is_multiple_of(SECTOR_SIZE) {
            bail!(
                "base disk size ({} bytes) must be a non-zero multiple of {} bytes",
                bytes.len(),
                SECTOR_SIZE
            );
        }
        let sha256 = sha256_hex(&bytes);
        Ok(Self {
            bytes: Arc::new(bytes),
            sha256,
        })
    }

    pub fn zeroed(size_bytes: usize) -> Result<Self> {
        Self::from_bytes(vec![0u8; size_bytes])
    }

    pub fn size_bytes(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn num_sectors(&self) -> u64 {
        (self.bytes.len() / SECTOR_SIZE) as u64
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    #[inline]
    pub fn read_sector(&self, sector: u64) -> [u8; SECTOR_SIZE] {
        let start = (sector as usize) * SECTOR_SIZE;
        let mut buf = [0u8; SECTOR_SIZE];
        buf.copy_from_slice(&self.bytes[start..start + SECTOR_SIZE]);
        buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// A single durable 512-byte sector stamped with the monotonic `op_seq` that persisted it.
/// Tracking `seq` guarantees an older non-FUA write flushed later can NEVER clobber a newer FUA write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableSector {
    pub data: [u8; SECTOR_SIZE],
    pub seq: u64,
}

/// Copy-on-Write snapshot of durable sectors over an immutable `BaseDisk`.
#[derive(Debug, Clone)]
pub struct DurableSnapshot {
    base: BaseDisk,
    sectors: BTreeMap<u64, DurableSector>,
}

impl DurableSnapshot {
    pub fn from_base(base: BaseDisk) -> Self {
        Self {
            base,
            sectors: BTreeMap::new(),
        }
    }

    pub fn from_sectors(base: BaseDisk, sectors: BTreeMap<u64, DurableSector>) -> Self {
        Self { base, sectors }
    }

    pub fn base(&self) -> &BaseDisk {
        &self.base
    }

    pub fn sectors(&self) -> &BTreeMap<u64, DurableSector> {
        &self.sectors
    }

    pub fn dirty_sector_count(&self) -> usize {
        self.sectors.len()
    }

    #[inline]
    pub fn read_sector(&self, sector: u64) -> [u8; SECTOR_SIZE] {
        if let Some(s) = self.sectors.get(&sector) {
            s.data
        } else {
            self.base.read_sector(sector)
        }
    }

    /// Persist a sector if and only if `seq` is strictly newer than any existing durable write to that sector.
    #[inline]
    pub fn apply_sector_if_newer(&mut self, sector: u64, data: [u8; SECTOR_SIZE], seq: u64) {
        let should_write = self
            .sectors
            .get(&sector)
            .is_none_or(|existing| seq > existing.seq);
        if should_write {
            self.sectors.insert(sector, DurableSector { data, seq });
        }
    }

    /// Compute the deterministic SHA-256 of the full logical disk image represented by this snapshot.
    pub fn disk_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        let total = self.base.num_sectors();
        let base_bytes = self.base.as_bytes();
        let mut cursor = 0u64;
        for (&sector, dur) in &self.sectors {
            if sector > cursor {
                let start = (cursor as usize) * SECTOR_SIZE;
                let end = (sector as usize) * SECTOR_SIZE;
                hasher.update(&base_bytes[start..end]);
            }
            hasher.update(dur.data);
            cursor = sector + 1;
        }
        if cursor < total {
            let start = (cursor as usize) * SECTOR_SIZE;
            hasher.update(&base_bytes[start..]);
        }
        hex_encode(&hasher.finalize())
    }

    /// Materialize the full raw disk bytes (useful for debugging / external inspection).
    pub fn materialize(&self) -> Vec<u8> {
        let mut out = self.base.as_bytes().to_vec();
        for (&sector, dur) in &self.sectors {
            let start = (sector as usize) * SECTOR_SIZE;
            out[start..start + SECTOR_SIZE].copy_from_slice(&dur.data);
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolatileOpKind {
    Write,
    WriteZeroes,
    Trim,
}

/// An unflushed block operation sitting in the simulated volatile disk write-back cache.
/// Stored as pre-split 512B sector writes so torn-write and FUA-precedence semantics are exact.
#[derive(Debug, Clone)]
pub struct VolatileOp {
    pub op_seq: u64,
    pub flush_epoch: u64,
    pub kind: VolatileOpKind,
    pub offset: u64,
    pub len: u32,
    pub sector_writes: Vec<(u64, [u8; SECTOR_SIZE])>,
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
}

/// Faithful Linux/NVMe virtual block store with volatile write-back cache + CoW durable layer.
#[derive(Debug)]
pub struct BlockStore {
    durable: DurableSnapshot,
    live: HashMap<u64, [u8; SECTOR_SIZE]>,
    volatile: Vec<VolatileOp>,
    op_seq: u64,
    flush_epoch: u64,
    trace_seq: u64,
    trace: Vec<NbdTraceEvent>,
    record_reads_in_trace: bool,
    metrics: StoreMetrics,
}

impl BlockStore {
    pub fn new(base: BaseDisk) -> Self {
        Self::from_durable_snapshot(DurableSnapshot::from_base(base))
    }

    pub fn from_durable_snapshot(durable: DurableSnapshot) -> Self {
        let mut live = HashMap::with_capacity(durable.sectors().len());
        for (&sec, dur) in durable.sectors() {
            live.insert(sec, dur.data);
        }
        let max_seq = durable
            .sectors()
            .values()
            .map(|s| s.seq)
            .max()
            .unwrap_or(0);
        let durable_dirty = durable.dirty_sector_count();
        Self {
            durable,
            live,
            volatile: Vec::new(),
            op_seq: max_seq,
            flush_epoch: 0,
            trace_seq: 0,
            trace: Vec::new(),
            record_reads_in_trace: false,
            metrics: StoreMetrics {
                durable_dirty_sectors: durable_dirty,
                ..Default::default()
            },
        }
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

    pub fn flush_epoch(&self) -> u64 {
        self.flush_epoch
    }

    pub fn op_seq(&self) -> u64 {
        self.op_seq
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
        self.trace_seq += 1;
        self.trace.push(NbdTraceEvent {
            seq: self.trace_seq,
            kind,
        });
    }

    fn validate_range(&self, offset: u64, len: u32) -> Result<()> {
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| anyhow::anyhow!("range overflow"))?;
        if end > self.size_bytes() {
            bail!(
                "out of bounds access: offset={offset} len={len} disk_size={}",
                self.size_bytes()
            );
        }
        Ok(())
    }

    #[inline]
    fn read_live_sector(&self, sector: u64) -> [u8; SECTOR_SIZE] {
        if let Some(buf) = self.live.get(&sector) {
            *buf
        } else {
            self.durable.base().read_sector(sector)
        }
    }

    pub fn read(&mut self, offset: u64, len: u32) -> Result<Vec<u8>> {
        self.validate_range(offset, len)?;
        let mut out = vec![0u8; len as usize];
        if len == 0 {
            return Ok(out);
        }

        let mut remaining = len as usize;
        let mut cur_off = offset;
        let mut out_pos = 0usize;
        while remaining > 0 {
            let sec = cur_off / (SECTOR_SIZE as u64);
            let sec_off = (cur_off % (SECTOR_SIZE as u64)) as usize;
            let take = remaining.min(SECTOR_SIZE - sec_off);
            let buf = self.read_live_sector(sec);
            out[out_pos..out_pos + take].copy_from_slice(&buf[sec_off..sec_off + take]);
            cur_off += take as u64;
            out_pos += take;
            remaining -= take;
        }

        self.metrics.reads += 1;
        self.metrics.bytes_read += len as u64;
        if self.record_reads_in_trace {
            self.push_trace(NbdEventKind::Read { offset, len });
        }
        Ok(out)
    }

    fn decompose_write(&self, offset: u64, data: &[u8]) -> Vec<(u64, [u8; SECTOR_SIZE])> {
        let mut sector_writes = Vec::new();
        let mut remaining = data.len();
        let mut cur_off = offset;
        let mut in_pos = 0usize;
        while remaining > 0 {
            let sec = cur_off / (SECTOR_SIZE as u64);
            let sec_off = (cur_off % (SECTOR_SIZE as u64)) as usize;
            let take = remaining.min(SECTOR_SIZE - sec_off);
            let mut buf = if sec_off == 0 && take == SECTOR_SIZE {
                [0u8; SECTOR_SIZE]
            } else {
                self.read_live_sector(sec)
            };
            buf[sec_off..sec_off + take].copy_from_slice(&data[in_pos..in_pos + take]);
            sector_writes.push((sec, buf));
            cur_off += take as u64;
            in_pos += take;
            remaining -= take;
        }
        sector_writes
    }

    pub fn write(&mut self, offset: u64, data: &[u8], fua: bool) -> Result<()> {
        let len: u32 = data
            .len()
            .try_into()
            .map_err(|_| anyhow::anyhow!("write too large"))?;
        self.validate_range(offset, len)?;
        if len == 0 {
            return Ok(());
        }

        self.op_seq += 1;
        let seq = self.op_seq;
        let sector_writes = self.decompose_write(offset, data);
        let sector_count = sector_writes.len();

        for &(sec, buf) in &sector_writes {
            self.live.insert(sec, buf);
            if fua {
                // FUA persists ONLY this write's sectors without committing unrelated volatile ops.
                self.durable.apply_sector_if_newer(sec, buf, seq);
            }
        }

        if fua {
            self.metrics.fua_writes += 1;
        } else {
            self.volatile.push(VolatileOp {
                op_seq: seq,
                flush_epoch: self.flush_epoch,
                kind: VolatileOpKind::Write,
                offset,
                len,
                sector_writes,
            });
        }

        self.metrics.writes += 1;
        self.metrics.bytes_written += len as u64;
        self.push_trace(NbdEventKind::Write {
            op_seq: seq,
            flush_epoch: self.flush_epoch,
            offset,
            len,
            fua,
            sector_count,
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
        self.validate_range(offset, len)?;
        if len == 0 {
            return Ok(());
        }

        self.op_seq += 1;
        let seq = self.op_seq;
        let zeros = vec![0u8; len as usize];
        let sector_writes = self.decompose_write(offset, &zeros);
        let sector_count = sector_writes.len();

        for &(sec, buf) in &sector_writes {
            self.live.insert(sec, buf);
            if fua {
                self.durable.apply_sector_if_newer(sec, buf, seq);
            }
        }

        if fua {
            self.metrics.fua_writes += 1;
        } else {
            self.volatile.push(VolatileOp {
                op_seq: seq,
                flush_epoch: self.flush_epoch,
                kind,
                offset,
                len,
                sector_writes,
            });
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
                    sector_count,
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
                    sector_count,
                });
            }
            VolatileOpKind::Write => unreachable!(),
        }
        Ok(())
    }

    /// NBD_CMD_FLUSH: commit ALL prior completed volatile operations into durable media.
    /// Respects monotonic `op_seq` so an earlier non-FUA write can never overwrite a newer FUA write.
    pub fn flush(&mut self) {
        self.flush_epoch += 1;
        let committed_ops = self.volatile.len();
        let mut committed_sectors = 0usize;

        for op in self.volatile.drain(..) {
            for (sec, buf) in op.sector_writes {
                self.durable.apply_sector_if_newer(sec, buf, op.op_seq);
                committed_sectors += 1;
            }
        }

        self.metrics.flushes += 1;
        self.push_trace(NbdEventKind::Flush {
            flush_epoch: self.flush_epoch,
            committed_ops,
            committed_sectors,
        });
    }

    /// Replace state with a post-crash durable snapshot (used when rebooting a VM onto crashed media).
    pub fn reset_to_durable(&mut self, crashed: DurableSnapshot) {
        self.live.clear();
        for (&sec, dur) in crashed.sectors() {
            self.live.insert(sec, dur.data);
        }
        self.volatile.clear();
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
