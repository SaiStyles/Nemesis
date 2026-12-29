use crate::qmp::{QmpClient, QmpVersion};
use anyhow::{bail, Context, Result};
use nemesis_protocol::{
    CmdStreamEventKind, CommandExecTarget, ContainerSpec, DuckdbVerifyResult, FileExtentMap,
    FsHealthInfo, GuestMarkerAction, GuestRequest, GuestResponse, KvSyncMode, KvVerifyResult,
    MarkerFence, MockEffectRecord, MockServerSpec, PackVerifyResult, ReadyInfo, RpcRequest,
    RpcResponse, SqliteVerifyResult, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixListener;
use tokio::process::{Child, Command};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout_at;
use tracing::debug;

const MAX_UNIX_SOCK_LEN: usize = 104;
const MAX_RPC_LINE_BYTES: usize = 32 * 1024 * 1024;
const MAX_DIAG_LOG_TAIL_BYTES: u64 = 64 * 1024;

/// Defense-in-depth superblock validation so an untrusted seed can NEVER attach an arbitrary host
/// file (e.g. `/etc/passwd`, `~/.ssh/id_rsa`) to QEMU as a raw `virtio-blk` device.
fn validate_ext4_image_magic(path: &Path) -> Result<()> {
    let mut f = File::open(path)
        .with_context(|| format!("failed opening tools_disk image {}", path.display()))?;
    f.seek(SeekFrom::Start(1024 + 56))
        .with_context(|| format!("tools_disk {} too small to be a valid ext4 image", path.display()))?;
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic)
        .with_context(|| format!("tools_disk {} too small to read ext4 superblock magic", path.display()))?;
    if u16::from_le_bytes(magic) != 0xEF53 {
        bail!(
            "refusing to attach non-ext4 file {} as tools_disk (invalid ext4 superblock magic)",
            path.display()
        );
    }
    Ok(())
}

fn validate_erofs_image_magic(path: &Path) -> Result<()> {
    let mut f = File::open(path)
        .with_context(|| format!("failed opening container_disk image {}", path.display()))?;
    f.seek(SeekFrom::Start(1024))
        .with_context(|| format!("container_disk {} too small to be a valid EROFS image", path.display()))?;
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic)
        .with_context(|| format!("container_disk {} too small to read EROFS superblock magic", path.display()))?;
    if u32::from_le_bytes(magic) != 0xE0F5_E1E2 {
        bail!(
            "refusing to attach non-EROFS file {} as container_disk (invalid EROFS superblock magic)",
            path.display()
        );
    }
    Ok(())
}

async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut raw = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            break;
        }
        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if raw.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("virtio-serial RPC line exceeded {max_bytes}B cap"),
                ));
            }
            raw.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        } else {
            let take = buf.len();
            if raw.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("virtio-serial RPC line exceeded {max_bytes}B cap without newline"),
                ));
            }
            raw.extend_from_slice(buf);
            reader.consume(take);
        }
    }
    let n = raw.len();
    let s = String::from_utf8(raw).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("non-UTF-8 virtio-serial RPC line: {e}"),
        )
    })?;
    out.push_str(&s);
    Ok(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmAccel {
    /// Fast hardware-accelerated KVM microvm (~300ms boot).
    Kvm,
    /// Multi-threaded TCG (`-accel tcg,thread=multi -smp 2`, no `-icount`) — ~2.1x faster than TcgIcount for non-KVM gate sweeps.
    TcgFast,
    /// Deterministic single-vCPU TCG with fixed icount shift=2 & pinned VM RTC (no /dev/kvm required).
    TcgIcount,
}

impl VmAccel {
    #[inline]
    pub fn is_tcg(self) -> bool {
        matches!(self, VmAccel::TcgFast | VmAccel::TcgIcount)
    }
}

#[derive(Debug, Clone)]
pub struct GuestAssets {
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub base_ext4: PathBuf,
    pub base_xfs: PathBuf,
    pub tools_duckdb: PathBuf,
}

impl GuestAssets {
    pub fn from_cache_dir(cache_dir: &Path) -> Self {
        let guest = cache_dir.join("guest");
        Self {
            kernel: guest.join("vmlinuz-virt"),
            initramfs: guest.join("initramfs.cpio"),
            base_ext4: guest.join("base-ext4-32m.img"),
            base_xfs: guest.join("base-xfs-320m.img"),
            tools_duckdb: guest.join("tools-duckdb.img"),
        }
    }

    pub fn validate_xfs(&self) -> Result<()> {
        self.validate()?;
        if !self.base_xfs.is_file() {
            bail!(
                "missing XFS base disk at {} — run `./scripts/build-guest.sh` first",
                self.base_xfs.display()
            );
        }
        Ok(())
    }

    /// Locate the deterministic 256 MiB ext4 base disk (used for Postgres / heavy DB sidecar pods).
    pub fn base_ext4_256m(&self) -> Option<PathBuf> {
        let guest_dir = self.base_ext4.parent()?;
        let in_guest = guest_dir.join("base-ext4-256m.img");
        if in_guest.is_file() {
            return Some(in_guest);
        }
        let in_cache = guest_dir.parent()?.join("base-ext4-256m.img");
        if in_cache.is_file() {
            return Some(in_cache);
        }
        None
    }

    pub fn validate_duckdb(&self) -> Result<()> {
        self.validate()?;
        if !self.tools_duckdb.is_file() {
            bail!(
                "missing DuckDB tools disk at {} — run `./scripts/build-guest.sh` first",
                self.tools_duckdb.display()
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (label, path) in [
            ("kernel", &self.kernel),
            ("initramfs", &self.initramfs),
            ("base_ext4", &self.base_ext4),
        ] {
            if !path.is_file() {
                bail!(
                    "missing guest asset `{label}` at {} — run `./scripts/build-guest.sh` first",
                    path.display()
                );
            }
        }
        Ok(())
    }
}

/// Optional virtual Ethernet port attached to the rootless `nemesis-net` L2 Unix-socket switch.
#[derive(Debug, Clone)]
pub struct VmNetConfig {
    pub socket: PathBuf,
    pub mac: [u8; 6],
    /// 1-based node ID (`1..=254`), configured inside guest as `10.77.0.<node_id>/24`.
    pub node_id: u8,
}

/// File-backed guest RAM configuration used for instant Depth-1 VM RAM snapshots & CoW forking.
#[derive(Debug, Clone)]
pub struct RamBackingConfig {
    /// Path to sparse backing file (e.g. `/dev/shm/nemesis-snap-.../ram.bin`).
    pub path: PathBuf,
    /// `true` on Root VM taking the snapshot (`share=on`); `false` on CoW forks (`share=off` -> `MAP_PRIVATE`).
    pub share: bool,
}

#[derive(Debug, Clone)]
pub struct VmConfig {
    pub qemu_bin: PathBuf,
    pub assets: GuestAssets,
    pub nbd_socket: PathBuf,
    /// Optional 2nd NBD data disk (`serial=nemesis-data2`, mounted at `/mnt/data2`, e.g., Litestream replica).
    pub extra_nbd_socket: Option<PathBuf>,
    pub ctl_socket: PathBuf,
    /// Optional QMP Unix control socket (`-qmp unix:<path>,server=on,wait=off`, 0 virtio-mmio slots).
    pub qmp_socket: Option<PathBuf>,
    /// Optional 2nd virtio-serial port socket (`nemesis.props`, 0 extra virtio-mmio slots) for live property streaming.
    pub props_socket: Option<PathBuf>,
    pub console_log: PathBuf,
    pub stderr_log: PathBuf,
    pub accel: VmAccel,
    /// Optional deterministic initial RTC base (e.g. `"2026-01-01T00:00:00"`) for wall-clock TTL chaos tests.
    pub rtc_base: Option<String>,
    /// Optional file-backed RAM (`memory-backend-file`) for Depth-1 VM RAM snapshots & CoW forks.
    pub ram_backing: Option<RamBackingConfig>,
    /// Optional vmstate file to restore via `-incoming defer` + QMP `migrate-incoming`.
    pub incoming_vmstate: Option<PathBuf>,
    /// Data disk filesystem type mounted by guest `/init` (`"ext4"` or `"xfs"`).
    pub fs_type: String,
    pub memory_mb: u32,
    /// Guest vCPU count (`1..=4`, default `1`; forced to `1` on deterministic `TcgIcount`).
    pub vcpus: u8,
    /// Optional read-only ext4 tools disk attached with `serial=nemesis-tools` -> `/mnt/tools`.
    pub tools_disk: Option<PathBuf>,
    /// Optional read-only EROFS OCI container disks (`serial=nemesis-c0`..`nemesis-c3`, max 4 within QEMU microvm 8-slot virtio-mmio limit).
    pub container_disks: Vec<PathBuf>,
    /// Optional virtual NIC connected to a `nemesis-net` userspace L2 switch.
    pub net: Option<VmNetConfig>,
    pub boot_timeout: Duration,
    pub rpc_timeout: Duration,
    /// If true, fail boot immediately when guest mount fails (false during post-crash recovery checks!).
    pub require_mount_ok: bool,
}

impl VmConfig {
    pub fn new(assets: GuestAssets, nbd_socket: PathBuf, work_dir: &Path, accel: VmAccel) -> Self {
        let boot_timeout = match accel {
            VmAccel::Kvm => Duration::from_secs(12),
            VmAccel::TcgFast => Duration::from_secs(45),
            VmAccel::TcgIcount => Duration::from_secs(60),
        };
        let rpc_timeout = match accel {
            VmAccel::Kvm => Duration::from_secs(15),
            VmAccel::TcgFast => Duration::from_secs(45),
            VmAccel::TcgIcount => Duration::from_secs(60),
        };
        Self {
            qemu_bin: PathBuf::from("qemu-system-x86_64"),
            assets,
            nbd_socket,
            extra_nbd_socket: None,
            ctl_socket: work_dir.join("ctl.sock"),
            qmp_socket: None,
            props_socket: None,
            console_log: work_dir.join("console.log"),
            stderr_log: work_dir.join("qemu.stderr.log"),
            accel,
            rtc_base: None,
            ram_backing: None,
            incoming_vmstate: None,
            fs_type: "ext4".to_string(),
            memory_mb: 256,
            vcpus: 1,
            tools_disk: None,
            container_disks: Vec::new(),
            net: None,
            boot_timeout,
            rpc_timeout,
            require_mount_ok: true,
        }
    }

    /// Enable the QMP control socket inside `work_dir` (0 virtio-mmio slots).
    pub fn enable_qmp(mut self, work_dir: &Path) -> Self {
        self.qmp_socket = Some(work_dir.join("qmp.sock"));
        self
    }

    /// Enable the `nemesis.props` live property stream socket inside `work_dir` (0 extra virtio-mmio slots).
    pub fn enable_props_stream(mut self, work_dir: &Path) -> Self {
        self.props_socket = Some(work_dir.join("props.sock"));
        self
    }

    /// Effective QEMU `-smp` vCPU count after accelerator rules (`TcgIcount` is strictly 1-vCPU).
    pub fn effective_vcpus(&self) -> u8 {
        match self.accel {
            VmAccel::Kvm => self.vcpus.clamp(1, 4),
            VmAccel::TcgFast => self.vcpus.clamp(1, 4).max(2),
            VmAccel::TcgIcount => 1,
        }
    }

    /// Deterministic SHA-256 fingerprint of the QEMU machine/device topology (excluding per-VM socket paths)
    /// used to verify that Depth-1 CoW forks match the exact snapshot layout.
    pub fn topology_sha256(&self) -> String {
        let mut h = Sha256::new();
        let effective_mem_mb = self.memory_mb.max(192);
        let spec = serde_json::json!({
            "accel": self.accel,
            "memory_mb": effective_mem_mb,
            "vcpus": self.effective_vcpus(),
            "fs_type": self.fs_type,
            "has_tools": self.tools_disk.is_some(),
            "has_extra_nbd": self.extra_nbd_socket.is_some(),
            "has_net": self.net.is_some(),
            "container_disks": self.container_disks.len(),
            "has_props": self.props_socket.is_some(),
            "rtc_base": self.rtc_base,
        });
        h.update(spec.to_string().as_bytes());
        let bytes = h.finalize();
        let mut out = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

/// RAII ownership guard keeping immutable `ram.bin` (+ optional `vmstate.bin`) alive until
/// the snapshot AND every Depth-1 CoW fork referencing it have dropped — and cleaning up `ram.bin`
/// if a `share=on` Root VM fails before or during `take_live_snapshot`!
struct RamFileGuard {
    ram_path: PathBuf,
    vmstate_path: Option<PathBuf>,
    armed: AtomicBool,
}

impl Drop for RamFileGuard {
    fn drop(&mut self) {
        if !self.armed.load(Ordering::Acquire) {
            return;
        }
        let _ = std::fs::remove_file(&self.ram_path);
        if let Some(vp) = &self.vmstate_path {
            let _ = std::fs::remove_file(vp);
        }
    }
}

/// Immutable Depth-1 Golden VM RAM Snapshot produced by [`RunningVm::take_live_snapshot`].
/// Can spawn arbitrary parallel `MAP_PRIVATE` CoW forks via [`RunningVm::restore_from_snapshot`].
#[derive(Clone)]
pub struct VmLiveSnapshot {
    ram_guard: Arc<RamFileGuard>,
    vmstate_path: PathBuf,
    qemu_version: QmpVersion,
    accel: VmAccel,
    memory_mb: u32,
    vcpus: u8,
    fs_type: String,
    topology_sha256: String,
    used_ignore_shared: bool,
    ready: ReadyInfo,
    next_req_id: u64,
    save_wall_ms: u64,
    vmstate_bytes: u64,
    warmup_props: PropsStreamSnapshot,
}

impl VmLiveSnapshot {
    pub fn ram_path(&self) -> &Path {
        &self.ram_guard.ram_path
    }

    pub fn vmstate_path(&self) -> &Path {
        &self.vmstate_path
    }

    pub fn warmup_props(&self) -> &PropsStreamSnapshot {
        &self.warmup_props
    }

    pub fn qemu_version(&self) -> &QmpVersion {
        &self.qemu_version
    }

    pub fn accel(&self) -> VmAccel {
        self.accel
    }

    pub fn vcpus(&self) -> u8 {
        self.vcpus
    }

    pub fn memory_mb(&self) -> u32 {
        self.memory_mb
    }

    pub fn fs_type(&self) -> &str {
        &self.fs_type
    }

    pub fn topology_sha256(&self) -> &str {
        &self.topology_sha256
    }

    pub fn used_ignore_shared(&self) -> bool {
        self.used_ignore_shared
    }

    pub fn save_wall_ms(&self) -> u64 {
        self.save_wall_ms
    }

    pub fn vmstate_bytes(&self) -> u64 {
        self.vmstate_bytes
    }

    pub fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }
}

/// RAII Unix socket cleanup guard so ctl.sock is never leaked on any boot error path.
struct SocketGuard {
    path: PathBuf,
    active: bool,
}

impl SocketGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn cleanup(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.path);
            self.active = false;
        }
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn validate_sock_path(label: &str, path: &Path) -> Result<String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_UNIX_SOCK_LEN {
        bail!(
            "{label} Unix socket path exceeds {MAX_UNIX_SOCK_LEN}B SUN_LEN limit ({} bytes): {}",
            bytes.len(),
            path.display()
        );
    }
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} path is not valid UTF-8: {}", path.display()))?;
    Ok(s.to_string())
}

fn escape_qemu_opt(val: &str) -> String {
    val.replace(',', ",,")
}

/// Drop guard that marks a `RunningVm`'s control stream poisoned if a `call()` future is cancelled
/// mid-flight (e.g., via `timeout` or `tokio::select!`), preventing shifted RPC responses.
struct StreamPoisonGuard<'a> {
    poisoned: &'a mut bool,
    completed: bool,
}

impl<'a> Drop for StreamPoisonGuard<'a> {
    fn drop(&mut self) {
        if !self.completed {
            *self.poisoned = true;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientOpOutcome {
    pub ok: bool,
    pub timed_out: bool,
    pub result_json: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCommandOutcome {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub receipt_opened: bool,
    pub effects_json: Option<String>,
    pub protocol_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PropsStreamSnapshot {
    pub lines: Vec<String>,
    pub dropped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockStateInfo {
    pub pre_unix_ns: i64,
    pub post_unix_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CgroupControlInfo {
    pub frozen_verified: bool,
    pub cgroup_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryStateInfo {
    pub cgroup_path: String,
    pub current_bytes: u64,
    pub unreclaimable_bytes: u64,
    pub file_cache_bytes: u64,
    pub peak_bytes: u64,
    pub oom_events: u64,
    pub oom_kill_events: u64,
    pub high_events: u64,
    pub psi_some_total_us: u64,
    pub applied_high_bytes: Option<u64>,
    pub applied_max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageSnapshotInfo {
    pub shm_present: bool,
    pub non_zero_edges: Vec<(u16, u8)>,
    pub syscall_errnos: Vec<(u32, i32)>,
}

const MAX_HOST_PROPS_LINES: usize = 16_384;
const MAX_HOST_PROPS_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct PropsStreamBuffer {
    lines: Vec<String>,
    bytes: usize,
    dropped: u64,
}

pub struct RunningVm {
    child: Option<Child>,
    reader: Option<BufReader<OwnedReadHalf>>,
    writer: Option<OwnedWriteHalf>,
    ctl_guard: Option<SocketGuard>,
    qmp: Option<QmpClient>,
    qmp_guard: Option<SocketGuard>,
    props_buf: Arc<StdMutex<PropsStreamBuffer>>,
    props_task: Option<JoinHandle<()>>,
    props_guard: Option<SocketGuard>,
    console_log: PathBuf,
    stderr_log: PathBuf,
    accel: VmAccel,
    memory_mb: u32,
    vcpus: u8,
    fs_type: String,
    topology_sha256: String,
    ram_backing: Option<RamBackingConfig>,
    _ram_guard: Option<Arc<RamFileGuard>>,
    rpc_timeout: Duration,
    ready: ReadyInfo,
    boot_wall_ms: u64,
    next_req_id: u64,
    vcpu_paused: bool,
    stream_poisoned: bool,
    exited: bool,
}

impl RunningVm {
    pub async fn boot(cfg: VmConfig) -> Result<Self> {
        Self::boot_cancellable(cfg, std::future::pending())
            .await?
            .ok_or_else(|| anyhow::anyhow!("VM boot unexpectedly cancelled"))
    }

    /// Boot a microVM while racing `accept()` and `Ready` handshake against a cancellation future
    /// (e.g. `nbd.wait_until_frozen()` when a pre-flush barrier fires during ext4 journal replay).
    /// On cancellation, cleanly SIGKILLs and reaps QEMU before returning `Ok(None)`.
    pub async fn boot_cancellable<F>(cfg: VmConfig, cancel: F) -> Result<Option<Self>>
    where
        F: std::future::Future<Output = ()>,
    {
        tokio::pin!(cancel);
        cfg.assets.validate()?;
        if let Some(tools_path) = &cfg.tools_disk {
            if !tools_path.is_file() {
                bail!(
                    "missing tools_disk image at {} — run `./scripts/build-guest.sh` or `nemesis pack` first",
                    tools_path.display()
                );
            }
            validate_ext4_image_magic(tools_path)?;
        }
        if cfg.container_disks.len() > 4 {
            bail!(
                "at most 4 OCI container disks (c0..c3) are supported per microVM pod (requested {})",
                cfg.container_disks.len()
            );
        }
        for (idx, cpath) in cfg.container_disks.iter().enumerate() {
            if !cpath.is_file() {
                bail!(
                    "missing container_disk c{idx} EROFS image at {} — re-import via `nemesis oci-import`",
                    cpath.display()
                );
            }
            validate_erofs_image_magic(cpath)?;
        }
        if let Some(net) = &cfg.net {
            if !(1..=254).contains(&net.node_id) {
                bail!(
                    "invalid VmNetConfig.node_id {}: must be in 1..=254 (usable IPv4 host ID on 10.77.0.0/24)",
                    net.node_id
                );
            }
        }
        let nbd_str = validate_sock_path("nbd_socket", &cfg.nbd_socket)?;
        let ctl_str = validate_sock_path("ctl_socket", &cfg.ctl_socket)?;
        let qmp_str = match &cfg.qmp_socket {
            Some(p) => Some(validate_sock_path("qmp_socket", p)?),
            None => None,
        };
        let props_str = match &cfg.props_socket {
            Some(p) => Some(validate_sock_path("props_socket", p)?),
            None => None,
        };

        if let Some(parent) = cfg.ctl_socket.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if cfg.ctl_socket.exists() {
            let _ = std::fs::remove_file(&cfg.ctl_socket);
        }
        let qmp_guard = if let Some(qpath) = &cfg.qmp_socket {
            if let Some(parent) = qpath.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if qpath.exists() {
                let _ = std::fs::remove_file(qpath);
            }
            Some(SocketGuard::new(qpath.clone()))
        } else {
            None
        };
        let props_buf = Arc::new(StdMutex::new(PropsStreamBuffer::default()));
        let (props_task, props_guard) = if let Some(ppath) = &cfg.props_socket {
            if let Some(parent) = ppath.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if ppath.exists() {
                let _ = std::fs::remove_file(ppath);
            }
            let plistener = UnixListener::bind(ppath).with_context(|| {
                format!("failed to bind props virtio-serial socket {}", ppath.display())
            })?;
            let pbuf = Arc::clone(&props_buf);
            let task = tokio::spawn(async move {
                if let Ok((stream, _)) = plistener.accept().await {
                    let mut br = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match read_line_capped(&mut br, &mut line, 16 * 1024).await {
                            Ok(0) => break,
                            Ok(_) => {
                                let t = line.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                let mut g = pbuf.lock().unwrap_or_else(|e| e.into_inner());
                                if g.lines.len() >= MAX_HOST_PROPS_LINES
                                    || g.bytes.saturating_add(t.len() + 1) > MAX_HOST_PROPS_BYTES
                                {
                                    g.dropped = g.dropped.saturating_add(1);
                                } else {
                                    g.bytes = g.bytes.saturating_add(t.len() + 1);
                                    g.lines.push(t.to_string());
                                }
                            }
                            Err(_) => {
                                let mut g = pbuf.lock().unwrap_or_else(|e| e.into_inner());
                                g.dropped = g.dropped.saturating_add(1);
                                break;
                            }
                        }
                    }
                }
            });
            (Some(task), Some(SocketGuard::new(ppath.clone())))
        } else {
            (None, None)
        };
        if let Some(parent) = cfg.console_log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = cfg.stderr_log.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&cfg.ctl_socket).with_context(|| {
            format!(
                "failed to bind virtio-serial socket {}",
                cfg.ctl_socket.display()
            )
        })?;
        let ctl_guard = SocketGuard::new(cfg.ctl_socket.clone());

        let stderr_file = File::create(&cfg.stderr_log).with_context(|| {
            format!("failed creating QEMU stderr log {}", cfg.stderr_log.display())
        })?;

        let start = Instant::now();
        let boot_deadline = tokio::time::Instant::now() + cfg.boot_timeout;

        let topology_sha256 = cfg.topology_sha256();
        let fs_type = cfg.fs_type.clone();
        let incoming_defer = cfg.incoming_vmstate.is_some();
        // Attach RAII cleanup guard for `share=on` RAM backing file BEFORE spawning QEMU so any
        // boot/warmup/snapshot error never leaks 256+ MiB in `/dev/shm`!
        let root_ram_guard = cfg
            .ram_backing
            .as_ref()
            .filter(|rb| rb.share)
            .map(|rb| {
                Arc::new(RamFileGuard {
                    ram_path: rb.path.clone(),
                    vmstate_path: None,
                    armed: AtomicBool::new(true),
                })
            });
        let mut cmd = build_qemu_command(
            &cfg,
            &nbd_str,
            &ctl_str,
            qmp_str.as_deref(),
            props_str.as_deref(),
            stderr_file,
            incoming_defer,
        )?;

        debug!("spawning QEMU: {:?}", cmd.as_std());
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", cfg.qemu_bin.display()))?;

        // Race ctl.sock accept() against child.wait() and cancellation under a SINGLE shared boot deadline
        let accept_stream = timeout_at(boot_deadline, async {
            tokio::select! {
                biased;
                _ = &mut cancel => None,
                res = listener.accept() => Some(Ok(res)),
                status = child.wait() => Some(Err(status)),
            }
        })
        .await;

        let stream = match accept_stream {
            Ok(None) => {
                kill_and_reap(&mut child).await;
                return Ok(None);
            }
            Ok(Some(Ok(Ok((s, _))))) => s,
            Ok(Some(Ok(Err(e)))) => {
                kill_and_reap(&mut child).await;
                bail!("ctl.sock accept failed: {e}");
            }
            Ok(Some(Err(status_res))) => {
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!(
                    "QEMU exited early before virtio-serial connect ({status_res:?})\n{diag}"
                );
            }
            Err(_) => {
                kill_and_reap(&mut child).await;
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!(
                    "timed out waiting for QEMU virtio-serial connection after {:?}\n{diag}",
                    cfg.boot_timeout
                );
            }
        };

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        // Race Ready greeting read against child.wait() and cancellation under the SAME boot deadline
        let mut line = String::new();
        let ready_read = timeout_at(boot_deadline, async {
            tokio::select! {
                biased;
                _ = &mut cancel => None,
                res = read_line_capped(&mut reader, &mut line, MAX_RPC_LINE_BYTES) => Some(Ok(res)),
                status = child.wait() => Some(Err(status)),
            }
        })
        .await;

        match ready_read {
            Ok(None) => {
                kill_and_reap(&mut child).await;
                return Ok(None);
            }
            Ok(Some(Ok(Ok(0)))) => {
                kill_and_reap(&mut child).await;
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!("guest closed virtio-serial before Ready greeting\n{diag}");
            }
            Ok(Some(Ok(Ok(_)))) => {}
            Ok(Some(Ok(Err(e)))) => {
                kill_and_reap(&mut child).await;
                bail!("failed reading Ready greeting: {e}");
            }
            Ok(Some(Err(status_res))) => {
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!("QEMU exited before Ready greeting ({status_res:?})\n{diag}");
            }
            Err(_) => {
                kill_and_reap(&mut child).await;
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!(
                    "timed out waiting for guest Ready greeting after {:?}\n{diag}",
                    cfg.boot_timeout
                );
            }
        }

        let boot_wall_ms = start.elapsed().as_millis() as u64;
        let rpc_resp: RpcResponse = match serde_json::from_str(line.trim()) {
            Ok(r) => r,
            Err(e) => {
                kill_and_reap(&mut child).await;
                bail!("invalid guest Ready JSON ({e}): {line:?}");
            }
        };

        let ready = match rpc_resp.payload {
            GuestResponse::Ready(info) => info,
            other => {
                kill_and_reap(&mut child).await;
                bail!("expected Ready greeting, got {other:?}");
            }
        };

        if ready.protocol_version != PROTOCOL_VERSION {
            kill_and_reap(&mut child).await;
            bail!(
                "guest protocol_version mismatch: guest sent {}, host expects {} — rebuild guest via `./scripts/build-guest.sh`",
                ready.protocol_version,
                PROTOCOL_VERSION
            );
        }

        if ready.write_cache != "write back" {
            kill_and_reap(&mut child).await;
            bail!(
                "SAFETY INVARIANT VIOLATED: guest /dev/vda write_cache is {:?}, expected \"write back\" (guest would skip FLUSH barriers!)",
                ready.write_cache
            );
        }

        if cfg.tools_disk.is_some() && !ready.tools_mounted {
            kill_and_reap(&mut child).await;
            bail!("guest failed to mount attached read-only tools_disk at /mnt/tools");
        }

        for idx in 0..cfg.container_disks.len() {
            let expected_slot = format!("c{idx}");
            if !ready.container_disks.contains_key(&expected_slot) {
                kill_and_reap(&mut child).await;
                bail!(
                    "guest failed to discover attached container disk slot {expected_slot:?} (guest reported: {:?})",
                    ready.container_disks
                );
            }
        }

        if let Some(net) = &cfg.net {
            if ready.node_id != Some(net.node_id) {
                kill_and_reap(&mut child).await;
                bail!(
                    "guest node_id mismatch: expected Some({}), guest reported {:?}",
                    net.node_id,
                    ready.node_id
                );
            }
        }

        if cfg.extra_nbd_socket.is_some() {
            if ready.data2_write_cache.as_deref() != Some("write back") {
                kill_and_reap(&mut child).await;
                bail!(
                    "SAFETY INVARIANT VIOLATED: guest data2 write_cache is {:?}, expected Some(\"write back\")",
                    ready.data2_write_cache
                );
            }
            if cfg.require_mount_ok && !ready.data2_mounted {
                kill_and_reap(&mut child).await;
                bail!(
                    "guest failed clean rw mount of attached data2 disk (/mnt/data2): err={:?}",
                    ready.data2_mount_err
                );
            }
        }

        if cfg.require_mount_ok
            && (!ready.mount_ok || ready.fs_health.remounted_ro || ready.fs_health.fs_shutdown)
        {
            kill_and_reap(&mut child).await;
            bail!(
                "guest failed clean rw mount of /dev/vda ({}): mount_ok={} remounted_ro={} shutdown={} err={:?}",
                ready.fs_health.fs_type,
                ready.mount_ok,
                ready.fs_health.remounted_ro,
                ready.fs_health.fs_shutdown,
                ready.mount_err
            );
        }

        let qmp = if let Some(qpath) = &cfg.qmp_socket {
            match QmpClient::connect(qpath, boot_deadline).await {
                Ok(c) => Some(c),
                Err(e) => {
                    kill_and_reap(&mut child).await;
                    if let Some(t) = props_task {
                        t.abort();
                    }
                    return Err(e.context("failed connecting QMP after VM Ready"));
                }
            }
        } else {
            None
        };

        let effective_mem_mb = cfg.memory_mb.max(192);
        let effective_vcpus = cfg.effective_vcpus();
        Ok(Some(Self {
            child: Some(child),
            reader: Some(reader),
            writer: Some(write_half),
            ctl_guard: Some(ctl_guard),
            qmp,
            qmp_guard,
            props_buf,
            props_task,
            props_guard,
            console_log: cfg.console_log,
            stderr_log: cfg.stderr_log,
            accel: cfg.accel,
            memory_mb: effective_mem_mb,
            vcpus: effective_vcpus,
            fs_type,
            topology_sha256,
            ram_backing: cfg.ram_backing,
            _ram_guard: root_ram_guard,
            rpc_timeout: cfg.rpc_timeout,
            ready,
            boot_wall_ms,
            next_req_id: 1,
            vcpu_paused: false,
            stream_poisoned: false,
            exited: false,
        }))
    }

    /// Freeze this `share=on` Root VM into an immutable Depth-1 [`VmLiveSnapshot`] (`chmod 0444 ram.bin`
    /// + compact ~60 KiB `vmstate.bin` via `x-ignore-shared`, falling back to `mapped-ram`).
    ///
    /// Consumes `self` so Root can NEVER resume and mutate `ram.bin` out from under live CoW forks!
    /// Callers MUST ensure no NBD `Hang` is active before calling (QMP `stop` drains inflight NBD).
    pub async fn take_live_snapshot(mut self, snap_dir: &Path) -> Result<VmLiveSnapshot> {
        if self.stream_poisoned {
            bail!("cannot snapshot a VM with a poisoned control stream");
        }
        let rb = self
            .ram_backing
            .clone()
            .ok_or_else(|| anyhow::anyhow!("take_live_snapshot requires VmConfig.ram_backing (share=on)"))?;
        if !rb.share {
            bail!("take_live_snapshot requires ram_backing.share == true (got share=off fork)");
        }
        if self.qmp.is_none() {
            bail!("take_live_snapshot requires QMP enabled on the VM");
        }

        std::fs::create_dir_all(snap_dir)
            .with_context(|| format!("failed creating snapshot dir {}", snap_dir.display()))?;
        let vmstate_path = snap_dir.join("vmstate.bin");
        if vmstate_path.exists() {
            let _ = std::fs::remove_file(&vmstate_path);
        }
        // Clean up partial `vmstate.bin` if QMP save fails before snapshot ownership is minted.
        struct VmstateCleanupGuard {
            path: PathBuf,
            armed: bool,
        }
        impl Drop for VmstateCleanupGuard {
            fn drop(&mut self) {
                if self.armed {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
        let mut vmstate_guard = VmstateCleanupGuard {
            path: vmstate_path.clone(),
            armed: true,
        };

        // Drain warmup/boot-time property declarations (e.g. `catalog`) BEFORE freezing vCPUs
        // so Depth-1 multiverse branches inherit them rather than losing boot-time assertions.
        let mut warmup_props = self.take_streamed_properties();
        if !self.vcpu_paused {
            if let Ok((lines, dropped, _)) = self.drain_properties(false).await {
                warmup_props.lines.extend(lines);
                warmup_props.dropped = warmup_props.dropped.saturating_add(dropped);
            }
        }

        let save_start = Instant::now();
        if !self.vcpu_paused {
            self.qmp_stop().await?;
        }

        let (qemu_version, used_ignore_shared) = {
            let qmp = self.qmp.as_mut().unwrap();
            let caps = qmp
                .query_migrate_capabilities(Duration::from_secs(10))
                .await
                .context("query-migrate-capabilities failed")?;
            let has_ignore_shared = caps.iter().any(|(c, _)| c == "x-ignore-shared");
            let has_mapped_ram = caps.iter().any(|(c, _)| c == "mapped-ram");
            if has_ignore_shared {
                qmp.migrate_set_capabilities(&[("x-ignore-shared", true)], Duration::from_secs(10))
                    .await
                    .context("enabling x-ignore-shared failed")?;
            } else if has_mapped_ram {
                qmp.migrate_set_capabilities(&[("mapped-ram", true)], Duration::from_secs(10))
                    .await
                    .context("enabling mapped-ram fallback failed")?;
            }
            qmp.migrate_to_file(&vmstate_path, Duration::from_secs(15))
                .await
                .context("QMP migrate to vmstate.bin failed")?;
            qmp.query_migrate_until_done(Duration::from_secs(30))
                .await
                .context("waiting for QMP migration completion failed")?;
            (qmp.qemu_version().clone(), has_ignore_shared)
        };
        let save_wall_ms = save_start.elapsed().as_millis() as u64;
        let vmstate_bytes = std::fs::metadata(&vmstate_path)
            .map(|m| m.len())
            .unwrap_or(0);

        let accel = self.accel;
        let memory_mb = self.memory_mb;
        let vcpus = self.vcpus;
        let fs_type = self.fs_type.clone();
        let topology_sha256 = self.topology_sha256.clone();
        let ready = self.ready.clone();
        let next_req_id = self.next_req_id;
        // Capture any trailing streamed properties before kill_hard aborts props_task.
        let tail_props = self.take_streamed_properties();
        warmup_props.lines.extend(tail_props.lines);
        warmup_props.dropped = warmup_props.dropped.saturating_add(tail_props.dropped);

        // Disarm Root's boot-time `RamFileGuard` BEFORE `kill_hard` drops `self`, transferring
        // cleanup ownership cleanly to the immutable `VmLiveSnapshot` with zero leak!
        if let Some(g) = self._ram_guard.take() {
            g.armed.store(false, Ordering::Release);
        }

        // Terminate Root QEMU immediately so it can NEVER touch `ram.bin` again.
        self.kill_hard().await?;

        // Mark `ram.bin` read-only (`0444`) so CoW forks (`share=off`, `MAP_PRIVATE`) can never mutate it.
        if let Ok(meta) = std::fs::metadata(&rb.path) {
            let mut perms = meta.permissions();
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o444);
            let _ = std::fs::set_permissions(&rb.path, perms);
        }

        vmstate_guard.armed = false;
        let ram_guard = Arc::new(RamFileGuard {
            ram_path: rb.path,
            vmstate_path: Some(vmstate_path.clone()),
            armed: AtomicBool::new(true),
        });

        Ok(VmLiveSnapshot {
            ram_guard,
            vmstate_path,
            qemu_version,
            accel,
            memory_mb,
            vcpus,
            fs_type,
            topology_sha256,
            used_ignore_shared,
            ready,
            next_req_id,
            save_wall_ms,
            vmstate_bytes,
            warmup_props,
        })
    }

    /// Restore a Depth-1 `MAP_PRIVATE` CoW fork from an immutable [`VmLiveSnapshot`] (~40 ms KVM / ~70 ms TCG).
    /// Caller MUST provide fresh per-fork `nbd_socket`, `ctl_socket`, `qmp_socket`, and `props_socket`
    /// backed by a cloned [`nemesis_nbd::LiveBlockState`].
    pub async fn restore_from_snapshot(snap: &VmLiveSnapshot, mut cfg: VmConfig) -> Result<Self> {
        cfg.assets.validate()?;
        if cfg.accel != snap.accel {
            bail!(
                "cannot restore {:?} VM snapshot under {:?} (cross-accelerator restore unsupported)",
                snap.accel,
                cfg.accel
            );
        }
        let effective_mem_mb = cfg.memory_mb.max(192);
        if effective_mem_mb != snap.memory_mb {
            bail!(
                "snapshot memory mismatch: snapshot={}M, fork cfg={}M",
                snap.memory_mb,
                effective_mem_mb
            );
        }
        let effective_vcpus = cfg.effective_vcpus();
        if effective_vcpus != snap.vcpus {
            bail!(
                "snapshot vCPU mismatch: snapshot={} vCPU(s), fork cfg={} vCPU(s)",
                snap.vcpus,
                effective_vcpus
            );
        }
        if cfg.fs_type != snap.fs_type {
            bail!(
                "snapshot fs_type mismatch: snapshot={:?}, fork cfg={:?}",
                snap.fs_type,
                cfg.fs_type
            );
        }
        let fork_topo = cfg.topology_sha256();
        if fork_topo != snap.topology_sha256 {
            bail!(
                "snapshot topology_sha256 mismatch (snapshot={}, fork={}) — fork device layout must match snapshot",
                snap.topology_sha256,
                fork_topo
            );
        }
        let qmp_path = cfg
            .qmp_socket
            .clone()
            .ok_or_else(|| anyhow::anyhow!("restore_from_snapshot requires VmConfig::enable_qmp"))?;

        // Force MAP_PRIVATE CoW RAM mapping (`share=off`) pointing at immutable `ram.bin`.
        cfg.ram_backing = Some(RamBackingConfig {
            path: snap.ram_path().to_path_buf(),
            share: false,
        });
        cfg.incoming_vmstate = Some(snap.vmstate_path().to_path_buf());

        let nbd_str = validate_sock_path("nbd_socket", &cfg.nbd_socket)?;
        let ctl_str = validate_sock_path("ctl_socket", &cfg.ctl_socket)?;
        let qmp_str = validate_sock_path("qmp_socket", &qmp_path)?;
        let props_str = match &cfg.props_socket {
            Some(p) => Some(validate_sock_path("props_socket", p)?),
            None => None,
        };

        if let Some(parent) = cfg.ctl_socket.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if cfg.ctl_socket.exists() {
            let _ = std::fs::remove_file(&cfg.ctl_socket);
        }
        if let Some(parent) = qmp_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if qmp_path.exists() {
            let _ = std::fs::remove_file(&qmp_path);
        }
        if let Some(parent) = cfg.console_log.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = cfg.stderr_log.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&cfg.ctl_socket).with_context(|| {
            format!(
                "failed to bind fork virtio-serial socket {}",
                cfg.ctl_socket.display()
            )
        })?;
        let ctl_guard = SocketGuard::new(cfg.ctl_socket.clone());
        let qmp_guard = Some(SocketGuard::new(qmp_path.clone()));

        let props_buf = Arc::new(StdMutex::new(PropsStreamBuffer::default()));
        let (props_task, props_guard) = if let Some(ppath) = &cfg.props_socket {
            if let Some(parent) = ppath.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if ppath.exists() {
                let _ = std::fs::remove_file(ppath);
            }
            let plistener = UnixListener::bind(ppath)?;
            let pbuf = Arc::clone(&props_buf);
            let task = tokio::spawn(async move {
                if let Ok((stream, _)) = plistener.accept().await {
                    let mut br = BufReader::new(stream);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match read_line_capped(&mut br, &mut line, 16 * 1024).await {
                            Ok(0) => break,
                            Ok(_) => {
                                let t = line.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                let mut g = pbuf.lock().unwrap_or_else(|e| e.into_inner());
                                if g.lines.len() >= MAX_HOST_PROPS_LINES
                                    || g.bytes.saturating_add(t.len() + 1) > MAX_HOST_PROPS_BYTES
                                {
                                    g.dropped = g.dropped.saturating_add(1);
                                } else {
                                    g.bytes = g.bytes.saturating_add(t.len() + 1);
                                    g.lines.push(t.to_string());
                                }
                            }
                            Err(_) => {
                                let mut g = pbuf.lock().unwrap_or_else(|e| e.into_inner());
                                g.dropped = g.dropped.saturating_add(1);
                                break;
                            }
                        }
                    }
                }
            });
            (Some(task), Some(SocketGuard::new(ppath.clone())))
        } else {
            (None, None)
        };

        let stderr_file = File::create(&cfg.stderr_log)?;
        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + cfg.boot_timeout;

        let mut cmd = build_qemu_command(
            &cfg,
            &nbd_str,
            &ctl_str,
            Some(&qmp_str),
            props_str.as_deref(),
            stderr_file,
            true,
        )?;

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed spawning fork QEMU {}", cfg.qemu_bin.display()))?;

        // QEMU connects `ctl0` chardev during startup before entering `-incoming defer`.
        let stream = match timeout_at(deadline, async {
            tokio::select! {
                biased;
                res = listener.accept() => Ok(res),
                status = child.wait() => Err(status),
            }
        })
        .await
        {
            Ok(Ok(Ok((s, _)))) => s,
            Ok(Ok(Err(e))) => {
                kill_and_reap(&mut child).await;
                if let Some(t) = props_task {
                    t.abort();
                }
                bail!("fork ctl.sock accept failed: {e}");
            }
            Ok(Err(st)) => {
                if let Some(t) = props_task {
                    t.abort();
                }
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!("fork QEMU exited before incoming restore ({st:?})\n{diag}");
            }
            Err(_) => {
                kill_and_reap(&mut child).await;
                if let Some(t) = props_task {
                    t.abort();
                }
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                bail!("fork QEMU timed out before ctl connect\n{diag}");
            }
        };

        let mut qmp = match QmpClient::connect(&qmp_path, deadline).await {
            Ok(c) => c,
            Err(e) => {
                kill_and_reap(&mut child).await;
                if let Some(t) = props_task {
                    t.abort();
                }
                let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
                return Err(e.context(format!("fork QMP connect failed\n{diag}")));
            }
        };

        let restore_res: Result<()> = async {
            if snap.used_ignore_shared {
                qmp.migrate_set_capabilities(&[("x-ignore-shared", true)], Duration::from_secs(10))
                    .await
                    .context("fork enabling x-ignore-shared failed")?;
            } else {
                let caps = qmp
                    .query_migrate_capabilities(Duration::from_secs(10))
                    .await?;
                if caps.iter().any(|(c, _)| c == "mapped-ram") {
                    qmp.migrate_set_capabilities(&[("mapped-ram", true)], Duration::from_secs(10))
                        .await?;
                }
            }
            qmp.migrate_incoming_file(snap.vmstate_path(), Duration::from_secs(15))
                .await
                .context("fork migrate-incoming failed")?;
            qmp.query_migrate_until_done(Duration::from_secs(30))
                .await
                .context("fork waiting for incoming migration completion failed")?;
            qmp.cont(Duration::from_secs(10))
                .await
                .context("fork QMP cont failed")?;
            Ok(())
        }
        .await;

        if let Err(e) = restore_res {
            kill_and_reap(&mut child).await;
            if let Some(t) = props_task {
                t.abort();
            }
            let diag = read_vm_diag(&cfg.console_log, &cfg.stderr_log);
            return Err(e.context(format!("fork restore failed\n{diag}")));
        }

        let (read_half, write_half) = stream.into_split();
        let mut vm = Self {
            child: Some(child),
            reader: Some(BufReader::new(read_half)),
            writer: Some(write_half),
            ctl_guard: Some(ctl_guard),
            qmp: Some(qmp),
            qmp_guard,
            props_buf,
            props_task,
            props_guard,
            console_log: cfg.console_log,
            stderr_log: cfg.stderr_log,
            accel: cfg.accel,
            memory_mb: effective_mem_mb,
            vcpus: effective_vcpus,
            fs_type: cfg.fs_type,
            topology_sha256: fork_topo,
            ram_backing: cfg.ram_backing,
            _ram_guard: Some(Arc::clone(&snap.ram_guard)),
            rpc_timeout: cfg.rpc_timeout,
            ready: snap.ready.clone(),
            boot_wall_ms: start.elapsed().as_millis() as u64,
            next_req_id: snap.next_req_id,
            vcpu_paused: false,
            stream_poisoned: false,
            exited: false,
        };

        // Liveness check proving the restored guest agent immediately responds over fresh ctl.sock.
        vm.ping()
            .await
            .context("restored CoW fork failed post-restore Ping liveness check")?;
        vm.boot_wall_ms = start.elapsed().as_millis() as u64;
        Ok(vm)
    }

    pub async fn ping(&mut self) -> Result<()> {
        let resp = self.call(GuestRequest::Ping).await?;
        match resp {
            GuestResponse::Pong { ok: true } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("ping failed: {error}"),
            other => bail!("unexpected ping response: {other:?}"),
        }
    }

    pub fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }

    pub fn boot_wall_ms(&self) -> u64 {
        self.boot_wall_ms
    }

    pub fn read_console_log(&self) -> String {
        read_file_tail(&self.console_log, MAX_DIAG_LOG_TAIL_BYTES)
    }

    pub fn read_stderr_log(&self) -> String {
        read_file_tail(&self.stderr_log, MAX_DIAG_LOG_TAIL_BYTES)
    }

    pub async fn call(&mut self, req: GuestRequest) -> Result<GuestResponse> {
        let timeout = self.rpc_timeout;
        self.call_with_timeout(req, timeout).await
    }

    pub async fn call_with_timeout(
        &mut self,
        req: GuestRequest,
        call_timeout: Duration,
    ) -> Result<GuestResponse> {
        if self.vcpu_paused {
            bail!("refusing virtio-serial RPC while vCPU is QMP-paused (call qmp_cont first)");
        }
        if self.stream_poisoned {
            bail!("virtio-serial control stream was poisoned by a prior cancelled/timed-out RPC");
        }
        let req_id = self.next_req_id;
        self.next_req_id += 1;

        let envelope = RpcRequest {
            id: req_id,
            payload: req,
        };
        let mut payload = serde_json::to_string(&envelope)?;
        payload.push('\n');

        let mut guard = StreamPoisonGuard {
            poisoned: &mut self.stream_poisoned,
            completed: false,
        };

        let deadline = tokio::time::Instant::now() + call_timeout;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("VM control writer unavailable"))?;
        let reader = self
            .reader
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("VM control reader unavailable"))?;
        let resp = timeout_at(deadline, async {
            writer.write_all(payload.as_bytes()).await?;
            writer.flush().await?;
            let mut line = String::new();
            let n = read_line_capped(reader, &mut line, MAX_RPC_LINE_BYTES).await?;
            if n == 0 {
                bail!("virtio-serial EOF while awaiting response id={req_id}");
            }
            let rpc_resp: RpcResponse = serde_json::from_str(line.trim())
                .with_context(|| format!("invalid guest JSON reply: {line:?}"))?;
            if rpc_resp.id != req_id {
                bail!(
                    "virtio-serial RPC id mismatch: expected {req_id}, got {}",
                    rpc_resp.id
                );
            }
            Ok(rpc_resp.payload)
        })
        .await
        .with_context(|| format!("RPC id={req_id} timed out after {:?}", call_timeout))??;

        guard.completed = true;
        Ok(resp)
    }

    pub async fn kv_put(&mut self, mode: KvSyncMode, key: &str, value: &str) -> Result<()> {
        let resp = self
            .call(GuestRequest::KvPut {
                mode,
                key: key.to_string(),
                value: value.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("kv_put failed: {error}"),
            other => bail!("unexpected kv_put response: {other:?}"),
        }
    }

    pub async fn kv_read_all(&mut self) -> Result<KvVerifyResult> {
        let resp = self.call(GuestRequest::KvReadAll).await?;
        match resp {
            GuestResponse::KvState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("kv_read_all failed: {error}"),
            other => bail!("unexpected kv_read_all response: {other:?}"),
        }
    }

    pub async fn sqlite_open(
        &mut self,
        db: &str,
        journal_mode: &str,
        synchronous: &str,
        wal_autocheckpoint: i64,
        bootstrap_durable: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::SqliteOpen {
                db: db.to_string(),
                journal_mode: journal_mode.to_string(),
                synchronous: synchronous.to_string(),
                wal_autocheckpoint,
                bootstrap_durable,
            })
            .await?;
        match resp {
            GuestResponse::SqliteOpened {
                ok: true,
                journal_mode: actual_jm,
                synchronous: actual_sync,
            } => {
                if !actual_jm.eq_ignore_ascii_case(journal_mode)
                    || !actual_sync.eq_ignore_ascii_case(synchronous)
                {
                    bail!(
                        "sqlite_open mode mismatch: requested ({journal_mode}, {synchronous}), got ({actual_jm}, {actual_sync})"
                    );
                }
                Ok(())
            }
            GuestResponse::Error { error, .. } => bail!("sqlite_open failed: {error}"),
            other => bail!("unexpected sqlite_open response: {other:?}"),
        }
    }

    pub async fn sqlite_put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        checkpoint: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::SqlitePut {
                seq,
                key: key.to_string(),
                value: value.to_string(),
                checkpoint,
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("sqlite_put failed: {error}"),
            other => bail!("unexpected sqlite_put response: {other:?}"),
        }
    }

    pub async fn sqlite_verify(&mut self, db: &str) -> Result<SqliteVerifyResult> {
        self.sqlite_verify_mode(db, false).await
    }

    pub async fn sqlite_verify_integrity_only(&mut self, db: &str) -> Result<SqliteVerifyResult> {
        self.sqlite_verify_mode(db, true).await
    }

    async fn sqlite_verify_mode(
        &mut self,
        db: &str,
        integrity_only: bool,
    ) -> Result<SqliteVerifyResult> {
        let resp = self
            .call(GuestRequest::SqliteVerify {
                db: db.to_string(),
                integrity_only,
            })
            .await?;
        match resp {
            GuestResponse::SqliteState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("sqlite_verify failed: {error}"),
            other => bail!("unexpected sqlite_verify response: {other:?}"),
        }
    }

    pub async fn duckdb_open(
        &mut self,
        db: &str,
        fsync_mode: &str,
        wal_autocheckpoint_entries: u64,
        bootstrap_durable: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::DuckdbOpen {
                db: db.to_string(),
                fsync_mode: fsync_mode.to_string(),
                wal_autocheckpoint_entries,
                bootstrap_durable,
            })
            .await?;
        match resp {
            GuestResponse::DuckdbOpened {
                ok: true,
                fsync_mode: actual_fsync,
            } => {
                if !actual_fsync.eq_ignore_ascii_case(fsync_mode) {
                    bail!(
                        "duckdb_open fsync_mode mismatch: requested {fsync_mode}, got {actual_fsync}"
                    );
                }
                Ok(())
            }
            GuestResponse::Error { error, .. } => bail!("duckdb_open failed: {error}"),
            other => bail!("unexpected duckdb_open response: {other:?}"),
        }
    }

    pub async fn duckdb_put(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<String>,
        checkpoint: bool,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::DuckdbPut {
                seq,
                key: key.to_string(),
                value: value.to_string(),
                delete_key,
                checkpoint,
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("duckdb_put failed: {error}"),
            other => bail!("unexpected duckdb_put response: {other:?}"),
        }
    }

    pub async fn duckdb_verify(
        &mut self,
        db: &str,
        run_checkpoint: bool,
        fsync_mode: Option<&str>,
    ) -> Result<DuckdbVerifyResult> {
        let resp = self
            .call(GuestRequest::DuckdbVerify {
                db: db.to_string(),
                run_checkpoint,
                fsync_mode: fsync_mode.map(|s| s.to_string()),
            })
            .await?;
        match resp {
            GuestResponse::DuckdbState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("duckdb_verify failed: {error}"),
            other => bail!("unexpected duckdb_verify response: {other:?}"),
        }
    }

    pub async fn pack_open(&mut self, adapter: &str, config_json: &str) -> Result<String> {
        let resp = self
            .call(GuestRequest::PackOpen {
                adapter: adapter.to_string(),
                config_json: config_json.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::PackOpened { ok: true, info } => Ok(info),
            GuestResponse::Error { error, .. } => bail!("pack_open failed: {error}"),
            other => bail!("unexpected pack_open response: {other:?}"),
        }
    }

    pub async fn pack_step(
        &mut self,
        seq: u64,
        key: &str,
        value: &str,
        delete_key: Option<String>,
    ) -> Result<()> {
        let resp = self
            .call(GuestRequest::PackStep {
                seq,
                key: key.to_string(),
                value: value.to_string(),
                delete_key,
            })
            .await?;
        match resp {
            GuestResponse::Ack { ok: true, .. } => Ok(()),
            GuestResponse::Error { error, .. } => bail!("pack_step failed: {error}"),
            other => bail!("unexpected pack_step response: {other:?}"),
        }
    }

    pub async fn pack_verify(
        &mut self,
        adapter: &str,
        config_json: &str,
    ) -> Result<PackVerifyResult> {
        let resp = self
            .call(GuestRequest::PackVerify {
                adapter: adapter.to_string(),
                config_json: config_json.to_string(),
            })
            .await?;
        match resp {
            GuestResponse::PackState(state) => Ok(state),
            GuestResponse::Error { error, .. } => bail!("pack_verify failed: {error}"),
            other => bail!("unexpected pack_verify response: {other:?}"),
        }
    }

    pub async fn exec(&mut self, program: &str, args: Vec<String>) -> Result<(i32, String, String)> {
        let resp = self
            .call(GuestRequest::Exec {
                program: program.to_string(),
                args,
            })
            .await?;
        match resp {
            GuestResponse::ExecResult {
                exit_code,
                stdout,
                stderr,
                ..
            } => Ok((exit_code, stdout, stderr)),
            GuestResponse::Error { error, .. } => bail!("exec failed: {error}"),
            other => bail!("unexpected exec response: {other:?}"),
        }
    }

    pub async fn fsck(&mut self) -> Result<(i32, String)> {
        let resp = self
            .call(GuestRequest::Fsck { device: None })
            .await?;
        match resp {
            GuestResponse::FsckResult {
                exit_code, output, ..
            } => Ok((exit_code, output)),
            GuestResponse::Error { error, .. } => bail!("fsck failed: {error}"),
            other => bail!("unexpected fsck response: {other:?}"),
        }
    }

    pub async fn trigger_writeback(&mut self) -> Result<(usize, Vec<String>)> {
        let resp = self.call(GuestRequest::TriggerWriteback).await?;
        match resp {
            GuestResponse::WritebackDone {
                files_flushed,
                errors,
                ..
            } => Ok((files_flushed, errors)),
            GuestResponse::Error { error, .. } => bail!("trigger_writeback failed: {error}"),
            other => bail!("unexpected trigger_writeback response: {other:?}"),
        }
    }

    pub async fn fill_disk(&mut self, leave_bytes: u64) -> Result<(u64, u64)> {
        let resp = self.call(GuestRequest::FillDisk { leave_bytes }).await?;
        match resp {
            GuestResponse::DiskFillResult {
                ok: true,
                allocated_bytes,
                avail_bytes,
                ..
            } => Ok((allocated_bytes, avail_bytes)),
            GuestResponse::DiskFillResult {
                ok: false, error, ..
            } => bail!(
                "fill_disk failed: {}",
                error.unwrap_or_else(|| "unknown error".to_string())
            ),
            GuestResponse::Error { error, .. } => bail!("fill_disk failed: {error}"),
            other => bail!("unexpected fill_disk response: {other:?}"),
        }
    }

    pub async fn release_disk(&mut self) -> Result<u64> {
        let resp = self.call(GuestRequest::ReleaseDisk).await?;
        match resp {
            GuestResponse::DiskFillResult {
                ok: true,
                avail_bytes,
                ..
            } => Ok(avail_bytes),
            GuestResponse::DiskFillResult {
                ok: false, error, ..
            } => bail!(
                "release_disk failed: {}",
                error.unwrap_or_else(|| "unknown error".to_string())
            ),
            GuestResponse::Error { error, .. } => bail!("release_disk failed: {error}"),
            other => bail!("unexpected release_disk response: {other:?}"),
        }
    }

    pub async fn service_start(
        &mut self,
        program: &str,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        ready_tcp: Option<String>,
        ready_http_path: Option<String>,
        ready_timeout_ms: u64,
    ) -> Result<(u32, String)> {
        self.service_start_with_options(
            None,
            program,
            args,
            env,
            ready_tcp,
            ready_http_path,
            ready_timeout_ms,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn service_start_with_options(
        &mut self,
        name: Option<String>,
        program: &str,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        ready_tcp: Option<String>,
        ready_http_path: Option<String>,
        ready_timeout_ms: u64,
        monotonic_offset_ms: Option<i64>,
    ) -> Result<(u32, String)> {
        if monotonic_offset_ms.is_some_and(|m| m != 0) && !self.ready.timens_supported {
            bail!(
                "monotonic_offset_ms requested for service {program:?}, but guest image does not support CLONE_NEWTIME (rebuild guest assets via ./scripts/build-guest.sh)"
            );
        }
        let host_timeout = self
            .rpc_timeout
            .max(Duration::from_millis(ready_timeout_ms.saturating_add(5_000)));
        let resp = self
            .call_with_timeout(
                GuestRequest::ServiceStart {
                    name,
                    program: program.to_string(),
                    args,
                    env,
                    ready_tcp,
                    ready_http_path,
                    ready_timeout_ms,
                    monotonic_offset_ms,
                },
                host_timeout,
            )
            .await?;
        match resp {
            GuestResponse::ServiceStarted {
                ok: true,
                pid,
                info,
            } => Ok((pid, info)),
            GuestResponse::Error { error, .. } => bail!("service_start({program}) failed: {error}"),
            other => bail!("unexpected service_start response: {other:?}"),
        }
    }

    pub async fn container_start(&mut self, spec: ContainerSpec) -> Result<(u32, String)> {
        let name = spec.name.clone();
        if spec.monotonic_offset_ms.is_some_and(|m| m != 0) && !self.ready.timens_supported {
            bail!(
                "monotonic_offset_ms requested for container {name:?}, but guest image does not support CLONE_NEWTIME (rebuild guest assets via ./scripts/build-guest.sh)"
            );
        }
        let host_timeout = self
            .rpc_timeout
            .max(Duration::from_millis(spec.ready_timeout_ms.saturating_add(12_000)));
        let resp = self
            .call_with_timeout(GuestRequest::ContainerStart { spec }, host_timeout)
            .await?;
        match resp {
            GuestResponse::ServiceStarted {
                ok: true,
                pid,
                info,
            } => Ok((pid, info)),
            GuestResponse::Error { error, .. } => {
                bail!("container_start({name}) failed: {error}")
            }
            other => bail!("unexpected container_start response: {other:?}"),
        }
    }

    pub async fn container_exec(
        &mut self,
        name: &str,
        argv: Vec<String>,
        timeout_ms: u64,
    ) -> Result<(i32, String, String)> {
        let host_timeout = self
            .rpc_timeout
            .max(Duration::from_millis(timeout_ms.saturating_add(5_000)));
        let resp = self
            .call_with_timeout(
                GuestRequest::ContainerExec {
                    name: name.to_string(),
                    argv,
                    timeout_ms,
                },
                host_timeout,
            )
            .await?;
        match resp {
            GuestResponse::ContainerExecResult {
                exit_code,
                stdout,
                stderr,
                ..
            } => Ok((exit_code, stdout, stderr)),
            GuestResponse::Error { error, .. } => bail!("container_exec({name}) failed: {error}"),
            other => bail!("unexpected container_exec response: {other:?}"),
        }
    }

    pub async fn service_stop(&mut self) -> Result<usize> {
        let resp = self.call(GuestRequest::ServiceStop).await?;
        match resp {
            GuestResponse::ServiceStopped { ok: true, stopped } => Ok(stopped),
            GuestResponse::Error { error, .. } => bail!("service_stop failed: {error}"),
            other => bail!("unexpected service_stop response: {other:?}"),
        }
    }

    pub async fn fs_health(&mut self) -> Result<FsHealthInfo> {
        let resp = self.call(GuestRequest::FsHealth).await?;
        match resp {
            GuestResponse::FsHealthState { ok: true, health } => Ok(health),
            GuestResponse::Error { error, .. } => bail!("fs_health failed: {error}"),
            other => bail!("unexpected fs_health response: {other:?}"),
        }
    }

    pub async fn op_marker(&mut self, marker_id: &str, fence: MarkerFence) -> Result<(usize, bool)> {
        let resp = self
            .call(GuestRequest::OpMarker {
                marker_id: marker_id.to_string(),
                fence,
            })
            .await?;
        match resp {
            GuestResponse::OpMarkerAck {
                ok: true,
                files_drained,
                inflight_quiesced,
                ..
            } => Ok((files_drained, inflight_quiesced)),
            GuestResponse::Error { error, .. } => bail!("op_marker({marker_id}) failed: {error}"),
            other => bail!("unexpected op_marker response: {other:?}"),
        }
    }

    pub async fn fiemap_scan(
        &mut self,
        rel_path: Option<&str>,
        max_files: usize,
        probe_unwritten_zeros: bool,
    ) -> Result<(Vec<FileExtentMap>, bool)> {
        self.fiemap_scan_with_hashes(rel_path, max_files, probe_unwritten_zeros, false)
            .await
    }

    pub async fn fiemap_scan_with_hashes(
        &mut self,
        rel_path: Option<&str>,
        max_files: usize,
        probe_unwritten_zeros: bool,
        include_hashes: bool,
    ) -> Result<(Vec<FileExtentMap>, bool)> {
        let req = GuestRequest::FiemapScan {
            rel_path: rel_path.map(str::to_string),
            max_files,
            probe_unwritten_zeros,
            include_hashes,
        };
        let resp = if include_hashes {
            let floor = Duration::from_secs(if self.accel.is_tcg() { 120 } else { 45 });
            let timeout = self.rpc_timeout.max(floor);
            self.call_with_timeout(req, timeout).await?
        } else {
            self.call(req).await?
        };
        match resp {
            GuestResponse::FiemapResult {
                ok: true,
                files,
                truncated,
                ..
            } => Ok((files, truncated)),
            GuestResponse::FiemapResult {
                ok: false, error, ..
            } => bail!(
                "fiemap_scan failed: {}",
                error.unwrap_or_else(|| "unknown error".to_string())
            ),
            GuestResponse::Error { error, .. } => bail!("fiemap_scan failed: {error}"),
            other => bail!("unexpected fiemap_scan response: {other:?}"),
        }
    }

    pub async fn client_op(
        &mut self,
        worker_id: u8,
        adapter: &str,
        op_json: &str,
        timeout_ms: u64,
    ) -> Result<ClientOpOutcome> {
        let host_timeout = self
            .rpc_timeout
            .max(Duration::from_millis(timeout_ms.saturating_add(5_000)));
        let resp = self
            .call_with_timeout(
                GuestRequest::ClientOp {
                    worker_id,
                    adapter: adapter.to_string(),
                    op_json: op_json.to_string(),
                    timeout_ms,
                },
                host_timeout,
            )
            .await?;
        match resp {
            GuestResponse::ClientOpResult {
                ok,
                timed_out,
                result_json,
                error,
            } => Ok(ClientOpOutcome {
                ok,
                timed_out,
                result_json,
                error,
            }),
            GuestResponse::Error { error, .. } => bail!("client_op failed: {error}"),
            other => bail!("unexpected client_op response: {other:?}"),
        }
    }

    /// Execute an arbitrary workload or verifier command inside the guest or a running container,
    /// streaming `NEMESIS_MARKER` / `NEMESIS_RECEIPT` / `NEMESIS_AMBIGUOUS` events back to
    /// `on_event` and acknowledging `NEMESIS_MARKER_SYNC` only AFTER `on_event` returns.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_command_streaming<F>(
        &mut self,
        target: CommandExecTarget,
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        receipt_content: Option<String>,
        ambiguous_content: Option<String>,
        watch_receipt_read: bool,
        capture_effects_out: bool,
        stream_markers: bool,
        strip_tools_lib_path: bool,
        marker_fault_actions: Vec<GuestMarkerAction>,
        timeout_ms: u64,
        mut on_event: F,
    ) -> Result<RunCommandOutcome>
    where
        F: FnMut(u64, CmdStreamEventKind),
    {
        self.run_command_streaming_async(
            target,
            argv,
            env,
            receipt_content,
            ambiguous_content,
            watch_receipt_read,
            capture_effects_out,
            stream_markers,
            strip_tools_lib_path,
            marker_fault_actions,
            timeout_ms,
            move |seq, event| {
                on_event(seq, event);
                async {}
            },
        )
        .await
    }

    /// Async-callback variant of [`Self::run_command_streaming`]: awaits `on_event(seq, event)`
    /// BEFORE transmitting `CmdMarkerAck`, enabling synchronous multi-node cluster fault injection
    /// (e.g. `ClockStep`, `SetPartition`, `PowerCut`) on `NEMESIS_MARKER_SYNC` boundaries.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_command_streaming_async<F, Fut>(
        &mut self,
        target: CommandExecTarget,
        argv: Vec<String>,
        env: BTreeMap<String, String>,
        receipt_content: Option<String>,
        ambiguous_content: Option<String>,
        watch_receipt_read: bool,
        capture_effects_out: bool,
        stream_markers: bool,
        strip_tools_lib_path: bool,
        marker_fault_actions: Vec<GuestMarkerAction>,
        timeout_ms: u64,
        mut on_event: F,
    ) -> Result<RunCommandOutcome>
    where
        F: FnMut(u64, CmdStreamEventKind) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        if self.vcpu_paused {
            bail!("refusing RunCommand while vCPU is QMP-paused (call qmp_cont first)");
        }
        if self.stream_poisoned {
            bail!("virtio-serial control stream was poisoned by a prior cancelled/timed-out RPC");
        }
        let req_id = self.next_req_id;
        self.next_req_id += 1;

        let envelope = RpcRequest {
            id: req_id,
            payload: GuestRequest::RunCommand {
                target,
                argv,
                env,
                receipt_content,
                ambiguous_content,
                watch_receipt_read,
                capture_effects_out,
                stream_markers,
                strip_tools_lib_path,
                marker_fault_actions,
                timeout_ms,
            },
        };
        let mut payload = serde_json::to_string(&envelope)?;
        payload.push('\n');

        let mut guard = StreamPoisonGuard {
            poisoned: &mut self.stream_poisoned,
            completed: false,
        };

        let host_timeout = self
            .rpc_timeout
            .max(Duration::from_millis(timeout_ms.saturating_add(10_000)));
        let deadline = tokio::time::Instant::now() + host_timeout;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("VM control writer unavailable"))?;
        let reader = self
            .reader
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("VM control reader unavailable"))?;

        let outcome = timeout_at(deadline, async {
            writer.write_all(payload.as_bytes()).await?;
            writer.flush().await?;
            let mut line = String::new();
            loop {
                line.clear();
                let n = read_line_capped(reader, &mut line, MAX_RPC_LINE_BYTES).await?;
                if n == 0 {
                    bail!("virtio-serial EOF while streaming RunCommand id={req_id}");
                }
                let rpc_resp: RpcResponse = serde_json::from_str(line.trim())
                    .with_context(|| format!("invalid guest JSON reply during RunCommand: {line:?}"))?;
                if rpc_resp.id != req_id {
                    bail!(
                        "virtio-serial RPC id mismatch during RunCommand: expected {req_id}, got {}",
                        rpc_resp.id
                    );
                }
                match rpc_resp.payload {
                    GuestResponse::CmdStreamEvent { seq, event } => {
                        let need_ack = matches!(
                            &event,
                            CmdStreamEventKind::Marker { sync: true, .. }
                                | CmdStreamEventKind::MockEffect { .. }
                                | CmdStreamEventKind::Receipt { .. }
                                | CmdStreamEventKind::Ambiguous { .. }
                        );
                        on_event(seq, event).await;
                        if need_ack {
                            let ack = RpcRequest {
                                id: 0,
                                payload: GuestRequest::CmdMarkerAck { req_id, seq },
                            };
                            let mut ack_line = serde_json::to_string(&ack)?;
                            ack_line.push('\n');
                            writer.write_all(ack_line.as_bytes()).await?;
                            writer.flush().await?;
                        }
                    }
                    GuestResponse::CmdResult {
                        ok,
                        exit_code,
                        stdout,
                        stderr,
                        timed_out,
                        receipt_opened,
                        effects_json,
                        protocol_error,
                    } => {
                        return Ok(RunCommandOutcome {
                            ok,
                            exit_code,
                            stdout,
                            stderr,
                            timed_out,
                            receipt_opened,
                            effects_json,
                            protocol_error,
                        });
                    }
                    GuestResponse::Error { error, .. } => {
                        bail!("run_command failed: {error}");
                    }
                    other => {
                        bail!("unexpected run_command response: {other:?}");
                    }
                }
            }
        })
        .await
        .with_context(|| format!("RunCommand id={req_id} timed out after {host_timeout:?}"))??;

        guard.completed = true;
        Ok(outcome)
    }

    pub async fn mock_start(
        &mut self,
        specs: Vec<MockServerSpec>,
        seed_effects: Vec<MockEffectRecord>,
    ) -> Result<BTreeMap<String, String>> {
        let resp = self
            .call(GuestRequest::MockStart {
                specs,
                seed_effects,
            })
            .await?;
        match resp {
            GuestResponse::MockStarted { ok: true, endpoints } => Ok(endpoints),
            GuestResponse::Error { error, .. } => bail!("mock_start failed: {error}"),
            other => bail!("unexpected mock_start response: {other:?}"),
        }
    }

    pub async fn mock_drain(&mut self, reset: bool) -> Result<(Vec<MockEffectRecord>, u64)> {
        let resp = self.call(GuestRequest::MockDrain { reset }).await?;
        match resp {
            GuestResponse::MockLog {
                ok: true,
                records,
                dropped,
            } => Ok((records, dropped)),
            GuestResponse::Error { error, .. } => bail!("mock_drain failed: {error}"),
            other => bail!("unexpected mock_drain response: {other:?}"),
        }
    }

    pub async fn mock_stop(&mut self) -> Result<usize> {
        let resp = self.call(GuestRequest::MockStop).await?;
        match resp {
            GuestResponse::MockStopped { ok: true, stopped } => Ok(stopped),
            GuestResponse::Error { error, .. } => bail!("mock_stop failed: {error}"),
            other => bail!("unexpected mock_stop response: {other:?}"),
        }
    }

    pub fn is_vcpu_paused(&self) -> bool {
        self.vcpu_paused
    }

    pub fn memory_mb(&self) -> u32 {
        self.memory_mb
    }

    pub fn accel(&self) -> VmAccel {
        self.accel
    }

    pub fn vcpus(&self) -> u8 {
        self.vcpus
    }

    pub fn ram_backing(&self) -> Option<&RamBackingConfig> {
        self.ram_backing.as_ref()
    }

    /// Pause all guest vCPUs via QMP (`stop`), freezing `kvmclock` and the guest TCP stack cleanly.
    /// Callers MUST ensure no NBD `Hang` fault is active before invoking `qmp_stop` (`bdrv_drain_all`).
    pub async fn qmp_stop(&mut self) -> Result<()> {
        let qmp = self
            .qmp
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("QMP is not enabled on this VM (set VmConfig::enable_qmp)"))?;
        qmp.stop(self.rpc_timeout).await?;
        self.vcpu_paused = true;
        Ok(())
    }

    /// Resume all QMP-paused guest vCPUs (`cont`).
    pub async fn qmp_cont(&mut self) -> Result<()> {
        let qmp = self
            .qmp
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("QMP is not enabled on this VM"))?;
        qmp.cont(self.rpc_timeout).await?;
        self.vcpu_paused = false;
        Ok(())
    }

    /// Mutable access to the connected `QmpClient` (used by Depth-1 VM RAM snapshot save/restore).
    pub fn qmp_mut(&mut self) -> Option<&mut QmpClient> {
        self.qmp.as_mut()
    }

    /// Drain buffered live property JSONL lines received over the `nemesis.props` stream.
    pub fn take_streamed_properties(&self) -> PropsStreamSnapshot {
        let mut g = self.props_buf.lock().unwrap_or_else(|e| e.into_inner());
        let lines = std::mem::take(&mut g.lines);
        g.bytes = 0;
        let dropped = g.dropped;
        g.dropped = 0;
        PropsStreamSnapshot { lines, dropped }
    }

    pub async fn clock_set(&mut self, unix_sec: i64, unix_nsec: u32) -> Result<ClockStateInfo> {
        let resp = self
            .call(GuestRequest::ClockSet {
                unix_sec,
                unix_nsec,
            })
            .await?;
        match resp {
            GuestResponse::ClockState {
                ok: true,
                pre_unix_ns,
                post_unix_ns,
            } => Ok(ClockStateInfo {
                pre_unix_ns,
                post_unix_ns,
            }),
            GuestResponse::Error { error, .. } => bail!("clock_set failed: {error}"),
            other => bail!("unexpected clock_set response: {other:?}"),
        }
    }

    pub async fn clock_step(&mut self, delta_ms: i64) -> Result<ClockStateInfo> {
        let resp = self.call(GuestRequest::ClockStep { delta_ms }).await?;
        match resp {
            GuestResponse::ClockState {
                ok: true,
                pre_unix_ns,
                post_unix_ns,
            } => Ok(ClockStateInfo {
                pre_unix_ns,
                post_unix_ns,
            }),
            GuestResponse::Error { error, .. } => bail!("clock_step failed: {error}"),
            other => bail!("unexpected clock_step response: {other:?}"),
        }
    }

    pub async fn process_freeze(
        &mut self,
        target: Option<String>,
        frozen: bool,
        max_duration_ms: u64,
    ) -> Result<CgroupControlInfo> {
        let resp = self
            .call(GuestRequest::ProcessFreeze {
                target,
                frozen,
                max_duration_ms,
            })
            .await?;
        match resp {
            GuestResponse::CgroupControlResult {
                ok: true,
                frozen_verified,
                cgroup_path,
            } => Ok(CgroupControlInfo {
                frozen_verified,
                cgroup_path,
            }),
            GuestResponse::Error { error, .. } => bail!("process_freeze failed: {error}"),
            other => bail!("unexpected process_freeze response: {other:?}"),
        }
    }

    pub async fn cpu_throttle(
        &mut self,
        target: Option<String>,
        quota_pct: Option<u8>,
        period_us: u32,
    ) -> Result<CgroupControlInfo> {
        let resp = self
            .call(GuestRequest::CpuThrottle {
                target,
                quota_pct,
                period_us,
            })
            .await?;
        match resp {
            GuestResponse::CgroupControlResult {
                ok: true,
                frozen_verified,
                cgroup_path,
            } => Ok(CgroupControlInfo {
                frozen_verified,
                cgroup_path,
            }),
            GuestResponse::Error { error, .. } => bail!("cpu_throttle failed: {error}"),
            other => bail!("unexpected cpu_throttle response: {other:?}"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn memory_limit(
        &mut self,
        target: Option<String>,
        high_bytes: Option<u64>,
        max_bytes: Option<u64>,
        relative_unreclaimable_pct: Option<u8>,
        headroom_bytes: Option<u64>,
        oom_group: bool,
        clear: bool,
    ) -> Result<MemoryStateInfo> {
        let resp = self
            .call(GuestRequest::MemoryLimit {
                target,
                high_bytes,
                max_bytes,
                relative_unreclaimable_pct,
                headroom_bytes,
                oom_group,
                clear,
            })
            .await?;
        match resp {
            GuestResponse::MemoryState {
                ok: true,
                cgroup_path,
                current_bytes,
                unreclaimable_bytes,
                file_cache_bytes,
                peak_bytes,
                oom_events,
                oom_kill_events,
                high_events,
                psi_some_total_us,
                applied_high_bytes,
                applied_max_bytes,
            } => Ok(MemoryStateInfo {
                cgroup_path,
                current_bytes,
                unreclaimable_bytes,
                file_cache_bytes,
                peak_bytes,
                oom_events,
                oom_kill_events,
                high_events,
                psi_some_total_us,
                applied_high_bytes,
                applied_max_bytes,
            }),
            GuestResponse::Error { error, .. } => bail!("memory_limit failed: {error}"),
            other => bail!("unexpected memory_limit response: {other:?}"),
        }
    }

    pub async fn memory_stats(&mut self, target: Option<String>) -> Result<MemoryStateInfo> {
        let resp = self.call(GuestRequest::MemoryStats { target }).await?;
        match resp {
            GuestResponse::MemoryState {
                ok: true,
                cgroup_path,
                current_bytes,
                unreclaimable_bytes,
                file_cache_bytes,
                peak_bytes,
                oom_events,
                oom_kill_events,
                high_events,
                psi_some_total_us,
                applied_high_bytes,
                applied_max_bytes,
            } => Ok(MemoryStateInfo {
                cgroup_path,
                current_bytes,
                unreclaimable_bytes,
                file_cache_bytes,
                peak_bytes,
                oom_events,
                oom_kill_events,
                high_events,
                psi_some_total_us,
                applied_high_bytes,
                applied_max_bytes,
            }),
            GuestResponse::Error { error, .. } => bail!("memory_stats failed: {error}"),
            other => bail!("unexpected memory_stats response: {other:?}"),
        }
    }

    pub async fn drain_properties(&mut self, reset: bool) -> Result<(Vec<String>, u64, bool)> {
        let resp = self.call(GuestRequest::DrainProperties { reset }).await?;
        match resp {
            GuestResponse::PropertiesBatch {
                ok: true,
                lines,
                dropped,
                truncated,
            } => Ok((lines, dropped, truncated)),
            GuestResponse::Error { error, .. } => bail!("drain_properties failed: {error}"),
            other => bail!("unexpected drain_properties response: {other:?}"),
        }
    }

    pub async fn read_coverage(&mut self, reset: bool) -> Result<CoverageSnapshotInfo> {
        let resp = self.call(GuestRequest::ReadCoverage { reset }).await?;
        match resp {
            GuestResponse::CoverageSnapshot {
                ok: true,
                shm_present,
                non_zero_edges,
                syscall_errnos,
            } => Ok(CoverageSnapshotInfo {
                shm_present,
                non_zero_edges,
                syscall_errnos,
            }),
            GuestResponse::Error { error, .. } => bail!("read_coverage failed: {error}"),
            other => bail!("unexpected read_coverage response: {other:?}"),
        }
    }

    pub async fn reseed_rng(&mut self, seed_bytes: Vec<u8>) -> Result<(u32, bool)> {
        let resp = self.call(GuestRequest::ReseedRng { seed_bytes }).await?;
        match resp {
            GuestResponse::RngReseeded {
                ok: true,
                entropy_added_bits,
                crng_reseeded,
            } => Ok((entropy_added_bits, crng_reseeded)),
            GuestResponse::Error { error, .. } => bail!("reseed_rng failed: {error}"),
            other => bail!("unexpected reseed_rng response: {other:?}"),
        }
    }

    pub async fn process_jitter(
        &mut self,
        target: Option<String>,
        duration_ms: u64,
        seed: u64,
    ) -> Result<usize> {
        let resp = self
            .call(GuestRequest::ProcessJitter {
                target,
                duration_ms,
                seed,
            })
            .await?;
        match resp {
            GuestResponse::ProcessJitterResult {
                ok: true,
                tids_perturbed,
            } => Ok(tids_perturbed),
            GuestResponse::Error { error, .. } => bail!("process_jitter failed: {error}"),
            other => bail!("unexpected process_jitter response: {other:?}"),
        }
    }

    /// Convert this `RunningVm` into a concurrent `id`-multiplexed `MultiplexedVm`
    /// supporting parallel `client_op()` calls over one `virtio-serial` channel with
    /// zero stream poisoning on timeout or cancellation.
    pub fn into_multiplexed(mut self) -> Result<MultiplexedVm> {
        if self.stream_poisoned {
            bail!("cannot multiplex a poisoned RunningVm stream");
        }
        if self.vcpu_paused {
            bail!("cannot multiplex RunningVm while vCPUs are QMP-paused; resume with qmp_cont() first");
        }
        let child = self
            .child
            .take()
            .ok_or_else(|| anyhow::anyhow!("VM child already moved"))?;
        let mut reader = self
            .reader
            .take()
            .ok_or_else(|| anyhow::anyhow!("VM reader already moved"))?;
        let writer = self
            .writer
            .take()
            .ok_or_else(|| anyhow::anyhow!("VM writer already moved"))?;
        let ctl_guard = self
            .ctl_guard
            .take()
            .ok_or_else(|| anyhow::anyhow!("VM ctl_guard already moved"))?;
        let qmp = self.qmp.take();
        let qmp_guard = self.qmp_guard.take();
        let props_buf = Arc::clone(&self.props_buf);
        let props_task = self.props_task.take();
        let props_guard = self.props_guard.take();
        let ram_guard = self._ram_guard.take();
        let console_log = self.console_log.clone();
        let stderr_log = self.stderr_log.clone();
        let accel = self.accel;
        let rpc_timeout = self.rpc_timeout;
        let ready = self.ready.clone();
        let boot_wall_ms = self.boot_wall_ms;
        let next_req_id = self.next_req_id;
        // Disarm RunningVm::drop now that ownership moved to MultiplexedVm.
        self.exited = true;

        let pending = Arc::new(StdMutex::new(PendingState {
            closed: false,
            waiters: HashMap::new(),
        }));
        let pending_bg = Arc::clone(&pending);
        let reader_task = tokio::spawn(async move {
            struct ReaderCloseGuard {
                pending: Arc<StdMutex<PendingState>>,
            }
            impl Drop for ReaderCloseGuard {
                fn drop(&mut self) {
                    let mut st = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                    st.closed = true;
                    st.waiters.clear();
                }
            }
            let _close_guard = ReaderCloseGuard {
                pending: Arc::clone(&pending_bg),
            };
            let mut line = String::new();
            loop {
                line.clear();
                match read_line_capped(&mut reader, &mut line, MAX_RPC_LINE_BYTES).await {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(rpc_resp) = serde_json::from_str::<RpcResponse>(trimmed) {
                            let tx = pending_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .waiters
                                .remove(&rpc_resp.id);
                            if let Some(tx) = tx {
                                let _ = tx.send(rpc_resp.payload);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(MultiplexedVm {
            child: AsyncMutex::new(Some(child)),
            writer: AsyncMutex::new(writer),
            write_poisoned: AtomicBool::new(false),
            pending,
            reader_task,
            ctl_guard: StdMutex::new(Some(ctl_guard)),
            _qmp: AsyncMutex::new(qmp),
            qmp_guard: StdMutex::new(qmp_guard),
            props_buf,
            props_task: StdMutex::new(props_task),
            props_guard: StdMutex::new(props_guard),
            _ram_guard: ram_guard,
            console_log,
            stderr_log,
            accel,
            rpc_timeout,
            ready,
            boot_wall_ms,
            next_req_id: AtomicU64::new(next_req_id),
        })
    }

    /// Simulated sudden AC power loss: immediate SIGKILL and wait to reap QEMU.
    /// Caller MUST freeze the NBD server first so zero trailing writes/flushes race.
    pub async fn kill_hard(mut self) -> Result<()> {
        if let Some(t) = self.props_task.take() {
            t.abort();
        }
        self.qmp = None;
        if !self.exited {
            if let Some(mut child) = self.child.take() {
                kill_and_reap(&mut child).await;
            }
            self.exited = true;
        }
        if let Some(mut g) = self.ctl_guard.take() {
            g.cleanup();
        }
        if let Some(mut g) = self.qmp_guard.take() {
            g.cleanup();
        }
        if let Some(mut g) = self.props_guard.take() {
            g.cleanup();
        }
        Ok(())
    }

    /// Clean guest shutdown (used after recovery verification).
    pub async fn shutdown_graceful(mut self) -> Result<()> {
        if self.vcpu_paused {
            let _ = self.qmp_cont().await;
        }
        if !self.exited {
            if !self.stream_poisoned {
                let _ = self.call(GuestRequest::Shutdown).await;
            }
            if let Some(mut child) = self.child.take() {
                let wait_secs = match self.accel {
                    VmAccel::Kvm => 3,
                    VmAccel::TcgFast | VmAccel::TcgIcount => 15,
                };
                let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
                let _ = timeout_at(deadline, child.wait()).await;
                if child.try_wait()?.is_none() {
                    kill_and_reap(&mut child).await;
                }
            }
            self.exited = true;
        }
        if let Some(t) = self.props_task.take() {
            t.abort();
        }
        self.qmp = None;
        if let Some(mut g) = self.ctl_guard.take() {
            g.cleanup();
        }
        if let Some(mut g) = self.qmp_guard.take() {
            g.cleanup();
        }
        if let Some(mut g) = self.props_guard.take() {
            g.cleanup();
        }
        Ok(())
    }
}

impl Drop for RunningVm {
    fn drop(&mut self) {
        if let Some(t) = self.props_task.take() {
            t.abort();
        }
        self.qmp = None;
        if !self.exited {
            if let Some(mut child) = self.child.take() {
                let _ = child.start_kill();
                let _ = child.try_wait();
            }
            self.exited = true;
        }
        if let Some(mut g) = self.ctl_guard.take() {
            g.cleanup();
        }
        if let Some(mut g) = self.qmp_guard.take() {
            g.cleanup();
        }
        if let Some(mut g) = self.props_guard.take() {
            g.cleanup();
        }
    }
}

struct PendingState {
    closed: bool,
    waiters: HashMap<u64, oneshot::Sender<GuestResponse>>,
}

enum RpcCallError {
    TimedOut(anyhow::Error),
    Transport(anyhow::Error),
}

/// Concurrent `id`-multiplexed `virtio-serial` wrapper around a booted microVM (e.g., Client VM `10`).
/// Supports simultaneous overlapping `client_op()` calls across Tokio tasks without stream poisoning.
pub struct MultiplexedVm {
    child: AsyncMutex<Option<Child>>,
    writer: AsyncMutex<OwnedWriteHalf>,
    write_poisoned: AtomicBool,
    pending: Arc<StdMutex<PendingState>>,
    reader_task: JoinHandle<()>,
    ctl_guard: StdMutex<Option<SocketGuard>>,
    _qmp: AsyncMutex<Option<QmpClient>>,
    qmp_guard: StdMutex<Option<SocketGuard>>,
    props_buf: Arc<StdMutex<PropsStreamBuffer>>,
    props_task: StdMutex<Option<JoinHandle<()>>>,
    props_guard: StdMutex<Option<SocketGuard>>,
    _ram_guard: Option<Arc<RamFileGuard>>,
    console_log: PathBuf,
    stderr_log: PathBuf,
    accel: VmAccel,
    rpc_timeout: Duration,
    ready: ReadyInfo,
    boot_wall_ms: u64,
    next_req_id: AtomicU64,
}

impl MultiplexedVm {
    pub fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }

    pub fn boot_wall_ms(&self) -> u64 {
        self.boot_wall_ms
    }

    pub fn rpc_timeout(&self) -> Duration {
        self.rpc_timeout
    }

    pub fn take_streamed_properties(&self) -> PropsStreamSnapshot {
        let mut g = self.props_buf.lock().unwrap_or_else(|e| e.into_inner());
        let lines = std::mem::take(&mut g.lines);
        let dropped = g.dropped;
        g.bytes = 0;
        g.dropped = 0;
        PropsStreamSnapshot { lines, dropped }
    }

    pub fn read_console_log(&self) -> String {
        read_file_tail(&self.console_log, MAX_DIAG_LOG_TAIL_BYTES)
    }

    pub fn read_stderr_log(&self) -> String {
        read_file_tail(&self.stderr_log, MAX_DIAG_LOG_TAIL_BYTES)
    }

    pub async fn call(&self, req: GuestRequest, call_timeout: Duration) -> Result<GuestResponse> {
        match self.call_typed(req, call_timeout).await {
            Ok(r) => Ok(r),
            Err(RpcCallError::TimedOut(e)) | Err(RpcCallError::Transport(e)) => Err(e),
        }
    }

    async fn call_typed(
        &self,
        req: GuestRequest,
        call_timeout: Duration,
    ) -> std::result::Result<GuestResponse, RpcCallError> {
        if self.write_poisoned.load(Ordering::Acquire) {
            return Err(RpcCallError::Transport(anyhow::anyhow!(
                "multiplexed virtio-serial write stream was poisoned by a cancelled/failed write"
            )));
        }

        let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
        let envelope = RpcRequest {
            id: req_id,
            payload: req,
        };
        let mut payload = serde_json::to_string(&envelope)
            .map_err(|e| RpcCallError::Transport(e.into()))?;
        payload.push('\n');

        let (tx, rx) = oneshot::channel();
        {
            let mut st = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return Err(RpcCallError::Transport(anyhow::anyhow!(
                    "virtio-serial control channel is closed before RPC id={req_id}"
                )));
            }
            st.waiters.insert(req_id, tx);
        }

        struct PendingRemoveGuard<'a> {
            pending: &'a StdMutex<PendingState>,
            req_id: u64,
        }
        impl Drop for PendingRemoveGuard<'_> {
            fn drop(&mut self) {
                let mut st = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                st.waiters.remove(&self.req_id);
            }
        }
        let _remove_guard = PendingRemoveGuard {
            pending: &self.pending,
            req_id,
        };

        let deadline = tokio::time::Instant::now() + call_timeout;
        {
            let mut w = timeout_at(deadline, self.writer.lock())
                .await
                .map_err(|_| {
                    RpcCallError::TimedOut(anyhow::anyhow!(
                        "multiplexed RPC id={req_id} timed out waiting for writer lock"
                    ))
                })?;
            if self.write_poisoned.load(Ordering::Acquire) {
                return Err(RpcCallError::Transport(anyhow::anyhow!(
                    "multiplexed virtio-serial write stream was poisoned before RPC id={req_id}"
                )));
            }
            struct WritePoisonGuard<'a> {
                flag: &'a AtomicBool,
                completed: bool,
            }
            impl Drop for WritePoisonGuard<'_> {
                fn drop(&mut self) {
                    if !self.completed {
                        self.flag.store(true, Ordering::Release);
                    }
                }
            }
            let mut w_guard = WritePoisonGuard {
                flag: &self.write_poisoned,
                completed: false,
            };
            let write_res = timeout_at(deadline, async {
                w.write_all(payload.as_bytes()).await?;
                w.flush().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => {
                    w_guard.completed = true;
                }
                Ok(Err(e)) => {
                    return Err(RpcCallError::Transport(anyhow::anyhow!(
                        "multiplexed RPC id={req_id} write failed: {e}"
                    )));
                }
                Err(_) => {
                    return Err(RpcCallError::TimedOut(anyhow::anyhow!(
                        "multiplexed RPC id={req_id} write timed out after {call_timeout:?}"
                    )));
                }
            }
        }

        match timeout_at(deadline, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(RpcCallError::Transport(anyhow::anyhow!(
                "virtio-serial closed while awaiting RPC id={req_id}"
            ))),
            Err(_) => Err(RpcCallError::TimedOut(anyhow::anyhow!(
                "multiplexed RPC id={req_id} timed out after {call_timeout:?}"
            ))),
        }
    }

    pub async fn fs_health(&self) -> Result<FsHealthInfo> {
        let resp = self
            .call(GuestRequest::FsHealth, self.rpc_timeout)
            .await?;
        match resp {
            GuestResponse::FsHealthState { ok: true, health } => Ok(health),
            GuestResponse::Error { error, .. } => bail!("fs_health failed: {error}"),
            other => bail!("unexpected fs_health response: {other:?}"),
        }
    }

    pub async fn op_marker(&self, marker_id: &str, fence: MarkerFence) -> Result<(usize, bool)> {
        let resp = self
            .call(
                GuestRequest::OpMarker {
                    marker_id: marker_id.to_string(),
                    fence,
                },
                self.rpc_timeout,
            )
            .await?;
        match resp {
            GuestResponse::OpMarkerAck {
                ok: true,
                files_drained,
                inflight_quiesced,
                ..
            } => Ok((files_drained, inflight_quiesced)),
            GuestResponse::Error { error, .. } => bail!("op_marker({marker_id}) failed: {error}"),
            other => bail!("unexpected op_marker response: {other:?}"),
        }
    }

    pub async fn trigger_writeback(&self) -> Result<(usize, Vec<String>)> {
        let resp = self
            .call(GuestRequest::TriggerWriteback, self.rpc_timeout)
            .await?;
        match resp {
            GuestResponse::WritebackDone {
                files_flushed,
                errors,
                ..
            } => Ok((files_flushed, errors)),
            GuestResponse::Error { error, .. } => bail!("trigger_writeback failed: {error}"),
            other => bail!("unexpected trigger_writeback response: {other:?}"),
        }
    }

    pub async fn drain_properties(&self, reset: bool) -> Result<(Vec<String>, u64, bool)> {
        let resp = self
            .call(GuestRequest::DrainProperties { reset }, self.rpc_timeout)
            .await?;
        match resp {
            GuestResponse::PropertiesBatch {
                ok: true,
                lines,
                dropped,
                truncated,
            } => Ok((lines, dropped, truncated)),
            GuestResponse::Error { error, .. } => bail!("drain_properties failed: {error}"),
            other => bail!("unexpected drain_properties response: {other:?}"),
        }
    }

    pub async fn read_coverage(&self, reset: bool) -> Result<CoverageSnapshotInfo> {
        let resp = self
            .call(GuestRequest::ReadCoverage { reset }, self.rpc_timeout)
            .await?;
        match resp {
            GuestResponse::CoverageSnapshot {
                ok: true,
                shm_present,
                non_zero_edges,
                syscall_errnos,
            } => Ok(CoverageSnapshotInfo {
                shm_present,
                non_zero_edges,
                syscall_errnos,
            }),
            GuestResponse::Error { error, .. } => bail!("read_coverage failed: {error}"),
            other => bail!("unexpected read_coverage response: {other:?}"),
        }
    }

    pub async fn client_op(
        &self,
        worker_id: u8,
        adapter: &str,
        op_json: &str,
        timeout_ms: u64,
    ) -> Result<ClientOpOutcome> {
        // Give host a generous 4s cushion beyond guest's own `timeout_ms` (at least `self.rpc_timeout` for slow TCG).
        let host_timeout = Duration::from_millis(timeout_ms.saturating_add(4_000)).max(self.rpc_timeout);
        match self
            .call_typed(
                GuestRequest::ClientOp {
                    worker_id,
                    adapter: adapter.to_string(),
                    op_json: op_json.to_string(),
                    timeout_ms,
                },
                host_timeout,
            )
            .await
        {
            Ok(GuestResponse::ClientOpResult {
                ok,
                timed_out,
                result_json,
                error,
            }) => Ok(ClientOpOutcome {
                ok,
                timed_out,
                result_json,
                error,
            }),
            Ok(GuestResponse::Error { error, .. }) => bail!("client_op failed: {error}"),
            Ok(other) => bail!("unexpected client_op response: {other:?}"),
            Err(RpcCallError::TimedOut(e)) => Ok(ClientOpOutcome {
                ok: false,
                timed_out: true,
                result_json: String::new(),
                error: Some(format!("{e:#}")),
            }),
            Err(RpcCallError::Transport(e)) => {
                Err(e.context("client VM virtio-serial transport failed during client_op"))
            }
        }
    }

    fn close_pending(&self) {
        let mut st = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        st.waiters.clear();
    }

    fn cleanup_aux(&self) {
        if let Ok(mut t) = self.props_task.lock() {
            if let Some(h) = t.take() {
                h.abort();
            }
        }
        if let Ok(mut g) = self.ctl_guard.lock() {
            if let Some(mut sg) = g.take() {
                sg.cleanup();
            }
        }
        if let Ok(mut g) = self.qmp_guard.lock() {
            if let Some(mut sg) = g.take() {
                sg.cleanup();
            }
        }
        if let Ok(mut g) = self.props_guard.lock() {
            if let Some(mut sg) = g.take() {
                sg.cleanup();
            }
        }
    }

    pub async fn kill_hard(&self) -> Result<()> {
        self.reader_task.abort();
        self.close_pending();
        *self._qmp.lock().await = None;
        let mut child_guard = self.child.lock().await;
        if let Some(mut child) = child_guard.take() {
            kill_and_reap(&mut child).await;
        }
        self.cleanup_aux();
        Ok(())
    }

    pub async fn shutdown_graceful(&self) -> Result<()> {
        let (rpc_secs, wait_secs) = match self.accel {
            VmAccel::Kvm => (2, 3),
            VmAccel::TcgFast | VmAccel::TcgIcount => (15, 15),
        };
        let _ = self
            .call(GuestRequest::Shutdown, Duration::from_secs(rpc_secs))
            .await;
        self.reader_task.abort();
        self.close_pending();
        *self._qmp.lock().await = None;
        let mut child_guard = self.child.lock().await;
        if let Some(mut child) = child_guard.take() {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
            let _ = timeout_at(deadline, child.wait()).await;
            if child.try_wait()?.is_none() {
                kill_and_reap(&mut child).await;
            }
        }
        self.cleanup_aux();
        Ok(())
    }
}

impl Drop for MultiplexedVm {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.close_pending();
        if let Ok(mut q) = self._qmp.try_lock() {
            *q = None;
        }
        if let Ok(mut child_guard) = self.child.try_lock() {
            if let Some(mut child) = child_guard.take() {
                let _ = child.start_kill();
                let _ = child.try_wait();
            }
        }
        self.cleanup_aux();
    }
}

async fn kill_and_reap(child: &mut Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

fn build_qemu_command(
    cfg: &VmConfig,
    nbd_str: &str,
    ctl_str: &str,
    qmp_str: Option<&str>,
    props_str: Option<&str>,
    stderr_file: File,
    incoming_defer: bool,
) -> Result<Command> {
    let mut cmd = Command::new(&cfg.qemu_bin);
    cmd.kill_on_drop(true);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
    let parent_pid = unsafe { libc::getpid() };
    // SAFETY: prctl(PR_SET_PDEATHSIG, SIGKILL) and getppid()/_exit() are async-signal-safe.
    // Guarantees zero orphaned QEMU processes even if the host receives SIGKILL or OOM-kill.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::_exit(1);
            }
            Ok(())
        });
    }

    // Enforce QEMU microvm (acpi=off) live-verified hard limit of 8 virtio-mmio slots:
    // 1=disk0(NBD), 2=virtio-serial + optional virtio-rng (omitted in TcgIcount for determinism!),
    // tools, data2, net, container_disks.
    let attach_virtio_rng = !matches!(cfg.accel, VmAccel::TcgIcount);
    let virtio_slots = 2
        + usize::from(attach_virtio_rng)
        + usize::from(cfg.tools_disk.is_some())
        + usize::from(cfg.extra_nbd_socket.is_some())
        + usize::from(cfg.net.is_some())
        + cfg.container_disks.len();
    if virtio_slots > 8 {
        bail!(
            "QEMU microvm supports at most 8 virtio-mmio devices (requested {virtio_slots}: {} container disks + base devices)",
            cfg.container_disks.len()
        );
    }

    let machine_arg = match cfg.accel {
        VmAccel::Kvm => {
            "microvm,x-option-roms=off,isa-serial=on,rtc=on,acpi=off,pic=off,pit=off,auto-kernel-cmdline=on,accel=kvm"
        }
        VmAccel::TcgFast | VmAccel::TcgIcount => {
            "microvm,x-option-roms=off,isa-serial=on,rtc=on,acpi=off,pic=on,pit=on,auto-kernel-cmdline=on"
        }
    };

    cmd.arg("-M").arg(machine_arg);
    match cfg.accel {
        VmAccel::Kvm => {
            cmd.arg("-cpu").arg("host");
        }
        VmAccel::TcgFast => {
            cmd.arg("-accel").arg("tcg,thread=multi");
            cmd.arg("-cpu").arg("max");
        }
        VmAccel::TcgIcount => {
            cmd.arg("-accel").arg("tcg,thread=single");
            cmd.arg("-icount").arg("shift=2,align=off,sleep=on");
            cmd.arg("-rtc").arg("base=2026-01-01T00:00:00,clock=vm");
            cmd.arg("-cpu").arg("max,rdrand=off,rdseed=off");
        }
    }
    let smp_str = cfg.effective_vcpus().to_string();

    let blockdev_json = serde_json::json!({
        "driver": "nbd",
        "node-name": "disk0",
        "server": {
            "type": "unix",
            "path": nbd_str,
        },
        "export": "main",
        "cache": {
            "direct": false,
            "no-flush": false,
        }
    })
    .to_string();

    let chardev_arg = format!("socket,id=ctl0,path={},server=off", escape_qemu_opt(ctl_str));
    let serial_arg = format!(
        "file:{}",
        cfg.console_log
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 console_log path"))?
    );

    let mut append_cmdline =
        "console=ttyS0 loglevel=4 nokaslr rdinit=/init reboot=t acpi=off pci=off 8250.nr_uarts=1 psi=1"
            .to_string();
    let guest_rpc_ms = cfg
        .rpc_timeout
        .as_millis()
        .saturating_sub(1_000)
        .clamp(2_000, 120_000);
    append_cmdline.push_str(&format!(" nemesis.rpc_timeout_ms={guest_rpc_ms}"));
    if cfg.tools_disk.is_some() {
        append_cmdline.push_str(" nemesis.expect_tools=1");
    }
    if cfg.extra_nbd_socket.is_some() {
        append_cmdline.push_str(" nemesis.expect_data2=1");
    }
    if props_str.is_some() {
        append_cmdline.push_str(" nemesis.expect_props=1");
    }
    if !cfg.container_disks.is_empty() {
        append_cmdline.push_str(&format!(
            " nemesis.expect_containers={}",
            cfg.container_disks.len()
        ));
    }
    if let Some(net) = &cfg.net {
        append_cmdline.push_str(&format!(" nemesis.node_id={}", net.node_id));
    }
    if cfg.fs_type == "xfs" {
        append_cmdline.push_str(" nemesis.fs=xfs");
    }

    let effective_mem_mb = cfg.memory_mb.max(192);
    if let Some(rtc_base) = &cfg.rtc_base {
        if !matches!(cfg.accel, VmAccel::TcgIcount) {
            cmd.arg("-rtc")
                .arg(format!("base={},clock=vm", escape_qemu_opt(rtc_base)));
        }
    }
    if let Some(rb) = &cfg.ram_backing {
        let rb_str = rb
            .path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 ram_backing path"))?;
        let obj_arg = if rb.share {
            format!(
                "memory-backend-file,id=mem0,size={effective_mem_mb}M,mem-path={},share=on",
                escape_qemu_opt(rb_str)
            )
        } else {
            // QEMU VM Templating mode: opens 0444 read-only backing file O_RDONLY while giving
            // the guest writable MAP_PRIVATE CoW RAM (zero cross-fork mutation possible!).
            format!(
                "memory-backend-file,id=mem0,size={effective_mem_mb}M,mem-path={},share=off,readonly=on,rom=off",
                escape_qemu_opt(rb_str)
            )
        };
        cmd.arg("-object").arg(obj_arg);
        cmd.arg("-machine").arg("memory-backend=mem0");
    }
    if let Some(qs) = qmp_str {
        cmd.arg("-qmp")
            .arg(format!("unix:{},server=on,wait=off", escape_qemu_opt(qs)));
    }
    if incoming_defer {
        cmd.arg("-incoming").arg("defer");
    }
    cmd.arg("-m")
        .arg(format!("{effective_mem_mb}M"))
        .arg("-smp")
        .arg(&smp_str)
        .arg("-display")
        .arg("none")
        .arg("-monitor")
        .arg("none")
        .arg("-nodefaults")
        .arg("-no-reboot")
        .arg("-kernel")
        .arg(&cfg.assets.kernel)
        .arg("-initrd")
        .arg(&cfg.assets.initramfs)
        .arg("-append")
        .arg(&append_cmdline)
        .arg("-serial")
        .arg(&serial_arg)
        .arg("-blockdev")
        .arg(&blockdev_json)
        .arg("-device")
        .arg("virtio-blk-device,drive=disk0,serial=nemesis-data,write-cache=on,config-wce=on,rerror=report,werror=report,logical_block_size=512,physical_block_size=4096");

    if let Some(tools_path) = &cfg.tools_disk {
        let tools_str = tools_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 tools_disk path"))?;
        let tools_blockdev = serde_json::json!({
            "driver": "raw",
            "node-name": "tools0",
            "read-only": true,
            "file": {
                "driver": "file",
                "filename": tools_str,
                "locking": "off"
            }
        })
        .to_string();
        cmd.arg("-blockdev")
            .arg(&tools_blockdev)
            .arg("-device")
            .arg("virtio-blk-device,drive=tools0,serial=nemesis-tools");
    }

    if let Some(extra_sock) = &cfg.extra_nbd_socket {
        let extra_str = validate_sock_path("extra_nbd_socket", extra_sock)?;
        let extra_blockdev = serde_json::json!({
            "driver": "nbd",
            "node-name": "disk1",
            "server": {
                "type": "unix",
                "path": extra_str,
            },
            "export": "main",
            "cache": {
                "direct": false,
                "no-flush": false,
            }
        })
        .to_string();
        cmd.arg("-blockdev")
            .arg(&extra_blockdev)
            .arg("-device")
            .arg("virtio-blk-device,drive=disk1,serial=nemesis-data2,write-cache=on,config-wce=on,rerror=report,werror=report,logical_block_size=512,physical_block_size=4096");
    }

    if let Some(net) = &cfg.net {
        let net_sock = validate_sock_path("net_socket", &net.socket)?;
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            net.mac[0], net.mac[1], net.mac[2], net.mac[3], net.mac[4], net.mac[5]
        );
        let netdev_arg = format!(
            "stream,id=net0,server=off,addr.type=unix,addr.path={}",
            escape_qemu_opt(&net_sock)
        );
        let dev_arg = format!(
            "virtio-net-device,netdev=net0,mac={mac_str},csum=off,gso=off,guest_tso4=off,guest_tso6=off,guest_ecn=off,guest_ufo=off"
        );
        cmd.arg("-netdev")
            .arg(&netdev_arg)
            .arg("-device")
            .arg(&dev_arg);
    }

    for (idx, cpath) in cfg.container_disks.iter().enumerate() {
        let cstr = cpath
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 container_disk path"))?;
        let node_name = format!("ctr{idx}");
        let c_blockdev = serde_json::json!({
            "driver": "raw",
            "node-name": node_name,
            "read-only": true,
            "file": {
                "driver": "file",
                "filename": cstr,
                "locking": "off"
            }
        })
        .to_string();
        cmd.arg("-blockdev")
            .arg(&c_blockdev)
            .arg("-device")
            .arg(format!(
                "virtio-blk-device,drive={node_name},serial=nemesis-c{idx}"
            ));
    }

    if attach_virtio_rng {
        cmd.arg("-device").arg("virtio-rng-device");
    }
    cmd.arg("-chardev")
        .arg(&chardev_arg)
        .arg("-device")
        .arg("virtio-serial-device")
        .arg("-device")
        .arg("virtserialport,chardev=ctl0,name=nemesis.ctl");
    if let Some(ps) = props_str {
        let pchardev = format!("socket,id=props0,path={},server=off", escape_qemu_opt(ps));
        cmd.arg("-chardev")
            .arg(&pchardev)
            .arg("-device")
            .arg("virtserialport,chardev=props0,name=nemesis.props");
    }
    Ok(cmd)
}

fn read_file_tail(path: &Path, max_bytes: u64) -> String {
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let take = len.min(max_bytes);
    if len > take {
        let _ = f.seek(SeekFrom::Start(len - take));
    }
    let mut buf = Vec::with_capacity(take as usize);
    let _ = f.take(take).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn read_vm_diag(console_log: &Path, stderr_log: &Path) -> String {
    let console = read_file_tail(console_log, MAX_DIAG_LOG_TAIL_BYTES);
    let stderr = read_file_tail(stderr_log, MAX_DIAG_LOG_TAIL_BYTES);
    format!(
        "qemu stderr:\n{}\nguest console:\n{}",
        stderr.trim(),
        console.trim()
    )
}
