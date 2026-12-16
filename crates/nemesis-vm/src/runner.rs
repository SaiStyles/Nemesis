use crate::protocol::{GuestRequest, GuestResponse, KvSyncMode, ReadyInfo, SqliteVerifyResult};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixListener;
use tokio::process::{Child, Command};
use tokio::time::timeout;
use tracing::debug;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmAccel {
    /// Fast hardware-accelerated KVM microvm (~325ms boot).
    Kvm,
    /// Deterministic single-vCPU TCG with fixed icount shift=2 (works without /dev/kvm).
    TcgIcount,
}

#[derive(Debug, Clone)]
pub struct GuestAssets {
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub base_ext4: PathBuf,
}

impl GuestAssets {
    pub fn from_cache_dir(cache_dir: &Path) -> Self {
        let guest = cache_dir.join("guest");
        Self {
            kernel: guest.join("vmlinuz-virt"),
            initramfs: guest.join("initramfs.cpio"),
            base_ext4: guest.join("base-ext4-32m.img"),
        }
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

#[derive(Debug, Clone)]
pub struct VmConfig {
    pub qemu_bin: PathBuf,
    pub assets: GuestAssets,
    pub nbd_socket: PathBuf,
    pub ctl_socket: PathBuf,
    pub console_log: PathBuf,
    pub accel: VmAccel,
    pub memory_mb: u32,
    pub boot_timeout: Duration,
    pub rpc_timeout: Duration,
    /// If true, fail boot immediately when guest mount fails (false during post-crash recovery checks!).
    pub require_mount_ok: bool,
}

impl VmConfig {
    pub fn new(assets: GuestAssets, nbd_socket: PathBuf, work_dir: &Path, accel: VmAccel) -> Self {
        let boot_timeout = match accel {
            VmAccel::Kvm => Duration::from_secs(12),
            VmAccel::TcgIcount => Duration::from_secs(45),
        };
        let rpc_timeout = match accel {
            VmAccel::Kvm => Duration::from_secs(10),
            VmAccel::TcgIcount => Duration::from_secs(30),
        };
        Self {
            qemu_bin: PathBuf::from("qemu-system-x86_64"),
            assets,
            nbd_socket,
            ctl_socket: work_dir.join("ctl.sock"),
            console_log: work_dir.join("console.log"),
            accel,
            memory_mb: 256,
            boot_timeout,
            rpc_timeout,
            require_mount_ok: true,
        }
    }
}

pub struct RunningVm {
    child: Child,
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    ctl_socket: PathBuf,
    console_log: PathBuf,
    rpc_timeout: Duration,
    ready: ReadyInfo,
    boot_wall_ms: u64,
    exited: bool,
}

impl RunningVm {
    pub async fn boot(cfg: VmConfig) -> Result<Self> {
        cfg.assets.validate()?;
        if let Some(parent) = cfg.ctl_socket.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if cfg.ctl_socket.exists() {
            let _ = std::fs::remove_file(&cfg.ctl_socket);
        }
        if let Some(parent) = cfg.console_log.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&cfg.ctl_socket).with_context(|| {
            format!("failed to bind virtio-serial socket {}", cfg.ctl_socket.display())
        })?;

        let start = Instant::now();
        let mut cmd = Command::new(&cfg.qemu_bin);
        cmd.kill_on_drop(true);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let machine_arg = match cfg.accel {
            VmAccel::Kvm => {
                "microvm,x-option-roms=off,isa-serial=on,rtc=on,acpi=off,pic=off,pit=off,auto-kernel-cmdline=on,accel=kvm"
            }
            VmAccel::TcgIcount => {
                "microvm,x-option-roms=off,isa-serial=on,rtc=on,acpi=off,pic=on,pit=on,auto-kernel-cmdline=on"
            }
        };

        cmd.arg("-M").arg(machine_arg);
        match cfg.accel {
            VmAccel::Kvm => {
                cmd.arg("-cpu").arg("host");
            }
            VmAccel::TcgIcount => {
                cmd.arg("-accel").arg("tcg,thread=single");
                cmd.arg("-icount").arg("shift=2,align=off,sleep=off");
                cmd.arg("-cpu").arg("max");
            }
        }

        let blockdev_arg = format!(
            "driver=nbd,node-name=disk0,server.type=unix,server.path={},export=main,cache.direct=off,cache.no-flush=off",
            cfg.nbd_socket.display()
        );
        let chardev_arg = format!(
            "socket,id=ctl0,path={},server=off",
            cfg.ctl_socket.display()
        );
        let serial_arg = format!("file:{}", cfg.console_log.display());

        cmd.arg("-m").arg(format!("{}M", cfg.memory_mb))
            .arg("-smp").arg("1")
            .arg("-display").arg("none")
            .arg("-monitor").arg("none")
            .arg("-nodefaults")
            .arg("-no-reboot")
            .arg("-kernel").arg(&cfg.assets.kernel)
            .arg("-initrd").arg(&cfg.assets.initramfs)
            .arg("-append").arg("console=ttyS0 quiet nokaslr rdinit=/init reboot=t acpi=off pci=off 8250.nr_uarts=1")
            .arg("-serial").arg(&serial_arg)
            .arg("-blockdev").arg(&blockdev_arg)
            .arg("-device").arg("virtio-blk-device,drive=disk0,write-cache=on,config-wce=on,rerror=report,werror=report,logical_block_size=512,physical_block_size=4096")
            .arg("-chardev").arg(&chardev_arg)
            .arg("-device").arg("virtio-serial-device")
            .arg("-device").arg("virtserialport,chardev=ctl0,name=nemesis.ctl");

        debug!("spawning QEMU: {:?}", cmd.as_std());
        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", cfg.qemu_bin.display()))?;

        // Accept virtio-serial connection from QEMU
        let accept_res = timeout(cfg.boot_timeout, listener.accept()).await;
        let (stream, _) = match accept_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                let _ = child.kill().await;
                bail!("ctl.sock accept failed: {e}");
            }
            Err(_) => {
                let _ = child.kill().await;
                let console = std::fs::read_to_string(&cfg.console_log).unwrap_or_default();
                bail!(
                    "timed out waiting for QEMU virtio-serial connection after {:?}\nconsole:\n{}",
                    cfg.boot_timeout,
                    console
                );
            }
        };

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        // Read guest-agent Ready greeting line
        let mut line = String::new();
        let read_res = timeout(cfg.boot_timeout, reader.read_line(&mut line)).await;
        match read_res {
            Ok(Ok(0)) => {
                let _ = child.kill().await;
                let console = std::fs::read_to_string(&cfg.console_log).unwrap_or_default();
                bail!("guest closed virtio-serial before Ready greeting\nconsole:\n{console}");
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                let _ = child.kill().await;
                bail!("failed reading Ready greeting: {e}");
            }
            Err(_) => {
                let _ = child.kill().await;
                let console = std::fs::read_to_string(&cfg.console_log).unwrap_or_default();
                bail!(
                    "timed out waiting for guest Ready greeting after {:?}\nconsole:\n{}",
                    cfg.boot_timeout,
                    console
                );
            }
        }

        let boot_wall_ms = start.elapsed().as_millis() as u64;
        let resp: GuestResponse = serde_json::from_str(line.trim())
            .with_context(|| format!("invalid guest Ready JSON: {line:?}"))?;

        let ready = match resp {
            GuestResponse::Ready {
                protocol_version,
                write_cache,
                mount_ok,
                mount_err,
                sqlite_version,
                uptime_ms,
            } => ReadyInfo {
                protocol_version,
                write_cache,
                mount_ok,
                mount_err,
                sqlite_version,
                uptime_ms,
            },
            other => {
                let _ = child.kill().await;
                bail!("expected Ready greeting, got {other:?}");
            }
        };

        if ready.write_cache != "write back" {
            let _ = child.kill().await;
            bail!(
                "SAFETY INVARIANT VIOLATED: guest /dev/vda write_cache is {:?}, expected \"write back\" (guest would skip FLUSH barriers!)",
                ready.write_cache
            );
        }

        if cfg.require_mount_ok && !ready.mount_ok {
            let _ = child.kill().await;
            bail!("guest failed to mount /dev/vda: {:?}", ready.mount_err);
        }

        Ok(Self {
            child,
            reader,
            writer: write_half,
            ctl_socket: cfg.ctl_socket,
            console_log: cfg.console_log,
            rpc_timeout: cfg.rpc_timeout,
            ready,
            boot_wall_ms,
            exited: false,
        })
    }

    pub fn ready_info(&self) -> &ReadyInfo {
        &self.ready
    }

    pub fn boot_wall_ms(&self) -> u64 {
        self.boot_wall_ms
    }

    pub fn read_console_log(&self) -> String {
        std::fs::read_to_string(&self.console_log).unwrap_or_default()
    }

    pub async fn call(&mut self, req: &GuestRequest) -> Result<GuestResponse> {
        let mut payload = serde_json::to_string(req)?;
        payload.push('\n');
        timeout(self.rpc_timeout, async {
            self.writer.write_all(payload.as_bytes()).await?;
            self.writer.flush().await?;
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await?;
            if n == 0 {
                bail!("virtio-serial EOF while awaiting response to {req:?}");
            }
            let resp: GuestResponse = serde_json::from_str(line.trim())
                .with_context(|| format!("invalid guest JSON reply: {line:?}"))?;
            Ok(resp)
        })
        .await
        .with_context(|| format!("RPC timed out after {:?} for {req:?}", self.rpc_timeout))?
    }

    pub async fn kv_put(&mut self, mode: KvSyncMode, key: &str, value: &str) -> Result<()> {
        let resp = self
            .call(&GuestRequest::KvPut {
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

    pub async fn kv_read_all(&mut self) -> Result<BTreeMap<String, String>> {
        let resp = self.call(&GuestRequest::KvReadAll).await?;
        match resp {
            GuestResponse::KvState { ok: true, entries } => Ok(entries),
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
            .call(&GuestRequest::SqliteOpen {
                db: db.to_string(),
                journal_mode: journal_mode.to_string(),
                synchronous: synchronous.to_string(),
                wal_autocheckpoint,
                bootstrap_durable,
            })
            .await?;
        match resp {
            GuestResponse::SqliteOpened { ok: true, .. } => Ok(()),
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
            .call(&GuestRequest::SqlitePut {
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
        let resp = self
            .call(&GuestRequest::SqliteVerify { db: db.to_string() })
            .await?;
        match resp {
            GuestResponse::SqliteState {
                db_exists,
                integrity_ok,
                integrity_output,
                entries,
                error,
                ..
            } => Ok(SqliteVerifyResult {
                db_exists,
                integrity_ok,
                integrity_output,
                entries,
                error,
            }),
            GuestResponse::Error { error, .. } => bail!("sqlite_verify failed: {error}"),
            other => bail!("unexpected sqlite_verify response: {other:?}"),
        }
    }

    pub async fn fsck(&mut self) -> Result<(i32, String)> {
        let resp = self
            .call(&GuestRequest::Fsck {
                device: "/dev/vda".to_string(),
            })
            .await?;
        match resp {
            GuestResponse::FsckResult {
                exit_code, output, ..
            } => Ok((exit_code, output)),
            GuestResponse::Error { error, .. } => bail!("fsck failed: {error}"),
            other => bail!("unexpected fsck response: {other:?}"),
        }
    }

    pub async fn trigger_writeback(&mut self) -> Result<usize> {
        let resp = self.call(&GuestRequest::TriggerWriteback).await?;
        match resp {
            GuestResponse::WritebackDone {
                ok: true,
                files_flushed,
            } => Ok(files_flushed),
            GuestResponse::Error { error, .. } => bail!("trigger_writeback failed: {error}"),
            other => bail!("unexpected trigger_writeback response: {other:?}"),
        }
    }

    /// Simulated sudden AC power loss: immediate SIGKILL and wait to reap QEMU.
    /// Caller MUST freeze the NBD server first so zero trailing writes/flushes race.
    pub async fn kill_hard(mut self) -> Result<()> {
        if !self.exited {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
            self.exited = true;
        }
        let _ = std::fs::remove_file(&self.ctl_socket);
        Ok(())
    }

    /// Clean guest shutdown (used after recovery verification).
    pub async fn shutdown_graceful(mut self) -> Result<()> {
        if !self.exited {
            let _ = self.call(&GuestRequest::Shutdown).await;
            let _ = timeout(Duration::from_secs(3), self.child.wait()).await;
            if self.child.try_wait()?.is_none() {
                let _ = self.child.kill().await;
                let _ = self.child.wait().await;
            }
            self.exited = true;
        }
        let _ = std::fs::remove_file(&self.ctl_socket);
        Ok(())
    }
}

impl Drop for RunningVm {
    fn drop(&mut self) {
        if !self.exited {
            let _ = self.child.start_kill();
        }
        let _ = std::fs::remove_file(&self.ctl_socket);
    }
}
