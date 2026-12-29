//! Live KVM integration proof for Nemesis v0.5 Wave 5A + 5B:
//! - Guest cgroup v2 (`cgroup2_ready`, `psi_enabled`, `cgroup.freeze`, `cpu.max`, `memory_stats`)
//! - Live `nemesis.props` 2nd virtio-serial port streaming (0 extra `virtio-mmio` slots)
//! - Wall-clock chaos (`clock_step`) and QMP `stop`/`cont`
//! - Depth-1 Golden VM RAM Snapshot (`x-ignore-shared`) + 2 parallel `MAP_PRIVATE` CoW forks
//!   with 100% isolated RAM and cloned `LiveBlockState` NBD storage!

use nemesis_nbd::{BaseDisk, BlockStore, NbdServerHandle, NbdServerOptions};
use nemesis_vm::{GuestAssets, GuestRequest, GuestResponse, KvSyncMode, RamBackingConfig, RunningVm, VmAccel, VmConfig};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn repo_cache_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(".nemesis-cache")
}

#[tokio::test]
async fn live_kvm_v05_cgroup2_props_clock_qmp_and_cow_multiverse_forks() {
    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping live KVM v0.5 test: /dev/kvm unavailable");
        return;
    }
    let assets = GuestAssets::from_cache_dir(&repo_cache_dir());
    if assets.validate().is_err() {
        eprintln!("skipping live KVM v0.5 test: guest assets not built");
        return;
    }

    let base_dir = std::env::temp_dir().join(format!("nemesis-v05-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).unwrap();

    let root_dir = base_dir.join("root");
    let snap_dir = base_dir.join("snap");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::create_dir_all(&snap_dir).unwrap();

    let base_disk = BaseDisk::from_file(&assets.base_ext4).unwrap();
    let nbd_sock = root_dir.join("nbd.sock");
    let nbd = NbdServerHandle::start(
        nbd_sock.clone(),
        BlockStore::new(base_disk),
        NbdServerOptions::default(),
    )
    .await
    .unwrap();

    let ram_path = snap_dir.join("ram.bin");
    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, &root_dir, VmAccel::Kvm)
        .enable_qmp(&root_dir)
        .enable_props_stream(&root_dir);
    cfg.memory_mb = 256;
    cfg.ram_backing = Some(RamBackingConfig {
        path: ram_path.clone(),
        share: true,
    });

    let mut root_vm = RunningVm::boot(cfg).await.unwrap();
    let ready = root_vm.ready_info().clone();
    assert!(ready.cgroup2_ready, "expected guest cgroup2_ready=true");
    assert!(ready.psi_enabled, "expected guest psi_enabled=true (psi=1)");
    assert!(ready.props_port_ready, "expected nemesis.props port ready");
    assert!(ready.timens_supported, "expected guest timens_supported=true (CONFIG_TIME_NS=y)");
    assert!(ready.ebpf_cov_ready, "expected guest ebpf_cov_ready=true (raw_syscalls/sys_exit eBPF)");

    // 0a. Verify zero-recompile eBPF raw_syscalls/sys_exit captures real ENOENT (errno=2) from unmodified guest process!
    let _ = root_vm.read_coverage(true).await.unwrap();
    let _ = root_vm
        .call(GuestRequest::Exec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "cat /nonexistent_ebpf_probe_file_xyz 2>/dev/null || true".into()],
        })
        .await
        .unwrap();
    let ebpf_cov = root_vm.read_coverage(true).await.unwrap();
    assert!(
        ebpf_cov.syscall_errnos.iter().any(|&(_, errno)| errno == 2),
        "expected eBPF raw_syscalls/sys_exit to capture ENOENT (errno=2), got: {:?}",
        ebpf_cov.syscall_errnos
    );

    // 0. Verify target-scoped CLONE_NEWTIME monotonic offset (+600s) + clean cgroup teardown (no EBUSY).
    let base_mono_resp = root_vm
        .call(GuestRequest::Exec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "awk '{print int($1)}' /proc/uptime".into(),
            ],
        })
        .await
        .unwrap();
    let base_uptime_s: i64 = match base_mono_resp {
        GuestResponse::ExecResult { ok: true, stdout, .. } => stdout.trim().parse().unwrap(),
        other => panic!("unexpected base uptime exec: {other:?}"),
    };
    let tn_svc = root_vm
        .call(GuestRequest::ServiceStart {
            name: Some("timens-test".into()),
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "awk '{print int($1)}' /proc/uptime > /tmp/timens_uptime && exec sleep 30".into(),
            ],
            env: Default::default(),
            ready_tcp: None,
            ready_http_path: None,
            ready_timeout_ms: 5_000,
            monotonic_offset_ms: Some(600_000),
        })
        .await
        .unwrap();
    assert!(matches!(tn_svc, GuestResponse::ServiceStarted { ok: true, .. }));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let tn_uptime_resp = root_vm
        .call(GuestRequest::Exec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "cat /tmp/timens_uptime".into()],
        })
        .await
        .unwrap();
    let tn_uptime_s: i64 = match tn_uptime_resp {
        GuestResponse::ExecResult { ok: true, stdout, .. } => stdout.trim().parse().unwrap(),
        other => panic!("unexpected timens uptime read: {other:?}"),
    };
    assert!(
        tn_uptime_s >= base_uptime_s + 595,
        "expected CLONE_NEWTIME +600s offset in /proc/uptime (base={base_uptime_s}s, skewed={tn_uptime_s}s)"
    );
    let _ = root_vm.call(GuestRequest::ServiceStop).await.unwrap();
    let cg_check = root_vm
        .call(GuestRequest::Exec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "test ! -d /sys/fs/cgroup/target/timens-test".into()],
        })
        .await
        .unwrap();
    assert!(
        matches!(cg_check, GuestResponse::ExecResult { ok: true, .. }),
        "expected /sys/fs/cgroup/target/timens-test removed cleanly after ServiceStop"
    );

    // 1. Verify wall-clock jump (`clock_step` -30s).
    let clk = root_vm.clock_step(-30_000).await.unwrap();
    let diff_ms = (clk.post_unix_ns - clk.pre_unix_ns) / 1_000_000;
    assert!(
        (-31_000..=-29_000).contains(&diff_ms),
        "expected ~-30000ms clock step, got {diff_ms}ms"
    );

    // 2. Verify live property streaming over 2nd virtio-serial port (`nemesis.props`).
    let exec_resp = root_vm
        .call(GuestRequest::Exec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "printf '{\"v\":1,\"id\":\"smoke.ok\",\"kind\":\"always\",\"cond\":true}\\n' >> /run/nemesis/props.jsonl && printf 'golden' > /tmp/ram_marker".into(),
            ],
        })
        .await
        .unwrap();
    assert!(matches!(exec_resp, GuestResponse::ExecResult { ok: true, .. }));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let streamed = root_vm.take_streamed_properties();
    assert!(
        streamed.lines.iter().any(|l| l.contains("smoke.ok")),
        "expected streamed property line over nemesis.props, got: {:?}",
        streamed.lines
    );

    // 3. Verify ManagedService cgroup v2 placement + freeze + throttle + memory_stats!
    let svc = root_vm
        .call(GuestRequest::ServiceStart {
            name: Some("sleep-test".into()),
            program: "/bin/sleep".into(),
            args: vec!["60".into()],
            env: Default::default(),
            ready_tcp: None,
            ready_http_path: None,
            ready_timeout_ms: 5_000,
            monotonic_offset_ms: None,
        })
        .await
        .unwrap();
    assert!(matches!(svc, GuestResponse::ServiceStarted { ok: true, .. }));

    let frz = root_vm.process_freeze(None, true, 5_000).await.unwrap();
    assert!(frz.frozen_verified, "expected cgroup.events frozen=1 verified");
    let thaw = root_vm.process_freeze(None, false, 5_000).await.unwrap();
    assert!(thaw.frozen_verified, "expected cgroup.events frozen=0 verified");

    let thr = root_vm
        .cpu_throttle(Some("sleep-test".to_string()), Some(10), 100_000)
        .await
        .unwrap();
    assert!(thr.cgroup_path.contains("/sys/fs/cgroup/target/sleep-test"));
    let _ = root_vm
        .cpu_throttle(Some("sleep-test".to_string()), None, 100_000)
        .await
        .unwrap();

    let mstats = root_vm.memory_stats(None).await.unwrap();
    assert!(mstats.current_bytes > 0, "expected non-zero target cgroup memory.current");
    let jittered = root_vm
        .process_jitter(Some("sleep-test".to_string()), 80, 42)
        .await
        .unwrap();
    assert!(jittered >= 1, "expected process_jitter to perturb >=1 target TID");
    let _ = root_vm.call(GuestRequest::ServiceStop).await.unwrap();

    // 4. Write golden key to NBD disk, then freeze into Depth-1 VM RAM Snapshot!
    root_vm
        .kv_put(KvSyncMode::FullFsync, "k_golden", "v_golden")
        .await
        .unwrap();

    // Verify QMP stop/cont live pause works cleanly before snapshot.
    root_vm.qmp_stop().await.unwrap();
    assert!(root_vm.is_vcpu_paused());
    assert!(
        root_vm.ping().await.is_err(),
        "RPC must be refused while vCPU is QMP-paused"
    );
    root_vm.qmp_cont().await.unwrap();
    root_vm.ping().await.unwrap();

    assert_eq!(nbd.active_hangs(), 0);
    let snap = root_vm.take_live_snapshot(&snap_dir).await.unwrap();
    let live_disk = nbd.snapshot_live_state().unwrap();
    nbd.shutdown().await.unwrap();

    eprintln!(
        "[v0.5 live snap] save={}ms vmstate={}B ignore_shared={}",
        snap.save_wall_ms(),
        snap.vmstate_bytes(),
        snap.used_ignore_shared()
    );
    assert!(snap.used_ignore_shared(), "expected QEMU 10.2.1 x-ignore-shared");
    assert!(snap.vmstate_bytes() < 512 * 1024, "expected compact <512 KiB vmstate");

    // 5. Spawn 2 PARALLEL CoW forks from the same immutable golden snapshot & verify ZERO bleed!
    let fork_a = async {
        let dir = base_dir.join("fork-a");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("nbd.sock");
        let fnbd = NbdServerHandle::start(
            sock.clone(),
            BlockStore::from_live_state(live_disk.clone()),
            NbdServerOptions::default(),
        )
        .await
        .unwrap();
        let mut fcfg = VmConfig::new(assets.clone(), sock, &dir, VmAccel::Kvm)
            .enable_qmp(&dir)
            .enable_props_stream(&dir);
        fcfg.memory_mb = 256;
        let mut fvm = RunningVm::restore_from_snapshot(&snap, fcfg).await.unwrap();
        let restore_ms = fvm.boot_wall_ms();
        let (bits_a, reseeded_a) = fvm.reseed_rng(vec![0xAA; 32]).await.unwrap();
        assert_eq!(bits_a, 256);
        assert!(reseeded_a);
        let rng_a = fvm
            .call(GuestRequest::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "od -An -tx1 -N 16 /dev/urandom | tr -d ' \n'".into()],
            })
            .await
            .unwrap();
        fvm.kv_put(KvSyncMode::FullFsync, "k_a", "val_a").await.unwrap();
        let r = fvm
            .call(GuestRequest::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "cat /tmp/ram_marker && printf 'A' > /tmp/ram_marker && cat /tmp/ram_marker".into()],
            })
            .await
            .unwrap();
        let kv = fvm.kv_read_all().await.unwrap();
        fvm.shutdown_graceful().await.unwrap();
        fnbd.shutdown().await.unwrap();
        (restore_ms, r, kv, rng_a)
    };

    let fork_b = async {
        let dir = base_dir.join("fork-b");
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("nbd.sock");
        let fnbd = NbdServerHandle::start(
            sock.clone(),
            BlockStore::from_live_state(live_disk.clone()),
            NbdServerOptions::default(),
        )
        .await
        .unwrap();
        let mut fcfg = VmConfig::new(assets.clone(), sock, &dir, VmAccel::Kvm)
            .enable_qmp(&dir)
            .enable_props_stream(&dir);
        fcfg.memory_mb = 256;
        let mut fvm = RunningVm::restore_from_snapshot(&snap, fcfg).await.unwrap();
        let restore_ms = fvm.boot_wall_ms();
        let (bits_b, reseeded_b) = fvm.reseed_rng(vec![0xBB; 32]).await.unwrap();
        assert_eq!(bits_b, 256);
        assert!(reseeded_b);
        let rng_b = fvm
            .call(GuestRequest::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "od -An -tx1 -N 16 /dev/urandom | tr -d ' \n'".into()],
            })
            .await
            .unwrap();
        fvm.kv_put(KvSyncMode::FullFsync, "k_b", "val_b").await.unwrap();
        let r = fvm
            .call(GuestRequest::Exec {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "cat /tmp/ram_marker && printf 'B' > /tmp/ram_marker && cat /tmp/ram_marker".into()],
            })
            .await
            .unwrap();
        let kv = fvm.kv_read_all().await.unwrap();
        fvm.shutdown_graceful().await.unwrap();
        fnbd.shutdown().await.unwrap();
        (restore_ms, r, kv, rng_b)
    };

    let ((ms_a, res_a, kv_a, rng_a), (ms_b, res_b, kv_b, rng_b)) = tokio::join!(fork_a, fork_b);
    eprintln!("[v0.5 live cow forks] fork_a={}ms fork_b={}ms", ms_a, ms_b);
    let hex_a = match rng_a {
        GuestResponse::ExecResult { ok: true, stdout, .. } => stdout,
        other => panic!("unexpected fork A rng exec: {other:?}"),
    };
    let hex_b = match rng_b {
        GuestResponse::ExecResult { ok: true, stdout, .. } => stdout,
        other => panic!("unexpected fork B rng exec: {other:?}"),
    };
    assert_eq!(hex_a.len(), 32);
    assert_eq!(hex_b.len(), 32);
    assert_ne!(
        hex_a, hex_b,
        "CoW sibling forks MUST produce distinct /dev/urandom output after ReseedRng"
    );

    match res_a {
        GuestResponse::ExecResult { ok: true, stdout, .. } => assert_eq!(stdout, "goldenA"),
        other => panic!("unexpected fork A exec result: {other:?}"),
    }
    match res_b {
        GuestResponse::ExecResult { ok: true, stdout, .. } => assert_eq!(stdout, "goldenB"),
        other => panic!("unexpected fork B exec result: {other:?}"),
    }
    assert_eq!(kv_a.entries.get("k_golden").map(String::as_str), Some("v_golden"));
    assert_eq!(kv_a.entries.get("k_a").map(String::as_str), Some("val_a"));
    assert!(!kv_a.entries.contains_key("k_b"), "fork B leaked into fork A!");

    assert_eq!(kv_b.entries.get("k_golden").map(String::as_str), Some("v_golden"));
    assert_eq!(kv_b.entries.get("k_b").map(String::as_str), Some("val_b"));
    assert!(!kv_b.entries.contains_key("k_a"), "fork A leaked into fork B!");

    // Drop snapshot and verify `ram.bin` is automatically unlinked by `RamFileGuard`.
    let saved_ram = snap.ram_path().to_path_buf();
    drop(snap);
    assert!(!saved_ram.exists(), "RamFileGuard failed to unlink ram.bin on drop");

    let _ = std::fs::remove_dir_all(&base_dir);
}
