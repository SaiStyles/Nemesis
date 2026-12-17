use anyhow::{bail, Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CrashPolicy, NbdServerHandle, NbdServerOptions,
};
use nemesis_net::{NetSwitchConfig, NetSwitchHandle, NetSwitchStats};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig, VmNetConfig};
use serde::Serialize;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Serialize)]
pub struct NetSmokeReport {
    pub passed: bool,
    pub accel: String,
    pub boot_3nodes_wall_ms: u64,
    pub full_mesh_ok: bool,
    pub asymmetric_partition_ok: bool,
    pub duplication_ok: bool,
    pub dual_power_cut_reboot_ok: bool,
    pub total_wall_ms: u64,
    pub switch_stats: NetSwitchStats,
}

async fn ping_ok(
    vm: &mut RunningVm,
    target_ip: &str,
    count: u32,
    wait_s: u32,
) -> Result<(bool, String)> {
    let (code, stdout, stderr) = vm
        .exec(
            "/bin/ping",
            vec![
                "-c".to_string(),
                count.to_string(),
                "-W".to_string(),
                wait_s.to_string(),
                target_ip.to_string(),
            ],
        )
        .await?;
    Ok((code == 0, format!("{stdout}{stderr}")))
}

async fn boot_node_with_store(
    assets: &GuestAssets,
    store: BlockStore,
    run_dir: &Path,
    node_id: u8,
    accel: VmAccel,
    sw: &NetSwitchHandle,
    generation: u32,
) -> Result<(NbdServerHandle, RunningVm)> {
    let node_dir = run_dir.join(format!("n{node_id}-g{generation}"));
    std::fs::create_dir_all(&node_dir)?;
    let nbd_sock = node_dir.join("nbd.sock");
    let nbd = NbdServerHandle::start(nbd_sock.clone(), store, NbdServerOptions::default())
        .await
        .with_context(|| format!("start NBD for node {node_id} gen {generation}"))?;

    let net_sock = sw
        .socket_path(node_id)
        .ok_or_else(|| anyhow::anyhow!("missing switch socket for node {node_id}"))?
        .to_path_buf();

    let mut cfg = VmConfig::new(assets.clone(), nbd_sock, &node_dir, accel);
    cfg.memory_mb = 192;
    cfg.net = Some(VmNetConfig {
        node_id,
        socket: net_sock,
        mac: NetSwitchHandle::mac_for_node(node_id),
    });

    let vm = RunningVm::boot(cfg)
        .await
        .with_context(|| format!("boot node {node_id} gen {generation}"))?;
    if vm.ready_info().node_id != Some(node_id) {
        bail!(
            "node {node_id} reported wrong node_id: {:?}",
            vm.ready_info().node_id
        );
    }
    Ok((nbd, vm))
}

pub async fn run_net_smoke(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    accel: VmAccel,
    seed: u64,
) -> Result<NetSmokeReport> {
    let total_start = Instant::now();
    let run_dir = std::env::temp_dir().join(format!(
        "nemesis-netsmoke-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    ));
    std::fs::create_dir_all(&run_dir)?;

    let res = run_net_smoke_inner(assets, base_disk, accel, seed, &run_dir, total_start).await;
    let _ = std::fs::remove_dir_all(&run_dir);
    res
}

async fn run_net_smoke_inner(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    accel: VmAccel,
    seed: u64,
    run_dir: &Path,
    total_start: Instant,
) -> Result<NetSmokeReport> {
    let sw = NetSwitchHandle::start(NetSwitchConfig {
        nodes: vec![1, 2, 3],
        socket_dir: run_dir.join("net"),
        seed,
    })
    .await?;

    // 1. Boot 3 rootless microVMs simultaneously over the virtual L2 switch.
    let boot_start = Instant::now();
    let ((nbd1, mut vm1), (nbd2, mut vm2), (nbd3, mut vm3)) = tokio::try_join!(
        boot_node_with_store(
            assets,
            BlockStore::new(base_disk.clone()),
            run_dir,
            1,
            accel,
            &sw,
            1
        ),
        boot_node_with_store(
            assets,
            BlockStore::new(base_disk.clone()),
            run_dir,
            2,
            accel,
            &sw,
            1
        ),
        boot_node_with_store(
            assets,
            BlockStore::new(base_disk.clone()),
            run_dir,
            3,
            accel,
            &sw,
            1
        ),
    )?;
    let boot_3nodes_wall_ms = boot_start.elapsed().as_millis() as u64;

    // 2. Full mesh ICMP connectivity check (1<->2, 2<->3, 1<->3).
    let (p12, o12) = ping_ok(&mut vm1, "10.77.0.2", 1, 2).await?;
    let (p23, o23) = ping_ok(&mut vm2, "10.77.0.3", 1, 2).await?;
    let (p13, o13) = ping_ok(&mut vm1, "10.77.0.3", 1, 2).await?;
    let full_mesh_ok = p12 && p23 && p13;
    if !full_mesh_ok {
        let _ = tokio::join!(vm1.kill_hard(), vm2.kill_hard(), vm3.kill_hard());
        let _ = tokio::join!(nbd1.shutdown(), nbd2.shutdown(), nbd3.shutdown());
        sw.shutdown().await;
        bail!(
            "full mesh connectivity failed: 1->2={p12} ({o12:?}), 2->3={p23} ({o23:?}), 1->3={p13} ({o13:?})"
        );
    }

    // 3. Asymmetric (non-transitive) partition: block 1 <-> 3 while keeping 1 <-> 2 and 2 <-> 3 open!
    sw.block_bidirectional(1, 3);
    let (p13_blocked, _) = ping_ok(&mut vm1, "10.77.0.3", 1, 1).await?;
    let (p31_blocked, _) = ping_ok(&mut vm3, "10.77.0.1", 1, 1).await?;
    let (p12_open, _) = ping_ok(&mut vm1, "10.77.0.2", 1, 2).await?;
    let (p23_open, _) = ping_ok(&mut vm2, "10.77.0.3", 1, 2).await?;
    let dropped_part = sw.stats().frames_dropped_partition;
    let asymmetric_partition_ok =
        !p13_blocked && !p31_blocked && p12_open && p23_open && dropped_part > 0;
    if !asymmetric_partition_ok {
        let _ = tokio::join!(vm1.kill_hard(), vm2.kill_hard(), vm3.kill_hard());
        let _ = tokio::join!(nbd1.shutdown(), nbd2.shutdown(), nbd3.shutdown());
        sw.shutdown().await;
        bail!(
            "asymmetric partition check failed: 1->3={p13_blocked} 3->1={p31_blocked} 1->2={p12_open} 2->3={p23_open} dropped_part={dropped_part}"
        );
    }

    // 4. Heal partition + inject 100% packet duplication and confirm switch records duplicates while ping succeeds.
    sw.heal_all();
    sw.set_duplicate_pct(100);
    let (p13_dup, _) = ping_ok(&mut vm1, "10.77.0.3", 2, 2).await?;
    let dup_count = sw.stats().frames_duplicated;
    let duplication_ok = p13_dup && dup_count >= 2;
    sw.heal_all();
    if !duplication_ok {
        let _ = tokio::join!(vm1.kill_hard(), vm2.kill_hard(), vm3.kill_hard());
        let _ = tokio::join!(nbd1.shutdown(), nbd2.shutdown(), nbd3.shutdown());
        sw.shutdown().await;
        bail!("duplication check failed: p13_dup={p13_dup} dup_count={dup_count}");
    }

    // 5. Simultaneous dual-node power-cut (freeze NBD + SIGKILL node 2 & node 3) while node 1 stays alive!
    let _ = vm2
        .exec(
            "/bin/sh",
            vec![
                "-c".to_string(),
                "echo node2-durable > /mnt/data/alive.txt && sync".to_string(),
            ],
        )
        .await?;
    let _ = vm3
        .exec(
            "/bin/sh",
            vec![
                "-c".to_string(),
                "echo node3-durable > /mnt/data/alive.txt && sync".to_string(),
            ],
        )
        .await?;

    nbd2.freeze();
    nbd3.freeze();
    let _ = tokio::join!(vm2.kill_hard(), vm3.kill_hard());
    let (store2, store3) = tokio::try_join!(nbd2.shutdown(), nbd3.shutdown())?;
    let out2 = apply_crash(
        store2.durable_snapshot(),
        store2.volatile_ops(),
        &CrashPolicy::DropAllUnflushed,
        seed.wrapping_add(2),
    );
    let out3 = apply_crash(
        store3.durable_snapshot(),
        store3.volatile_ops(),
        &CrashPolicy::DropAllUnflushed,
        seed.wrapping_add(3),
    );

    // Node 1 must remain responsive while nodes 2 and 3 are dead.
    let (n1_code, _, _) = vm1
        .exec("/bin/true", vec![])
        .await
        .context("node 1 exec failed during dual-node outage")?;
    anyhow::ensure!(n1_code == 0, "node 1 /bin/true returned {n1_code}");
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Reboot nodes 2 & 3 simultaneously onto their post-crash disks + SAME virtual switch sockets!
    let ((nbd2_rec, mut vm2_rec), (nbd3_rec, mut vm3_rec)) = tokio::try_join!(
        boot_node_with_store(
            assets,
            BlockStore::from_durable_snapshot(out2.snapshot.normalize_for_reboot()),
            run_dir,
            2,
            accel,
            &sw,
            2
        ),
        boot_node_with_store(
            assets,
            BlockStore::from_durable_snapshot(out3.snapshot.normalize_for_reboot()),
            run_dir,
            3,
            accel,
            &sw,
            2
        ),
    )?;

    let (p12_after, _) = ping_ok(&mut vm1, "10.77.0.2", 1, 2).await?;
    let (p13_after, _) = ping_ok(&mut vm1, "10.77.0.3", 1, 2).await?;
    let (p23_after, _) = ping_ok(&mut vm2_rec, "10.77.0.3", 1, 2).await?;
    let (c2, txt2, _) = vm2_rec
        .exec("/bin/cat", vec!["/mnt/data/alive.txt".to_string()])
        .await?;
    let (c3, txt3, _) = vm3_rec
        .exec("/bin/cat", vec!["/mnt/data/alive.txt".to_string()])
        .await?;

    let dual_power_cut_reboot_ok = p12_after
        && p13_after
        && p23_after
        && c2 == 0
        && txt2.trim() == "node2-durable"
        && c3 == 0
        && txt3.trim() == "node3-durable";

    let _ = tokio::join!(
        vm1.shutdown_graceful(),
        vm2_rec.shutdown_graceful(),
        vm3_rec.shutdown_graceful()
    );
    let _ = tokio::join!(nbd1.shutdown(), nbd2_rec.shutdown(), nbd3_rec.shutdown());
    let switch_stats = sw.stats();
    sw.shutdown().await;

    Ok(NetSmokeReport {
        passed: full_mesh_ok && asymmetric_partition_ok && duplication_ok && dual_power_cut_reboot_ok,
        accel: format!("{accel:?}"),
        boot_3nodes_wall_ms,
        full_mesh_ok,
        asymmetric_partition_ok,
        duplication_ok,
        dual_power_cut_reboot_ok,
        total_wall_ms: total_start.elapsed().as_millis() as u64,
        switch_stats,
    })
}
