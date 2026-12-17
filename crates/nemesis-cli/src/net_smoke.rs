use anyhow::{Context, Result};
use nemesis_nbd::{
    apply_crash, BaseDisk, BlockStore, CrashPolicy, NbdServerHandle, NbdServerOptions,
};
use nemesis_net::{NetSwitchConfig, NetSwitchHandle, NetSwitchStats};
use nemesis_vm::{GuestAssets, RunningVm, VmAccel, VmConfig, VmNetConfig};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NET_SMOKE_SEQ: AtomicU64 = AtomicU64::new(1);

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

/// Holds all live cluster resources (switch + nodes) so EVERY early-return, failure, or `?`
/// path performs full async VM + NBD + switch teardown BEFORE temp dir deletion.
struct SmokeCluster {
    sw: Option<NetSwitchHandle>,
    nodes: BTreeMap<u8, (NbdServerHandle, RunningVm)>,
}

impl SmokeCluster {
    fn new(sw: NetSwitchHandle) -> Self {
        Self {
            sw: Some(sw),
            nodes: BTreeMap::new(),
        }
    }

    fn sw(&self) -> &NetSwitchHandle {
        self.sw.as_ref().expect("switch already shut down")
    }

    fn vm_mut(&mut self, node_id: u8) -> &mut RunningVm {
        &mut self.nodes.get_mut(&node_id).expect("node missing").1
    }

    fn take_node(&mut self, node_id: u8) -> (NbdServerHandle, RunningVm) {
        self.nodes.remove(&node_id).expect("node missing")
    }

    fn insert_node(&mut self, node_id: u8, pair: (NbdServerHandle, RunningVm)) {
        self.nodes.insert(node_id, pair);
    }

    async fn teardown(mut self, graceful: bool) -> NetSwitchStats {
        let mut nbds = Vec::with_capacity(self.nodes.len());
        let mut vms = Vec::with_capacity(self.nodes.len());
        for (_, (nbd, vm)) in std::mem::take(&mut self.nodes) {
            nbds.push(nbd);
            vms.push(vm);
        }
        // Tear down VMs first (freeze NBD first on hard kill), then NBD servers, then switch.
        if !graceful {
            for nbd in &nbds {
                nbd.freeze();
            }
        }
        for vm in vms {
            if graceful {
                let _ = vm.shutdown_graceful().await;
            } else {
                let _ = vm.kill_hard().await;
            }
        }
        for nbd in nbds {
            let _ = nbd.shutdown().await;
        }
        if let Some(sw) = self.sw.take() {
            let stats = sw.stats();
            sw.shutdown().await;
            stats
        } else {
            NetSwitchStats::default()
        }
    }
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

    match RunningVm::boot(cfg)
        .await
        .with_context(|| format!("boot node {node_id} gen {generation}"))
    {
        Ok(vm) => Ok((nbd, vm)),
        Err(e) => {
            let _ = nbd.shutdown().await;
            Err(e)
        }
    }
}

struct RunDirGuard(PathBuf);
impl Drop for RunDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub async fn run_net_smoke(
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    accel: VmAccel,
    seed: u64,
) -> Result<NetSmokeReport> {
    let total_start = Instant::now();
    let seq = NET_SMOKE_SEQ.fetch_add(1, Ordering::Relaxed);
    let run_dir = std::env::temp_dir().join(format!(
        "nemesis-netsmoke-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&run_dir)?;
    let _dir_guard = RunDirGuard(run_dir.clone());

    let sw = NetSwitchHandle::start(NetSwitchConfig {
        nodes: vec![1, 2, 3],
        socket_dir: run_dir.join("net"),
        seed,
    })
    .await?;

    let mut cluster = SmokeCluster::new(sw);
    match run_net_smoke_steps(&mut cluster, assets, base_disk, accel, seed, &run_dir, total_start)
        .await
    {
        Ok((graceful, mut report)) => {
            report.switch_stats = cluster.teardown(graceful).await;
            report.total_wall_ms = total_start.elapsed().as_millis() as u64;
            Ok(report)
        }
        Err(e) => {
            let _ = cluster.teardown(false).await;
            Err(e)
        }
    }
}

async fn run_net_smoke_steps(
    cluster: &mut SmokeCluster,
    assets: &GuestAssets,
    base_disk: &BaseDisk,
    accel: VmAccel,
    seed: u64,
    run_dir: &Path,
    total_start: Instant,
) -> Result<(bool, NetSmokeReport)> {
    // 1. Boot 3 rootless microVMs simultaneously via `tokio::join!` (NEVER `try_join!`,
    //    which cancels sibling boot futures mid-spawn and leaks dying QEMU children!).
    let boot_start = Instant::now();
    let (r1, r2, r3) = tokio::join!(
        boot_node_with_store(
            assets,
            BlockStore::new(base_disk.clone()),
            run_dir,
            1,
            accel,
            cluster.sw(),
            1
        ),
        boot_node_with_store(
            assets,
            BlockStore::new(base_disk.clone()),
            run_dir,
            2,
            accel,
            cluster.sw(),
            1
        ),
        boot_node_with_store(
            assets,
            BlockStore::new(base_disk.clone()),
            run_dir,
            3,
            accel,
            cluster.sw(),
            1
        ),
    );
    let boot_3nodes_wall_ms = boot_start.elapsed().as_millis() as u64;

    let mut boot_err: Option<anyhow::Error> = None;
    for (id, res) in [(1u8, r1), (2u8, r2), (3u8, r3)] {
        match res {
            Ok(pair) => cluster.insert_node(id, pair),
            Err(e) => {
                if boot_err.is_none() {
                    boot_err = Some(e);
                }
            }
        }
    }
    if let Some(e) = boot_err {
        return Err(e);
    }

    let make_report = |full_mesh_ok: bool,
                       asymmetric_partition_ok: bool,
                       duplication_ok: bool,
                       dual_power_cut_reboot_ok: bool|
     -> NetSmokeReport {
        NetSmokeReport {
            passed: full_mesh_ok
                && asymmetric_partition_ok
                && duplication_ok
                && dual_power_cut_reboot_ok,
            accel: format!("{accel:?}"),
            boot_3nodes_wall_ms,
            full_mesh_ok,
            asymmetric_partition_ok,
            duplication_ok,
            dual_power_cut_reboot_ok,
            total_wall_ms: total_start.elapsed().as_millis() as u64,
            switch_stats: NetSwitchStats::default(),
        }
    };

    // 2. Full mesh ICMP connectivity check (1<->2, 2<->3, 1<->3).
    let (p12, _) = ping_ok(cluster.vm_mut(1), "10.77.0.2", 1, 2).await?;
    let (p23, _) = ping_ok(cluster.vm_mut(2), "10.77.0.3", 1, 2).await?;
    let (p13, _) = ping_ok(cluster.vm_mut(1), "10.77.0.3", 1, 2).await?;
    let full_mesh_ok = p12 && p23 && p13;
    if !full_mesh_ok {
        return Ok((false, make_report(false, false, false, false)));
    }

    // 3. Asymmetric (non-transitive) partition: block 1 <-> 3 while keeping 1 <-> 2 and 2 <-> 3 open!
    cluster.sw().block_bidirectional(1, 3);
    let (p13_blocked, _) = ping_ok(cluster.vm_mut(1), "10.77.0.3", 1, 1).await?;
    let (p31_blocked, _) = ping_ok(cluster.vm_mut(3), "10.77.0.1", 1, 1).await?;
    let (p12_open, _) = ping_ok(cluster.vm_mut(1), "10.77.0.2", 1, 2).await?;
    let (p23_open, _) = ping_ok(cluster.vm_mut(2), "10.77.0.3", 1, 2).await?;
    let dropped_part = cluster.sw().stats().frames_dropped_partition;
    let asymmetric_partition_ok =
        !p13_blocked && !p31_blocked && p12_open && p23_open && dropped_part > 0;
    if !asymmetric_partition_ok {
        return Ok((false, make_report(true, false, false, false)));
    }

    // 4. Heal partition + inject 100% packet duplication and confirm switch records duplicates while ping succeeds.
    cluster.sw().heal_all();
    cluster.sw().set_duplicate_pct(100);
    let (p13_dup, _) = ping_ok(cluster.vm_mut(1), "10.77.0.3", 2, 2).await?;
    let dup_count = cluster.sw().stats().frames_duplicated;
    let duplication_ok = p13_dup && dup_count >= 2;
    cluster.sw().heal_all();
    if !duplication_ok {
        return Ok((false, make_report(true, true, false, false)));
    }

    // 5. Simultaneous dual-node power-cut (freeze NBD + SIGKILL node 2 & node 3) while node 1 stays alive!
    let (w2_code, _, w2_err) = cluster
        .vm_mut(2)
        .exec(
            "/bin/sh",
            vec![
                "-c".to_string(),
                "echo node2-durable > /mnt/data/alive.txt && sync".to_string(),
            ],
        )
        .await?;
    anyhow::ensure!(w2_code == 0, "node 2 durable write failed (rc={w2_code}): {w2_err}");

    let (w3_code, _, w3_err) = cluster
        .vm_mut(3)
        .exec(
            "/bin/sh",
            vec![
                "-c".to_string(),
                "echo node3-durable > /mnt/data/alive.txt && sync".to_string(),
            ],
        )
        .await?;
    anyhow::ensure!(w3_code == 0, "node 3 durable write failed (rc={w3_code}): {w3_err}");

    let (nbd2, vm2) = cluster.take_node(2);
    let (nbd3, vm3) = cluster.take_node(3);
    nbd2.freeze();
    nbd3.freeze();
    let _ = tokio::join!(vm2.kill_hard(), vm3.kill_hard());
    let (s2_res, s3_res) = tokio::join!(nbd2.shutdown(), nbd3.shutdown());
    let store2 = s2_res?;
    let store3 = s3_res?;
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
    let (n1_code, _, _) = cluster
        .vm_mut(1)
        .exec("/bin/true", vec![])
        .await
        .context("node 1 exec failed during dual-node outage")?;
    anyhow::ensure!(n1_code == 0, "node 1 /bin/true returned {n1_code}");
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Reboot nodes 2 & 3 simultaneously onto their post-crash disks + SAME virtual switch sockets!
    let (r2_rec, r3_rec) = tokio::join!(
        boot_node_with_store(
            assets,
            BlockStore::from_durable_snapshot(out2.snapshot.normalize_for_reboot()),
            run_dir,
            2,
            accel,
            cluster.sw(),
            2
        ),
        boot_node_with_store(
            assets,
            BlockStore::from_durable_snapshot(out3.snapshot.normalize_for_reboot()),
            run_dir,
            3,
            accel,
            cluster.sw(),
            2
        ),
    );
    let mut rec_err: Option<anyhow::Error> = None;
    for (id, res) in [(2u8, r2_rec), (3u8, r3_rec)] {
        match res {
            Ok(pair) => cluster.insert_node(id, pair),
            Err(e) => {
                if rec_err.is_none() {
                    rec_err = Some(e);
                }
            }
        }
    }
    if let Some(e) = rec_err {
        return Err(e);
    }

    let (p12_after, _) = ping_ok(cluster.vm_mut(1), "10.77.0.2", 1, 2).await?;
    let (p13_after, _) = ping_ok(cluster.vm_mut(1), "10.77.0.3", 1, 2).await?;
    let (p23_after, _) = ping_ok(cluster.vm_mut(2), "10.77.0.3", 1, 2).await?;
    let (c2, txt2, _) = cluster
        .vm_mut(2)
        .exec("/bin/cat", vec!["/mnt/data/alive.txt".to_string()])
        .await?;
    let (c3, txt3, _) = cluster
        .vm_mut(3)
        .exec("/bin/cat", vec!["/mnt/data/alive.txt".to_string()])
        .await?;

    let dual_power_cut_reboot_ok = p12_after
        && p13_after
        && p23_after
        && c2 == 0
        && txt2.trim() == "node2-durable"
        && c3 == 0
        && txt3.trim() == "node3-durable";

    Ok((
        true,
        make_report(true, true, true, dual_power_cut_reboot_ok),
    ))
}
