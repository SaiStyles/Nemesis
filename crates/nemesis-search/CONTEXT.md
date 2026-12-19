# `crates/nemesis-search`

Multi-Modal Boot-Cost-Aware Bounded-Prior UCB1 Guided Fault Optimizer (`Layer 3`) spanning CoW Amnesia, Live Block `EIO` (`WriteEio`/`FlushEio`/`ReadEio`), and Live `-ENOSPC`.

## Responsibilities
- Classify captured `PreFlushBarrier` or arbitrary `(durable, volatile)` windows via `analyze_barrier()` / `analyze_volatile_window()` into `BarrierClass` (`InPlaceMultiPage`, `FreshMultiPage`, `InPlaceSmall`, `FreshSmall`) with `BarrierClass::as_str()` for `BarrierAnchor`.
- Classify `/mnt/data` files via `classify_file_role()` into FIEMAP-guided surfaces (`FiemapWal`, `FiemapManifest`, `FiemapData`), pruning inapplicable `(TargetSurface, MultiModalFaultKind)` pairs (including excluding zero-fault `Torn4k*` on `*Small` barriers).
- Schedule probes via `CostAwareUcb1Scheduler`:
  - Strict bounded priors `p_a in [0.25, 0.95]` (`0.0` explicitly excluded, `kappa = 2.0`), sub-linear boot-cost normalization (`cost^0.5`), worst-case live boot reservation (`with_live_worst_case_boot_cost`: 3 boots ext4 / 2 boots XFS), `--live-budget-pct` cap (default 45%; auto-expands to 100% when no CoW arms are registered), cold-start modality floor (`+1.0` one-time bonus whenever budget covers minimum modality costs), and `KernelFsQuirk` dampening (`1 / (1 + quirk_hits)`).
- Preserve legacy `Ucb1Scheduler` + `DiskFaultArm` + `FaultFamily::KeepAll` APIs with finite non-neg sanitization and `f64::total_cmp`.

## Boundaries
- Pure, deterministic scheduling math (`nemesis-nbd`, `serde`) — zero I/O, zero QEMU/oracle dependencies.
- Consumed by `nemesis-oracle::run_guided_search`, `nemesis-oracle::verify_fix`, and exposed via `nemesis search --modes ... --live-budget-pct ...`.
