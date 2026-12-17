# `crates/nemesis-search`

Lean UCB1 Guided Fault Optimizer (`Layer 3`) that prioritizes high-risk NBD flush barriers over blind linear sweeps.

## Responsibilities
- Classify captured `PreFlushBarrier` windows via `analyze_barrier()` (iterating actual sector locations per op so non-4 KiB FUA pruning never misclassifies) into `BarrierClass`:
  - `InPlaceMultiPage` (highest risk: an individual op spans >1 physical 4 KiB page and overwrites previously committed sectors — primary vector for torn-write & in-place block corruption).
  - `FreshMultiPage` (>1 physical 4 KiB page fresh writes).
  - `InPlaceSmall` (single-page in-place).
  - `FreshSmall` (single-page fresh).
- Exclude zero-fault `Torn4k*` families on `Small` barriers via `FaultFamily::is_applicable_to(class)`.
- Maintain a deterministic Bayesian warm-start `Ucb1Scheduler` over `DiskFaultArm { barrier_class, fault_family }` arms using structural risk priors (`prior_for_disk_arm`) + UCB1 exploration + novelty/violation/recovery-flush rewards (`10.0` violation, `1.0` novel recovery signature/disk state, bounded `ln(1 + recovery_flushes)` bonus, `0.0` duplicate via `observe_dedup`), with finite non-neg sanitization and `f64::total_cmp`.

## Boundaries
- Pure, deterministic scheduling math (`nemesis-nbd`, `serde`) — zero I/O, zero QEMU/oracle dependencies.
- Consumed by `nemesis-oracle::run_guided_search` and exposed via `nemesis search`.
