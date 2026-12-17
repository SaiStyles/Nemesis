# `crates/nemesis-search`

Lean UCB1 Guided Fault Optimizer (`Layer 3`) that prioritizes high-risk NBD flush barriers over blind linear sweeps.

## Responsibilities
- Classify captured `BarrierSnapshot` windows via `analyze_barrier()` into `BarrierClass`:
  - `InPlaceMultiPage` (highest risk: overwrites >4 KiB across previously committed sectors — primary vector for torn-write & in-place block corruption).
  - `FreshMultiPage` (>4 KiB fresh writes).
  - `InPlaceSmall` (<=4 KiB in-place).
  - `FreshSmall` (<=4 KiB fresh).
- Maintain a deterministic `Ucb1Scheduler` over `(barrier_idx, FaultFamily)` arms using structural risk priors (`prior_for_disk_arm`) + UCB1 exploration + novelty/violation rewards (`10.0` violation, `1.0` novel recovery signature/disk state, `0.0` duplicate).

## Boundaries
- Pure, deterministic scheduling math (`serde`, `rand_chacha`) — zero I/O, zero QEMU/NBD/oracle dependencies.
- Consumed by `nemesis-oracle::run_guided_search` and exposed via `nemesis search`.
