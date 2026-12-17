# nemesis-cli — Context Contract (ICM)

## Purpose
User-facing Apache-2.0 `nemesis` CLI wrapping `nemesis-nbd`, `nemesis-vm`, and `nemesis-oracle`.

## Commands
- `nemesis run` — Single live crash-consistency trial (`kv-*`, `sqlite-wal-*`, `duckdb-wal-*`), supporting `--mix-deletes`, `--verify-checkpoint`, `--nested-crash` (`--nested-flush`, `--nested-policy`, `--nested-seed`, `--nested-checkpoint`), `--out-seed`, `--trace`, `--shrink`, `--json`.
- `nemesis campaign` — Flush-calibrated multi-seed randomized torture campaign across all 4 crash-amnesia policies (`--cow-branches`, `--stop-on-fail`).
- `nemesis sweep` — Exhaustive NBD-Barrier CoW Branching sweep across every captured `NBD_CMD_FLUSH` barrier (`--branches-per-barrier`, `--include-init-barriers`, `--nested-crash`, `--max-nested-barriers`, `--nested-checkpoint`).
- `nemesis replay <bug.seed>` — One-command `<10s` deterministic bug reproducer (default live end-to-end replay or `--exact-disk` `<1s` bit-exact CoW disk replay).
- `nemesis inspect <bug.seed>` — Pretty-print `bug.seed` summary (including `NestedCrashSpec`) and optional chronological `trace.jsonl` barrier timeline.
