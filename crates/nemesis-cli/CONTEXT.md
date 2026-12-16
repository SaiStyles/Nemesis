# nemesis-cli — Context Contract (ICM)

## Purpose
User-facing Apache-2.0 `nemesis` CLI wrapping `nemesis-nbd`, `nemesis-vm`, and `nemesis-oracle`.

## Commands
- `nemesis run` — Single live crash-consistency trial (`kv-*` and `sqlite-wal-*`), optional `--out-seed`, `--trace`, `--shrink`, `--json`.
- `nemesis campaign` — Multi-seed randomized torture campaign across all 4 crash-amnesia policies (supports `--cow-branches` and `--stop-on-fail`).
- `nemesis replay <bug.seed>` — One-command `<10s` deterministic bug reproducer (default live end-to-end replay or `--exact-disk` `<1.5s` bit-exact CoW disk replay).
- `nemesis inspect <bug.seed>` — Pretty-print `bug.seed` summary and optional `trace.jsonl` NBD `FLUSH`/write-barrier timeline.
