# AI-Agent PR Merge Gate Example: Payment Ledger Durability

This self-contained example demonstrates Nemesis acting as a **zero-config crash-consistency merge gate** for AI-generated backend PRs — runnable locally with `/dev/kvm` or on free GitHub Actions `ubuntu-latest` runners via deterministic TCG (`--accel auto`).

## Scenario

An AI coding agent opens a PR claiming a "3x throughput optimization" to a SQLite-backed payment ledger by switching `PRAGMA synchronous = FULL` to `PRAGMA synchronous = OFF`. Every unit test and graceful-restart test passes, yet sudden power loss silently erases acknowledged ledger transactions.

## Run Locally (or in CI)

```bash
# 1. Buggy AI PR -> exits 2 and writes a <5 KB reproducible bug.seed
nemesis gate examples/ai-pr-ledger-gate/nemesis-buggy.toml --accel auto --out-dir /tmp/gate-buggy

# 2. Reproduce the exact power-loss failure locally in <1.5s
nemesis replay /tmp/gate-buggy/bug.seed

# 3. Fixed PR (synchronous=FULL) -> exits 0
nemesis gate examples/ai-pr-ledger-gate/nemesis-fixed.toml --accel auto --out-dir /tmp/gate-fixed
```
