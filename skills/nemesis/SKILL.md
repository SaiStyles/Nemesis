---
name: nemesis
description: Deterministic rootless Linux microVM crash-consistency onboarding, bug hunting, and fix verification for any stateful repository using the `nemesis` CLI.
---

# Nemesis Skill Router (L0)

Use **Nemesis** to test real Linux kernel crash consistency (`ext4` & `xfs` power-cut, 4 KiB torn writes, `EIO`, `ENOSPC`, and declarative external API/LLM SSE chaos) on any stateful repo — HTTP, gRPC, queues, multi-container OCI pods, or `oneshot = true` CLI/embedded DBs.

## Route Selection (Load ONE Playbook)

| User Goal | Load Playbook | Output |
|---|---|---|
| Repo has no working `nemesis.toml` yet | `playbooks/onboard.md` | `nemesis.toml`, `.nemesis/scripts/{workload,verify}.sh`, `.github/workflows/nemesis-gate.yml` |
| Find real durability / side-effect bugs | `playbooks/hunt.md` | Reproducible `<5 KB` `bug.seed` + `.cow.json` + redacted `check.md` |
| Fix a failing `bug.seed` & prove the fix | `playbooks/repair.md` | Root-cause patch + `nemesis verify-fix` exit `0` (`pass` in `check.md`) |

## Non-Negotiable Contracts

1. **Zero target-repo ICM pollution:** Target repos commit ONLY `nemesis.toml`, `.nemesis/scripts/*`, and `.github/workflows/nemesis-gate.yml`. Put all scratch runs, `check.md`, seeds, and notes strictly inside gitignored `.nemesis-cache/runs/<git-sha>-<config-sha>/`.
2. **Exit codes are law:**
   - `0` = `PASS` (sealed `CoverageProof` passed all checks + anti-tautology canaries)
   - `2` = `FAIL` (real durability / side-effect violation caught; `bug.seed` emitted)
   - `3` = `INCONCLUSIVE` (broken coverage, canary failed, unused mock, or budget hit — NEVER treat as pass)
   - `1` = `HARNESS / ANTI-CHEAT ERROR` (bad config, hash mismatch, missing tools)
3. **Never weaken invariants to pass:** `nemesis verify-fix` hash-locks `config_sha256`, `workload_sha256`, `byo_scripts_sha256`, and `--expect-seed-sha256`. Fix the target's root cause — never edit `nemesis.toml` or `verify_cmd` during repair.
4. **Never leak secrets:** Never read `.env` values or echo credentials; pass runtime secrets via `--env KEY=VAL` only.
5. **Context budget:** Load only 1 playbook plus at most 2 pattern cards from `_shared/patterns/INDEX.md` (`<6.5k tok/step` total).
