---
name: nemesis
description: Deterministic rootless Linux microVM crash-consistency onboarding, bug hunting, and fix verification for any stateful repository using the `nemesis` CLI.
---

# Nemesis Skill Router (L0)

Use **Nemesis** to test real Linux kernel crash consistency (`ext4` & `xfs` power-cut, 4 KiB torn writes, `EIO`, `ENOSPC`, mid-recovery double crashes), live non-`fsync` & gray-failure chaos (wall-clock jumps, `CLONE_NEWTIME` monotonic offsets, cgroup v2 process freezes, CPU throttling, per-TID thread jitter, memory pressure/OOMKill + restart, slow-disk stalls, L2/L4 jitter/burst/MSS/`TCP RST`), declarative external API/LLM SSE chaos, concurrent HTTP/S3 ETag CAS fuzzing (`[workload.fuzz]`), Depth-1 CoW multiverse hunting (`nemesis hunt --config` with read-only eBPF coverage and clean-vs-crashed `nemesis diff`), Antithesis-style property assertions (`sdk/`), rootless OCI pulling (`nemesis oci-import --pull` / `docker://...`), UCB1 guided fault search (`nemesis search`), and zero-adapter multi-node distributed clusters (`[[cluster.nodes]]` + adaptive cluster `nemesis hunt` + Porcupine linearizability) on any stateful repo — HTTP, gRPC, Unix-socket daemons, queues, multi-container OCI pods, or `oneshot = true` CLI/embedded DBs.

## Route Selection (Load ONE Playbook Per Phase — Chain Phases Freely)

| User Goal | Load Playbook | Output |
|---|---|---|
| Repo has no working `nemesis.toml` yet | `playbooks/onboard.md` | `nemesis.toml`, `.nemesis/scripts/{workload,verify}.sh`, `.github/workflows/nemesis-gate.yml` |
| Find real durability / side-effect bugs | `playbooks/hunt.md` | Reproducible `<5 KB` `bug.seed` + `.cow.json` + redacted `check.md` |
| Fix a failing `bug.seed` & prove the fix | `playbooks/repair.md` | Root-cause patch + `nemesis verify-fix` exit `0` (`pass` in `check.md`) |

## Non-Negotiable Contracts

1. **Zero target-repo ICM pollution:** Target repos commit ONLY `nemesis.toml`, `.nemesis/scripts/*`, `.github/workflows/nemesis-gate.yml` (plus `.dockerignore` for container builds). Ensure `.nemesis-cache/` is in `.gitignore`, and put all scratch runs, `check.md`, seeds, and notes strictly inside `.nemesis-cache/runs/<git-sha>-<tag>/`.
2. **Exit codes are law:**
   - `0` = `PASS` (sealed `CoverageProof` passed all checks + anti-tautology canaries)
   - `2` = `FAIL` (real durability / side-effect violation caught; `bug.seed` emitted)
   - `3` = `INCONCLUSIVE` (broken coverage, canary failed, unused mock, or budget hit — NEVER treat as pass)
   - `1` = `HARNESS / ANTI-CHEAT / CLI USAGE ERROR` (bad flags/config, hash mismatch, missing tools)
3. **Never weaken invariants to pass:** `nemesis verify-fix` hash-locks `config_sha256`, `workload_sha256`, `byo_scripts_sha256`, and `--expect-seed-sha256`. Fix the target's root cause — never edit `nemesis.toml` or `verify_cmd` during repair.
4. **Never leak secrets:** Never read `.env` values or commit credentials in `nemesis.toml`; use `${ENV_VAR}` placeholders in `[service].env`/`headers` or pass `--env KEY=VAL` on `gate`/`verify-fix`/`replay`.
5. **Context budget (keep navigation sharp, never blind):** Load 1 playbook per phase plus only the matching pattern cards from `_shared/patterns/INDEX.md` (keeping step context `<6.5k tok`); freely follow code imports or transition `onboard -> hunt -> repair` as evidence dictates, and consult `_shared/learning-loop.md` only after `verify-fix` exits `0`.
