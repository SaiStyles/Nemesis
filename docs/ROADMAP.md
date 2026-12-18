# Nemesis × ICM Roadmap (v0.2 → v1.0)

This roadmap captures the 4-wave architecture fusing **Nemesis** (a 100% deterministic, offline, rootless Linux microVM crash-consistency engine in Rust) with **ICM** (Interpretable Context Methodology — folder- and contract-based context scoping as an optional external Agent Skill, zero LLM code inside `nemesis`).

## Guiding Architectural Principles

1. **Zero LLM code inside Rust.** The `nemesis` CLI and headless GitHub Action (`nemesis-action`) stay 100% deterministic, offline, zero-API-key, zero-false-positive systems engineering.
2. **Zero ICM pollution in target repos.** Target repos commit only `nemesis.toml` + `.github/workflows/nemesis-gate.yml`. Ephemeral agent runs live strictly inside gitignored `.nemesis-cache/runs/<git-sha>-<config-sha>/`.
3. **Rust IS `_tools/`.** No Python runtime dependency bolted onto a static musl binary: `nemesis --check-out check.md` emits the exact ICM `pass` / `fail: <kind>: <reason>` gate natively, and `nemesis scan --json` emits a `<2 KB` static Persistence Surface Manifest.
4. **Sealed, non-vacuous verdicts.** Every `PASS` is minted through one `TrialVerdict` / `CoverageProof` contract enforcing zero NBD evictions/drops, non-zero workload writes/barriers, fired faults, topology/accel parity, and (for BYO workloads) a mechanical **Blank-Disk Negative Canary** (`TAUTOLOGICAL_VERIFY_CMD`).
5. **Security & anti-reward-hacking.** BYO `workload_cmd`/`verify_cmd` run strictly inside the network-isolated guest microVM over `nemesis.ctl` (zero host shell hooks in `nemesis.toml`), every external sink passes through a single-boundary env-taint `Redactor`, and `nemesis verify-fix` hash-locks `nemesis.toml` and forbids `--exact-disk` on write-path fixes.

---

## Wave 1 (`v0.2`) — Sealed Truth, Portability, Redaction & Clean Cuts

**Goal:** Turn `nemesis` into an unbreakable, zero-secret, non-vacuous ICM `## Check` engine with portable seeds and clean module boundaries.

- **NBD Store & Guest Hardening:**
  - `crates/nemesis-nbd/src/store.rs`: `reset_to_durable()` clears `self.barriers`; add `trace_events_dropped` counter when `MAX_NBD_TRACE_EVENTS` is exceeded; capture FUA writes into barrier recording.
  - `crates/nemesis-guest-agent/src/main.rs`: fix `FillDisk` non-root `f_bavail` calculation so UID-0 entrypoints that drop privileges internally (e.g. Postgres/`gosu`) still hit exact `-ENOSPC`.
- **Locked `SCHEMA_VERSION = 2` (`crates/nemesis-oracle/src/schema.rs`):**
  - Additive v2 extension slots (`#[serde(default, skip_serializing_if = "...")]`) keeping backward compatibility with v1 committed reproducers (`schema_version` 1 or 2 accepted on read, 2 emitted on write):
    - `FsType` (`Ext4`, `Xfs`, default `Ext4`)
    - `BarrierAnchor` (`op_marker_id`, `barrier_class`, `extent_hash`)
    - `ArtifactRef { path, sha256 }`
    - `ViolationKind` additive variants: `KernelFsQuirk`, `ExternalSideEffectDivergence`, `VerifyCmdFailed`
- **Sealed `TrialVerdict` & `CoverageProof` (`RC-B`, `crates/nemesis-oracle/src/verdict.rs`):**
  - Single sealed `TrialVerdict` (`Pass(PassProof)` | `Fail` | `Inconclusive` | `HarnessError`) with private `PassProof` minted only via `CoverageProof::verify(...)`.
  - Enforce across ALL modes (`run`, `sweep`, `search`, `cluster`, `http_gate`, `replay`): `volatile_bytes_evicted == 0`, `barriers_dropped == 0`, `trace_events_dropped == 0`, `committed_ops >= min`, `nbd_writes_workload > 0`, armed faults/barriers/net-faults fired, `volatile_ops_torn > 0` when torn required, Porcupine `BudgetExceeded` -> `Inconclusive`, `MisconfiguredDataMount` -> exit `3` (`Inconclusive`), and KVM↔TCG guard on **both** `barrier_flush_*` AND `live_network` replay.
  - Explicit TCG partial-coverage banner in CLI stdout, JSON, and PR markdown whenever TCG skips `network_chaos` / `torn_4k` / caps barriers.
  - Native `--check-out <path>` (`<=6144 B`, atomic tmp+rename, 100% redacted) on `gate`, `run`, `sweep`, `search`, `cluster`, `replay`, and top-level CLI errors:
    - Exit `0`: `pass`
    - Exit `2`: `fail: violation: <ViolationKind> @ <phase> (<msg <=140B>)`
    - Exit `3`: `fail: inconclusive: <reason <=140B>`
    - Exit `1`: `fail: harness_error: <reason <=140B>`
- **Single-Boundary Env-Taint `Redactor` (`RC-C`, `crates/nemesis-oracle/src/redact.rs`):**
  - Built at config ingestion with an exact-value taint set (sensitive env/arg/URI values `>=8 B`, plus URL-encoded and Base64 forms) + unified case-insensitive patterns (`Bearer`/`BEARER`/`Token`/`X-Api-Key:`, `https://TOKEN@host`, spaced `password = x`, short flags `-a`/`-u`/`-p`, `whsec_`/`AIza`/`hf_`/`glpat-`/`SG.`).
  - Enforced across ALL sinks: `bug.seed`, `verdict.json`, `trace.jsonl`, `summary.md`, `check.md`, CLI stdout, `--json`, and `inconclusive_reason`.
- **Content-Addressed `ArtifactResolver` (`RC-A`, `crates/nemesis-oracle/src/artifacts.rs`):**
  - Stop baking host-absolute `erofs_img` paths (`pack.rs:678`); store `erofs_sha256` / `tools_sha256` + relative path.
  - One shared resolver across `engine`, `http_gate`, and `cluster` searching explicit CLI override (`--binary`, `--image`, `--sidecar name=spec`), `<cache_dir>/oci/by-sha/`, `<seed_dir>/<basename>`, and stripping `*/.nemesis-cache/`.
  - Fix orphan `bug.seed.cow.json` cleanup when trimming seeds `>5120 B`.
- **Surgical Monolith Cuts:**
  - Split `crates/nemesis-oracle/src/http_gate.rs` into `http_gate/` (`spec.rs`, `topology.rs`, `runner.rs`, `ledger_driver.rs`, `webhook_driver.rs`, `replay.rs`) with a shared `ServicePodRunner` eliminating Ledger/Webhook duplication.
  - Split `crates/nemesis-oracle/src/engine.rs` into `engine/` (`mod.rs`, `trial.rs`, `sweep.rs`, `search.rs`, `replay.rs`).
- **Day-1 DX, Installer, CI, Action & Hygiene:**
  - Add `[service]` `headers` (with `${ENV}` expansion via `Redactor`) and `setup_cmd` (migrations before workload).
  - Fix `install.sh` (`zstd -dc | tar -xf -`, OS/arch check, `qemu-system-x86_64`/`zstd`/`curl`/`sha256sum` preflights, `$HOME/.local/bin` `PATH` check, resolved tag stamp).
  - Fix `release.yml` (`workflow_dispatch` checks out `inputs.tag`, SHA-pin `actions/checkout`), `nemesis-action/action.yml` (`zstd -dc | tar`, `--check-out`, upload `check.md`/`verdict.json`, matrix-safe artifact names), `ci.yml` (SHA-pin `actions/checkout`, add `install.sh` & `--check-out` verification), `dx.rs` (`python:3.12-slim` instead of Alpine, streaming `oci-import`, `doctor` checks for `zstd`/`docker`/RAM/TCG coverage, unify PR markdown on `TrialVerdict`, repro-mode `inconclusive` -> exit `3`).
  - Delete duplicate `base-ext4-256m.img` builder in `scripts/build-packs.sh`, remove orphaned `garage-2.6.0` seed from `docs/reproducers/` & `verify-week5.sh`, and tighten positioning copy in `README.md`/`docs/WEEK3_HUNT.md` (own rootless microVM crash-consistency CI with exact-disk replay; drop "deterministic DST" and circular "48× DuckDB" overclaims).

---

## Wave 2 (`v0.3`) — Causal Faults, Kernel Attribution & Semantic Verify-Fix

**Goal:** Eliminate ±1–2 block live replay flakiness, resolve the ext4 kernel-quirk question permanently, and automate our #1 real-world bug class.

- `OpMarker` trace events (`nemesis-protocol` v9) + `NbdFaultMatcher` (`WriteShape { after_marker, min_len, max_len, inplace, fua, nth }`, `OffsetRange`, `ContentMagic`, `NBD_CMD_READ` `EIO`, multi-fault schedules) + `EIO` in `HttpFaultsSpec` + `continue_after_fault` in `engine`.
- Rootless guest `FS_IOC_FIEMAP` ioctl + host physical-sector diff automatic `KernelFsQuirk` detector (`[u]` extent + non-zero durable blocks written post-`EIO` -> `Inconclusive(KernelFsQuirk)` vs `[u]` + all-zero -> proven app bug) + `--fs ext4|xfs` (plus Linux 6.12 LTS cross-check).
- Semantic `BarrierAnchor` (`op_idx` window, exhaustive verify-fix replay with zero subsampling) + first-class `nemesis verify-fix <bug.seed> --binary|--image` (hash-locks `nemesis.toml`, rejects `--exact-disk` on write-path fixes).
- Multi-modal `nemesis-search` (CoW amnesia + `FIEMAP`-guided live `WriteEio`/`FlushEio`/`ReadEio`/`Enospc`/`KeepAll`).

---

## Wave 3 (`v0.4`) — Destroy Hardcoded BS & Ship `skills/nemesis/` ICM Skill

**Goal:** Enable any coding agent (or human) to onboard, hunt, or repair **any** Linux repo in `<5 min` with zero LLM code inside `nemesis`.

- `ByoWorkloadDriver`: guest-isolated `workload_cmd` + `verify_cmd` over `nemesis.ctl` (zero host shell hooks) + **3-Part Anti-Tautology Canary** (NBD write/barrier floor + **Blank-Disk Negative Canary** -> `TAUTOLOGICAL_VERIFY_CMD` + host-captured receipt handoff).
- `nemesis scan --json`: `<2 KB` static Rust Persistence Surface Manifest (Dockerfile `VOLUME`/ports, DB drivers, `fsync`/WAL/`persist` sites, routes) preventing 200k-LOC context blowup.
- **DELETE** ~700 LOC of hardcoded stack/Dockerfile/webhook boilerplate in `dx.rs`; **FREEZE** legacy Ledger/Webhook JSON heuristics and custom `targets/*-adapter` pack writing.
- `[[service.mocks]]`: built-in guest loopback chaos server with curated OpenAI/Anthropic/Stripe JSON/SSE presets (`429`, timeouts, mid-SSE drop + crash) and `ExternalSideEffectDivergence` oracle (`External Charges == DB Commits`).
- Ship **`skills/nemesis/`** (open Agent Skill: `SKILL.md` L0 router -> 3 thin `<8k`-token playbooks `onboard`/`hunt`/`repair` + `_shared/patterns/` with 7 `<800`-token L3 bug-class cards from Weeks 2–5 + `ext4-uninit-guard.md` + Edit-Source §6.3 flywheel).

---

## Wave 4 (`v0.5 → v1.0`) — Category Dominance & The 11/10 Showdown

- **`DurabilityBench`**: version-pinned multi-engine storage-fault scoreboard (`FAIL @ vX.Y.Z → PASS @ fixed`) generated directly from `verdict.json` v2.
- **Breakthrough Proofs:** `cockroachdb/pebble` (proving real-kernel `ext4`/`XFS` catches bugs userspace VFS metamorphic DST cannot see) + `temporalio/temporal` (OCI pod + Postgres 18 via BYO-Workload).
- **The Un-Fakeable 11/10 Showdown:** Unmodified stateful OSS repo with non-standard routes -> Agent A (`skills/nemesis/` + `nemesis scan`) onboards, clears Blank-Disk Canary, catches real bug -> Agent B (different model) patches & passes hash-locked `nemesis verify-fix` -> delete all AI agents and prove headless GitHub Actions (`nemesis-action`) catches buggy (`exit 2`) and passes fixed (`exit 0`).
- **Upstream Distribution Moat:** Convert ≥2–3 tier-1 OSS repos to run Nemesis nightly in their own CI.
