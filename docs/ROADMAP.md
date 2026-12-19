# Nemesis × ICM Roadmap (v0.2 → v1.0)

This roadmap captures the 4-wave architecture fusing **Nemesis** (a 100% deterministic, offline, rootless Linux microVM crash-consistency engine in Rust) with **ICM** (Interpretable Context Methodology — folder- and contract-based context scoping as an optional external Agent Skill, zero LLM code inside `nemesis`).

## Guiding Architectural Principles

1. **Zero LLM code inside Rust.** The `nemesis` CLI and headless GitHub Action (`nemesis-action`) stay 100% deterministic, offline, zero-API-key, zero-false-positive systems engineering.
2. **Zero ICM pollution in target repos.** Target repos commit only `nemesis.toml` + `.github/workflows/nemesis-gate.yml`. Ephemeral agent runs live strictly inside gitignored `.nemesis-cache/runs/<git-sha>-<config-sha>/`.
3. **Rust IS `_tools/`.** No Python runtime dependency bolted onto a static musl binary: `nemesis --check-out check.md` emits the exact ICM `pass` / `fail: <kind>: <reason>` gate natively, and `nemesis scan --json` emits a `<2 KB` static Persistence Surface Manifest.
4. **Sealed, non-vacuous verdicts.** Every `PASS` is minted through one `TrialVerdict` / `CoverageProof` contract enforcing zero NBD evictions/drops, non-zero workload writes/barriers, fired faults, topology/accel parity, and (for BYO workloads) a mechanical **Blank-Disk Negative Canary** (`TAUTOLOGICAL_VERIFY_CMD`).
5. **Security & anti-reward-hacking.** BYO `workload_cmd`/`verify_cmd` run strictly inside the network-isolated guest microVM over `nemesis.ctl` (zero host shell hooks in `nemesis.toml`), every external sink passes through a single-boundary env-taint `Redactor`, and `nemesis verify-fix` hash-locks `nemesis.toml` and forbids `--exact-disk` on write-path fixes.

---

## Wave 1 (`v0.2`) — Sealed Truth, Portability, Redaction & Clean Cuts *(SHIPPED: `2f6a129`)*

**Goal:** Turn `nemesis` into an unbreakable, zero-secret, non-vacuous ICM `## Check` engine with portable seeds and clean module boundaries.

- **Shipped:** NBD store hardening (`reset_to_durable` clears barriers, `trace_events_dropped`, FUA barrier capture), non-root `FillDisk` (`f_bavail`), locked `SCHEMA_VERSION = 2` (v1 back-compat), sealed `TrialVerdict` / `CoverageProof` / private `PassProof`, native `--check-out check.md` (`<=6144 B`), unified env-taint `Redactor`, content-addressed `ArtifactResolver`, `[service]` `headers` + `setup_cmd`, and CI/installer/Action hardening. *(Monolith split of `http_gate.rs` and `engine.rs` deferred cleanly to Wave 3 Phase 1.)*

---

## Wave 2 (`v0.3`) — Causal Faults, Kernel Attribution & Semantic Verify-Fix *(SHIPPED & AUDITED: `b0b914b`, `0382a70`)*

**Goal:** Eliminate ±1–2 block live replay flakiness, resolve the ext4 kernel-quirk question permanently, and automate our #1 real-world bug class.

- **Shipped:** `PROTOCOL_VERSION = 9` (`OpMarker`, `MarkerFence`, `FsHealthInfo`, read-only `FS_IOC_FIEMAP` with `O_NOATIME` dir walk), causal `NbdFaultMatcher` (`NthCmd`, `WriteShape`, `OffsetRange`, `ContentMagic`, `FlushAfterMarker` + `before_marker` disarm + RFC zero-payload `NBD_CMD_READ` EIO), rootless deterministic `base-xfs-320m.img` + `--fs ext4|xfs` + case-insensitive XFS klog health, 7-row `attribute_fiemap_quirk()` over `pre_amnesia_durable` (advisory Row 1 advising `--fs xfs`, never silently suppressing violations), persisted `continue_after_fault` ambiguity (`ambiguous_op_indices`), first-class anti-cheat `nemesis verify-fix` (`verify_policies` superset, `shift_invariant_policy_seed`, Tier 0–4 window + Tier 5 remaining barriers zero-subsampling, `TARGET_VARIANT_MISMATCH`, mandatory v2 `workload_sha256`, fail-closed `config_sha256`, `--expect-seed-sha256`, Line-2 `seed_sha256:` in `check.md`, pre-parse secret redaction, SIGINT/SIGTERM/panic `check.md` invalidation), multi-modal Cost-Aware UCB1 `nemesis-search` (mapped-only FIEMAP + real VM boot accounting + observed-outcome novelty), and `THIRD_PARTY_NOTICES.txt` + CI parity gate.

---

## Wave 3 (`v0.4`) — Zero-Hardcoded Generalization, Declarative Mocks & `skills/nemesis/` *(SHIPPED & AUDITED)*

**Goal:** Enable any coding agent or human to onboard, hunt, and prove crash-consistency fixes on **any** stateful Linux repo (HTTP, gRPC, queues, worker daemons, multi-container OCI pods, or non-HTTP CLI/embedded DBs) in `<5 min`, with **zero hardcoded stacks/vendors/LLM code inside Rust**.

### Locked Technical Specifications

1. **Clean Monolith Split (Phase 1 — zero behavior diff):**
   - Split `crates/nemesis-oracle/src/engine.rs` (~5.4k LOC) into `engine/{mod,common,recovery,trial,replay,sweep,search,tests}.rs`.
   - Split `crates/nemesis-oracle/src/http_gate.rs` (~5.5k LOC) into `http_gate/{mod,spec,topology,runner,ledger_driver,webhook_driver,byo_driver,mocks,replay,tests}.rs`, extracting a shared `ServicePodRunner` + `ServiceWorkloadDriver` trait across frozen Ledger, frozen Webhook, and new BYO (~1.9k LOC duplication removed; 100% `lib.rs` re-export compatible).

2. **Unified `PROTOCOL_VERSION = 10` & Guest Streaming/Mock Primitives (Phase 2 — one guest rebuild, 2× bit-identical):**
   - `ContainerSpec.idle_init: bool`: for `oneshot = true` OCI targets (including distroless/scratch without `sleep`), PID-1 `mini_init` idles on signal wait keeping overlayfs + `/mnt/data` bind mounts alive for `setns` exec.
   - `GuestRequest::RunCommand { target: Guest | Container(name), argv, env, receipt_content, ambiguous_content, watch_receipt_read, stream_markers, marker_fault_actions, timeout_ms }` + `GuestRequest::CmdMarkerAck { req_id, seq }` + `GuestResponse::{CmdStreamEvent, CmdResult { ..., receipt_opened, timed_out }}`:
     - Switch `--container-exec` from stdin JSON to a `0o600` payload file arg (unlinked on read) freeing child stdin; `poll(2)` `stdout`, `stderr`, and `ctl_read` concurrently (zero deadlock).
     - `marker_fault_actions` runs `FillDisk` synchronously inside guest on marker ordinal `k` (zero RTT race).
     - `inotify_add_watch(receipt_path, IN_OPEN)` inside the execution mount namespace verifies `receipt_opened == true`.
     - Bounded output caps (`256 KiB` stdout / `64 KiB` stderr / `16 KiB` line / `4096` receipts, fail closed -> `HarnessError`).
   - Guest loopback chaos server (`crates/nemesis-guest-agent/src/mock_server.rs`): pure-Rust `std::net::TcpListener` on `127.0.0.1:<port>` (shared netns with `ManagedService` and `ManagedContainer`, zero admin/reset HTTP route), controlled via `GuestRequest::{MockStart, MockDrain, MockStop}` -> `GuestResponse::{MockStarted, MockLog, MockStopped}`.

3. **Generic `[workload.byo]` + Causal Marker/Receipt Protocol + 4-Part Anti-Tautology Canary (Phase 3):**
   - `[service]`: make `port: Option<u16>` and `health: Option<String>` optional (back-compat for legacy Ledger/Webhook); add `oneshot: bool = false`; allow `setup_cmd` on both OCI and binary/pack targets.
   - `[workload.byo]` (mutually exclusive with Ledger/Webhook; hash-locked in `config_sha256` & `workload_sha256`): `workload_cmd = [...]` (direct `execve`, zero `/bin/sh` assumption), `verify_cmd = [...]`, `exec_in = "auto"|"guest"|"<container>"`, optional `scripts_dir` packed into a separate `MS_RDONLY` tools bundle locked by `byo_scripts_sha256` (defeats script-inside-image smuggling on `verify-fix`), `min_receipts >= 1`, `min_nbd_writes >= 1`, `min_barriers >= 1`, `pre_crash_verify = true`, `workload_timeout_ms`, `verify_timeout_ms`, `env`.
   - `[faults]`: add `eio_at_marker: Option<String>` (default `disk_eio` arms on `byo_op:<k>`, disarms on `after_byo_op:<k>`).
   - **Universal stdout line protocol (opaque UTF-8, zero JSON/HTTP assumption):**
     - `NEMESIS_MARKER <id>` / `NEMESIS_MARKER_SYNC <id>` (host stamps `<id>` + alias `byo_op:<k>` on NBD; `_SYNC` awaits host `OK\n` on stdin for strict happens-before on fast local DBs).
     - `NEMESIS_RECEIPT <id> <opaque_payload>` (host captures in RAM, never writes `/mnt/data`, auto-advances marker to `after_<id>` + `after_byo_op:<k>`).
     - `NEMESIS_AMBIGUOUS <id> <opaque_payload>` (marks fault-uncertain ops).
   - **Recovery handoff:** Host slices strictly committed prefix (`receipt.trace_seq <= barrier.trace_seq_before_flush`), writes `0o444` RAM tmpfs files (`NEMESIS_RECEIPT`, `NEMESIS_AMBIGUOUS`, `NEMESIS_RECEIPT_COUNT`, `NEMESIS_AMBIGUOUS_COUNT`, `NEMESIS_DATA`, `NEMESIS_TARGET_HOST`, `NEMESIS_TARGET_PORT`, `NEMESIS_SEED` — zero canary flags ever exposed). For daemon targets (`oneshot = false`), `workload_cmd` runs without direct `/mnt/data` write dependency; for embedded/CLI targets (`oneshot = true`), it receives `NEMESIS_DATA=/mnt/data`.
   - **4-Part Anti-Tautology Canary (wired into sealed `CoverageProof`/`CoverageRequirements`):**
     1. *Live Intact Check (`pre_crash_verify = true`, when `faults_injected == 0`):* Intact post-workload + real receipts -> MUST exit `0` (catches always-fail scripts).
     2. *Pre-Workload Blank-Disk Canary (`TAUTOLOGICAL_VERIFY_CMD`):* Fresh Recovery VM on `post_setup_snapshot` (schema exists, 0 workload writes) + Boot-1's real receipts -> MUST exit `1..=125` (`0` -> `Inconclusive` exit `3`; `126/127` -> `HarnessError` exit `1`). Re-runs on every `verify-fix`.
     3. *Zero-Boot Phantom-Receipt Canary:* Runs on live Boot-1 right after `pre_crash_verify` with `real_receipts + 1 synthetic phantom ID` -> MUST exit non-zero (kills `count > 0` receipt-ignoring checks for 0 extra boots).
     4. *Receipt-Open & NBD Floors:* Requires `receipt_opened == true` (`inotify` `IN_OPEN`, else `RECEIPT_NOT_READ`), `nbd_writes_workload >= min_nbd_writes` post-setup/pre-`FillDisk`, and `barriers_captured >= min_barriers` on `Pass` (`post_workload_cut` still runs with 0 barriers so zero-fsync apps fail with exit `2`).
   - **Wave 2 integration:** `CausalTarget::Byo(usize)`, `ViolationKind::VerifyCmdFailed`, `BarrierAnchor`, `--fs ext4|xfs`, FIEMAP forensics, `--exact-disk` replay (`<5 KB` seed cap), and anti-cheat `nemesis verify-fix`.

4. **Declarative `[[service.mocks]]` Chaos Server + Data-Only Presets + `ExternalSideEffectDivergence` (Phase 4):**
   - **100% generic declarative runtime** (`mock_server.rs` has ZERO vendor-specific code paths): `name`, `port` (`0` = auto `18000..18999`), `hosts`, `side_effect`, `dedup_by_effect_id`, `effect_id_header`, `effect_id_json`, `default_status`, plus ordered `[[service.mocks.rules]]` (`id`, `method`, `path` exact/prefix, `headers`, `json_match` dot-path, `on_call` `all|first|nth:N|every:N|range:A..=B`, `status`, `body` with `{{seq}}`/`{{effect_id}}`, `sse_chunks`, `commit_before_fault`, `fault = none|status:C|delay_ms:M|timeout_hang|reset_before_headers|drop_after_bytes:N|sse_drop_after_chunk:N`).
   - **Data-only ergonomics upgrade:** Optional `preset = "stripe" | "openai-sse" | "anthropic-sse"` in `pack.rs` expands pure static data into the exact same generic `MockRule` structs (overridable by custom rules; zero custom vendor logic in the server).
   - Auto-injects `NEMESIS_MOCK_<UPPER>_URL=http://127.0.0.1:<port>` + `/etc/hosts` aliases; hash-locked into `config_sha256` & `workload_sha256`.
   - **Independent failure domain & oracle (`http_gate/mocks.rs`):** Mock effect ledger stays off `/mnt/data` NBD (metadata-only `MockEffectRecord`, max 4096 entries, secret-safe, stamped with active `OpMarker`). Host drains Boot-1 `pre_crash_effects` (sliced by barrier `marker_id` for CoW sweeps), re-seeds Boot-2 via `MockStart { seed_effects }`, and reconciles `E_ext` vs post-crash `E_db` (`$NEMESIS_EFFECTS_OUT` JSON `{"committed_effects":[{"mock","effect_id"}]}`):
     - **Duplicate** (`ext_count(id) > 1` or `|E_ext| > ops_attempted`), **Orphan** (`id ∈ E_ext \ E_db`, incl. `commit_before_fault` + SSE/TCP drop + crash), **Phantom** (`id ∈ E_db \ E_ext`) -> `ViolationKind::ExternalSideEffectDivergence` (exit `2`).
     - Anti-vacuity (`Inconclusive`, exit `3`): `MOCK_UNUSED`, `MOCK_FAULT_NEVER_FIRED`, `MOCK_LOG_OVERFLOW`.

5. **Language-Agnostic `nemesis scan --json`, Scan-Powered `nemesis init` + `dx.rs` Diet, & `skills/nemesis/` (Phase 5):**
   - **`nemesis scan --json` (`crates/nemesis-cli/src/scan.rs`, `<200ms`, hard `<=2048 B`):** Stdlib sorted iterative DFS (zero framework lists; skips binaries/`>256 KiB`/build dirs; `150ms` soft budget), extracting `manifests`, `containers` (`Dockerfile*` `FROM`/`EXPOSE`/`VOLUME`/`CMD` scrubbed via `Redactor`), `compose_services`, `entrypoints`, `migrations`, `storage_signals`, `sync_sites` (`file:line:token`), `api_files`, and `external_hints` (env key names only, never `.env` values), with deterministic ranking + progressive shedding (`truncated: true` if shed).
   - **`dx.rs` diet (`-485 LOC`) + scan-powered `nemesis init`:** Delete `DetectedStack`, brittle Python/Node/Rust/Go stack heuristics, generated `.nemesis/Dockerfile` templates, and hardcoded Ledger/Webhook init scaffolding. Wire a slim 2-mode `nemesis init` (`--container` vs `--binary`) directly to `scan::scan_repo()` so humans still get detected `Dockerfile`, `port`, `VOLUME`, or binary path pre-filled into a working starter BYO `nemesis.toml` + starter script + universal workflow. Keep `run_doctor`, ELF `PT_INTERP` check, and redacted PR markdown renderers.
   - **Ship `skills/nemesis/` (`<6.5k tok/step` max):**
     - `skills/nemesis/SKILL.md` (L0 router, `<=60` lines / `<600 tok`)
     - `skills/nemesis/playbooks/{onboard,hunt,repair}.md` (`<1.8k tok` each)
     - `skills/nemesis/_shared/learning-loop.md` (Edit-Source §6.3 post-PASS card updates)
     - `skills/nemesis/_shared/patterns/{INDEX.md, ext4-uninit-guard.md, in-place-multipage-torn.md, atomic-rename-dir-sync.md, checkpoint-truncate-order.md, swallowed-fsync-eio-compact.md, fsyncgate-errseq-poison.md, init-and-zero-pad-recovery.md, idempotency-and-side-effects.md}` (`<800 tok` each)
     - `skills/nemesis/_shared/mocks/{stripe,openai-sse,anthropic-sse}.toml` (declarative reference templates)
     - Zero target-repo pollution: ephemeral agent runs stay strictly inside gitignored `.nemesis-cache/runs/<git-sha>-<config-sha>/`.

6. **Live KVM End-to-End Proofs & ICM Sync (Phase 6):**
   - Full `cargo clippy --locked --workspace --all-targets -- -D warnings`, workspace tests, `verify-week6.sh` regression parity, guest double-build bit-reproducibility, plus live KVM E2E proofs for: (a) OCI service BYO, (b) non-HTTP `oneshot = true` embedded/CLI BYO on `ext4` + `xfs` with `disk_eio`, (c) 4-part Canary rejecting `verify_cmd = ["true"]` (`TAUTOLOGICAL_VERIFY_CMD`), `count > 0` phantom-ignoring verifier, and `RECEIPT_NOT_READ`, (d) declarative `[[service.mocks]]` SSE-drop + double-charge catching `ExternalSideEffectDivergence`, and (e) anti-cheat `nemesis verify-fix` locking `byo_scripts_sha256` + `config_sha256`.

---

## Wave 4 (`v0.5 → v1.0`) — Category Dominance & The 11/10 Showdown

- ✅ **The Un-Fakeable 11/10 Showdown *(DONE on unmodified `Nukesor/pueue v4.0.5`)*:** Agent A (`skills/nemesis/` + `nemesis scan`) onboarded a non-HTTP Unix-socket Rust daemon + CLI, cleared the 4-part anti-tautology canary, and caught real data loss on `ext4` (`2.06s`) and `XFS` (`3.50s`); blind Agent B diagnosed and fixed `InternalState::save` + bootstrap durability and passed hash-locked `nemesis verify-fix` (`exit 0`, `37/37` crash states on `ext4`, `25/25` on `XFS`); headless zero-AI `nemesis gate` verified `exit 2` (buggy) → `exit 0` (fixed) on both filesystems. All 5 live-discovered CLI/ICM friction fixes landed in `adb2cc5`..`f54365f`.
- ⬜ **`DurabilityBench` *(Next after `v0.4.0` launch)*:** version-pinned multi-engine storage-fault scoreboard (`FAIL @ vX.Y.Z → PASS @ fixed`) generated directly from `verdict.json` v2 over committed `<5 KB` seeds.
- ⬜ **Breakthrough Proofs:** `cockroachdb/pebble` (proving real-kernel `ext4`/`XFS` catches bugs userspace VFS metamorphic DST cannot see) + high-value OCI pod targets.
- ⬜ **Upstream Distribution Moat:** Convert ≥2–3 tier-1 OSS repos to run `nemesis-action` nightly in their own CI.
