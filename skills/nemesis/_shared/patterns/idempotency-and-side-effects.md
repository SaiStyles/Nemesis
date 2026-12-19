# Pattern: Idempotency & External Side-Effect Divergence (`idempotency-and-side-effects.md`)

## Signature
- `ViolationKind::ExternalSideEffectDivergence` (exit `2`) when `[[service.mocks]]` is enabled:
  - **Duplicate:** `ext_count(effect_id) > 1` or anonymous calls exceed `ops_attempted` (e.g., app retried a payment/LLM call without a deterministic idempotency key after TCP drop or crash).
  - **Orphan (`E_ext \ E_db`):** External mock committed the side effect (`commit_before_fault = true`), then dropped the response (`drop_after_bytes` / `sse_drop_after_chunk`) or the app crashed before committing local DB state.
  - **Phantom (`E_db \ E_ext`):** Local DB claims an effect completed that the external mock never committed.

## Root Mechanism
Distributed state across a local disk (`/mnt/data`) and an external HTTP/SSE API cannot be made atomic in one step. Calling an external side-effecting API *before* persisting durable intent (or calling it without a deterministic `Idempotency-Key` / `effect_id`, or crashing mid-SSE stream before checkpointing state) creates an unrecoverable split between the external ledger and local storage.

## How Nemesis Catches It
- Runs a pure-Rust loopback chaos server (`127.0.0.1:<port>`) outside `/mnt/data` (independent failure domain).
- Commits the mock side effect, injects `drop_after_bytes:N` or `sse_drop_after_chunk:N` (TCP `SO_LINGER(0)` RST), crashes the VM, re-seeds the mock ledger on Boot-2 (`MockStart { seed_effects }`), and reconciles `E_ext` against `$NEMESIS_EFFECTS_OUT` (`E_db`).

## Root-Cause Fix (Transactional Outbox + Deterministic Idempotency)
1. **Persist intent FIRST (durably `fsync`ed):** Write `(effect_id, status='PENDING', payload)` to local storage BEFORE making the external HTTP/SSE call.
2. **Send deterministic `Idempotency-Key`:** Derive `effect_id` deterministically from the durable intent row (never random UUID generated per HTTP retry!) and send it on every attempt.
3. **Reconcile on recovery:** On restart, scan `status='PENDING'` rows; re-query or idempotently replay against the external API (which deduplicates by `effect_id`) and atomically mark `status='COMMITTED'` locally.
4. **Streaming/LLM checkpoints:** Persist tool-call / billing / completion intent before firing side effects; treat mid-stream TCP RST as `AMBIGUOUS` requiring reconciliation, not blind duplication.

## False-Fix Trap
- Caching idempotency keys only in process RAM: a crash wipes RAM and Boot-2 generates a fresh key, immediately double-charging on retry.
