# p3-tests — P3 integration / adversarial test suite

Owner: `p3-tests-dev` (shared task `task-27`). Exclusive write scope: `p3/crates/p3-tests/**`
and logs `p3/artifacts/logs/p3-*`.

This crate is a **real-PostgreSQL, store-level adversarial suite** for the P3 reliability
contract (`p3/docs/INTERFACES.md` §0–§4, `p3/sql/001_init.sql`, `p3/crates/p3-core`). It
complements the production crates' unit tests and the `p3-bench` fault campaign with
focused concurrency/fencing/checkpoint/workflow tests, plus an optional real
`p3-node` + `p3-scheduler` process E2E smoke.

**Label: LOCAL / single-host only.** Nothing here is multi-host evidence. The overall P3
verdict remains expected **BLOCKED** (no real 3-host infrastructure / 24h multi-host soak).

## Safety: database isolation

* Only databases whose name starts with **`p3test`** may be touched. The DSN is checked
  before connecting ([`p3_tests::check_dsn_guard`]) and `current_database()` is re-asserted
  after connecting. `p1swarm`, `p2swarm`, `p2control`, `p3swarm`, `p3ha`, `postgres`,
  `template0/1` are refused.
* Default DSN: `postgres://p1@127.0.0.1:55432/p3test_tests?sslmode=disable` — an isolated
  clone created for this crate so it never collides with `p3-store`'s own tests (which
  reset `p3test`). Override with `P3_TEST_DSN` (still guarded, still `p3test*` only).
* Schema is ensured through `PgStore::migrate()` (advisory-locked; **no DDL** when the
  schema is current), so parallel tests never race `AccessExclusiveLock` DDL against live
  queries. No test calls `reset_database()`; every test uses unique workflow/task ids and
  may run concurrently.
* Runtime smoke uses the dedicated DB **`p3test_tests_runtime`** and admin ports
  `19390/19391`; it does not touch `p3swarm`, `p3test`, bench ports or bench binaries.

## How to run

From `p3/` (e.g. `cd p3`):

```powershell
# Default suite: 41 tests, no runtime binaries/ports needed (~6 s wall, includes intentional TTL sleeps)
cargo test -p p3-tests

# Same, serialized (also green; useful for debugging)
cargo test -p p3-tests -- --test-threads=1

# Clippy on this crate incl. tests (-D warnings; --no-deps)
cargo clippy -p p3-tests --all-targets --no-deps -- -D warnings

# Format ONLY this crate (never root `cargo fmt --all`)
cargo fmt -p p3-tests

# Optional real-process runtime E2E (ignored by default)
#   DB:  wsl -d Ubuntu-20.04 -- psql -h 127.0.0.1 -p 55432 -U p1 -d postgres -c "CREATE DATABASE p3test_tests_runtime OWNER p1"
#   Binaries: build with `cargo build -p p3-node -p p3-scheduler` (resolved from ../../target/debug),
#   or set P3_NODE_BIN / P3_SCHEDULER_BIN (a `.runtime-bin/` copy is used if present).
cargo test -p p3-tests --test runtime_smoke -- --ignored --test-threads=1 --nocapture
```

Non-Windows / different PG: set `P3_TEST_DSN` (and for the smoke, edit or export the
constant/`P3_NODE_BIN`/`P3_SCHEDULER_BIN`); default paths assume the audit environment
(WSL PG on `127.0.0.1:55432`, role `p1`).

## Test inventory (default run: 41 tests)

| Test binary | # | Focus |
|---|---|---|
| `src/lib.rs` unit (`dsn_guard_*`) | 1 | DSN safety guard: only `p3test*` non-protected names accepted |
| `tests/core_chain.rs` | 10 | Pure chain invariants: `execute_pure` determinism, resume from every checkpoint step == `execute_pure`, tampered value/step/range rejected by `validate_state`, canonical digests (key-order independent, input/output/state), output shape, 0-step/default/limit payload parsing, `TaskStatus` transition table |
| `tests/db_triggers.rs` | 8 | **Direct SQL, bypassing the store**, proving DB triggers are the final boundary: task token/generation regression + illegal transitions; lease fence mismatch/non-positive TTL/old-token re-insert; result stale-token/mixed-fence/owner/node/lease/generation/identity mismatches leave **no** result or effect row; DB-clock expiry for result+effect; append-only result/effect; effect stale-token/terminal/duplicate-PK; checkpoint fence/next-version/input/workflow/non-RUNNING/blob-digest/immutability/referenced-delete/cleanup guard; workflow transition guard + single aggregate row; **fencing counter** decrement/reset/DELETE/id-rewrite rejected; blob digest formula |
| `tests/store_lease.rs` | 6 | 32-worker concurrent `acquire_lease` on one task → exactly 1 ACTIVE owner, 31 `lease_held` rejections recorded; 24×12 batch race → one winner/task, 264 rejections, unique tokens/lease ids; sequential DB-clock-expiry takeovers → strictly increasing tokens/generation/attempt, old owner renew/mark/acquire rejected; renew validation (wrong owner/node/lease_id/token), LEASED renew, duplicate + 8 concurrent valid renews (lease row `state_version` only), `mark_running` idempotency/wrong-fence; DB-clock expiry: renew after expiry rejected + takeover + old token dead; **client clock +30s/−30s simulated in-process never decides validity** (DB time does), TTL derived from DB `clock_timestamp()`; `expire_leases` + `claimable_tasks` (pending + expired-lease takeover, live lease not claimable), terminal/partial task counts |
| `tests/store_fencing.rs` | 3 | Old token `commit_result_fenced` rejected with **0 rows** in `p3_results`/`p3_side_effect_ledger` + rejection recorded; old/mixed-token `commit_effect_fenced` rejected with 0 effect rows; new owner commits exactly one effective result (digest recomputed, DB row content/digest, result_ref, completed_at, workflow finalize); duplicate same-token commit → `Duplicate` with no extra rows/events/outbox; same-token different output → `ResultConflict`/rejection, original result unchanged; old-token retry after commit rejected; effect idempotency: duplicate → same row, same key different payload/type → `EffectConflict`, new key → new row; effect fence/owner/expiry/terminal rejection; token chains strictly increase and counter never resets/regresses across `migrate`/`health`/`expire_leases`/new tasks with takeover chains |
| `tests/store_checkpoint.rs` | 9 | Save sequence v1..v4 + load state + resume chain `run_from` == `execute_pure` + commit digest; stale `expected_version` → `VersionConflict`; blob content tamper (metadata unchanged) → `checkpoint_corrupt`; content+blob-sha forge vs metadata → corrupt; removed blob → corrupt; task pointer/version mismatch → `checkpoint_version_mismatch`; **task pointer regressed to old checkpoint while newer exists → `checkpoint_version_mismatch`**; each fail-closed case records `op=checkpoint_load`, leaves task RUNNING, and `fail_task_fenced(reason)` → FAILED, no result/effect, FAILED aggregate recomputed; executor version 1.0 vs 2.0 / unsupported 2.0 / executor type mismatch → `executor_version_incompatible`; input-digest and workflow tamper → `input_mismatch`; concurrent save race on same version → one wins, one `VersionConflict`, winner's row/blob/state loadable; old owner save after takeover rejected; new owner resumes old owner's checkpoint and completes; cancelled task → `task_cancelled` (load/save/commit/fail all rejected), FAILED/SUCCEEDED load rejected; cleanup blocked while ACTIVE lease (`CleanupBlocked`), keeps current + latest with `keep_latest=true`, deletes only non-current with `false`, `CHECKPOINTS_CLEANED` event, preserved current resume works after cleanup; invalid state/tampered value/step>N/malformed/wrong expected_version/LEASED-task save rejected with rejection evidence |
| `tests/store_workflow.rs` | 4 | Partial states: pending → leased/running → succeeded, `finalize_workflow_if_complete` returns `None` until all terminal; SUCCEEDED aggregate = `sha256_value([{task_id, output_digest}...] sorted)` recomputed from stored results; summary/result fields; idempotent finalize (no extra rows/events/outbox); per-task event order `ACQUIRED → STARTED → RESULT_COMMITTED`; outbox 3 result + 1 workflow rows, publish accounting, `list_pending_outbox`; duplicate same-token commit after finalize → `Duplicate`; FAILED aggregate: old-token `fail_task_fenced` rejected + recorded, new-owner fail → FAILED, no result/effect, repeated/old fails rejected, `task_terminal` rejection, FAILED aggregate recomputed, only succeeded task has result, 2 TASK_FAILED events; CANCELLED workflow: succeeded task preserved, RUNNING/PENDING cancelled, lease EXPIRED, `TASK_CANCELLED`×2 + `WORKFLOW_CANCELLED` + `WORKFLOW_FINALIZED`, CANCELLED aggregate; idempotent cancel keeps original reason/events; cancel after failure → final status **FAILED** (for `failed_count>0`) with correct counts/aggregate; rejection evidence via `list_rejections_for*` (all 8 ops, reasons, caller fields, ordering); event fence/owner/node/lease consistency; query/export helpers (`list_results*`, `list_effects*`, `get_effect_by_key`, `list_checkpoints*`, `list_leases`, `list_events*`, `list_tasks_by_status`, `task_counts`, `workflow_counts`) cross-checked against raw SQL |
| `tests/runtime_smoke.rs` (`#[ignore]`) | (1) | Real `p3-node` + `p3-scheduler` processes vs store on `p3test_tests_runtime`: 4 checkpointable tasks (steps 4/3/5/2, 20 ms delay), node with 2 agents, single scheduler; workflow auto-finalizes SUCCEEDED; results == `execute_pure`; 14 checkpoints (one per step) with chain-valid state/blob/digest and same token as result; leases EXPIRED; event chain + outbox + registry/node/scheduler rows; clean run has zero rejections for the tasks |

## Results (local, 2026-12-20)

| Run | Command | Result |
|---|---|---|
| Default #1–#3 | `cargo test -p p3-tests` | **41 passed, 0 failed** each (before runtime_smoke existed: 1 lib + 10 core_chain + 8 db_triggers + 9 store_checkpoint + 3 store_fencing + 6 store_lease + 4 store_workflow) |
| Default stability #4–#6 | `cargo test -p p3-tests` ×3 back-to-back | **41 passed, 0 failed, 1 ignored** each (same breakdown; `runtime_smoke` ignored by design) |
| Default #7 (post-clippy fix) | `cargo test -p p3-tests` | **41 passed, 0 failed, 1 ignored** |
| Clippy | `cargo clippy -p p3-tests --all-targets --no-deps -- -D warnings` | clean (exit 0; only the workspace manifest's unused `async-nats` warning, not from this crate) |
| Runtime E2E #1 | `cargo test -p p3-tests --test runtime_smoke -- --ignored --test-threads=1 --nocapture` | **1 passed** (4 tasks / 14 steps / 14 checkpoints; 448 ms; `RUNTIME_SMOKE_OK … LOCAL_MULTI_PROCESS single-host`) |
| Runtime E2E #2 | same, against `target/debug` binaries | **1 passed** (4 tasks / 14 steps / 14 checkpoints; 446 ms) |
| Fmt | `cargo fmt -p p3-tests` (+ `--check` green) | applied to this crate only |

Logs (in `p3/artifacts/logs/`): `p3-integration-tests-run1.log`, `p3-integration-tests-run2.log`,
`p3-integration-tests-final.log` (three stability runs), `p3-integration-tests-run-final.log`
(post-clippy final run), `p3-integration-tests-clippy.log`, `p3-runtime-smoke.log`,
`p3-runtime-smoke-run2.log`, `p3-runtime-smoke-node.log`, `p3-runtime-smoke-scheduler.log`.

Runtime smoke binaries are resolved from `P3_NODE_BIN` / `P3_SCHEDULER_BIN`, else a
`.runtime-bin/` copy if present, else `p3/target/debug/p3-node.exe` + `p3-scheduler.exe`
(both E2E runs above passed; the second used `target/debug` explicitly). E2E evidence is
stored in the dedicated `p3test_tests_runtime` DB (truncated at the start of each smoke run).

## Real defects / gaps found and reported

1. **Fencing counter could be reset/regressed via direct SQL** (medium, DB-level gap).
   `p3_fencing_counter` only had `CHECK (value >= 0)`: `UPDATE p3_fencing_counter SET value = 0`
   (with value>0) and `DELETE`+re-insert succeeded, contradicting "p3_fencing_counter never
   resets"/DB-enforced monotonicity. Reported with a concrete `p3_fencing_counter_guard`
   trigger; **accepted by lead and applied** to `p3/sql/001_init.sql` and `p3test`/
   `p3test_tests`/`p3swarm`. `db_triggers::fencing_counter_cannot_regress_or_reset_via_direct_sql`
   asserts decrement, reset-to-0, DELETE and id-rewrite are rejected and the counter never
   drops below the last issued token. (Needs the updated schema to be present; `p3test_tests`
   and the runtime DB have it.)
2. **Stale checkpoint pointer after a newer checkpoint exists was loadable** (high for
   fail-closed checkpoint contract). With task pointer manually regressed from v2→v1 while
   immutable v2 remained, `load_checkpoint` returned old v1 without error/rejection.
   Reported to `p3-store-dev`; **fixed** by checking `max(checkpoint_version)` against the
   task pointer → `CheckpointErrorCode::VersionMismatch`
   (`checkpoint_version_mismatch`, `op=checkpoint_load`). Covered by
   `store_checkpoint::task_pointing_at_old_checkpoint_after_newer_exists_fails_closed`
   (passes against current source; normal loads unaffected).
3. **Event-name inconsistency (reported, coordination item, not a test failure)**: the store
   emits `ACQUIRED` / `TAKEOVER` / `RENEWED` / `STARTED` (per INTERFACES and
   `p3-store/README.md`) while `p3-bench`'s direct-SQL fault operations emit
   `LEASE_ACQUIRED` / `TASK_STARTED`. Reported to store-dev/lead; bench asked to align.
   This suite asserts the store constants.
4. Non-defects surfaced while testing: `renew_lease` bumps the **lease row's**
   `lease_state_version` (task `state_version` unchanged) — tests assert both;
   `list_tasks_for_workflow` is ordered by `task_id`, not creation order; `WORKFLOW_FINALIZED`
   events carry `workflow_id` with `task_id = NULL`.
5. Test-infrastructure issues fixed in this crate (not product defects): (a) applying full
   DDL per test in parallel deadlocked (`AccessExclusiveLock` vs live queries) — schema
   setup now delegates to the store's advisory-locked, current-schema-aware `migrate()`,
   which issues no DDL when current; (b) two assertions used **global** outbox counts
   (`SELECT count(*) FROM p3_outbox` / `outbox_counts().pending` exact delta), which flaked
   once when parallel tests committed results between snapshots — both were changed to
   task/workflow-scoped counts plus monotonic/accounting invariants, and 4 full parallel
   runs were green afterwards; (c) TTL sleeps were given generous margins.

No defects were found in the core lease/fencing/result/effect/checkpoint/workflow behavior
once (1) and (2) were fixed: all adversarial assertions pass.

## Notes / limits

* All tests are single-host against WSL2 PostgreSQL on `127.0.0.1:55432`; runtime smoke is
  `LOCAL_MULTI_PROCESS` (one node process + one scheduler process). This is **not**
  multi-host, network-partition, real host clock-skew, or HA evidence (those are BLOCKED /
  covered separately by bench/HA-lab/verifier).
* Client clock offsets in `store_lease` are simulated in-process (computed shifted
  timestamps compared against DB-derived `lease_until_ms`); the host clock is never changed,
  and the store takes no client timestamp parameter — DB `clock_timestamp()` is authoritative.
* Counter-adjacent assertions are written as monotonic lower bounds because other tests and
  test binaries may legitimately increment the shared counter in parallel. Per-task counts
  (leases, results, effects, checkpoints, events, rejections, outbox rows keyed by unique
  task/workflow ids) are exact.
* `reset_database()` guard behavior (`p3test*` only, protected DBs refused) is owned/tested
  by `p3-store`; this suite verifies it indirectly by never calling any reset and by the
  local DSN guard tests.
