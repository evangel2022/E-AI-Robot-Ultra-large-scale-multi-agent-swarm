# p3-store — authoritative leases, fencing, checkpoints and fenced result/effect boundary

Rust/PostgreSQL (tokio-postgres + deadpool) implementation of `p3/docs/INTERFACES.md` §2.
All lease/fence validity is decided by **PostgreSQL `clock_timestamp()`**; fencing
tokens come from `p3_fencing_counter.value` incremented in the same transaction as
the lease grant. DB triggers in `p3/sql/001_init.sql` are the final boundary.

```
p3/sql/001_init.sql          embedded schema (16 tables, guard triggers)
src/types.rs                 public types + StoreError + row mappers
src/lib.rs                   PgStore::connect/migrate/reset/health/meta/outbox + retry helpers
src/registry.rs              nodes, agents, schedulers, heartbeats, stale detection
src/workflow.rs              create/list/counts/cancel/finalize + aggregate digest
src/lease.rs                 acquire/renew/mark_running/release/expire/checkpoints/result/effect/fail
src/queries.rs               get/list exports (tasks, results, checkpoints, blobs, effects, events, rejections)
tests/store_tests.rs         p3test integration + concurrency/fencing/checkpoint tests
```

## Quick start

```rust
use p3_store::{PgStore, TaskSpec, DEFAULT_TEST_DSN};
use serde_json::json;

let store = PgStore::connect(&std::env::var("P3_STORE_TEST_DSN")
    .unwrap_or_else(|_| DEFAULT_TEST_DSN.to_owned()))?; // sync, returns Result<PgStore, StoreError>
store.migrate().await?;               // idempotent; no DDL when schema already present
store.reset_database().await?;        // ONLY p3test* ; fresh counter=0
store.reset_for_benchmark().await?;   // ONLY p3swarm/p3ha ; fresh counter=0

let wf = store.create_workflow("wf-1", "demo", &[TaskSpec::new("t-1", json!({"steps": 3, "base": 1}))]).await?;
let grant = store.acquire_lease("t-1", "agent-1", "node-1", 3000).await?;
let grant = store.mark_running("t-1", grant.lease_id, "agent-1", "node-1", grant.fencing_token).await?;
// ... save_checkpoint / load_checkpoint ...
let outcome = store.commit_result_fenced("t-1", grant.lease_id, "agent-1", "node-1",
    grant.fencing_token, &p3_core::execute_pure("t-1", &json!({"steps": 3, "base": 1})), None).await?;
```

* **Env / DSN**: `P3_STORE_TEST_DSN` for tests (default `postgres://p1@127.0.0.1:55432/p3test?sslmode=disable`).
  `DEFAULT_DSN` is `p3swarm`. `P3_STORE_TEST_DSN` may point at a `p3test*` clone.
* `PgStore` is `Clone + Send + Sync`; `connect` builds a lazy deadpool pool (≤16, wait 30s,
  connect timeout 10s). `migrate()` is **not** called by `connect`.
* `PgStore::pool() -> &deadpool_postgres::Pool` for read-only custom SQL / stats; `dsn()`, `health()`, `schema_ready()`.
* Test DB policy: `reset_database()` guard = `current_database()` must start with `p3test`
  (`p3test`, `p3test_tests`, `p3test_runtime`, ...). `reset_for_benchmark()` guard =
  only `p3swarm` or `p3ha`. Everything else (incl. `p1swarm`, `p2swarm`, `p2control`) is refused
  before any DDL/truncate. `reset_*` is the only store code that resets the counter (to 0 for a
  **fresh run/test**); never call it mid-run. The reset truncates all 16 P3 tables, restarts
  identity sequences and re-seeds `p3_fencing_counter(id=1,value=0)`.

Calling convention: every `*_fenced` method takes `(task_id, lease_id, owner_agent, owner_node, fencing_token, ...)`.
Timestamps returned are **i64 epoch milliseconds derived from DB timestamps**; client clock is never an input.

## Error taxonomy — `StoreError` (src/types.rs)

Variants (see rustdoc for fields): `Config`, `Build`, `Pool`, `Postgres`, `ResetGuard`, `NotFound`,
`AlreadyExists`, `Invalid`, `Serialization`, `RetriesExhausted`, `LeaseHeld{task_id,owner,lease_until_ms,detail}`,
`LeaseLost{task_id,reason,detail}`, `LeaseExpired{task_id,lease_until_ms,now_ms}`,
`FencingRejected{task_id,reason,detail}`, `TaskTerminal{task_id,status}`,
`Checkpoint{task_id, code: CheckpointErrorCode, detail}`, `VersionConflict{task_id,expected,current}`,
`ResultConflict{task_id,detail}`, `EffectConflict{task_id,detail}`, `CleanupBlocked(String)`,
`UnknownStatus(String)`.

Helper predicates / accessors:

| helper | meaning |
|---|---|
| `is_lease_held()` | `acquire_lease` lost a race (live lease exists). Scheduler: count conflict, continue. |
| `is_lease_lost()` | worker must **stop** (lease lost/expired, stale fence, terminal task). Do NOT call `fail_task_fenced`. |
| `is_fencing_rejected()` | stale/old token or fence mismatch; rejection recorded; nothing committed. |
| `is_lease_expired()`, `is_task_terminal()`, `is_task_cancelled()` | specific cases |
| `is_checkpoint_failure()` | fail-closed checkpoint failure (`Checkpoint` or `VersionConflict`) |
| `checkpoint_failure_reason() -> Option<&'static str>` | `checkpoint_missing` / `checkpoint_corrupt` / `checkpoint_version_mismatch` / `executor_version_incompatible` / `input_mismatch` / `task_cancelled` / `checkpoint_task_state_invalid` / `checkpoint_state_invalid` |
| `reason() -> Option<&str>` | rejection/log reason string |
| `is_transient()`, `is_retryable_transaction()` | pool/connection errors, `40001`/`40P01` etc. |
| `sqlstate()`, `is_unique_violation()`, `is_foreign_key_violation()`, `is_check_violation()`, `is_not_found()` | SQL classification |

**Node error handling contract** (p3-node):
* `acquire_lease` -> `Err(e) if e.is_lease_held()`: normal scheduler race, continue.
* `renew_lease` / `mark_running` / `save_checkpoint` / `commit_result_fenced` / `commit_effect_fenced` / `fail_task_fenced`:
  `e.is_lease_lost() || e.is_fencing_rejected()` -> stop worker, do NOT fail the task, do NOT retry with the old token.
* `load_checkpoint` -> `Err(e)`:
  * `e.is_task_cancelled()` (reason `task_cancelled`) -> stop without failing the task.
  * other `e.checkpoint_failure_reason()` (e.g. `checkpoint_corrupt`, `executor_version_incompatible`) ->
    call `fail_task_fenced(..., reason)`.
  * `e.is_lease_lost()` -> stop.
  * `e.is_transient()` -> retry/backoff at operation level.
* `commit_result_fenced` -> `Ok(CommitOutcome::Committed(_))` done; `Ok(Duplicate(_))` idempotent retry done;
  `Err(e)` with `is_lease_lost()` -> stop (stale token/lease lost/expired).
* `fail_task_fenced` -> `TaskTerminal` means another actor already finalized; treat as stop.

`retry_transient(op)` and `retry_tx(op)` helpers (up to 8 retries, exponential 5..200ms) are provided for
idempotent transactions; a deadlock/serialization error aborts the whole transaction so retrying is safe.

## Public API (exact signatures)

All methods are `async fn` on `PgStore` unless noted. `Uuid` = `uuid::Uuid`, `Value` = `serde_json::Value`.

### Lifecycle / admin (`lib.rs`)
```rust
pub fn PgStore::connect(dsn: &str) -> Result<PgStore, StoreError>
pub fn PgStore::connect_with_pool_size(dsn: &str, max_size: usize) -> Result<PgStore, StoreError>
pub fn pool(&self) -> &deadpool_postgres::Pool
pub fn dsn(&self) -> &str
pub async fn migrate(&self) -> Result<(), StoreError>
pub async fn schema_ready(&self) -> Result<bool, StoreError>
pub async fn reset_database(&self) -> Result<(), StoreError>            // p3test* only
pub async fn reset_for_benchmark(&self) -> Result<(), StoreError>       // p3swarm|p3ha only
pub async fn health(&self) -> Result<(), StoreError>
pub async fn db_now_ms(&self) -> Result<i64, StoreError>                // DB clock_timestamp() epoch ms (logging/tests)
pub async fn now_ms(&self) -> Result<i64, StoreError>                   // same (registry.rs)
pub async fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError>
pub async fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError>
pub async fn all_meta(&self) -> Result<BTreeMap<String, String>, StoreError>
pub async fn list_outbox(&self) -> Result<Vec<OutboxRecord>, StoreError>
pub async fn list_pending_outbox(&self, limit: i64) -> Result<Vec<OutboxRecord>, StoreError>
pub async fn mark_outbox_published(&self, event_id: Uuid) -> Result<bool, StoreError>   // true only if pending
pub async fn mark_outbox_failed(&self, event_id: Uuid, error: &str) -> Result<bool, StoreError>
pub async fn outbox_counts(&self) -> Result<OutboxCounts, StoreError>
pub fn check_reset_guard(db: &str) -> Result<(), StoreError>             // pure
pub fn check_benchmark_reset_guard(db: &str) -> Result<(), StoreError>   // pure
pub async fn retry_transient<F, Fut, T>(op: F) -> Result<T, StoreError>
pub async fn retry_tx<F, Fut, T>(op: F) -> Result<T, StoreError>
```
Constants: `MIGRATION_SQL`, `DEFAULT_POOL_SIZE=16`, `MAX_TX_RETRIES=8`, `P3_TABLES[16]`,
`REQUIRED_TRIGGERS[11]`, `PROTECTED_DATABASES`, `OUTBOX_PUBLISHER="p3-store"`,
`OUTBOX_SUBJECT_RESULT="p3.events.result_committed"`,
`OUTBOX_SUBJECT_WORKFLOW="p3.events.workflow_finalized"`,
`OUTBOX_SUBJECT_WORKFLOW_CANCELLED="p3.events.workflow_cancelled"`.

### Registry (`registry.rs`)
```rust
pub struct AgentSpec { pub agent_id: String, pub team: String, pub concurrency_limit: i32 }
impl AgentSpec { pub fn new(agent_id: impl Into<String>) -> Self; pub fn with_team(self, team) -> Self; pub fn with_concurrency_limit(self, limit: i32) -> Self }
// AgentSpec::new => team "general", concurrency_limit 1

pub async fn register_node(&self, node_id: &str, host_label: &str, boot_id: Uuid, agents_total: i32) -> Result<NodeRecord, StoreError>
pub async fn register_agents(&self, node_id: &str, agent_specs: &[AgentSpec]) -> Result<Vec<AgentRecord>, StoreError>
pub async fn heartbeat_node(&self, node_id: &str) -> Result<bool, StoreError>
pub async fn heartbeat_agents(&self, node_id: &str) -> Result<u64, StoreError>
pub async fn mark_stale_nodes(&self, offline_ms: i64) -> Result<StaleReport, StoreError>   // {offline_ms,nodes_marked,agents_marked}
pub async fn stop_node(&self, node_id: &str) -> Result<bool, StoreError>
pub async fn register_scheduler(&self, scheduler_id: &str, boot_id: Uuid) -> Result<SchedulerRecord, StoreError>
pub async fn heartbeat_scheduler(&self, scheduler_id: &str) -> Result<bool, StoreError>
pub async fn stop_scheduler(&self, scheduler_id: &str) -> Result<bool, StoreError>
pub async fn bump_scheduler_claim(&self, scheduler_id: &str, won: bool) -> Result<bool, StoreError>  // optional
pub async fn list_nodes(&self) -> Result<Vec<NodeRecord>, StoreError>
pub async fn get_node(&self, node_id: &str) -> Result<Option<NodeRecord>, StoreError>
pub async fn list_agents(&self) -> Result<Vec<AgentRecord>, StoreError>
pub async fn list_active_agents(&self) -> Result<Vec<AgentRecord>, StoreError>  // agent ACTIVE + node ACTIVE
pub async fn list_schedulers(&self) -> Result<Vec<SchedulerRecord>, StoreError>
```
`register_node`: new `boot_id` -> `restart_count+1`, `started_at=now`, `status=ACTIVE`; same boot refreshes
`last_seen_at`/host/agents_total only. `heartbeat_node`: `last_seen_at=clock_timestamp()`, revives OFFLINE -> ACTIVE.
`heartbeat_agents`: refreshes/revives all agents of the node. `mark_stale_nodes(offline_ms)`: nodes ACTIVE with
`last_seen_at < clock_timestamp() - offline_ms` -> OFFLINE (`stopped_at`), their agents -> OFFLINE, `NODE_STALE` events;
leases are NOT touched (TTL/DB-clock governs expiry). `stop_node`: node+agents OFFLINE, `NODE_STOPPED`, leases expire by TTL.

### Workflows & tasks (`workflow.rs`, `queries.rs`)
```rust
pub struct TaskSpec { pub task_id: String, pub task_type: String, pub payload: Value, pub checkpointable: bool,
                      pub steps: u32, pub max_attempts: i32, pub idempotency_key: Option<String> }
impl TaskSpec { pub fn new(task_id, payload: Value) -> Self; pub fn default_idempotency_key(&self) -> String }
// TaskSpec::new: task_type "checkpointable_chain", steps=payload.steps||4, checkpointable=payload.checkpointable||true,
//                max_attempts 3, idempotency_key None. Default key = "{task_id}:result".

pub async fn create_workflow(&self, workflow_id: &str, title: &str, tasks: &[TaskSpec]) -> Result<WorkflowRecord, StoreError>
pub async fn get_workflow(&self, workflow_id: &str) -> Result<Option<WorkflowRecord>, StoreError>
pub async fn list_workflows(&self) -> Result<Vec<WorkflowRecord>, StoreError>
pub async fn get_workflow_result(&self, workflow_id: &str) -> Result<Option<WorkflowResult>, StoreError>
pub async fn list_workflow_results(&self) -> Result<Vec<WorkflowResult>, StoreError>
pub async fn task_counts(&self) -> Result<TaskCounts, StoreError>         // {total,pending,leased,running,succeeded,failed,cancelled}
pub async fn workflow_counts(&self) -> Result<WorkflowCounts, StoreError> // {total,running,succeeded,failed,cancelled}
pub async fn finalize_workflow_if_complete(&self, workflow_id: &str) -> Result<Option<WorkflowResult>, StoreError>
pub async fn cancel_workflow(&self, workflow_id: &str, reason: &str) -> Result<WorkflowResult, StoreError>
pub async fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>, StoreError>
pub async fn list_tasks(&self) -> Result<Vec<TaskRecord>, StoreError>
pub async fn list_tasks_for_workflow(&self, workflow_id: &str) -> Result<Vec<TaskRecord>, StoreError>
pub async fn list_tasks_by_status(&self, status: TaskStatus) -> Result<Vec<TaskRecord>, StoreError>
```
`create_workflow`: one txn; rejects empty task list, duplicate task_id/idempotency_key, existing workflow/task
(`AlreadyExists`); emits `WORKFLOW_CREATED`; tasks start `PENDING`, attempt 0, token 0, generation 0,
state_version 1, `input_digest = p3_core::input_digest(payload)`, `available_at = clock_timestamp()`.

`finalize_workflow_if_complete`: `Ok(None)` until all tasks terminal. All terminal ->
`SUCCEEDED` iff all succeeded; else `FAILED` if any failed; else `CANCELLED`. Inserts `p3_workflow_results`,
updates `p3_workflows.status` (+`state_version+1`, `finished_at`), emits `WORKFLOW_FINALIZED` and one outbox row
(`p3.events.workflow_finalized`) **exactly once**; repeated calls return the existing result and write no new rows.
Also called inside `commit_result_fenced` / `fail_task_fenced` transactions (same txn).

**Aggregate digest formula (stable; verifier must use exactly this):**
* all tasks SUCCEEDED: `aggregate_digest = p3_core::sha256_value(&json!([{"task_id": id, "output_digest": d}, ...]))`
  where array is sorted by `task_id`, one entry per task of the workflow, `d = p3_results.output_digest`.
* otherwise: `aggregate_digest = p3_core::sha256_value(&json!({"workflow_id": wf, "status": status,
  "task_count": n, "succeeded_count": s, "failed_count": f, "cancelled_count": c}))`
  (`status` = `FAILED` if any failed else `CANCELLED`).
* `summary_json` = `{"workflow_id","status","task_count","succeeded_count","failed_count","cancelled_count",
  "aggregate_digest","tasks":[{"task_id","status","output_digest"?}, ...sorted by task_id]}`.
* Reference implementation: `p3_store::compute_workflow_aggregate(workflow_id, &[(task_id, TaskStatus)], &BTreeMap<task_id, output_digest>)`.

`cancel_workflow`: locks tasks (sorted) then workflow; non-terminal tasks -> `CANCELLED` (`state_version+1`,
`last_error=reason`, `completed_at`), their ACTIVE leases -> `EXPIRED`, `TASK_CANCELLED` per task,
workflow `metadata.cancel_reason=reason`, then normal finalize (`WORKFLOW_FINALIZED` + outbox; final status is
`CANCELLED` unless a task already failed -> `FAILED`, or all were already succeeded -> `SUCCEEDED`), plus
`WORKFLOW_CANCELLED` event. Already-terminal workflow: idempotent, returns existing result.

### Leases (`lease.rs`)
```rust
pub struct LeaseGrant {
  pub task_id: String, pub workflow_id: String, pub lease_id: Uuid, pub lease_owner: String,
  pub owner_node_id: String, pub lease_generation: i64, pub fencing_token: i64,
  pub state_version: i64,        // TASK state_version
  pub lease_state_version: i64,  // lease row state_version
  pub attempt: i32, pub status: TaskStatus, pub lease_status: String, // ACTIVE|RELEASED|EXPIRED
  pub acquired_at_ms: i64, pub heartbeat_at_ms: i64, pub lease_until_ms: i64, pub updated_at_ms: i64,
  pub ttl_ms: i64,               // lease_until_ms - acquired_at_ms
  pub is_active: bool,           // ACTIVE && DB now < lease_until
  pub is_expired: bool,          // !is_active
}

pub async fn acquire_lease(&self, task_id: &str, owner_agent: &str, owner_node: &str, ttl_ms: i64) -> Result<LeaseGrant, StoreError>
pub async fn renew_lease(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str, fencing_token: i64, ttl_ms: i64) -> Result<LeaseGrant, StoreError>
pub async fn mark_running(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str, fencing_token: i64) -> Result<LeaseGrant, StoreError>
pub async fn release_lease(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, fencing_token: i64) -> Result<LeaseGrant, StoreError>
pub async fn get_lease(&self, task_id: &str) -> Result<Option<LeaseGrant>, StoreError>
pub async fn list_leases(&self) -> Result<Vec<LeaseGrant>, StoreError>
pub async fn active_leases_for_node(&self, node_id: &str) -> Result<Vec<LeaseGrant>, StoreError>
pub async fn active_leases_for_owner(&self, agent_id: &str) -> Result<Vec<LeaseGrant>, StoreError>
pub async fn list_active_leases(&self) -> Result<Vec<LeaseGrant>, StoreError>
pub async fn active_lease_counts(&self) -> Result<Vec<AgentLeaseCount>, StoreError>  // {agent_id,node_id,active_leases}
pub async fn claimable_tasks(&self, limit: i64) -> Result<Vec<TaskRecord>, StoreError>
pub async fn expire_leases(&self) -> Result<ExpireReport, StoreError> // {count,expired:[ExpiredLease],now_ms}
```
`ttl_ms` valid range `1..=3_600_000` (`MAX_LEASE_TTL_MS`), else `Invalid` (no DB change).
`acquire_lease` (one txn, task row locked first):
1. task missing -> `NotFound` (rejection `acquire/task_not_found`); terminal -> `TaskTerminal` (`acquire/task_terminal`).
2. existing lease `status='ACTIVE' AND clock_timestamp() < lease_until` -> rollback, record `acquire/lease_held`,
   `LeaseHeld{owner, lease_until_ms, ..}`. (Losers of a race all record this.)
3. `UPDATE p3_fencing_counter SET value=value+1 WHERE id=1 RETURNING value` (row lock; unique, monotonic).
4. task: `status='LEASED', fencing_token=token, lease_generation+1, attempt+1, state_version+1, last_error=NULL`.
5. upsert lease: new `lease_id=Uuid::new_v4()`, owner, node, `lease_until=clock_timestamp()+ttl`,
   `heartbeat_at=acquired_at=clock_timestamp()`, generation, token, attempt, `state_version=task.state_version`, `status='ACTIVE'`.
6. event `ACQUIRED` if previous task was PENDING and no lease row existed, else `TAKEOVER`.
7. commit; return refreshed `LeaseGrant`.

`renew_lease`: strict CAS — ACTIVE, `lease_id`, owner, node, `lease.fencing_token == task.fencing_token == token`,
lease generation, DB now < `lease_until`, task LEASED|RUNNING. Updates `lease_until=clock_timestamp()+ttl`,
`heartbeat_at`, lease `state_version+1`, `updated_at`; event `RENEWED`; task state_version unchanged.
Failures -> rollback + `p3_rejections` (`op=renew`) + typed error: `LeaseExpired` (renewal after expiry),
`FencingRejected{reason:"stale_fencing_token"}` (old owner after takeover), `LeaseLost{reason}` for
`lease_missing`/`lease_not_active`/`lease_id_mismatch`/`owner_mismatch`/`node_mismatch`/`task_state`/`task_terminal`.

`mark_running`: same fence checks (task LEASED|RUNNING); if LEASED -> `RUNNING`, `state_version+1`, event `STARTED`;
if already RUNNING -> idempotent grant, no event/state change.

`release_lease`: token/lease/owner must match, lease ACTIVE; marks lease `RELEASED` (task stays LEASED, claimable),
event `LEASE_RELEASED`; expired-but-ACTIVE lease may be released (if not taken over). Not required by the node.

`claimable_tasks(limit)`: `available_at <= clock_timestamp()` AND (PENDING OR (LEASED/RUNNING AND (no lease OR
lease not ACTIVE OR `lease_until <= clock_timestamp()`))), oldest first, `limit` clamped 0..10000.

`expire_leases()`: marks ACTIVE leases with `lease_until <= clock_timestamp()` (or terminal task) as EXPIRED,
emits `LEASE_EXPIRED`; does NOT change task status; purely housekeeping (validity never depends on it).

### Checkpoints (`lease.rs`)
```rust
pub struct CheckpointInfo { checkpoint_id: Uuid, task_id, workflow_id, checkpoint_version: i32,
  executor_type, executor_version, input_digest, state_digest, fencing_token: i64, lease_id: Uuid,
  source_node_id, resume_metadata: Value, created_at_ms: i64 }

pub struct CheckpointState { task_id, workflow_id, checkpoint_id: Uuid, checkpoint_version: i32,
  state: Value,                 // canonical {"step":u64,"value":u64}
  chain_state: p3_core::ChainState,
  payload: Value, steps: u64,   // task payload + steps (so a resumer can continue without get_task)
  state_digest, input_digest, executor_type, executor_version,
  fencing_token: i64, lease_id: Uuid,   // ORIGINAL writer's fence (may be older than current owner)
  source_node_id, resume_metadata: Value, created_at_ms: i64 }

pub struct CheckpointBlob { checkpoint_id: Uuid, content: String, content_sha256: String, created_at_ms: i64 }

pub async fn save_checkpoint(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str,
    fencing_token: i64, expected_version: i32, state: &Value, executor_type: &str, executor_version: &str)
    -> Result<CheckpointInfo, StoreError>
pub async fn load_checkpoint(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str,
    fencing_token: i64, expected_executor_type: &str, expected_executor_version: &str)
    -> Result<Option<CheckpointState>, StoreError>
pub async fn checkpoint_cleanup(&self, task_id: &str, keep_latest: bool) -> Result<u64, StoreError>
pub async fn list_checkpoints(&self) -> Result<Vec<CheckpointInfo>, StoreError>
pub async fn list_checkpoints_for_task(&self, task_id: &str) -> Result<Vec<CheckpointInfo>, StoreError>
pub async fn get_checkpoint(&self, checkpoint_id: Uuid) -> Result<Option<CheckpointInfo>, StoreError>
pub async fn get_checkpoint_blob(&self, checkpoint_id: Uuid) -> Result<Option<CheckpointBlob>, StoreError>
pub async fn list_checkpoint_blobs(&self) -> Result<Vec<CheckpointBlob>, StoreError>
```
`save_checkpoint`: state parsed via `p3_core::state_from_json`; requires current valid lease + task `RUNNING` +
`expected_version == task.current_checkpoint_version` + `p3_core::validate_state(task_id, payload, state)`.
Writes `p3_checkpoints` (version = expected+1, `input_digest`, `state_digest = p3_core::state_digest(chain)`,
fence/lease/source_node, `resume_metadata={agent_id,owner_node_id,executor_type,executor_version,
expected_version,checkpoint_version,task_id,fencing_token,lease_id}`), `p3_checkpoint_blobs`
(`content = canonical_json(state_json(chain))`, `content_sha256=state_digest`), updates task
`current_checkpoint_id/version`, `state_version+1`, emits `CHECKPOINT_SAVED`. Save accepts any non-empty
executor type/version strings (so an old/new executor can write them; compatibility is enforced on load).
Failures: fence errors; `VersionConflict{expected,current}` (`op=checkpoint_save` reason
`checkpoint_version_mismatch`); `Checkpoint{StateInvalid}` for bad state (`checkpoint_state_invalid`);
other rejections recorded with reason `stale_fencing_token`/`lease_expired`/`lease_missing`/`lease_not_active`/
`lease_id_mismatch`/`owner_mismatch`/`node_mismatch`/`task_state`/`task_terminal`/`task_not_running`.

`load_checkpoint` (fail-closed, in order):
1. task missing -> `NotFound`; task CANCELLED -> `Checkpoint{code:TaskCancelled}` (`task_cancelled`);
   other terminal -> `LeaseLost{reason:"task_terminal"}`.
2. current lease must be ACTIVE, matching lease_id/owner/node/token, DB now < lease_until, task LEASED or RUNNING
   (so a fresh owner may load before/after `mark_running`). Old token/expired -> typed lease error. All recorded.
3. `current_checkpoint_version == 0` -> `Ok(None)`.
4. `current_checkpoint_id` NULL or row absent -> `checkpoint_missing`; row version != task version ->
   `checkpoint_version_mismatch`; input/workflow mismatch -> `input_mismatch`; executor checks:
   expected type must be `p3_core::EXECUTOR_TYPE`, row type must equal expected, row version must equal
   expected AND be in `p3_core::SUPPORTED_EXECUTOR_VERSIONS`; else `executor_version_incompatible`.
5. blob missing -> `checkpoint_corrupt`; `sha256(content) != state_digest` or `blob.content_sha256 != state_digest`
   -> `checkpoint_corrupt`; JSON parse / `state_from_json` / recomputed `state_digest` / `validate_state` failure
   -> `checkpoint_corrupt`.
6. Return `CheckpointState`; **a checkpoint written under an older token/lease is accepted** for the current
   valid owner (takeover/resume); ownership is validated only against the current lease.
All validation failures record `p3_rejections` (`op=checkpoint_load`, reason = code string / lease reason) and
return the typed error; nothing is modified.

`checkpoint_cleanup(task_id, keep_latest)`: always keeps `current_checkpoint_id`; `keep_latest=true` also keeps
highest-version checkpoint; deletes the rest (blobs cascade), emits `CHECKPOINTS_CLEANED`. Returns
`CleanupBlocked` while the task has an ACTIVE lease (DB trigger `p3_checkpoints_immutable` independently blocks
deleting referenced/active-task checkpoints). To clean a succeeded task, the lease is already EXPIRED by
`commit_result_fenced`; for a failing/takeover task call `expire_leases`/`release_lease` first.

### Fenced result / effect / failure (`lease.rs`)
```rust
pub struct CommitReceipt { task_id, workflow_id, lease_id: Uuid, lease_owner, owner_node_id,
  lease_generation: i64, fencing_token: i64, idempotency_key, input_digest, output_digest, output: Value,
  effect_id: Uuid, effect_idempotency_key, effect_type, state_version: i64, attempt: i32,
  completed_at_ms: i64, workflow_status: Option<String>, workflow_finalized: bool, committed_at_ms: i64 }
pub enum CommitOutcome { Committed(CommitReceipt), Duplicate(CommitReceipt) }
impl CommitOutcome { is_committed(), is_duplicate(), receipt(), outcome_str() -> "committed"|"duplicate" }

pub struct EffectRecord { effect_id: Uuid, idempotency_key, task_id, lease_id: Uuid, lease_owner,
  owner_node_id, lease_generation: i64, fencing_token: i64, effect_type, payload_digest, payload: Value, committed_at_ms: i64 }
pub enum EffectOutcome { Committed(EffectRecord), Duplicate(EffectRecord) }
impl EffectOutcome { is_committed(), is_duplicate(), record(), outcome_str() }

pub async fn commit_result_fenced(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str,
    fencing_token: i64, output: &Value, effect_payload: Option<&Value>) -> Result<CommitOutcome, StoreError>
pub async fn commit_effect_fenced(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str,
    fencing_token: i64, effect_idempotency_key: &str, effect_type: &str, payload: &Value) -> Result<EffectOutcome, StoreError>
pub async fn fail_task_fenced(&self, task_id: &str, lease_id: Uuid, owner_agent: &str, owner_node: &str,
    fencing_token: i64, error: &str) -> Result<TaskRecord, StoreError>
```

`commit_result_fenced` (ONE transaction):
* Final effect key = `"{task_id}:effect:final"`, `effect_type = "final_result"`; payload =
  `effect_payload` if `Some`, else `{"output_digest": output_digest}`; digest = `p3_core::sha256_value(payload)`.
* Existing `p3_results` row for the task: if same fence (token, lease_id, agent, node, generation,
  idempotency_key, input/workflow) **and** same output digest and the lease row is still that same lease
  (post-success lease is EXPIRED but same id/token) -> `Duplicate(receipt)`, no new rows/events/outbox.
  Otherwise -> `FencingRejected{reason:"stale_fencing_token"}` for old token/other owner/other lease, or
  `ResultConflict` for same-token different output (`result_conflict`); rejection recorded, nothing committed.
* No existing result: task terminal -> `FencingRejected{task_terminal}`; fence must be ACTIVE/matching, DB now <
  `lease_until`, task `RUNNING` (LEASED -> `FencingRejected{task_not_running}`), token/gen match.
* Final effect: if `{task_id}:effect:final` already exists with identical fence+payload+type it is reused
  (`effect_reused=true`); a different existing effect row -> `ResultConflict` (`effect_key_conflict`), rejection.
* Insert `p3_results` (DB trigger `p3_results_fence_guard` is final boundary) -> insert final ledger row
  (`p3_effects_fence_guard`) -> task `SUCCEEDED`, `result_ref = task_id` (the `p3_results` PK; not the digest),
  `state_version+1`, `completed_at=clock_timestamp()`, `last_error=NULL` -> lease `status='EXPIRED'` ->
  event `RESULT_COMMITTED` + outbox row (`p3.events.result_committed`) with the **same event_id** ->
  `finalize_workflow_if_complete` in the same txn -> commit.
* Any failure rolls back (no result, no effect, no task change), then records `p3_rejections`
  (`op=result_commit`) in a fresh transaction and returns a typed error. Old tokens never commit.
* `p3_workflows.metadata` is not touched by result commit (only `cancel_workflow` adds `cancel_reason`).

`commit_effect_fenced` (generic controlled gateway, ONE txn):
* Fence first: task exists, not terminal, lease ACTIVE/matching lease_id/owner/node/token/generation, DB now <
  `lease_until`, task LEASED or RUNNING. Failure -> rollback, rejection `op=effect_commit`, typed lease error
  (`FencingRejected{stale_fencing_token}` etc.), **no ledger row**.
* Existing row for the key: identical task+lease+owner+node+token+generation+effect_type+payload digest ->
  `Duplicate` (no new row/event). Otherwise -> `EffectConflict` (`effect_conflict`, rejection).
* New -> insert `p3_side_effect_ledger` (trigger final boundary) + `EFFECT_COMMITTED` event -> `Committed`.
* `effect_idempotency_key` is globally unique; namespace with task id (e.g. `"{task_id}:effect:{name}"`).
  External systems that cannot honor fencing/idempotency are outside this gateway (ledger/controlled adapter only;
  auto-retry for them is unsupported — see docs).

`fail_task_fenced`: lease/fence validated (task LEASED|RUNNING, ACTIVE, unexpired, token/lease/owner match);
task -> `FAILED`, `last_error=error`, `state_version+1`, `completed_at`; lease -> EXPIRED; `TASK_FAILED` event;
workflow finalize in same txn. No result/effect. Old token/expired -> rejection (`op=fail_task`) + typed error;
terminal task -> `TaskTerminal` (`fail_task/task_terminal`). Returns updated `TaskRecord`.

### Exports/queries (`queries.rs` plus lease/workflow)
```rust
pub async fn get_result(&self, task_id: &str) -> Result<Option<ResultRecord>, StoreError>
pub async fn list_results(&self) -> Result<Vec<ResultRecord>, StoreError>
pub async fn list_results_for_workflow(&self, workflow_id: &str) -> Result<Vec<ResultRecord>, StoreError>
pub async fn get_effect_by_key(&self, key: &str) -> Result<Option<EffectRecord>, StoreError>
pub async fn list_effects(&self) -> Result<Vec<EffectRecord>, StoreError>
pub async fn list_effects_for_task(&self, task_id: &str) -> Result<Vec<EffectRecord>, StoreError>
pub async fn list_events(&self) -> Result<Vec<EventRecord>, StoreError>            // ORDER BY seq
pub async fn list_events_for_task(&self, task_id: &str) -> Result<Vec<EventRecord>, StoreError>
pub async fn list_events_for_workflow(&self, workflow_id: &str) -> Result<Vec<EventRecord>, StoreError>
pub async fn list_rejections(&self) -> Result<Vec<RejectionRecord>, StoreError>       // ORDER BY seq
pub async fn list_rejections_for_task(&self, task_id: &str) -> Result<Vec<RejectionRecord>, StoreError>
pub async fn list_rejections_for(&self, task_id: &str, operation: &str) -> Result<Vec<RejectionRecord>, StoreError>
```
`ResultRecord` = `{task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token,
idempotency_key, input_digest, output_digest, output, created_at_ms}`.
`EventRecord` = `{seq, event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id,
fencing_token, lease_generation, state_version, detail, occurred_at_ms}`.
`RejectionRecord` = `{seq, rejection_id, task_id, operation, lease_owner, owner_node_id, lease_id,
fencing_token, lease_generation, reason, detail, occurred_at_ms}`.
`OutboxRecord` = `{event_id, publisher, subject, envelope, created_at_ms, published_at_ms, attempts, last_error}`.
All `*_at_ms` are DB epoch ms; `occurred_at`/`created_at` default `clock_timestamp()` in SQL.
`p3_leases` PK is `task_id`: only the latest lease per task is stored; historical ownership is reconstructed from
`p3_events` (ACQUIRED/TAKEOVER/RENEWED/EXPIRED/RELEASED with lease_id/owner/token/generation) plus
`p3_rejections`, `p3_checkpoints` and `p3_results`.

## Event types (`p3_events.event_type`) and detail

| event_type | emitted by | detail keys (stable) |
|---|---|---|
| `WORKFLOW_CREATED` | create_workflow | `title, task_count, task_ids` |
| `ACQUIRED` | acquire_lease (PENDING, no prior lease) | `ttl_ms, attempt, takeover:false, previous_status, previous_owner:null, previous_fencing_token:null, lease_until_ms, acquired_at_ms, lease_generation, fencing_token` |
| `TAKEOVER` | acquire_lease (prior lease row or task LEASED/RUNNING) | same as ACQUIRED with `takeover:true`, `previous_owner`, `previous_owner_node`, `previous_lease_id`, `previous_fencing_token` |
| `RENEWED` | renew_lease | `ttl_ms, lease_until_ms, heartbeat_at_ms, previous_lease_until_ms, lease_state_version, attempt` |
| `STARTED` | mark_running (LEASED->RUNNING) | `previous_status:"LEASED", attempt, lease_until_ms` |
| `LEASE_RELEASED` | release_lease | `lease_until_ms, released_at_ms` |
| `LEASE_EXPIRED` | expire_leases | `lease_until_ms, expired_at_ms, reason:"lease_expired"` |
| `CHECKPOINT_SAVED` | save_checkpoint | `checkpoint_id, checkpoint_version, expected_version, state_digest, input_digest, executor_type, executor_version, step, value, source_node_id, lease_until_ms` |
| `CHECKPOINTS_CLEANED` | checkpoint_cleanup | `deleted_count, deleted_checkpoint_ids, keep_latest, current_checkpoint_id` |
| `RESULT_COMMITTED` | commit_result_fenced | `result_ref, output_digest, input_digest, idempotency_key, effect_id, effect_idempotency_key, effect_type, effect_payload_digest, effect_reused, attempt, completed_at_ms, lease_until_ms` |
| `EFFECT_COMMITTED` | commit_effect_fenced (non-final) | `effect_id, idempotency_key, effect_type, payload_digest, lease_until_ms` |
| `TASK_FAILED` | fail_task_fenced | `error, attempt, completed_at_ms, lease_until_ms` |
| `TASK_CANCELLED` | cancel_workflow | `reason` |
| `WORKFLOW_FINALIZED` | finalize (incl. inside result/fail/cancel) | `status, task_count, succeeded_count, failed_count, cancelled_count, aggregate_digest, summary` |
| `WORKFLOW_CANCELLED` | cancel_workflow | `reason, status, cancelled_task_ids, task_count, succeeded_count, failed_count, cancelled_count, aggregate_digest` |
| `NODE_REGISTERED` | register_node | `host_label, boot_id, agents_total, restart_count, new_boot, pid:null` |
| `AGENTS_REGISTERED` | register_agents | `node_id, count, agent_ids` |
| `NODE_STALE` | mark_stale_nodes | `offline_ms, reason:"heartbeat_timeout"` |
| `NODE_STOPPED` | stop_node | `agents_offline` |
| `SCHEDULER_REGISTERED` | register_scheduler | `scheduler_id, boot_id, restart_count` |
| `SCHEDULER_STOPPED` | stop_scheduler | `scheduler_id` |

Event columns: `lease_id, lease_owner, node_id, fencing_token, lease_generation, state_version` are set for
lease/task events (`state_version` = task state_version for ACQUIRED/TAKEOVER/STARTED/RESULT_COMMITTED/
EFFECT_COMMITTED/TASK_FAILED, new task state_version for CHECKPOINT_SAVED; lease state_version for RENEWED
is in detail `lease_state_version`).

## Rejections (`p3_rejections`; recorded in a fresh txn after rollback)

`operation` values: `acquire`, `renew`, `mark_running`, `release`, `checkpoint_save`, `checkpoint_load`,
`result_commit`, `effect_commit`, `fail_task`.

| operation | reason values |
|---|---|
| acquire | `lease_held`, `task_terminal`, `task_not_found` |
| renew / mark_running / release | `stale_fencing_token`, `lease_expired`, `lease_missing`, `lease_not_active`, `lease_id_mismatch`, `owner_mismatch`, `node_mismatch`, `task_state`, `task_terminal`, `task_not_found` |
| checkpoint_save | same lease reasons + `task_not_running` (covered by `task_state`), `checkpoint_version_mismatch`, `checkpoint_state_invalid`, `db_fence_rejected` |
| checkpoint_load | lease reasons + `checkpoint_missing`, `checkpoint_corrupt`, `checkpoint_version_mismatch`, `executor_version_incompatible`, `input_mismatch`, `task_cancelled`, `checkpoint_task_state_invalid`, `task_terminal`, `task_not_found` |
| result_commit | `stale_fencing_token`, `result_fence_mismatch`, `result_conflict`, `lease_expired`, `lease_missing`, `lease_not_active`, `lease_id_mismatch`, `owner_mismatch`, `node_mismatch`, `task_state`, `task_not_running`, `task_terminal`, `effect_key_conflict`, `db_fence_rejected`, `task_not_found` |
| effect_commit | lease reasons + `task_state`, `task_terminal`, `effect_conflict`, `db_fence_rejected`, `task_not_found` |
| fail_task | lease reasons + `task_terminal`, `task_not_found` |

Each rejection `detail` includes `caller` (`lease_owner, owner_node_id, lease_id, fencing_token`), `current_lease`
(`lease_id, lease_owner, owner_node_id, fencing_token, lease_generation, lease_status, lease_until_ms,
lease_state_version, expired, db_now_ms`), plus operation-specific fields (`failure`, `existing_result`,
`existing_effect`, `submitted_output_digest`, `expected_version`, ...). `occurred_at` is DB `clock_timestamp()`.

## Outbox

* Result commit (first commit only; duplicate writes nothing): `event_id` = RESULT_COMMITTED event id,
  `publisher="p3-store"`, `subject="p3.events.result_committed"`, `envelope_json` =
  `{event_id,event_type:"RESULT_COMMITTED",workflow_id,task_id,lease_id,lease_owner,owner_node_id,
  lease_generation,fencing_token,state_version,attempt,result_ref,idempotency_key,input_digest,output_digest,
  effect_id,effect_idempotency_key,occurred_at_ms}`.
* Workflow finalize (exactly once): subject `"p3.events.workflow_finalized"`, envelope
  `{event_id,event_type:"WORKFLOW_FINALIZED",workflow_id,status,task_count,succeeded_count,failed_count,
  cancelled_count,aggregate_digest,occurred_at_ms}`. (Workflow cancel finalizes, so it also emits this row;
  cancel emits no separate outbox row.)
* Helpers: `list_outbox`, `list_pending_outbox(limit)`, `mark_outbox_published(event_id)` (false if already
  published/absent -> idempotent publisher, no duplicate), `mark_outbox_failed(event_id, error)` (attempts+1),
  `outbox_counts`.
* Bench F22: publish each pending row, mark published, and on failure mark failed; re-listing pending must not
  duplicate already-published rows.

## Evidence mapping (for p3-verify / p3-bench)

* **F01 concurrent acquire**: many `acquire_lease` on a PENDING task -> exactly one `Ok`; its event is
  `ACQUIRED`; all losers `LeaseHeld` + `p3_rejections` rows `op=acquire reason=lease_held`; the single
  `p3_leases` row is ACTIVE; token = counter value. Sequential takeover after expiry -> `TAKEOVER` with strictly
  higher token; `p3_fencing_counter.value == max(task.fencing_token)` and `== max(lease.fencing_token)`.
  SQL: `SELECT value FROM p3_fencing_counter WHERE id=1;` vs
  `SELECT max(fencing_token) FROM p3_leases;` vs `SELECT max(fencing_token) FROM p3_tasks;`
  (equal at quiescence; counter >= both at all times; tokens unique in `p3_leases`, `p3_results`,
  `p3_checkpoints`; never 0 for granted leases).
* **F03 expiry/takeover/old owner**: after TTL, `renew_lease` -> `LeaseExpired` + rejection `op=renew
  reason=lease_expired`; new owner `TAKEOVER` higher token; old owner renew -> `FencingRejected
  stale_fencing_token` + rejection; old owner commit -> rejection `op=result_commit reason=stale_fencing_token`,
  no `p3_results` row with old token, no ledger row with old token.
* **F04 old token commit/effect**: same rejections; `p3_results`/`p3_side_effect_ledger` contain only current
  owner's token; old-token attempt creates neither row; `p3_events` has no RESULT_COMMITTED/EFFECT_COMMITTED for
  old token.
* **F05 two executors**: old token commits after new owner's commit -> rejection `stale_fencing_token`; exactly one
  `p3_results` row; existing result from new token makes old attempt stale (`result_commit`). Old owner retry
  before new commit -> stale token rejection.
* **F08 corrupt checkpoint**: tamper blob content (metadata unchanged) -> `load_checkpoint` -> rejection
  `op=checkpoint_load reason=checkpoint_corrupt`; no state change; node calls `fail_task_fenced("checkpoint_corrupt")`
  -> task FAILED, `TASK_FAILED` detail `error=checkpoint_corrupt`, no result/effect, workflow finalizes (FAILED
  or CANCELLED path) with `WORKFLOW_FINALIZED`.
* **F10 executor mismatch**: save under executor_version `1.0`; new node loads with expected `2.0` ->
  rejection `op=checkpoint_load reason=executor_version_incompatible`, task FAILED via `fail_task_fenced`,
  no result; checkpoint untouched (immutable).
* Direct-SQL final-boundary tests (independent of store): insert `p3_results`/`p3_side_effect_ledger` with
  stale token / expired DB time / non-RUNNING task must raise `p3_fencing_rejected: ...`; update/delete of
  `p3_results`/`p3_side_effect_ledger`/`p3_events` raises append-only; `UPDATE/DELETE p3_checkpoints` raises
  immutable; `p3_workflows`/`p3_tasks` illegal transitions raise.
* **Counter monotonicity at DB level**: lead applied `p3_fencing_counter_guard` to `p3/sql/001_init.sql`
  (and p3test/p3test_tests/p3swarm) after the gap was found by p3-tests-dev: direct `UPDATE` regression/reset
  (`value < old`) and `DELETE` on `p3_fencing_counter` now raise (`p3 fencing counter cannot regress/reset` /
  `cannot be deleted`); `TRUNCATE` (used only by guarded resets) still works. Store code never resets/
  decrements the counter except `reset_database`/`reset_for_benchmark` on a fresh test/benchmark DB. The trigger
  is not counted in `REQUIRED_TRIGGERS` (schema detection remains backward compatible with pre-guard DBs).

## Tests and verification status

`cargo test -p p3-store -- --test-threads=1` against `p3test` (default DSN; override `P3_STORE_TEST_DSN`
with another `p3test*` clone). Tests are serialized by a process-wide async mutex and each starts with
`reset_database()`. Result at 2026-12-20 18:36 (Asia/Shanghai): **18 integration tests + 3 unit tests passed,
0 failed**; `cargo clippy -p p3-store --all-targets -- -D warnings` clean; `cargo fmt -p p3-store` applied.

Coverage (`tests/store_tests.rs`):
1. `acquire_grant_conflict_terminal_and_missing` — first grant fields/ACQUIRED event/DB-ms, LeaseHeld + rejection, terminal/missing, TTL validation, counter==max token.
2. `concurrent_acquire_exactly_one_winner_and_monotonic_tokens` — 24 then 16 then 8 concurrent acquirers; exactly one winner/round, 23+15+7 `lease_held` rejections, tokens 1,2,3 strictly increasing, TAKEOVER events, unique lease row, counter invariant.
3. `renew_success_and_strict_owner_checks` — DB-time extension, RENEWED event, wrong token/lease/owner/node rejected + recorded, lease unchanged.
4. `expiry_takeover_and_old_token_never_commits` — short-TTL DB-clock expiry, LeaseExpired + rejection, TAKEOVER higher token, old-token renew/mark_running/fail/commit all rejected, old token never creates result/effect (before and after new owner success).
5. `mark_running_transition_idempotent_and_fenced` — LEASED->RUNNING/STARTED, idempotent repeat, stale token, expiry.
6. `checkpoint_save_load_resume_version_cas_and_cleanup_guard` — v1/v2 roundtrip, blob digest/canonical content, resume==pure output, VersionConflict + rejection, invalid state fail-closed, cleanup guard while ACTIVE, cleanup after completion (blob cascade).
7. `corrupt_checkpoint_blob_fails_closed_then_fail_task` — F08: tampered blob -> `checkpoint_corrupt` + rejection, task FAILED via `fail_task_fenced`, no result/effect, workflow FAILED aggregate.
8. `checkpoint_stale_pointer_missing_and_missing_blob_fail_closed` — rolled-back task pointer -> `checkpoint_version_mismatch`; missing blob -> `checkpoint_corrupt`; NULL pointer -> `checkpoint_missing`; wrong lease -> `lease_id_mismatch`.
9. `executor_version_mismatch_fails_closed_and_old_state_still_works_for_old_node` — F10: 1.0 checkpoint rejected for expected 2.0 / wrong type -> `executor_version_incompatible`, fail_task, no result, checkpoint untouched; 1.0 loader still works.
10. `commit_result_success_duplicate_and_output_conflict` — result/effect/task/lease/event/outbox fields, Duplicate no new rows, same-token different-output ResultConflict, in-txn workflow finalize, idempotent finalize.
11. `fenced_effect_gateway_idempotency_conflict_and_stale_token` — generic effect Committed/Duplicate/EffectConflict, stale-token and takeover rejection, no old-token ledger row.
12. `fail_task_fenced_and_workflow_failed_finalize` — fail path, TASK_FAILED, terminal rejection, workflow FAILED aggregate/counts, outbox/event exactly once.
13. `workflow_all_success_aggregate_and_idempotent_finalize` — 3 tasks, all-success aggregate formula, reference helper equality, outputs recompute, idempotent finalize.
14. `cancel_workflow_cancels_tasks_expires_leases_and_finalizes` — mixed succeeded/running/pending, leases expired, old owner renew/commit/effect rejected, CANCELLED aggregate, idempotent repeat, late cancel keeps SUCCEEDED.
15. `db_triggers_enforce_fence_append_only_and_immutability` — direct SQL: LEASED result, stale-token result/effect, intruder effect, expired-lease result -> `p3_fencing_rejected`; append-only events/results/ledger; task token/generation regression; illegal workflow/task transitions; checkpoint immutable/referenced; blob metadata; counter reset/delete guard.
16. `registry_nodes_agents_schedulers_heartbeats_and_stale` — node restart_count/boot, agents, heartbeats, stale marking, stop/revive, scheduler lifecycle, claim counters.
17. `claimable_tasks_lease_queries_and_expire` — claimable PENDING/expired/RELEASED, active lease queries/counts, expire_leases + LEASE_EXPIRED, release, takeover.
18. `lifecycle_meta_reset_guards_and_fresh_state` — schema_ready/health/migrate no-op/meta, reset guards (p3test* vs p3swarm/p3ha vs p1/p2), fresh counter, reset_for_benchmark refused on p3test.

Unit tests in `src/lib.rs`: reset guards strict, benchmark reset guard, error predicate/classification matrix.
Note: `commit_result_fenced` receipt `committed_at_ms` = `p3_results.created_at`; `completed_at_ms` = task
`completed_at` (both DB epoch ms, may differ by 1 ms); duplicate receipt returns the same `committed_at_ms`.
`reset_database`/`reset_for_benchmark` re-seed `p3_run_meta.schema_version='1'` after truncation.

## Notes / limitations

* `p3-store` implements the local single-PostgreSQL authority. Failover/multi-host behaviour depends on the
  PostgreSQL HA lab (`p3-ha-dev`) and is **LOCAL_LAB**, not multi-host HA; final P3 verdict remains **BLOCKED**
  for missing multi-host/24h infrastructure.
* No client clock parameter exists anywhere in this API; `clock_offset_ms` in the node is for logging only.
* A custom `task_type` may use `commit_result_fenced` with an arbitrary output value; the store computes the
  output digest and does not require `execute_pure` equality. The verifier should recompute the expected output
  for the standard `checkpointable_chain` tasks (`p3_core::execute_pure`) and compare with `p3_results.output`.
* `p3_events`/`p3_rejections` have append-only triggers; `p3_outbox` is mutable (published_at/attempts) by design.
