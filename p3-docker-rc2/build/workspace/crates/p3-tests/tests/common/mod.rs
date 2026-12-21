//! Shared harness for the P3 integration / adversarial tests.
//!
//! Safety: every connection is checked against the `p3test*` prefix before any
//! fixture or adversarial SQL runs. The default database is the isolated clone
//! `p3test_tests`; `P3_TEST_DSN` may point at `p3test` or another `p3test*`
//! clone. This suite never connects to `p1swarm`, `p2swarm`, `p2control`,
//! `p3swarm` or `p3ha`.
#![allow(dead_code)]

pub use p3_tests::{check_dsn_guard, test_dsn, P3TEST_DB_PREFIX, PROTECTED_DATABASES};

use serde_json::Value;
use tokio_postgres::{Client, NoTls};
use uuid::Uuid;

/// Authoritative schema, embedded so tests do not depend on an external psql.
pub const SCHEMA_SQL: &str = include_str!("../../../../sql/001_init.sql");

/// Advisory lock key used to serialize idempotent schema (re)application.
const SCHEMA_LOCK_KEY: i64 = 548_327_462_341_234_567;

/// Unique short suffix for task/workflow ids so parallel tests never collide.
pub fn uid() -> String {
    Uuid::new_v4().simple().to_string()[..10].to_owned()
}

pub fn uniq(prefix: &str) -> String {
    format!("{prefix}-{}", uid())
}

pub fn uuid_str() -> String {
    Uuid::new_v4().to_string()
}

/// Connect a raw `tokio-postgres` client, enforcing the `p3test*` guard both
/// on the DSN text and on `current_database()` after connecting.
pub async fn connect(dsn: &str) -> Client {
    let expected = check_dsn_guard(dsn).expect("unsafe P3 test DSN");
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .unwrap_or_else(|e| panic!("connect to P3 test PostgreSQL {expected} failed: {e}"));
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("p3test raw connection ended: {e}");
        }
    });
    assert_test_database(&client).await;
    client
}

pub async fn raw_client() -> Client {
    connect(&test_dsn()).await
}

/// Hard safety gate: refuse to operate unless `current_database()` starts with
/// `p3test` and is not protected. Returns the connected database name.
pub async fn assert_test_database(client: &Client) -> String {
    let db: String = client
        .query_one("SELECT current_database()", &[])
        .await
        .expect("current_database()")
        .get(0);
    assert!(
        db.starts_with(P3TEST_DB_PREFIX),
        "REFUSING to run: connected to database {db:?}, expected a p3test* database"
    );
    assert!(
        !PROTECTED_DATABASES.contains(&db.as_str()),
        "REFUSING to run: connected to protected database {db:?}"
    );
    db
}

/// Ensure the authoritative P3 schema is present.
///
/// Delegates to the store's advisory-locked, current-schema-aware `migrate()`:
/// when the schema is already current it issues **no DDL** (and therefore no
/// `AccessExclusiveLock`), so parallel tests inside one binary never deadlock
/// DDL against live queries on the shared test database. On a fresh `p3test*`
/// database the first caller applies `p3/sql/001_init.sql` under an advisory
/// lock and all other callers wait, then observe the current schema.
pub async fn ensure_schema(_client: &mut Client) {
    let store = new_store();
    store
        .migrate()
        .await
        .expect("migrate P3 schema on p3test* database");
}

/// Connect, verify the database, and ensure the P3 schema is present.
pub async fn raw_client_with_schema() -> Client {
    let mut c = raw_client().await;
    ensure_schema(&mut c).await;
    c
}

/// Full PostgreSQL error text including the server message. `tokio-postgres`'
/// `Display` only prints "db error"; trigger/constraint assertions need the
/// `DbError` message.
pub fn db_err(e: &tokio_postgres::Error) -> String {
    let mut s = format!("{e:?}");
    if let Some(db) = e.as_db_error() {
        s.push_str(" | message=");
        s.push_str(db.message());
        s.push_str(" | code=");
        s.push_str(db.code().code());
        if let Some(d) = db.detail() {
            s.push_str(" | detail=");
            s.push_str(d);
        }
    }
    let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(inner) = src {
        s.push_str(" | ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}

/// Wait until `f` returns true, polling every `interval_ms`, up to `timeout_ms`.
pub async fn wait_until<F, Fut>(timeout_ms: u64, interval_ms: u64, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        if f().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
    }
}

// ---------------------------------------------------------------------------
// Raw SQL fixtures (used by trigger-level adversarial tests and by store-level
// tests that must prepare state or tamper behind the store's back).
// ---------------------------------------------------------------------------

/// A task with an ACTIVE lease in RUNNING state, created purely with SQL so
/// trigger tests do not depend on store behaviour.
#[derive(Debug, Clone)]
pub struct RunningTask {
    pub workflow_id: String,
    pub task_id: String,
    pub payload: Value,
    pub input_digest: String,
    pub lease_id: String,
    pub fencing_token: i64,
    pub lease_generation: i64,
    pub attempt: i32,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub state_version: i64,
}

/// Increment the transactional fencing counter and return the new token.
pub async fn next_fencing_token(c: &Client) -> i64 {
    c.query_one(
        "UPDATE p3_fencing_counter SET value = value + 1 WHERE id = 1 RETURNING value",
        &[],
    )
    .await
    .expect("increment p3_fencing_counter")
    .get(0)
}

pub async fn counter_value(c: &Client) -> i64 {
    c.query_one("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .expect("read p3_fencing_counter")
        .get(0)
}

pub async fn insert_workflow_row(c: &Client, workflow_id: &str, status: &str) {
    c.execute(
        "INSERT INTO p3_workflows (workflow_id, title, status) VALUES ($1, $2, $3)",
        &[&workflow_id, &format!("test workflow {workflow_id}"), &status],
    )
    .await
    .expect("insert p3_workflows row");
}

/// Insert a PENDING task row. `idempotency_key` is the task id.
pub async fn insert_pending_task_row(c: &Client, workflow_id: &str, task_id: &str, payload: &Value) {
    let input_digest = p3_core::input_digest(payload);
    let steps = p3_core::task_steps(payload) as i32;
    let payload_json = serde_json::to_string(payload).expect("serialize payload");
    c.execute(
        "INSERT INTO p3_tasks (task_id, workflow_id, task_type, status, payload, input_digest, checkpointable, steps, idempotency_key)
         VALUES ($1, $2, 'chain', 'PENDING', $3::text::jsonb, $4, TRUE, $5, $1)",
        &[&task_id, &workflow_id, &payload_json, &input_digest, &steps],
    )
    .await
    .expect("insert pending p3_tasks row");
}

/// Create a PENDING task in a fresh RUNNING workflow, then acquire a raw
/// ACTIVE lease via direct SQL and move the task to RUNNING. No store code is
/// involved, so this is the baseline for trigger-level fencing tests.
pub async fn create_running_task(c: &Client, payload: &Value) -> RunningTask {
    create_running_task_with_ttl(c, payload, 30_000).await
}

pub async fn create_running_task_with_ttl(c: &Client, payload: &Value, ttl_ms: i64) -> RunningTask {
    let workflow_id = uniq("wf");
    let task_id = uniq("task");
    insert_workflow_row(c, &workflow_id, "RUNNING").await;
    insert_pending_task_row(c, &workflow_id, &task_id, payload).await;
    let input_digest = p3_core::input_digest(payload);

    let token = next_fencing_token(c).await;
    let lease_id = uuid_str();
    let owner = uniq("agent");
    let node = uniq("node");
    let _state_version: i64 = c
        .query_one(
            "UPDATE p3_tasks SET status = 'LEASED', fencing_token = $1, lease_generation = 1, attempt = 1,
                    state_version = state_version + 1, updated_at = clock_timestamp()
             WHERE task_id = $2 RETURNING state_version",
            &[&token, &task_id],
        )
        .await
        .expect("mark raw task LEASED")
        .get(0);
    let ttl_ms_f = ttl_ms as f64;
    c.execute(
        "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, lease_generation,
                fencing_token, state_version, heartbeat_at, attempt, status, acquired_at, updated_at)
         VALUES ($1, $2::text::uuid, $3, $4, clock_timestamp() + ($5::double precision * interval '1 millisecond'), 1, $6, 1,
                clock_timestamp(), 1, 'ACTIVE', clock_timestamp(), clock_timestamp())",
        &[&task_id, &lease_id, &owner, &node, &ttl_ms_f, &token],
    )
    .await
    .expect("insert raw ACTIVE lease");
    let state_version: i64 = c
        .query_one(
            "UPDATE p3_tasks SET status = 'RUNNING', state_version = state_version + 1,
                    updated_at = clock_timestamp() WHERE task_id = $1 RETURNING state_version",
            &[&task_id],
        )
        .await
        .expect("mark raw task RUNNING")
        .get(0);
    RunningTask {
        workflow_id,
        task_id,
        payload: payload.clone(),
        input_digest,
        lease_id,
        fencing_token: token,
        lease_generation: 1,
        attempt: 1,
        lease_owner: owner,
        owner_node_id: node,
        state_version,
    }
}

/// Create a PENDING task whose raw ACTIVE lease is **already expired** by DB
/// clock (acquired 2s ago, expired 1s ago), with the task moved to RUNNING.
/// Used to prove DB-clock expiry is enforced by the triggers independent of
/// any client clock.
pub async fn create_running_task_expired(c: &Client, payload: &Value) -> RunningTask {
    let workflow_id = uniq("wf");
    let task_id = uniq("task");
    insert_workflow_row(c, &workflow_id, "RUNNING").await;
    insert_pending_task_row(c, &workflow_id, &task_id, payload).await;
    let input_digest = p3_core::input_digest(payload);
    let token = next_fencing_token(c).await;
    let lease_id = uuid_str();
    let owner = uniq("agent");
    let node = uniq("node");
    let _state_version: i64 = c
        .query_one(
            "UPDATE p3_tasks SET status = 'LEASED', fencing_token = $1, lease_generation = 1, attempt = 1,
                    state_version = state_version + 1, updated_at = clock_timestamp()
             WHERE task_id = $2 RETURNING state_version",
            &[&token, &task_id],
        )
        .await
        .expect("mark raw task LEASED")
        .get(0);
    c.execute(
        "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, lease_generation,
                fencing_token, state_version, heartbeat_at, attempt, status, acquired_at, updated_at)
         VALUES ($1, $2::text::uuid, $3, $4, clock_timestamp() - interval '1 second', 1, $5, 1,
                clock_timestamp() - interval '2 seconds', 1, 'ACTIVE', clock_timestamp() - interval '2 seconds',
                clock_timestamp() - interval '2 seconds')",
        &[&task_id, &lease_id, &owner, &node, &token],
    )
    .await
    .expect("insert raw already-expired ACTIVE lease");
    let state_version: i64 = c
        .query_one(
            "UPDATE p3_tasks SET status = 'RUNNING', state_version = state_version + 1,
                    updated_at = clock_timestamp() WHERE task_id = $1 RETURNING state_version",
            &[&task_id],
        )
        .await
        .expect("mark raw expired task RUNNING")
        .get(0);
    RunningTask {
        workflow_id,
        task_id,
        payload: payload.clone(),
        input_digest,
        lease_id,
        fencing_token: token,
        lease_generation: 1,
        attempt: 1,
        lease_owner: owner,
        owner_node_id: node,
        state_version,
    }
}

/// Raw fencing takeover: advances the counter, bumps task generation/attempt,
/// replaces the lease row with a new ACTIVE lease owned by a new owner/node,
/// and leaves the task RUNNING. Returns the new owner description.
pub async fn takeover_raw(c: &Client, old: &RunningTask, ttl_ms: i64) -> RunningTask {
    let token = next_fencing_token(c).await;
    let generation = old.lease_generation + 1;
    let attempt = old.attempt + 1;
    let lease_id = uuid_str();
    let owner = uniq("agent2");
    let node = uniq("node2");
    c.execute(
        "UPDATE p3_tasks SET fencing_token = $1, lease_generation = $2, attempt = $3, status = 'LEASED',
                state_version = state_version + 1, updated_at = clock_timestamp()
         WHERE task_id = $4",
        &[&token, &generation, &attempt, &old.task_id],
    )
    .await
    .expect("raw takeover: bump task fence");
    c.execute("DELETE FROM p3_leases WHERE task_id = $1", &[&old.task_id])
        .await
        .expect("raw takeover: remove old lease row");
    let ttl_ms_f = ttl_ms as f64;
    c.execute(
        "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, lease_generation,
                fencing_token, state_version, heartbeat_at, attempt, status, acquired_at, updated_at)
         VALUES ($1, $2::text::uuid, $3, $4, clock_timestamp() + ($5::double precision * interval '1 millisecond'), $6, $7, 1,
                clock_timestamp(), $8, 'ACTIVE', clock_timestamp(), clock_timestamp())",
        &[&old.task_id, &lease_id, &owner, &node, &ttl_ms_f, &generation, &token, &attempt],
    )
    .await
    .expect("raw takeover: insert new lease");
    let state_version: i64 = c
        .query_one(
            "UPDATE p3_tasks SET status = 'RUNNING', state_version = state_version + 1,
                    updated_at = clock_timestamp() WHERE task_id = $1 RETURNING state_version",
            &[&old.task_id],
        )
        .await
        .expect("raw takeover: mark RUNNING")
        .get(0);
    RunningTask {
        workflow_id: old.workflow_id.clone(),
        task_id: old.task_id.clone(),
        payload: old.payload.clone(),
        input_digest: old.input_digest.clone(),
        lease_id,
        fencing_token: token,
        lease_generation: generation,
        attempt,
        lease_owner: owner,
        owner_node_id: node,
        state_version,
    }
}

/// Direct `p3_results` INSERT row. Built from a task + output, then fields may
/// be mutated to construct stale/mismatched adversarial rows.
#[derive(Debug, Clone)]
pub struct ResultRow {
    pub task_id: String,
    pub workflow_id: String,
    pub agent_id: String,
    pub node_id: String,
    pub lease_id: String,
    pub lease_generation: i64,
    pub fencing_token: i64,
    pub idempotency_key: String,
    pub input_digest: String,
    pub output_digest: String,
    pub output: Value,
}

impl ResultRow {
    pub fn for_task(t: &RunningTask, output: &Value) -> Self {
        Self {
            task_id: t.task_id.clone(),
            workflow_id: t.workflow_id.clone(),
            agent_id: t.lease_owner.clone(),
            node_id: t.owner_node_id.clone(),
            lease_id: t.lease_id.clone(),
            lease_generation: t.lease_generation,
            fencing_token: t.fencing_token,
            idempotency_key: t.task_id.clone(),
            input_digest: t.input_digest.clone(),
            output_digest: p3_core::output_digest(output),
            output: output.clone(),
        }
    }
}

/// Direct `p3_side_effect_ledger` INSERT row.
#[derive(Debug, Clone)]
pub struct EffectRow {
    pub effect_id: String,
    pub idempotency_key: String,
    pub task_id: String,
    pub lease_id: String,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub lease_generation: i64,
    pub fencing_token: i64,
    pub effect_type: String,
    pub payload_digest: String,
    pub payload: Value,
}

impl EffectRow {
    pub fn for_task(t: &RunningTask, key: &str, payload: &Value) -> Self {
        Self {
            effect_id: uuid_str(),
            idempotency_key: key.to_owned(),
            task_id: t.task_id.clone(),
            lease_id: t.lease_id.clone(),
            lease_owner: t.lease_owner.clone(),
            owner_node_id: t.owner_node_id.clone(),
            lease_generation: t.lease_generation,
            fencing_token: t.fencing_token,
            effect_type: "test_effect".to_owned(),
            payload_digest: p3_core::sha256_value(payload),
            payload: payload.clone(),
        }
    }
}

/// Direct INSERT into `p3_results`; returns the raw PostgreSQL error so trigger
/// assertions can inspect the message.
pub async fn insert_result_row(
    c: &Client,
    r: &ResultRow,
) -> Result<tokio_postgres::Row, tokio_postgres::Error> {
    let output_json = serde_json::to_string(&r.output).expect("serialize output");
    c.query_one(
        "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation,
                fencing_token, idempotency_key, input_digest, output_digest, output_json)
         VALUES ($1, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10, $11::text::jsonb)
         RETURNING fencing_token",
        &[
            &r.task_id,
            &r.workflow_id,
            &r.agent_id,
            &r.node_id,
            &r.lease_id,
            &r.lease_generation,
            &r.fencing_token,
            &r.idempotency_key,
            &r.input_digest,
            &r.output_digest,
            &output_json,
        ],
    )
    .await
}

/// Direct INSERT into `p3_side_effect_ledger`.
pub async fn insert_effect_row(
    c: &Client,
    r: &EffectRow,
) -> Result<tokio_postgres::Row, tokio_postgres::Error> {
    let payload_json = serde_json::to_string(&r.payload).expect("serialize effect payload");
    c.query_one(
        "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, lease_owner,
                owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json)
         VALUES ($1::text::uuid, $2, $3, $4::text::uuid, $5, $6, $7, $8, $9, $10, $11::text::jsonb)
         RETURNING effect_id::text",
        &[
            &r.effect_id,
            &r.idempotency_key,
            &r.task_id,
            &r.lease_id,
            &r.lease_owner,
            &r.owner_node_id,
            &r.lease_generation,
            &r.fencing_token,
            &r.effect_type,
            &r.payload_digest,
            &payload_json,
        ],
    )
    .await
}

/// Row counts for the evidence tables, used to prove "no row was created".
pub async fn count_for_task(c: &Client, table: &str, task_id: &str) -> i64 {
    let sql = match table {
        "p3_results" | "p3_side_effect_ledger" | "p3_leases" | "p3_checkpoints" | "p3_rejections"
        | "p3_events" | "p3_tasks" => format!("SELECT count(*) FROM {table} WHERE task_id = $1"),
        "p3_checkpoint_blobs" => {
            "SELECT count(*) FROM p3_checkpoint_blobs b JOIN p3_checkpoints cp ON cp.checkpoint_id = b.checkpoint_id WHERE cp.task_id = $1".to_owned()
        }
        other => panic!("unsupported evidence table {other}"),
    };
    c.query_one(&sql, &[&task_id])
        .await
        .expect("count evidence rows")
        .get(0)
}

/// Read the authoritative task row fields relevant to fencing checks.
#[derive(Debug, Clone)]
pub struct TaskRow {
    pub status: String,
    pub fencing_token: i64,
    pub lease_generation: i64,
    pub attempt: i32,
    pub state_version: i64,
    pub current_checkpoint_id: Option<String>,
    pub current_checkpoint_version: i32,
    pub result_ref: Option<String>,
    pub last_error: Option<String>,
}

pub async fn read_task_row(c: &Client, task_id: &str) -> TaskRow {
    let row = c
        .query_one(
            "SELECT status, fencing_token, lease_generation, attempt, state_version,
                    current_checkpoint_id::text, current_checkpoint_version, result_ref, last_error
             FROM p3_tasks WHERE task_id = $1",
            &[&task_id],
        )
        .await
        .expect("read p3_tasks row");
    TaskRow {
        status: row.get(0),
        fencing_token: row.get(1),
        lease_generation: row.get(2),
        attempt: row.get(3),
        state_version: row.get(4),
        current_checkpoint_id: row.get(5),
        current_checkpoint_version: row.get(6),
        result_ref: row.get(7),
        last_error: row.get(8),
    }
}

/// Read `p3_leases.status` for a task (None when no lease row exists).
pub async fn lease_status(c: &Client, task_id: &str) -> Option<String> {
    c.query_opt("SELECT status FROM p3_leases WHERE task_id = $1", &[&task_id])
        .await
        .expect("read lease status")
        .map(|r| r.get(0))
}

/// Read `value` from `p3_run_meta`.
pub async fn get_meta(c: &Client, key: &str) -> Option<String> {
    c.query_opt("SELECT value FROM p3_run_meta WHERE key = $1", &[&key])
        .await
        .expect("read p3_run_meta")
        .map(|r| r.get(0))
}

/// Test payload helper: deterministic checkpointable chain payload.
pub fn chain_payload(steps: u64, base: i64) -> Value {
    serde_json::json!({"steps": steps, "base": base, "step_delay_ms": 0})
}

// ---------------------------------------------------------------------------
// Store-level fixture helpers.
// ---------------------------------------------------------------------------

/// Build a `PgStore` against the guarded test DSN (lazy pool; no I/O yet).
pub fn new_store() -> p3_store::PgStore {
    p3_store::PgStore::connect(&test_dsn()).expect("build PgStore for p3test* database")
}

/// Connect a raw client, ensure schema, then build + `migrate()` a `PgStore`.
/// Returns both so tests can combine store operations with independent raw
/// SQL inspection / tamper simulation.
pub async fn store_fixture() -> (p3_store::PgStore, Client) {
    let c = raw_client_with_schema().await;
    let store = new_store();
    store
        .migrate()
        .await
        .expect("migrate P3 schema on p3test* database");
    assert!(
        store.schema_ready().await.expect("schema_ready"),
        "P3 schema must be current"
    );
    (store, c)
}

/// Create a workflow with `n` deterministic checkpointable chain tasks.
/// Returns `(workflow_id, task_ids, payloads)`.
pub async fn create_chain_workflow(
    store: &p3_store::PgStore,
    n: usize,
    steps: u64,
) -> (String, Vec<String>, Vec<Value>) {
    let wf = uniq("wf");
    let mut ids = Vec::with_capacity(n);
    let mut payloads = Vec::with_capacity(n);
    let mut specs = Vec::with_capacity(n);
    for i in 0..n {
        let id = uniq("task");
        let payload = chain_payload(steps, 100 + i as i64);
        specs.push(p3_store::TaskSpec::new(id.clone(), payload.clone()));
        ids.push(id);
        payloads.push(payload);
    }
    store
        .create_workflow(&wf, "p3 integration test workflow", &specs)
        .await
        .expect("create_workflow");
    (wf, ids, payloads)
}

/// Convenience: acquire a lease, mark it RUNNING, and return the running grant.
pub async fn acquire_running(
    store: &p3_store::PgStore,
    task_id: &str,
    owner: &str,
    node: &str,
    ttl_ms: i64,
) -> p3_store::LeaseGrant {
    let grant = store
        .acquire_lease(task_id, owner, node, ttl_ms)
        .await
        .unwrap_or_else(|e| panic!("acquire_lease({task_id}) failed: {e}"));
    store
        .mark_running(task_id, grant.lease_id, owner, node, grant.fencing_token)
        .await
        .unwrap_or_else(|e| panic!("mark_running({task_id}) failed: {e}"))
}
