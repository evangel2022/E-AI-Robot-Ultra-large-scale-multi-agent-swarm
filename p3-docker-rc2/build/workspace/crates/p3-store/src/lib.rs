//! P3 PostgreSQL store — authoritative DB-clock leases/fencing, fenced
//! checkpoints, fenced result + side-effect boundary, registry, workflows,
//! events, rejections, outbox and export helpers.
//!
//! # Authority model
//! * Every lease/fence validity decision uses PostgreSQL `clock_timestamp()`
//!   inside the database. No client-supplied timestamp is ever accepted or
//!   compared; the only time-related client input is a TTL duration.
//! * Fencing tokens come from `p3_fencing_counter.value` incremented in the
//!   same transaction as the lease grant. The counter is never reset by store
//!   operations during a run (only destructive test/benchmark resets re-seed a
//!   fresh database state).
//! * DB triggers in `p3/sql/001_init.sql` enforce the lease/result/effect
//!   fence, checkpoint fence and append-only history as the **final boundary**;
//!   the application checks first and records a `p3_rejections` row in a fresh
//!   transaction when an operation is rejected, so stale attempts stay
//!   observable even though the fenced transaction rolled back.
//!
//! # Destructive helpers
//! * [`PgStore::reset_database`] accepts only `p3test*` databases.
//! * [`PgStore::reset_for_benchmark`] accepts only `p3swarm` or `p3ha`.
//!
//! Neither will touch `p1swarm`, `p2swarm`, `p2control` or any other DB.
//!
//! See `README.md` for the full API contract, event names, rejection reasons,
//! workflow aggregate-digest formula and evidence mapping.

use std::future::Future;
use std::time::Duration;

use deadpool_postgres::{Manager, Pool, Runtime, Timeouts};
use serde_json::{json, Value};
use tokio_postgres::{GenericClient, NoTls};
use uuid::Uuid;

pub use deadpool_postgres;
pub use tokio_postgres;

pub mod lease;
pub mod queries;
pub mod registry;
pub mod types;
pub mod workflow;

pub use lease::{
    EVENT_ACQUIRED, EVENT_CHECKPOINT_SAVED, EVENT_EFFECT_COMMITTED, EVENT_LEASE_EXPIRED,
    EVENT_LEASE_RELEASED, EVENT_RENEWED, EVENT_RESULT_COMMITTED, EVENT_STARTED, EVENT_TAKEOVER,
    EVENT_TASK_FAILED, FINAL_EFFECT_TYPE,
};
pub use types::*;

/// Schema migration SQL, embedded at compile time.
pub const MIGRATION_SQL: &str = include_str!("../../../sql/001_init.sql");
/// Default pool size (max connections).
pub const DEFAULT_POOL_SIZE: usize = 16;
/// Maximum automatic retries for transaction helpers.
pub const MAX_TX_RETRIES: u32 = 8;

/// Every P3-owned table, in dependency-safe truncate order.
pub const P3_TABLES: [&str; 16] = [
    "p3_run_meta",
    "p3_fencing_counter",
    "p3_schedulers",
    "p3_nodes",
    "p3_agents",
    "p3_workflows",
    "p3_tasks",
    "p3_leases",
    "p3_checkpoints",
    "p3_checkpoint_blobs",
    "p3_results",
    "p3_side_effect_ledger",
    "p3_events",
    "p3_rejections",
    "p3_outbox",
    "p3_workflow_results",
];

/// Databases that must never be touched by P3 store resets.
pub const PROTECTED_DATABASES: [&str; 5] = ["p1swarm", "p2swarm", "p2control", "p3swarm", "p3ha"];

const RESET_TRUNCATE_SQL: &str = "TRUNCATE TABLE p3_run_meta, p3_fencing_counter, p3_schedulers, \
    p3_nodes, p3_agents, p3_workflows, p3_tasks, p3_leases, p3_checkpoints, p3_checkpoint_blobs, \
    p3_results, p3_side_effect_ledger, p3_events, p3_rejections, p3_outbox, \
    p3_workflow_results RESTART IDENTITY";

/// Trigger names that must be present for the schema to count as current.
pub const REQUIRED_TRIGGERS: [&str; 11] = [
    "p3_tasks_guard",
    "p3_workflows_guard",
    "p3_leases_guard",
    "p3_checkpoints_guard",
    "p3_checkpoints_immutable",
    "p3_checkpoint_blob_guard",
    "p3_results_fence_guard",
    "p3_effects_fence_guard",
    "p3_results_append_only",
    "p3_effects_append_only",
    "p3_events_append_only",
];

const POOL_WAIT_TIMEOUT_MS: u64 = 30_000;
const CONNECT_TIMEOUT_MS: u64 = 10_000;
const RECYCLE_TIMEOUT_MS: u64 = 10_000;

/// Cloneable PostgreSQL store (pool handle + DSN). Cloning is cheap and shares
/// the same pool. `PgStore` is `Send + Sync + Clone`.
#[derive(Clone)]
pub struct PgStore {
    pool: Pool,
    dsn: String,
}

impl std::fmt::Debug for PgStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgStore")
            .field("pool_status", &self.pool.status())
            .finish()
    }
}

impl PgStore {
    /// Builds a pool for `dsn` with [`DEFAULT_POOL_SIZE`] (16) connections.
    /// The pool is lazy: no connection is opened until the first operation.
    /// `migrate()` is **not** called automatically.
    pub fn connect(dsn: &str) -> Result<Self, StoreError> {
        Self::connect_with_pool_size(dsn, DEFAULT_POOL_SIZE)
    }

    /// Builds a pool for `dsn` with at most `max_size` (clamped to >= 1)
    /// connections. A malformed DSN fails immediately; an unreachable server
    /// surfaces on the first operation.
    pub fn connect_with_pool_size(dsn: &str, max_size: usize) -> Result<Self, StoreError> {
        let pg_config: tokio_postgres::Config = dsn
            .parse()
            .map_err(|e: tokio_postgres::Error| StoreError::Config(e.to_string()))?;
        let manager = Manager::new(pg_config, NoTls);
        let pool = Pool::builder(manager)
            .runtime(Runtime::Tokio1)
            .max_size(max_size.max(1))
            .timeouts(Timeouts {
                wait: Some(Duration::from_millis(POOL_WAIT_TIMEOUT_MS)),
                create: Some(Duration::from_millis(CONNECT_TIMEOUT_MS)),
                recycle: Some(Duration::from_millis(RECYCLE_TIMEOUT_MS)),
            })
            .build()?;
        Ok(Self {
            pool,
            dsn: dsn.to_owned(),
        })
    }

    /// The underlying deadpool pool (for advanced/direct SQL use by
    /// bench/verify/netlab). Read-only queries are recommended.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The DSN this store was created with (credentials may be present; do not
    /// log it).
    pub fn dsn(&self) -> &str {
        &self.dsn
    }

    /// Applies the embedded `p3/sql/001_init.sql` **only when the schema is not
    /// already present** (catalog check for all 16 `p3_*` tables and 11
    /// triggers). Serialized by a transaction-scoped advisory lock. On an
    /// existing schema no DDL runs, so `migrate()` on every process start does
    /// not take `AccessExclusiveLock` on live tables. The fencing counter row
    /// is ensured with `ON CONFLICT DO NOTHING` (never reset).
    pub async fn migrate(&self) -> Result<(), StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.batch_execute("SELECT pg_advisory_xact_lock(hashtextextended('p3_schema_migration', 0))")
            .await?;
        if !schema_is_current(&*tx).await? {
            tx.batch_execute(MIGRATION_SQL).await?;
            tx.execute(
                "INSERT INTO p3_run_meta (key, value, updated_at) VALUES ('schema_version', '1', clock_timestamp()) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = clock_timestamp()",
                &[],
            )
            .await?;
        }
        tx.execute(
            "INSERT INTO p3_fencing_counter (id, value) VALUES (1, 0) ON CONFLICT (id) DO NOTHING",
            &[],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Cheap schema preflight: true when all 16 P3 tables and the 11 guard
    /// triggers exist. No DDL, no exclusive locks.
    pub async fn schema_ready(&self) -> Result<bool, StoreError> {
        let client = self.pool.get().await?;
        let pg: &tokio_postgres::Client = &client;
        schema_is_current(pg).await
    }

    /// Destructive test helper: truncates **all and only** P3 tables, restarts
    /// identity sequences and re-seeds the fencing counter to 0 for a fresh
    /// test database state.
    ///
    /// # Guard
    /// The current database name must start with `p3test` (e.g. `p3test`,
    /// `p3test_tests`, `p3test_runtime`). `p3swarm`, `p3ha`, `p1swarm`,
    /// `p2swarm`, `p2control` and everything else are refused before any DDL or
    /// truncation. This is the only store operation that ever resets the
    /// fencing counter, and it is only legal between test cases (never during a
    /// run).
    pub async fn reset_database(&self) -> Result<(), StoreError> {
        let mut client = self.pool.get().await?;
        let db: String = client
            .query_one("SELECT current_database()", &[])
            .await?
            .try_get(0)?;
        check_reset_guard(&db)?;
        let pg: &tokio_postgres::Client = &client;
        if !schema_is_current(pg).await? {
            client.batch_execute(MIGRATION_SQL).await?;
        }
        reset_all(&mut client).await?;
        Ok(())
    }

    /// Destructive benchmark helper: truncates all P3 tables and re-seeds the
    /// fencing counter to 0 for a **fresh benchmark run**.
    ///
    /// # Guard
    /// Only `p3swarm` (official-local) and `p3ha` (local HA lab) are accepted.
    /// Never call during a run; `p3test*`, `p1swarm`, `p2swarm`, `p2control` are
    /// refused.
    pub async fn reset_for_benchmark(&self) -> Result<(), StoreError> {
        let mut client = self.pool.get().await?;
        let db: String = client
            .query_one("SELECT current_database()", &[])
            .await?
            .try_get(0)?;
        check_benchmark_reset_guard(&db)?;
        let pg: &tokio_postgres::Client = &client;
        if !schema_is_current(pg).await? {
            client.batch_execute(MIGRATION_SQL).await?;
        }
        reset_all(&mut client).await?;
        Ok(())
    }

    /// Checks out a connection and runs `SELECT 1`; doubles as a reconnect
    /// probe after PostgreSQL restarts.
    pub async fn health(&self) -> Result<(), StoreError> {
        let client = self.pool.get().await?;
        client.simple_query("SELECT 1").await?;
        Ok(())
    }

    /// Database `clock_timestamp()` as epoch milliseconds. For logging/tests
    /// only — never used to decide lease validity on the client.
    pub async fn db_now_ms(&self) -> Result<i64, StoreError> {
        let client = self.pool.get().await?;
        db_now_ms(&**client).await
    }

    /// Upserts one run-metadata key/value pair (DB timestamp).
    pub async fn set_meta(&self, key: &str, value: &str) -> Result<(), StoreError> {
        if key.is_empty() {
            return Err(StoreError::Invalid("meta key must be non-empty".into()));
        }
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO p3_run_meta (key, value, updated_at) VALUES ($1, $2, clock_timestamp()) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = clock_timestamp()",
                &[&key, &value],
            )
            .await?;
        Ok(())
    }

    /// Returns the value for `key`, or `None` when absent.
    pub async fn get_meta(&self, key: &str) -> Result<Option<String>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt("SELECT value FROM p3_run_meta WHERE key = $1", &[&key])
            .await?;
        Ok(match row {
            Some(row) => Some(row.try_get(0)?),
            None => None,
        })
    }

    /// Returns all metadata entries ordered by key.
    pub async fn all_meta(&self) -> Result<std::collections::BTreeMap<String, String>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query("SELECT key, value FROM p3_run_meta ORDER BY key", &[])
            .await?;
        let mut out = std::collections::BTreeMap::new();
        for row in rows {
            out.insert(row.try_get::<_, String>(0)?, row.try_get::<_, String>(1)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Outbox helpers (bench/verify/NATS publisher)
    // ------------------------------------------------------------------

    /// All outbox rows ordered by creation time (DB), then event_id.
    pub async fn list_outbox(&self) -> Result<Vec<OutboxRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {OUTBOX_COLS} FROM p3_outbox o ORDER BY o.created_at, o.event_id"),
                &[],
            )
            .await?;
        rows.iter().map(outbox_from_row).collect()
    }

    /// Pending (unpublished) outbox rows, oldest first, up to `limit`.
    pub async fn list_pending_outbox(&self, limit: i64) -> Result<Vec<OutboxRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {OUTBOX_COLS} FROM p3_outbox o WHERE o.published_at IS NULL \
                     ORDER BY o.created_at, o.event_id LIMIT $1"
                ),
                &[&limit.clamp(0, 10_000)],
            )
            .await?;
        rows.iter().map(outbox_from_row).collect()
    }

    /// Marks an outbox row published (`published_at = clock_timestamp()`).
    /// Returns true when a pending row was updated; false when already
    /// published or absent (idempotent publisher, no duplicate publish).
    pub async fn mark_outbox_published(&self, event_id: Uuid) -> Result<bool, StoreError> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE p3_outbox SET published_at = clock_timestamp() \
                 WHERE event_id = $1 AND published_at IS NULL",
                &[&event_id],
            )
            .await?;
        Ok(n > 0)
    }

    /// Records a publish failure: `attempts = attempts + 1`, `last_error`.
    pub async fn mark_outbox_failed(&self, event_id: Uuid, error: &str) -> Result<bool, StoreError> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE p3_outbox SET attempts = attempts + 1, last_error = $2 \
                 WHERE event_id = $1 AND published_at IS NULL",
                &[&event_id, &error],
            )
            .await?;
        Ok(n > 0)
    }

    /// Outbox totals: total / pending / published.
    pub async fn outbox_counts(&self) -> Result<OutboxCounts, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT count(*)::bigint, count(*) FILTER (WHERE published_at IS NULL)::bigint, \
                 count(*) FILTER (WHERE published_at IS NOT NULL)::bigint FROM p3_outbox",
                &[],
            )
            .await?;
        Ok(OutboxCounts {
            total: row.try_get(0)?,
            pending: row.try_get(1)?,
            published: row.try_get(2)?,
        })
    }

    // ------------------------------------------------------------------
    // Internal: rejection recording (fresh autocommit statement, i.e. its
    // own transaction after the fenced transaction rolled back).
    // ------------------------------------------------------------------

    pub(crate) async fn record_rejection(&self, r: RejectionInput<'_>) -> Result<Uuid, StoreError> {
        let client = self.pool.get().await?;
        let rejection_id = Uuid::new_v4();
        let lease_id: Option<Uuid> = r.lease_id;
        let fencing_token: Option<i64> = r.fencing_token;
        let lease_generation: Option<i64> = r.lease_generation;
        let task_id: Option<&str> = r.task_id;
        let lease_owner: Option<&str> = r.lease_owner;
        let owner_node_id: Option<&str> = r.owner_node_id;
        client
            .execute(
                "INSERT INTO p3_rejections (rejection_id, task_id, operation, lease_owner, \
                 owner_node_id, lease_id, fencing_token, lease_generation, reason, detail) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &rejection_id,
                    &task_id,
                    &r.operation,
                    &lease_owner,
                    &owner_node_id,
                    &lease_id,
                    &fencing_token,
                    &lease_generation,
                    &r.reason,
                    &r.detail,
                ],
            )
            .await?;
        Ok(rejection_id)
    }
}

/// Internal rejection record input.
pub(crate) struct RejectionInput<'a> {
    pub task_id: Option<&'a str>,
    pub operation: &'a str,
    pub lease_owner: Option<&'a str>,
    pub owner_node_id: Option<&'a str>,
    pub lease_id: Option<Uuid>,
    pub fencing_token: Option<i64>,
    pub lease_generation: Option<i64>,
    pub reason: &'a str,
    pub detail: Value,
}

/// Internal event insert input. Returns the new event_id.
pub(crate) struct EventInput<'a> {
    pub workflow_id: Option<&'a str>,
    pub task_id: Option<&'a str>,
    pub event_type: &'a str,
    pub lease_id: Option<Uuid>,
    pub lease_owner: Option<&'a str>,
    pub node_id: Option<&'a str>,
    pub fencing_token: Option<i64>,
    pub lease_generation: Option<i64>,
    pub state_version: Option<i64>,
    pub detail: Value,
}

/// Inserts an event on the given client/transaction, returning its event_id.
pub(crate) async fn insert_event<C: GenericClient + Sync>(
    client: &C,
    ev: &EventInput<'_>,
) -> Result<Uuid, StoreError> {
    let event_id = Uuid::new_v4();
    let lease_id: Option<Uuid> = ev.lease_id;
    let fencing_token: Option<i64> = ev.fencing_token;
    let lease_generation: Option<i64> = ev.lease_generation;
    let state_version: Option<i64> = ev.state_version;
    client
        .execute(
            "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, \
             lease_owner, node_id, fencing_token, lease_generation, state_version, detail) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[
                &event_id,
                &ev.workflow_id,
                &ev.task_id,
                &ev.event_type,
                &lease_id,
                &ev.lease_owner,
                &ev.node_id,
                &fencing_token,
                &lease_generation,
                &state_version,
                &ev.detail,
            ],
        )
        .await?;
    Ok(event_id)
}

/// Inserts an outbox row on the given client/transaction.
pub(crate) async fn insert_outbox<C: GenericClient + Sync>(
    client: &C,
    event_id: Uuid,
    publisher: &str,
    subject: &str,
    envelope: &Value,
) -> Result<(), StoreError> {
    client
        .execute(
            "INSERT INTO p3_outbox (event_id, publisher, subject, envelope_json) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (event_id) DO NOTHING",
            &[&event_id, &publisher, &subject, &envelope],
        )
        .await?;
    Ok(())
}

/// Outbox publisher name used for store-emitted rows.
pub const OUTBOX_PUBLISHER: &str = "p3-store";
/// Outbox subject for `RESULT_COMMITTED` events.
pub const OUTBOX_SUBJECT_RESULT: &str = "p3.events.result_committed";
/// Outbox subject for `WORKFLOW_FINALIZED` events.
pub const OUTBOX_SUBJECT_WORKFLOW: &str = "p3.events.workflow_finalized";
/// Outbox subject for `WORKFLOW_CANCELLED` events.
pub const OUTBOX_SUBJECT_WORKFLOW_CANCELLED: &str = "p3.events.workflow_cancelled";

/// Database `clock_timestamp()` as epoch milliseconds on the given client.
pub(crate) async fn db_now_ms<C: GenericClient + Sync>(client: &C) -> Result<i64, StoreError> {
    let row = client
        .query_one(
            "SELECT (extract(epoch from clock_timestamp()) * 1000)::bigint",
            &[],
        )
        .await?;
    Ok(row.try_get(0)?)
}

async fn reset_all(client: &mut deadpool_postgres::Client) -> Result<(), StoreError> {
    let tx = client.transaction().await?;
    tx.batch_execute(RESET_TRUNCATE_SQL).await?;
    tx.execute(
        "INSERT INTO p3_fencing_counter (id, value) VALUES (1, 0) \
         ON CONFLICT (id) DO UPDATE SET value = 0",
        &[],
    )
    .await?;
    tx.execute(
        "INSERT INTO p3_run_meta (key, value, updated_at) VALUES ('schema_version', '1', clock_timestamp()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = clock_timestamp()",
        &[],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// True when the embedded schema is already present: all 16 `p3_*` tables and
/// the 11 guard triggers. Catalog-only (no DDL, no exclusive locks).
pub(crate) async fn schema_is_current<C: GenericClient + Sync>(client: &C) -> Result<bool, StoreError> {
    let tables: Vec<String> = P3_TABLES.iter().map(|s| (*s).to_owned()).collect();
    let table_count: i64 = client
        .query_one(
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY($1)",
            &[&tables],
        )
        .await?
        .try_get(0)?;
    if table_count != P3_TABLES.len() as i64 {
        return Ok(false);
    }
    let triggers: Vec<String> = REQUIRED_TRIGGERS.iter().map(|s| (*s).to_owned()).collect();
    let trigger_count: i64 = client
        .query_one(
            "SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgname = ANY($1)",
            &[&triggers],
        )
        .await?
        .try_get(0)?;
    Ok(trigger_count == REQUIRED_TRIGGERS.len() as i64)
}

/// Pure reset guard for [`PgStore::reset_database`]: only `p3test*` databases.
pub fn check_reset_guard(current_database: &str) -> Result<(), StoreError> {
    if !current_database.starts_with("p3test") {
        return Err(StoreError::ResetGuard(format!(
            "database '{current_database}' does not start with 'p3test'; \
             reset_database only allows p3test-style test databases"
        )));
    }
    Ok(())
}

/// Pure reset guard for [`PgStore::reset_for_benchmark`]: only `p3swarm` or
/// `p3ha`.
pub fn check_benchmark_reset_guard(current_database: &str) -> Result<(), StoreError> {
    if current_database == "p3swarm" || current_database == "p3ha" {
        return Ok(());
    }
    Err(StoreError::ResetGuard(format!(
        "database '{current_database}' is not p3swarm/p3ha; \
         reset_for_benchmark only allows the official-local benchmark DB or local HA lab DB"
    )))
}

/// Retries `op` while the error is a deadlock/serialization failure (the
/// transaction was definitely aborted) or a transient connection/pool error.
/// Backoff is exponential (5ms, 10ms, ... capped at 200ms), up to
/// [`MAX_TX_RETRIES`] retries.
pub async fn retry_transient<F, Fut, T>(mut op: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
{
    retry_while(&mut op, |e| e.is_retryable_transaction() || e.is_transient()).await
}

/// Retries `op` only for deadlock/serialization failures. Safe for fenced
/// transactions: the transaction was aborted, so nothing was committed.
pub async fn retry_tx<F, Fut, T>(mut op: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
{
    retry_while(&mut op, |e| e.is_retryable_transaction()).await
}

async fn retry_while<F, Fut, T, P>(op: &mut F, mut should_retry: P) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
    P: FnMut(&StoreError) -> bool,
{
    let mut attempt: u32 = 0;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(error) => {
                if !should_retry(&error) {
                    return Err(error);
                }
                if attempt >= MAX_TX_RETRIES {
                    return Err(StoreError::RetriesExhausted(format!(
                        "after {} retries: {error}",
                        MAX_TX_RETRIES
                    )));
                }
                attempt += 1;
                let backoff_ms = (5u64 << attempt.min(5)).min(200);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
        }
    }
}

/// JSON helper: `{"output_digest": ...}` default final-effect payload.
pub(crate) fn default_final_effect_payload(output_digest: &str) -> Value {
    json!({ "output_digest": output_digest })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_guards_are_strict() {
        assert!(check_reset_guard("p3test").is_ok());
        assert!(check_reset_guard("p3test_tests").is_ok());
        assert!(check_reset_guard("p3test_runtime").is_ok());
        assert!(check_reset_guard("p3swarm").is_err());
        assert!(check_reset_guard("p3ha").is_err());
        assert!(check_reset_guard("p1swarm").is_err());
        assert!(check_reset_guard("p2swarm").is_err());
        assert!(check_reset_guard("p2control").is_err());
        assert!(check_reset_guard("postgres").is_err());
    }

    #[test]
    fn benchmark_reset_guard_only_allows_official_local_and_ha() {
        assert!(check_benchmark_reset_guard("p3swarm").is_ok());
        assert!(check_benchmark_reset_guard("p3ha").is_ok());
        assert!(check_benchmark_reset_guard("p3test").is_err());
        assert!(check_benchmark_reset_guard("p3test_tests").is_err());
        assert!(check_benchmark_reset_guard("p2swarm").is_err());
        assert!(check_benchmark_reset_guard("p1swarm").is_err());
        assert!(check_benchmark_reset_guard("p2control").is_err());
    }

    #[test]
    fn error_predicates_classify_lease_errors() {
        let held = StoreError::LeaseHeld {
            task_id: "t".into(),
            owner: Some("a".into()),
            lease_until_ms: Some(1),
            detail: "x".into(),
        };
        assert!(held.is_lease_held());
        assert!(!held.is_lease_lost());

        let expired = StoreError::LeaseExpired {
            task_id: "t".into(),
            lease_until_ms: 1,
            now_ms: 2,
        };
        assert!(expired.is_lease_lost());
        assert!(expired.is_lease_expired());
        assert!(!expired.is_fencing_rejected());

        let stale = StoreError::FencingRejected {
            task_id: "t".into(),
            reason: "stale_fencing_token".into(),
            detail: "x".into(),
        };
        assert!(stale.is_lease_lost());
        assert!(stale.is_fencing_rejected());

        let corrupt = StoreError::Checkpoint {
            task_id: "t".into(),
            code: CheckpointErrorCode::Corrupt,
            detail: "x".into(),
        };
        assert_eq!(corrupt.checkpoint_failure_reason(), Some("checkpoint_corrupt"));
        assert!(corrupt.is_checkpoint_failure());
        assert!(!corrupt.is_lease_lost());

        let cancelled = StoreError::cancelled("t", "x");
        assert!(cancelled.is_task_cancelled());
        assert_eq!(cancelled.checkpoint_failure_reason(), Some("task_cancelled"));

        let vc = StoreError::VersionConflict {
            task_id: "t".into(),
            expected: 1,
            current: 2,
        };
        assert_eq!(
            vc.checkpoint_failure_reason(),
            Some("checkpoint_version_mismatch")
        );
    }
}
