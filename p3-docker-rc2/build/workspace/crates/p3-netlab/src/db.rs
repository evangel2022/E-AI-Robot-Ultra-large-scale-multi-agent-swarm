//! Direct-SQL P3 authority adapter for the real PostgreSQL schema.
//!
//! `p3-store` was not yet available when this lab was written. This module
//! issues SQL directly against `p3/sql/001_init.sql` and mirrors the
//! transactional acquire/renew/takeover/checkpoint/result/effect semantics of
//! `p3/docs/INTERFACES.md` §2, using **only** PostgreSQL `clock_timestamp()`
//! for lease validity. Every write is still checked by the schema's guard
//! triggers (`p3_result_fence_guard`, `p3_effect_fence_guard`,
//! `p3_checkpoint_guard`, `p3_task_guard`, append-only triggers), so a bug in
//! this harness cannot make a stale token effective: the database rejects it.
//!
//! No `p3-store` types/APIs are duplicated into production crates; this is a
//! lab-only adapter (`p3-netlab`) and is clearly labelled `LOCAL_LAB`.
//! When `p3-store` lands, the same lab scenarios can be re-pointed at
//! `PgStore::{acquire_lease, renew_lease, mark_running, save_checkpoint,
//! load_checkpoint, commit_result_fenced, commit_effect_fenced}`.

use p3_core::{
    canonical_json, input_digest, output_digest, sha256_hex, sha256_value, state_digest, state_from_json,
    state_json, task_step_delay_ms, task_steps, validate_state, TaskStatus, EXECUTOR_TYPE,
    SUPPORTED_EXECUTOR_VERSIONS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_postgres::{Client, GenericClient, NoTls};
use uuid::Uuid;

/// Error type for all lab operations. The string payload of rejection variants
/// is a machine-readable reason (e.g. `stale_fencing_token`, `lease_expired`,
/// `lease_held`).
#[derive(Debug, thiserror::Error)]
pub enum NetlabError {
    #[error("database error: {0}")]
    Db(#[from] tokio_postgres::Error),
    #[error("lease held: {0}")]
    LeaseHeld(String),
    #[error("lease lost: {0}")]
    LeaseLost(String),
    #[error("task terminal: {0}")]
    Terminal(String),
    #[error("checkpoint error: {0}")]
    Checkpoint(String),
    #[error("fencing rejected: {0}")]
    FencingRejected(String),
    #[error("partitioned (application-level block): {0}")]
    Partitioned(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl NetlabError {
    /// Machine-readable reason used in evidence assertions.
    pub fn reason(&self) -> String {
        match self {
            NetlabError::LeaseHeld(r)
            | NetlabError::LeaseLost(r)
            | NetlabError::Terminal(r)
            | NetlabError::Checkpoint(r)
            | NetlabError::FencingRejected(r)
            | NetlabError::Partitioned(r)
            | NetlabError::NotFound(r) => r.clone(),
            NetlabError::Db(e) => {
                let mut s = format!("db_error: {e}");
                let mut cur = std::error::Error::source(e);
                while let Some(src) = cur {
                    s.push_str(&format!(" | {src}"));
                    cur = src.source();
                }
                s
            }
            NetlabError::Io(e) => format!("io_error: {e}"),
            NetlabError::Json(e) => format!("json_error: {e}"),
        }
    }
    /// True for a semantic/authority rejection (not an infrastructure error).
    pub fn is_rejection(&self) -> bool {
        matches!(
            self,
            NetlabError::LeaseHeld(_)
                | NetlabError::LeaseLost(_)
                | NetlabError::Terminal(_)
                | NetlabError::Checkpoint(_)
                | NetlabError::FencingRejected(_)
                | NetlabError::Partitioned(_)
        )
    }
}

/// Host wall clock in epoch milliseconds. Used ONLY to simulate a client-side
/// clock for logging and assertions; never sent to PostgreSQL or used to
/// decide ownership/expiry.
pub fn system_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Simulated client clock reading for an actor with offset `offset_ms`.
/// `client_now = system_now + offset_ms`. This value is local-only.
pub fn client_clock_ms(offset_ms: i64) -> i64 {
    system_now_ms().saturating_add(offset_ms)
}

/// Lease view read from PostgreSQL; timestamps are DB time in epoch ms.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseView {
    pub task_id: String,
    pub lease_id: String,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub fencing_token: i64,
    pub lease_generation: i64,
    pub attempt: i32,
    pub status: String,
    pub lease_until_ms: i64,
    pub acquired_at_ms: i64,
    pub db_now_ms: i64,
    pub remaining_ms: i64,
    pub unexpired: bool,
    pub state_version: i64,
}

/// Checkpoint metadata returned by `save_checkpoint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub checkpoint_id: String,
    pub checkpoint_version: i32,
    pub state_digest: String,
    pub fencing_token: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<Value>,
}

/// Outcome of a fenced result commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitOutcome {
    /// `COMMITTED` or `DUPLICATE` (identical re-submission, no new rows).
    pub outcome: String,
    pub result_fencing_token: i64,
    pub output_digest: String,
    pub effect_id: String,
}

/// Outcome of a fenced effect commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectOutcome {
    /// `COMMITTED` or `DUPLICATE`.
    pub outcome: String,
    pub effect_id: String,
    pub effect_fencing_token: i64,
}

#[derive(Debug, Clone)]
struct TaskRow {
    status: String,
    fencing_token: i64,
    lease_generation: i64,
    #[allow(dead_code)]
    attempt: i32,
    #[allow(dead_code)]
    state_version: i64,
    workflow_id: String,
    idempotency_key: String,
    input_digest: String,
    payload: Value,
    checkpointable: bool,
    current_checkpoint_version: i32,
    #[allow(dead_code)]
    current_checkpoint_id: Option<String>,
}

fn db_msg(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("{}: {}", d.code().code(), d.message()),
        None => e.to_string(),
    }
}

fn task_status_is_terminal(s: &str) -> bool {
    matches!(s, "SUCCEEDED" | "FAILED" | "CANCELLED")
}

async fn fetch_lease<C: GenericClient>(
    c: &C,
    task_id: &str,
    for_update: bool,
) -> Result<Option<LeaseView>, tokio_postgres::Error> {
    let base = "SELECT lease_id::text AS lease_id, lease_owner, owner_node_id, fencing_token, \
                lease_generation, attempt, status, \
                (extract(epoch from lease_until) * 1000)::bigint AS lease_until_ms, \
                (extract(epoch from acquired_at) * 1000)::bigint AS acquired_at_ms, \
                (extract(epoch from clock_timestamp()) * 1000)::bigint AS db_now_ms, \
                (extract(epoch from (lease_until - clock_timestamp())) * 1000)::bigint AS remaining_ms, \
                (clock_timestamp() < lease_until) AS unexpired, state_version \
                FROM p3_leases WHERE task_id = $1";
    let sql = if for_update {
        format!("{base} FOR UPDATE")
    } else {
        base.to_string()
    };
    let row = c.query_opt(&sql, &[&task_id]).await?;
    Ok(row.map(|r| LeaseView {
        task_id: task_id.to_string(),
        lease_id: r.get("lease_id"),
        lease_owner: r.get("lease_owner"),
        owner_node_id: r.get("owner_node_id"),
        fencing_token: r.get("fencing_token"),
        lease_generation: r.get("lease_generation"),
        attempt: r.get("attempt"),
        status: r.get("status"),
        lease_until_ms: r.get("lease_until_ms"),
        acquired_at_ms: r.get("acquired_at_ms"),
        db_now_ms: r.get("db_now_ms"),
        remaining_ms: r.get("remaining_ms"),
        unexpired: r.get("unexpired"),
        state_version: r.get("state_version"),
    }))
}

async fn fetch_task<C: GenericClient>(
    c: &C,
    task_id: &str,
    for_update: bool,
) -> Result<Option<TaskRow>, tokio_postgres::Error> {
    let base = "SELECT status, fencing_token, lease_generation, attempt, state_version, workflow_id, \
                idempotency_key, input_digest, payload::text AS payload, checkpointable, \
                current_checkpoint_version, current_checkpoint_id::text AS current_checkpoint_id \
                FROM p3_tasks WHERE task_id = $1";
    let sql = if for_update {
        format!("{base} FOR UPDATE")
    } else {
        base.to_string()
    };
    let row = c.query_opt(&sql, &[&task_id]).await?;
    Ok(row.map(|r| {
        let payload_text: String = r.get("payload");
        TaskRow {
            status: r.get("status"),
            fencing_token: r.get("fencing_token"),
            lease_generation: r.get("lease_generation"),
            attempt: r.get("attempt"),
            state_version: r.get("state_version"),
            workflow_id: r.get("workflow_id"),
            idempotency_key: r.get("idempotency_key"),
            input_digest: r.get("input_digest"),
            payload: serde_json::from_str(&payload_text).unwrap_or(Value::Null),
            checkpointable: r.get("checkpointable"),
            current_checkpoint_version: r.get("current_checkpoint_version"),
            current_checkpoint_id: r.get("current_checkpoint_id"),
        }
    }))
}

/// Ordering matters: stale fencing tokens are classified *before* lease-id
/// mismatch so an old owner after takeover is always recorded as
/// `stale_fencing_token`, not merely `lease_mismatch`.
fn lease_failure_reason(
    lease: &LeaseView,
    task: &TaskRow,
    lease_id: &str,
    owner: &str,
    node: &str,
    token: i64,
) -> Option<&'static str> {
    if lease.fencing_token != token || task.fencing_token != token {
        return Some("stale_fencing_token");
    }
    if lease.lease_id != lease_id {
        return Some("lease_mismatch");
    }
    if lease.lease_owner != owner {
        return Some("owner_mismatch");
    }
    if lease.owner_node_id != node {
        return Some("node_mismatch");
    }
    if lease.status != "ACTIVE" {
        return Some("lease_not_active");
    }
    if !lease.unexpired {
        return Some("lease_expired");
    }
    if task.lease_generation != lease.lease_generation {
        return Some("lease_generation_mismatch");
    }
    if task_status_is_terminal(&task.status) {
        return Some("task_terminal");
    }
    if task.status != "LEASED" && task.status != "RUNNING" {
        return Some("task_not_active");
    }
    None
}

/// A PostgreSQL connection used by one lab actor. All writes go through the
/// real P3 schema; the connection may be `SET ROLE`-restricted for least
/// privilege tests.
pub struct Db {
    client: Client,
    pub label: String,
    pub role: Option<String>,
    /// Detail attached to rejection rows (run id, simulated scope, client clock).
    pub detail: Value,
}

impl Db {
    /// Connect as the DSN user (local lab: superuser `p1` on `p3test`/`p3swarm`).
    pub async fn connect(dsn: &str, label: &str) -> Result<Db, NetlabError> {
        let (client, connection) = tokio_postgres::connect(dsn, NoTls).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Db {
            client,
            label: label.to_string(),
            role: None,
            detail: json!({"scope": crate::SCOPE}),
        })
    }

    /// Connect and switch to a least-privilege role with `SET ROLE`.
    /// The DSN user must be a superuser / member of the role (local lab: p1).
    pub async fn connect_as(dsn: &str, label: &str, role: &str) -> Result<Db, NetlabError> {
        let mut db = Self::connect(dsn, label).await?;
        db.client.batch_execute(&format!("SET ROLE {role}")).await?;
        db.role = Some(role.to_string());
        Ok(db)
    }

    pub fn with_detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }

    /// PostgreSQL `clock_timestamp()` in epoch milliseconds — the only clock
    /// that decides lease ownership/expiry.
    pub async fn db_now_ms(&self) -> Result<i64, NetlabError> {
        let row = self
            .client
            .query_one(
                "SELECT (extract(epoch from clock_timestamp()) * 1000)::bigint",
                &[],
            )
            .await?;
        Ok(row.get(0))
    }

    /// Raw SQL execution for privilege/negative tests (returns the DB error).
    pub async fn raw_exec(&mut self, sql: &str) -> Result<(), tokio_postgres::Error> {
        self.client.batch_execute(sql).await
    }

    /// Raw single-value query text for privilege/negative tests.
    pub async fn raw_scalar(&mut self, sql: &str) -> Result<Option<String>, tokio_postgres::Error> {
        let msgs = self.client.simple_query(sql).await?;
        for m in msgs {
            if let tokio_postgres::SimpleQueryMessage::Row(r) = m {
                return Ok(r.get(0).map(|s| s.to_string()));
            }
        }
        Ok(None)
    }

    /// Insert a RUNNING workflow and a PENDING checkpointable task. Setup is
    /// performed as the DSN owner (the bench/operator role), not as runtime.
    pub async fn create_workflow_task(
        &mut self,
        workflow_id: &str,
        task_id: &str,
        title: &str,
        payload: &Value,
        max_attempts: i32,
    ) -> Result<(), NetlabError> {
        let payload_s = payload.to_string();
        let input_d = input_digest(payload);
        let steps = task_steps(payload) as i32;
        let idem = format!("{task_id}:idem");
        let tx = self.client.transaction().await?;
        tx.execute(
            "INSERT INTO p3_workflows (workflow_id, title, status, state_version) VALUES ($1, $2, 'RUNNING', 1)",
            &[&workflow_id, &title],
        )
        .await?;
        tx.execute(
            "INSERT INTO p3_tasks (task_id, workflow_id, task_type, status, payload, input_digest, \
             checkpointable, steps, max_attempts, idempotency_key) \
             VALUES ($1, $2, $3, 'PENDING', $4::text::jsonb, $5, TRUE, $6, $7, $8)",
            &[
                &task_id,
                &workflow_id,
                &EXECUTOR_TYPE,
                &payload_s,
                &input_d,
                &steps,
                &max_attempts,
                &idem,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn reject(
        &mut self,
        op: &str,
        task_id: &str,
        owner: Option<&str>,
        node: Option<&str>,
        lease_id: Option<&str>,
        token: Option<i64>,
        generation: Option<i64>,
        reason: &str,
        extra: Value,
    ) {
        let id = Uuid::new_v4().to_string();
        let mut detail = self.detail.clone();
        if let (Some(o), Some(obj)) = (detail.as_object_mut(), extra.as_object()) {
            for (k, v) in obj {
                o.insert(k.clone(), v.clone());
            }
        }
        let detail_s = detail.to_string();
        let detail_ref: &str = &detail_s;
        let lease_ref = lease_id.map(|s| s.to_string());
        let res = self
            .client
            .execute(
                "INSERT INTO p3_rejections (rejection_id, task_id, operation, lease_owner, owner_node_id, \
                 lease_id, fencing_token, lease_generation, reason, detail) \
                 VALUES ($1::text::uuid, $2, $3, $4, $5, $6::text::uuid, $7, $8, $9, $10::text::jsonb)",
                &[
                    &id,
                    &task_id,
                    &op,
                    &owner,
                    &node,
                    &lease_ref.as_deref(),
                    &token,
                    &generation,
                    &reason,
                    &detail_ref,
                ],
            )
            .await;
        if let Err(e) = res {
            eprintln!("[netlab] WARN could not record rejection op={op} task={task_id} reason={reason}: {e}");
        }
    }

    /// Acquire (or take over an expired) lease. Authority is DB time; a healthy
    /// active lease yields `LeaseHeld` and a `lease_held` rejection row.
    pub async fn acquire_lease(
        &mut self,
        task_id: &str,
        owner_agent: &str,
        owner_node: &str,
        ttl_ms: i64,
    ) -> Result<LeaseView, NetlabError> {
        if ttl_ms <= 0 {
            return Err(NetlabError::LeaseLost("non_positive_ttl".to_string()));
        }
        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        if task_status_is_terminal(&task.status) {
            tx.rollback().await?;
            self.reject(
                "acquire",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                None,
                Some(task.fencing_token),
                Some(task.lease_generation),
                "task_terminal",
                json!({"task_status": task.status}),
            )
            .await;
            return Err(NetlabError::Terminal("task_terminal".to_string()));
        }
        let existing = fetch_lease(&tx, task_id, true).await?;
        if let Some(l) = &existing {
            if l.status == "ACTIVE" && l.unexpired {
                tx.rollback().await?;
                self.reject(
                    "acquire",
                    task_id,
                    Some(owner_agent),
                    Some(owner_node),
                    Some(&l.lease_id),
                    Some(l.fencing_token),
                    Some(l.lease_generation),
                    "lease_held",
                    json!({
                        "holder": l.lease_owner,
                        "holder_node": l.owner_node_id,
                        "remaining_ms": l.remaining_ms,
                        "rejected_owner": owner_agent,
                        "rejected_node": owner_node,
                    }),
                )
                .await;
                // Machine reason in the error; holder/remaining detail is in the
                // rejection row and in the rejection `detail`.
                return Err(NetlabError::LeaseHeld("lease_held".to_string()));
            }
        }
        // Transactional monotonic fence: same transaction as the lease grant.
        let token: i64 = tx
            .query_one(
                "UPDATE p3_fencing_counter SET value = value + 1 WHERE id = 1 RETURNING value",
                &[],
            )
            .await?
            .get(0);
        let generation = task.lease_generation + 1;
        let attempt = task.attempt + 1;
        let lease_id = Uuid::new_v4().to_string();
        let event_type = if task.status == "PENDING" {
            "ACQUIRED"
        } else {
            "TAKEOVER"
        };
        let updated = tx
            .query_one(
                "UPDATE p3_tasks SET status = 'LEASED', fencing_token = $2, lease_generation = $3, \
                 attempt = $4, state_version = state_version + 1, last_error = NULL, \
                 updated_at = clock_timestamp() WHERE task_id = $1 \
                 RETURNING state_version",
                &[&task_id, &token, &generation, &attempt],
            )
            .await?;
        let task_sv: i64 = updated.get(0);
        tx.execute(
            "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, \
             lease_generation, fencing_token, state_version, heartbeat_at, attempt, status, \
             acquired_at, updated_at) \
             VALUES ($1, $2::text::uuid, $3, $4, clock_timestamp() + ($5::bigint * interval '1 millisecond'), \
             $6, $7, 1, clock_timestamp(), $8, 'ACTIVE', clock_timestamp(), clock_timestamp()) \
             ON CONFLICT (task_id) DO UPDATE SET lease_id = EXCLUDED.lease_id, \
             lease_owner = EXCLUDED.lease_owner, owner_node_id = EXCLUDED.owner_node_id, \
             lease_until = EXCLUDED.lease_until, lease_generation = EXCLUDED.lease_generation, \
             fencing_token = EXCLUDED.fencing_token, state_version = p3_leases.state_version + 1, \
             heartbeat_at = clock_timestamp(), attempt = EXCLUDED.attempt, status = 'ACTIVE', \
             acquired_at = clock_timestamp(), updated_at = clock_timestamp()",
            &[
                &task_id,
                &lease_id,
                &owner_agent,
                &owner_node,
                &ttl_ms,
                &generation,
                &token,
                &attempt,
            ],
        )
        .await?;
        let mut detail = self.detail.clone();
        if let Some(o) = detail.as_object_mut() {
            o.insert("event_type".into(), json!(event_type));
            o.insert("ttl_ms".into(), json!(ttl_ms));
            o.insert("simulated".into(), json!(true));
        }
        let detail_s = detail.to_string();
        let detail_ref: &str = &detail_s;
        tx.execute(
            "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
             node_id, fencing_token, lease_generation, state_version, detail) \
             VALUES ($1::text::uuid, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10, $11::text::jsonb)",
            &[
                &Uuid::new_v4().to_string(),
                &task.workflow_id,
                &task_id,
                &event_type,
                &lease_id,
                &owner_agent,
                &owner_node,
                &token,
                &generation,
                &task_sv,
                &detail_ref,
            ],
        )
        .await?;
        let lease = fetch_lease(&tx, task_id, false)
            .await?
            .ok_or_else(|| NetlabError::NotFound("lease_after_acquire".to_string()))?;
        tx.commit().await?;
        Ok(lease)
    }

    /// Renew a held lease. Requires ACTIVE matching lease/token/owner/node and
    /// DB `clock_timestamp() < lease_until`; renewal after expiry is rejected
    /// and must go through acquire/takeover. Failure is recorded as a
    /// `renew` rejection in a fresh transaction, then returned.
    pub async fn renew_lease(
        &mut self,
        task_id: &str,
        lease_id: &str,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        ttl_ms: i64,
    ) -> Result<LeaseView, NetlabError> {
        if ttl_ms <= 0 {
            return Err(NetlabError::LeaseLost("non_positive_ttl".to_string()));
        }
        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        let Some(lease) = fetch_lease(&tx, task_id, true).await? else {
            tx.rollback().await?;
            self.reject(
                "renew",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "no_lease",
                json!({}),
            )
            .await;
            return Err(NetlabError::LeaseLost("no_lease".to_string()));
        };
        if let Some(reason) =
            lease_failure_reason(&lease, &task, lease_id, owner_agent, owner_node, fencing_token)
        {
            tx.rollback().await?;
            self.reject(
                "renew",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                reason,
                json!({"current_token": lease.fencing_token, "current_owner": lease.lease_owner,
                       "current_node": lease.owner_node_id, "lease_status": lease.status,
                       "unexpired": lease.unexpired, "task_status": task.status}),
            )
            .await;
            return Err(NetlabError::LeaseLost(reason.to_string()));
        }
        // The WHERE clause re-checks DB time inside the UPDATE so a lease that
        // expires between SELECT and UPDATE cannot be silently extended.
        let updated = tx
            .query_opt(
                "UPDATE p3_leases SET lease_until = clock_timestamp() + ($2::bigint * interval '1 millisecond'), \
                 heartbeat_at = clock_timestamp(), state_version = state_version + 1, \
                 updated_at = clock_timestamp() \
                 WHERE task_id = $1 AND status = 'ACTIVE' AND fencing_token = $3 \
                   AND lease_id = $4::text::uuid AND clock_timestamp() < lease_until \
                 RETURNING state_version",
                &[&task_id, &ttl_ms, &fencing_token, &lease_id],
            )
            .await?;
        if updated.is_none() {
            tx.rollback().await?;
            self.reject(
                "renew",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "lease_expired",
                json!({"phase": "update_recheck"}),
            )
            .await;
            return Err(NetlabError::LeaseLost("lease_expired".to_string()));
        }
        let lease_sv: i64 = updated.unwrap().get(0);
        let mut detail = self.detail.clone();
        if let Some(o) = detail.as_object_mut() {
            o.insert("ttl_ms".into(), json!(ttl_ms));
            o.insert("simulated".into(), json!(true));
            o.insert(
                "client_clock_offset_ms".into(),
                json!(self.detail.get("client_clock_offset_ms")),
            );
        }
        let detail_s = detail.to_string();
        let detail_ref: &str = &detail_s;
        tx.execute(
            "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
             node_id, fencing_token, lease_generation, state_version, detail) \
             VALUES ($1::text::uuid, $2, $3, 'RENEWED', $4::text::uuid, $5, $6, $7, $8, $9, $10::text::jsonb)",
            &[
                &Uuid::new_v4().to_string(),
                &task.workflow_id,
                &task_id,
                &lease_id,
                &owner_agent,
                &owner_node,
                &fencing_token,
                &lease.lease_generation,
                &lease_sv,
                &detail_ref,
            ],
        )
        .await?;
        let renewed = fetch_lease(&tx, task_id, false)
            .await?
            .ok_or_else(|| NetlabError::NotFound("lease_after_renew".to_string()))?;
        tx.commit().await?;
        Ok(renewed)
    }

    /// Transition LEASED -> RUNNING under the active lease (idempotent if
    /// already RUNNING).
    pub async fn mark_running(
        &mut self,
        task_id: &str,
        lease_id: &str,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
    ) -> Result<LeaseView, NetlabError> {
        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        let Some(lease) = fetch_lease(&tx, task_id, true).await? else {
            tx.rollback().await?;
            self.reject(
                "mark_running",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "no_lease",
                json!({}),
            )
            .await;
            return Err(NetlabError::LeaseLost("no_lease".to_string()));
        };
        if let Some(reason) =
            lease_failure_reason(&lease, &task, lease_id, owner_agent, owner_node, fencing_token)
        {
            tx.rollback().await?;
            self.reject(
                "mark_running",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                reason,
                json!({"current_token": lease.fencing_token, "current_owner": lease.lease_owner,
                       "current_node": lease.owner_node_id, "lease_status": lease.status,
                       "unexpired": lease.unexpired, "task_status": task.status}),
            )
            .await;
            return Err(NetlabError::LeaseLost(reason.to_string()));
        }
        if task.status == "LEASED" {
            let updated = tx
                .query_one(
                    "UPDATE p3_tasks SET status = 'RUNNING', state_version = state_version + 1, \
                     updated_at = clock_timestamp() WHERE task_id = $1 RETURNING state_version",
                    &[&task_id],
                )
                .await?;
            let task_sv: i64 = updated.get(0);
            tx.execute(
                "UPDATE p3_leases SET heartbeat_at = clock_timestamp(), \
                 state_version = state_version + 1, updated_at = clock_timestamp() WHERE task_id = $1",
                &[&task_id],
            )
            .await?;
            let mut detail = self.detail.clone();
            if let Some(o) = detail.as_object_mut() {
                o.insert("simulated".into(), json!(true));
            }
            let detail_s = detail.to_string();
            let detail_ref: &str = &detail_s;
            tx.execute(
                "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
                 node_id, fencing_token, lease_generation, state_version, detail) \
                 VALUES ($1::text::uuid, $2, $3, 'STARTED', $4::text::uuid, $5, $6, $7, $8, $9, $10::text::jsonb)",
                &[
                    &Uuid::new_v4().to_string(),
                    &task.workflow_id,
                    &task_id,
                    &lease_id,
                    &owner_agent,
                    &owner_node,
                    &fencing_token,
                    &lease.lease_generation,
                    &task_sv,
                    &detail_ref,
                ],
            )
            .await?;
        }
        let view = fetch_lease(&tx, task_id, false)
            .await?
            .ok_or_else(|| NetlabError::NotFound("lease_after_mark_running".to_string()))?;
        tx.commit().await?;
        Ok(view)
    }

    /// Save a checkpoint under the active fenced lease and task RUNNING state.
    /// State is validated against `p3-core` before the DB write; the DB
    /// `p3_checkpoint_guard` re-checks fence/expiry/version as final boundary.
    #[allow(clippy::too_many_arguments)]
    pub async fn save_checkpoint(
        &mut self,
        task_id: &str,
        lease_id: &str,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        expected_version: i32,
        state: &Value,
        executor_type: &str,
        executor_version: &str,
    ) -> Result<CheckpointInfo, NetlabError> {
        // Pre-validate state against the task payload (pure, no DB writes).
        let payload = match fetch_task(&self.client, task_id, false).await? {
            Some(t) => t.payload,
            None => return Err(NetlabError::NotFound(task_id.to_string())),
        };
        let parsed = match state_from_json(state) {
            Ok(s) => s,
            Err(e) => {
                self.reject(
                    "checkpoint_save",
                    task_id,
                    Some(owner_agent),
                    Some(owner_node),
                    Some(lease_id),
                    Some(fencing_token),
                    None,
                    "invalid_state",
                    json!({"error": e}),
                )
                .await;
                return Err(NetlabError::Checkpoint(format!("invalid_state: {e}")));
            }
        };
        if let Err(e) = validate_state(task_id, &payload, &parsed) {
            self.reject(
                "checkpoint_save",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "invalid_state",
                json!({"error": e}),
            )
            .await;
            return Err(NetlabError::Checkpoint(format!("invalid_state: {e}")));
        }
        let state_json_val = state_json(&parsed);
        let digest = state_digest(&parsed);
        let content = canonical_json(&state_json_val);

        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        let Some(lease) = fetch_lease(&tx, task_id, true).await? else {
            tx.rollback().await?;
            self.reject(
                "checkpoint_save",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "no_lease",
                json!({}),
            )
            .await;
            return Err(NetlabError::Checkpoint("no_lease".to_string()));
        };
        let mut reason =
            lease_failure_reason(&lease, &task, lease_id, owner_agent, owner_node, fencing_token);
        if reason.is_none() && task.status != "RUNNING" {
            reason = Some("task_not_running");
        }
        if reason.is_none() && expected_version != task.current_checkpoint_version {
            reason = Some("checkpoint_version_mismatch");
        }
        if reason.is_none() && !task.checkpointable {
            reason = Some("task_not_checkpointable");
        }
        if let Some(r) = reason {
            let current_version = task.current_checkpoint_version;
            let current_token = lease.fencing_token;
            tx.rollback().await?;
            self.reject(
                "checkpoint_save",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                r,
                json!({"expected_version": expected_version, "current_version": current_version,
                       "current_token": current_token, "task_status": task.status,
                       "lease_status": lease.status, "unexpired": lease.unexpired}),
            )
            .await;
            return Err(NetlabError::Checkpoint(r.to_string()));
        }
        let checkpoint_id = Uuid::new_v4().to_string();
        let new_version = expected_version + 1;
        let resume = json!({
            "agent_id": owner_agent,
            "owner_node_id": owner_node,
            "executor_type": executor_type,
            "executor_version": executor_version,
            "expected_version": expected_version,
        })
        .to_string();
        let insert_cp = tx
            .execute(
                "INSERT INTO p3_checkpoints (checkpoint_id, task_id, workflow_id, checkpoint_version, \
                 executor_type, executor_version, input_digest, state_digest, fencing_token, lease_id, \
                 source_node_id, resume_metadata) \
                 VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::uuid, $11, $12::text::jsonb)",
                &[
                    &checkpoint_id,
                    &task_id,
                    &task.workflow_id,
                    &new_version,
                    &executor_type,
                    &executor_version,
                    &task.input_digest,
                    &digest,
                    &fencing_token,
                    &lease_id,
                    &owner_node,
                    &resume,
                ],
            )
            .await;
        if let Err(e) = insert_cp {
            let msg = db_msg(&e);
            let _ = tx.rollback().await;
            self.reject(
                "checkpoint_save",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "db_checkpoint_rejected",
                json!({"db": msg, "simulated": true}),
            )
            .await;
            return Err(NetlabError::Checkpoint(format!("db_checkpoint_rejected: {msg}")));
        }
        let insert_blob = tx
            .execute(
                "INSERT INTO p3_checkpoint_blobs (checkpoint_id, content, content_sha256) \
                 VALUES ($1::text::uuid, $2, $3)",
                &[&checkpoint_id, &content, &digest],
            )
            .await;
        if let Err(e) = insert_blob {
            let msg = db_msg(&e);
            let _ = tx.rollback().await;
            self.reject(
                "checkpoint_save",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "db_checkpoint_rejected",
                json!({"db": msg, "simulated": true}),
            )
            .await;
            return Err(NetlabError::Checkpoint(format!("db_checkpoint_rejected: {msg}")));
        }
        let updated = tx
            .query_one(
                "UPDATE p3_tasks SET current_checkpoint_id = $2::text::uuid, \
                 current_checkpoint_version = $3, state_version = state_version + 1, \
                 updated_at = clock_timestamp() WHERE task_id = $1 RETURNING state_version",
                &[&task_id, &checkpoint_id, &new_version],
            )
            .await?;
        let task_sv: i64 = updated.get(0);
        let mut detail = self.detail.clone();
        if let Some(o) = detail.as_object_mut() {
            o.insert("checkpoint_version".into(), json!(new_version));
            o.insert("state_digest".into(), json!(digest));
            o.insert("simulated".into(), json!(true));
        }
        let detail_s = detail.to_string();
        let detail_ref: &str = &detail_s;
        tx.execute(
            "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
             node_id, fencing_token, lease_generation, state_version, detail) \
             VALUES ($1::text::uuid, $2, $3, 'CHECKPOINT_SAVED', $4::text::uuid, $5, $6, $7, $8, $9, $10::text::jsonb)",
            &[
                &Uuid::new_v4().to_string(),
                &task.workflow_id,
                &task_id,
                &lease_id,
                &owner_agent,
                &owner_node,
                &fencing_token,
                &lease.lease_generation,
                &task_sv,
                &detail_ref,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(CheckpointInfo {
            checkpoint_id,
            checkpoint_version: new_version,
            state_digest: digest,
            fencing_token,
            state: None,
        })
    }

    /// Load and validate the current checkpoint under an active lease.
    /// Fail-closed: missing/corrupt/digest-mismatch/executor-version-mismatch/
    /// input-mismatch all return `Checkpoint` errors and record a rejection.
    #[allow(clippy::too_many_arguments)]
    pub async fn load_checkpoint(
        &mut self,
        task_id: &str,
        lease_id: &str,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        expected_executor_type: &str,
        expected_executor_version: &str,
    ) -> Result<Option<CheckpointInfo>, NetlabError> {
        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        let Some(lease) = fetch_lease(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::LeaseLost("no_lease".to_string()));
        };
        let mut reason =
            lease_failure_reason(&lease, &task, lease_id, owner_agent, owner_node, fencing_token);
        if reason.is_none() && task.status != "RUNNING" {
            reason = Some("task_not_running");
        }
        if let Some(r) = reason {
            tx.rollback().await?;
            self.reject(
                "checkpoint_load",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                r,
                json!({"task_status": task.status, "lease_status": lease.status}),
            )
            .await;
            return Err(NetlabError::Checkpoint(r.to_string()));
        }
        if task.current_checkpoint_version == 0 {
            tx.rollback().await?;
            return Ok(None);
        }
        let row = tx
            .query_opt(
                "SELECT c.checkpoint_id::text AS checkpoint_id, c.checkpoint_version, c.executor_type, \
                 c.executor_version, c.input_digest, c.state_digest, c.fencing_token, \
                 c.lease_id::text AS lease_id, b.content, b.content_sha256 \
                 FROM p3_checkpoints c JOIN p3_checkpoint_blobs b ON b.checkpoint_id = c.checkpoint_id \
                 WHERE c.task_id = $1 AND c.checkpoint_version = $2",
                &[&task_id, &task.current_checkpoint_version],
            )
            .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            self.reject(
                "checkpoint_load",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "checkpoint_missing",
                json!({"version": task.current_checkpoint_version}),
            )
            .await;
            return Err(NetlabError::Checkpoint("checkpoint_missing".to_string()));
        };
        let cp_executor_type: String = row.get("executor_type");
        let cp_executor_version: String = row.get("executor_version");
        let cp_input_digest: String = row.get("input_digest");
        let cp_state_digest: String = row.get("state_digest");
        let content: String = row.get("content");
        let blob_sha: String = row.get("content_sha256");
        let cp_version: i32 = row.get("checkpoint_version");
        let cp_id: String = row.get("checkpoint_id");
        let cp_fence: i64 = row.get("fencing_token");

        let mut fail: Option<(&'static str, String)> = None;
        if cp_executor_type != expected_executor_type {
            fail = Some((
                "executor_type_incompatible",
                format!("checkpoint {cp_executor_type} != {expected_executor_type}"),
            ));
        } else if cp_executor_version != expected_executor_version
            || !SUPPORTED_EXECUTOR_VERSIONS.contains(&expected_executor_version)
        {
            fail = Some((
                "executor_version_incompatible",
                format!("checkpoint {cp_executor_version} != {expected_executor_version}"),
            ));
        } else if cp_input_digest != task.input_digest {
            fail = Some((
                "input_mismatch",
                "checkpoint input_digest != task input_digest".to_string(),
            ));
        } else {
            let computed = sha256_hex(content.as_bytes());
            if computed != cp_state_digest || blob_sha != cp_state_digest {
                fail = Some((
                    "checkpoint_corrupt",
                    "content sha256 / blob digest mismatch".to_string(),
                ));
            } else {
                match serde_json::from_str::<Value>(&content) {
                    Ok(v) => match state_from_json(&v) {
                        Ok(st) => {
                            if let Err(e) = validate_state(task_id, &task.payload, &st) {
                                fail = Some(("checkpoint_corrupt", e));
                            }
                        }
                        Err(e) => fail = Some(("checkpoint_corrupt", e)),
                    },
                    Err(e) => fail = Some(("checkpoint_corrupt", format!("content not JSON: {e}"))),
                }
            }
        }
        if let Some((r, detail_msg)) = fail {
            tx.rollback().await?;
            self.reject(
                "checkpoint_load",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                r,
                json!({"version": cp_version, "error": detail_msg}),
            )
            .await;
            return Err(NetlabError::Checkpoint(r.to_string()));
        }
        let content_val: Value = serde_json::from_str(&content).unwrap_or(Value::Null);
        tx.rollback().await?;
        Ok(Some(CheckpointInfo {
            checkpoint_id: cp_id,
            checkpoint_version: cp_version,
            state_digest: cp_state_digest,
            fencing_token: cp_fence,
            state: Some(content_val),
        }))
    }

    /// Fenced result commit: validates active lease/token/owner/node and DB
    /// time in the transaction, inserts `p3_results` and the final
    /// `p3_side_effect_ledger` row (DB triggers are the final boundary),
    /// marks the task SUCCEEDED, releases the lease, emits events/outbox and
    /// finalizes the workflow when complete.
    ///
    /// Old/stale tokens are rejected and recorded in `p3_rejections`
    /// (`op=result_commit`); they never create a result or effect row.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_result_fenced(
        &mut self,
        task_id: &str,
        lease_id: &str,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        output: &Value,
        effect_payload: Option<&Value>,
    ) -> Result<CommitOutcome, NetlabError> {
        let out_digest = output_digest(output);
        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        // Idempotent identical re-submission check first (existing result wins).
        let existing = tx
            .query_opt(
                "SELECT fencing_token, lease_id::text AS lease_id, agent_id, node_id, output_digest \
                 FROM p3_results WHERE task_id = $1",
                &[&task_id],
            )
            .await?;
        if let Some(r) = existing {
            let r_token: i64 = r.get("fencing_token");
            let r_lease: String = r.get("lease_id");
            let r_agent: String = r.get("agent_id");
            let r_node: String = r.get("node_id");
            let r_digest: String = r.get("output_digest");
            if r_token == fencing_token
                && r_lease == lease_id
                && r_agent == owner_agent
                && r_node == owner_node
                && r_digest == out_digest
            {
                tx.rollback().await?;
                return Ok(CommitOutcome {
                    outcome: "DUPLICATE".to_string(),
                    result_fencing_token: r_token,
                    output_digest: r_digest,
                    effect_id: String::new(),
                });
            }
            tx.rollback().await?;
            // A different (old) token/lease is a stale-fence attempt; a same-token
            // submission with different output/agent is a conflict.
            let reason = if r_token != fencing_token || r_lease != lease_id {
                "stale_fencing_token"
            } else {
                "duplicate_result_conflict"
            };
            self.reject(
                "result_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                reason,
                json!({"existing_token": r_token, "existing_lease": r_lease,
                       "existing_agent": r_agent, "existing_node": r_node,
                       "existing_digest": r_digest, "attempted_digest": out_digest}),
            )
            .await;
            return Err(NetlabError::FencingRejected(reason.to_string()));
        }
        let Some(lease) = fetch_lease(&tx, task_id, true).await? else {
            tx.rollback().await?;
            self.reject(
                "result_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "no_lease",
                json!({}),
            )
            .await;
            return Err(NetlabError::FencingRejected("no_lease".to_string()));
        };
        let mut reason =
            lease_failure_reason(&lease, &task, lease_id, owner_agent, owner_node, fencing_token);
        if reason.is_none() && task.status != "RUNNING" {
            reason = Some("task_not_running");
        }
        if let Some(r) = reason {
            let current_token = lease.fencing_token;
            let current_owner = lease.lease_owner.clone();
            let current_node = lease.owner_node_id.clone();
            let lease_status = lease.status.clone();
            let unexpired = lease.unexpired;
            let task_status = task.status.clone();
            tx.rollback().await?;
            self.reject(
                "result_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                r,
                json!({"current_token": current_token, "current_owner": current_owner,
                       "current_node": current_node, "lease_status": lease_status,
                       "unexpired": unexpired, "task_status": task_status,
                       "output_digest": out_digest}),
            )
            .await;
            return Err(NetlabError::FencingRejected(r.to_string()));
        }
        let result_effect = effect_payload.cloned().unwrap_or_else(
            || json!({"task_id": task_id, "output_digest": out_digest, "kind": "final_result"}),
        );
        let effect_digest = sha256_value(&result_effect);
        let effect_id = Uuid::new_v4().to_string();
        let effect_key = format!("{task_id}:effect:final");
        let effect_json = result_effect.to_string();
        let output_json = output.to_string();
        let ins_result = tx
            .execute(
                "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, \
                 lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json) \
                 VALUES ($1, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10, $11::text::jsonb)",
                &[
                    &task_id,
                    &task.workflow_id,
                    &owner_agent,
                    &owner_node,
                    &lease_id,
                    &lease.lease_generation,
                    &fencing_token,
                    &task.idempotency_key,
                    &task.input_digest,
                    &out_digest,
                    &output_json,
                ],
            )
            .await;
        if let Err(e) = ins_result {
            let msg = db_msg(&e);
            let _ = tx.rollback().await;
            self.reject(
                "result_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "db_result_rejected",
                json!({"db": msg, "simulated": true}),
            )
            .await;
            return Err(NetlabError::FencingRejected(format!("db_result_rejected: {msg}")));
        }
        let ins_effect = tx
            .execute(
                "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, \
                 lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, \
                 payload_digest, payload_json) \
                 VALUES ($1::text::uuid, $2, $3, $4::text::uuid, $5, $6, $7, $8, 'final_result', $9, $10::text::jsonb)",
                &[
                    &effect_id,
                    &effect_key,
                    &task_id,
                    &lease_id,
                    &owner_agent,
                    &owner_node,
                    &lease.lease_generation,
                    &fencing_token,
                    &effect_digest,
                    &effect_json,
                ],
            )
            .await;
        if let Err(e) = ins_effect {
            let msg = db_msg(&e);
            let _ = tx.rollback().await;
            self.reject(
                "result_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "db_effect_rejected",
                json!({"db": msg, "output_digest": out_digest, "simulated": true}),
            )
            .await;
            return Err(NetlabError::FencingRejected(format!("db_effect_rejected: {msg}")));
        }
        let result_ref = format!("result:{task_id}");
        let updated = tx
            .query_one(
                "UPDATE p3_tasks SET status = 'SUCCEEDED', result_ref = $2, \
                 state_version = state_version + 1, completed_at = clock_timestamp(), \
                 updated_at = clock_timestamp(), last_error = NULL WHERE task_id = $1 \
                 RETURNING state_version",
                &[&task_id, &result_ref],
            )
            .await?;
        let task_sv: i64 = updated.get(0);
        tx.execute(
            "UPDATE p3_leases SET status = 'RELEASED', state_version = state_version + 1, \
             updated_at = clock_timestamp() WHERE task_id = $1",
            &[&task_id],
        )
        .await?;
        let event_id = Uuid::new_v4().to_string();
        let event_detail = {
            let mut d = self.detail.clone();
            if let Some(o) = d.as_object_mut() {
                o.insert("output_digest".into(), json!(out_digest));
                o.insert("effect_id".into(), json!(effect_id));
                o.insert("effect_digest".into(), json!(effect_digest));
                o.insert("result_fencing_token".into(), json!(fencing_token));
                o.insert("simulated".into(), json!(true));
            }
            d.to_string()
        };
        let event_detail_ref: &str = &event_detail;
        tx.execute(
            "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
             node_id, fencing_token, lease_generation, state_version, detail) \
             VALUES ($1::text::uuid, $2, $3, 'RESULT_COMMITTED', $4::text::uuid, $5, $6, $7, $8, $9, $10::text::jsonb)",
            &[
                &event_id,
                &task.workflow_id,
                &task_id,
                &lease_id,
                &owner_agent,
                &owner_node,
                &fencing_token,
                &lease.lease_generation,
                &task_sv,
                &event_detail_ref,
            ],
        )
        .await?;
        let envelope = json!({
            "event_id": event_id, "event_type": "RESULT_COMMITTED", "task_id": task_id,
            "workflow_id": task.workflow_id, "agent_id": owner_agent, "node_id": owner_node,
            "fencing_token": fencing_token, "output_digest": out_digest,
            "simulated": true,
        })
        .to_string();
        let envelope_ref: &str = &envelope;
        tx.execute(
            "INSERT INTO p3_outbox (event_id, publisher, subject, envelope_json) \
             VALUES ($1::text::uuid, $2, 'p3.result.committed', $3::text::jsonb)",
            &[&event_id, &format!("node:{owner_node}"), &envelope_ref],
        )
        .await?;
        if let Some((status, aggregate, summary_json)) =
            finalize_workflow_in_tx(&tx, &task.workflow_id, &self.detail).await?
        {
            if let Some(o) = self.detail.as_object_mut() {
                o.insert("last_workflow_status".into(), json!(status));
                o.insert("last_aggregate_digest".into(), json!(aggregate));
                o.insert("last_workflow_summary_len".into(), json!(summary_json.len()));
            }
        }
        tx.commit().await?;
        Ok(CommitOutcome {
            outcome: "COMMITTED".to_string(),
            result_fencing_token: fencing_token,
            output_digest: out_digest,
            effect_id,
        })
    }

    /// Generic fenced effect commit (controlled gateway ledger). Validates the
    /// active lease and inserts into `p3_side_effect_ledger`; identical
    /// re-submission is Duplicate, conflicting payload is Conflict, stale
    /// token is rejected/recorded and creates no row.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_effect_fenced(
        &mut self,
        task_id: &str,
        lease_id: &str,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        effect_idempotency_key: &str,
        effect_type: &str,
        payload: &Value,
    ) -> Result<EffectOutcome, NetlabError> {
        let payload_digest = sha256_value(payload);
        let payload_json = payload.to_string();
        let tx = self.client.transaction().await?;
        let Some(task) = fetch_task(&tx, task_id, true).await? else {
            tx.rollback().await?;
            return Err(NetlabError::NotFound(task_id.to_string()));
        };
        let existing = tx
            .query_opt(
                "SELECT effect_id::text AS effect_id, task_id, lease_id::text AS lease_id, \
                 fencing_token, lease_generation, payload_digest \
                 FROM p3_side_effect_ledger WHERE idempotency_key = $1",
                &[&effect_idempotency_key],
            )
            .await?;
        if let Some(r) = existing {
            let e_id: String = r.get("effect_id");
            let e_task: String = r.get("task_id");
            let e_lease: String = r.get("lease_id");
            let e_token: i64 = r.get("fencing_token");
            let e_digest: String = r.get("payload_digest");
            if e_task == task_id
                && e_lease == lease_id
                && e_token == fencing_token
                && e_digest == payload_digest
            {
                tx.rollback().await?;
                return Ok(EffectOutcome {
                    outcome: "DUPLICATE".to_string(),
                    effect_id: e_id,
                    effect_fencing_token: e_token,
                });
            }
            tx.rollback().await?;
            self.reject(
                "effect_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "effect_idempotency_conflict",
                json!({"idempotency_key": effect_idempotency_key, "existing_token": e_token,
                       "existing_digest": e_digest, "attempted_digest": payload_digest}),
            )
            .await;
            return Err(NetlabError::FencingRejected(
                "effect_idempotency_conflict".to_string(),
            ));
        }
        let Some(lease) = fetch_lease(&tx, task_id, true).await? else {
            tx.rollback().await?;
            self.reject(
                "effect_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                None,
                "no_lease",
                json!({}),
            )
            .await;
            return Err(NetlabError::FencingRejected("no_lease".to_string()));
        };
        let mut reason =
            lease_failure_reason(&lease, &task, lease_id, owner_agent, owner_node, fencing_token);
        if let Some(r) = reason.take() {
            tx.rollback().await?;
            self.reject(
                "effect_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                r,
                json!({"current_token": lease.fencing_token, "current_owner": lease.lease_owner,
                       "current_node": lease.owner_node_id, "lease_status": lease.status,
                       "unexpired": lease.unexpired, "task_status": task.status,
                       "idempotency_key": effect_idempotency_key, "payload_digest": payload_digest}),
            )
            .await;
            return Err(NetlabError::FencingRejected(r.to_string()));
        }
        let effect_id = Uuid::new_v4().to_string();
        let ins = tx
            .execute(
                "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, \
                 lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, \
                 payload_digest, payload_json) \
                 VALUES ($1::text::uuid, $2, $3, $4::text::uuid, $5, $6, $7, $8, $9, $10, $11::text::jsonb)",
                &[
                    &effect_id,
                    &effect_idempotency_key,
                    &task_id,
                    &lease_id,
                    &owner_agent,
                    &owner_node,
                    &lease.lease_generation,
                    &fencing_token,
                    &effect_type,
                    &payload_digest,
                    &payload_json,
                ],
            )
            .await;
        if let Err(e) = ins {
            let msg = db_msg(&e);
            let _ = tx.rollback().await;
            self.reject(
                "effect_commit",
                task_id,
                Some(owner_agent),
                Some(owner_node),
                Some(lease_id),
                Some(fencing_token),
                Some(lease.lease_generation),
                "db_effect_rejected",
                json!({"db": msg, "idempotency_key": effect_idempotency_key}),
            )
            .await;
            return Err(NetlabError::FencingRejected(format!("db_effect_rejected: {msg}")));
        }
        let detail = {
            let mut d = self.detail.clone();
            if let Some(o) = d.as_object_mut() {
                o.insert("effect_type".into(), json!(effect_type));
                o.insert("effect_id".into(), json!(effect_id));
                o.insert("idempotency_key".into(), json!(effect_idempotency_key));
                o.insert("payload_digest".into(), json!(payload_digest));
                o.insert("simulated".into(), json!(true));
            }
            d.to_string()
        };
        let detail_ref: &str = &detail;
        tx.execute(
            "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
             node_id, fencing_token, lease_generation, state_version, detail) \
             VALUES ($1::text::uuid, $2, $3, 'EFFECT_COMMITTED', $4::text::uuid, $5, $6, $7, $8, NULL, $9::text::jsonb)",
            &[
                &Uuid::new_v4().to_string(),
                &task.workflow_id,
                &task_id,
                &lease_id,
                &owner_agent,
                &owner_node,
                &fencing_token,
                &lease.lease_generation,
                &detail_ref,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(EffectOutcome {
            outcome: "COMMITTED".to_string(),
            effect_id,
            effect_fencing_token: fencing_token,
        })
    }

    // ------------------------------------------------------------ queries ---

    pub async fn task_status(&self, task_id: &str) -> Result<Option<String>, NetlabError> {
        let row = self
            .client
            .query_opt("SELECT status FROM p3_tasks WHERE task_id = $1", &[&task_id])
            .await?;
        Ok(row.map(|r| r.get(0)))
    }

    pub async fn get_lease(&self, task_id: &str) -> Result<Option<LeaseView>, NetlabError> {
        Ok(fetch_lease(&self.client, task_id, false).await?)
    }

    pub async fn count_results(&self, task_id: &str) -> Result<i64, NetlabError> {
        Ok(self
            .client
            .query_one("SELECT count(*) FROM p3_results WHERE task_id = $1", &[&task_id])
            .await?
            .get(0))
    }

    pub async fn count_effects(&self, task_id: &str) -> Result<i64, NetlabError> {
        Ok(self
            .client
            .query_one(
                "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = $1",
                &[&task_id],
            )
            .await?
            .get(0))
    }

    pub async fn count_checkpoints(&self, task_id: &str) -> Result<i64, NetlabError> {
        Ok(self
            .client
            .query_one(
                "SELECT count(*) FROM p3_checkpoints WHERE task_id = $1",
                &[&task_id],
            )
            .await?
            .get(0))
    }

    pub async fn workflow_status(&self, workflow_id: &str) -> Result<Option<String>, NetlabError> {
        let row = self
            .client
            .query_opt(
                "SELECT status FROM p3_workflows WHERE workflow_id = $1",
                &[&workflow_id],
            )
            .await?;
        Ok(row.map(|r| r.get(0)))
    }

    /// Workflow aggregate row as JSON (status, counts, aggregate_digest, summary).
    pub async fn workflow_result(&self, workflow_id: &str) -> Result<Option<Value>, NetlabError> {
        let row = self
            .client
            .query_opt(
                "SELECT workflow_id, status, task_count, succeeded_count, failed_count, \
                 cancelled_count, aggregate_digest, summary_json::text AS summary_json \
                 FROM p3_workflow_results WHERE workflow_id = $1",
                &[&workflow_id],
            )
            .await?;
        Ok(row.map(|r| {
            let summary_text: String = r.get("summary_json");
            json!({
                "workflow_id": r.get::<_, String>("workflow_id"),
                "status": r.get::<_, String>("status"),
                "task_count": r.get::<_, i32>("task_count"),
                "succeeded_count": r.get::<_, i32>("succeeded_count"),
                "failed_count": r.get::<_, i32>("failed_count"),
                "cancelled_count": r.get::<_, i32>("cancelled_count"),
                "aggregate_digest": r.get::<_, String>("aggregate_digest"),
                "summary": serde_json::from_str::<Value>(&summary_text).unwrap_or(Value::Null),
            })
        }))
    }

    pub async fn get_result(&self, task_id: &str) -> Result<Option<Value>, NetlabError> {
        let row = self
            .client
            .query_opt(
                "SELECT task_id, workflow_id, agent_id, node_id, lease_id::text AS lease_id, \
                 lease_generation, fencing_token, output_digest, output_json::text AS output_json, \
                 input_digest, idempotency_key FROM p3_results WHERE task_id = $1",
                &[&task_id],
            )
            .await?;
        Ok(row.map(|r| -> Value {
            let out_text: String = r.get("output_json");
            json!({
                "task_id": r.get::<_, String>("task_id"),
                "workflow_id": r.get::<_, String>("workflow_id"),
                "agent_id": r.get::<_, String>("agent_id"),
                "node_id": r.get::<_, String>("node_id"),
                "lease_id": r.get::<_, String>("lease_id"),
                "lease_generation": r.get::<_, i64>("lease_generation"),
                "fencing_token": r.get::<_, i64>("fencing_token"),
                "output_digest": r.get::<_, String>("output_digest"),
                "input_digest": r.get::<_, String>("input_digest"),
                "idempotency_key": r.get::<_, String>("idempotency_key"),
                "output": serde_json::from_str::<Value>(&out_text).unwrap_or(Value::Null),
            })
        }))
    }

    pub async fn rejections_for_task(&self, task_id: &str) -> Result<Vec<Value>, NetlabError> {
        let row = self
            .client
            .query_one(
                "SELECT coalesce(json_agg(row_to_json(t) ORDER BY t.seq), '[]'::json)::text \
                 FROM (SELECT seq, task_id, operation, lease_owner, owner_node_id, lease_id::text AS lease_id, \
                 fencing_token, lease_generation, reason, detail, occurred_at \
                 FROM p3_rejections WHERE task_id = $1) t",
                &[&task_id],
            )
            .await?;
        let text: String = row.get(0);
        Ok(serde_json::from_str(&text).unwrap_or_default())
    }

    /// Export all rows belonging to this lab run (prefix `nl-<run_id>-%`) for
    /// independent inspection. Returns a JSON object keyed by table name.
    pub async fn export_run_db(&self, prefix: &str) -> Result<Value, NetlabError> {
        let queries: Vec<(&str, &str)> = vec![
            (
                "p3_workflows",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_workflows WHERE workflow_id LIKE $1) t",
            ),
            (
                "p3_tasks",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_tasks WHERE task_id LIKE $1) t",
            ),
            (
                "p3_leases",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_leases WHERE task_id LIKE $1) t",
            ),
            (
                "p3_results",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_results WHERE task_id LIKE $1) t",
            ),
            (
                "p3_side_effect_ledger",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_side_effect_ledger WHERE task_id LIKE $1) t",
            ),
            (
                "p3_checkpoints",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_checkpoints WHERE task_id LIKE $1) t",
            ),
            (
                "p3_checkpoint_blobs",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT b.* FROM p3_checkpoint_blobs b JOIN p3_checkpoints c ON c.checkpoint_id = b.checkpoint_id WHERE c.task_id LIKE $1) t",
            ),
            (
                "p3_rejections",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_rejections WHERE task_id LIKE $1) t",
            ),
            (
                "p3_events",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_events WHERE task_id LIKE $1 OR workflow_id LIKE $1) t",
            ),
            (
                "p3_workflow_results",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_workflow_results WHERE workflow_id LIKE $1) t",
            ),
            (
                "p3_outbox",
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_outbox WHERE envelope_json->>'task_id' LIKE $1) t",
            ),
        ];
        let mut out = serde_json::Map::new();
        for (key, sql) in queries {
            let row = self.client.query_one(sql, &[&prefix]).await?;
            let text: String = row.get(0);
            let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            out.insert(key.to_string(), v);
        }
        let counter = self
            .client
            .query_one(
                "SELECT coalesce(json_agg(row_to_json(t)), '[]'::json)::text FROM (SELECT * FROM p3_fencing_counter) t",
                &[],
            )
            .await?;
        let counter_text: String = counter.get(0);
        out.insert(
            "p3_fencing_counter".to_string(),
            serde_json::from_str(&counter_text).unwrap_or(Value::Null),
        );
        Ok(Value::Object(out))
    }
}

/// Finalize a workflow inside the current transaction if all tasks are
/// terminal. Returns `Some((status, aggregate_digest, summary_json))` when it
/// inserted a `p3_workflow_results` row (idempotent: already-finalized returns
/// `None`).
async fn finalize_workflow_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    workflow_id: &str,
    base_detail: &Value,
) -> Result<Option<(String, String, String)>, NetlabError> {
    let remaining: i64 = tx
        .query_one(
            "SELECT count(*) FROM p3_tasks WHERE workflow_id = $1 \
             AND status NOT IN ('SUCCEEDED','FAILED','CANCELLED')",
            &[&workflow_id],
        )
        .await?
        .get(0);
    if remaining > 0 {
        return Ok(None);
    }
    let already: i64 = tx
        .query_one(
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&workflow_id],
        )
        .await?
        .get(0);
    if already > 0 {
        return Ok(None);
    }
    let rows = tx
        .query(
            "SELECT task_id, status FROM p3_tasks WHERE workflow_id = $1 ORDER BY task_id",
            &[&workflow_id],
        )
        .await?;
    // p3_workflow_results.*_count columns are INT4; keep these counters i32 so
    // the prepared-statement parameter types match the schema exactly.
    let mut total = 0i32;
    let mut succeeded = 0i32;
    let mut failed = 0i32;
    let mut cancelled = 0i32;
    let mut failed_list: Vec<Value> = Vec::new();
    let mut cancelled_list: Vec<Value> = Vec::new();
    for r in &rows {
        total += 1;
        let tid: String = r.get("task_id");
        let st: String = r.get("status");
        match st.as_str() {
            "SUCCEEDED" => succeeded += 1,
            "FAILED" => {
                failed += 1;
                failed_list.push(json!({"task_id": tid, "status": st}));
            }
            "CANCELLED" => {
                cancelled += 1;
                cancelled_list.push(json!({"task_id": tid, "status": st}));
            }
            _ => {}
        }
    }
    let result_rows = tx
        .query(
            "SELECT task_id, output_digest FROM p3_results WHERE workflow_id = $1 ORDER BY task_id",
            &[&workflow_id],
        )
        .await?;
    let succeeded_list: Vec<Value> = result_rows
        .iter()
        .map(|r| {
            json!({
                "task_id": r.get::<_, String>("task_id"),
                "output_digest": r.get::<_, String>("output_digest"),
            })
        })
        .collect();
    let status = if failed == 0 && cancelled == 0 {
        "SUCCEEDED"
    } else if failed > 0 {
        "FAILED"
    } else {
        "CANCELLED"
    };
    let summary = json!({
        "workflow_id": workflow_id,
        "status": status,
        "task_count": total,
        "succeeded_count": succeeded,
        "failed_count": failed,
        "cancelled_count": cancelled,
        "succeeded": succeeded_list,
        "failed": failed_list,
        "cancelled": cancelled_list,
    });
    let aggregate = sha256_value(&summary);
    let summary_s = summary.to_string();
    tx.execute(
        "INSERT INTO p3_workflow_results (workflow_id, status, task_count, succeeded_count, \
         failed_count, cancelled_count, aggregate_digest, summary_json) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb)",
        &[
            &workflow_id,
            &status,
            &total,
            &succeeded,
            &failed,
            &cancelled,
            &aggregate,
            &summary_s,
        ],
    )
    .await?;
    tx.execute(
        "UPDATE p3_workflows SET status = $2, state_version = state_version + 1, \
         updated_at = clock_timestamp(), finished_at = clock_timestamp() \
         WHERE workflow_id = $1 AND status = 'RUNNING'",
        &[&workflow_id, &status],
    )
    .await?;
    let mut detail = base_detail.clone();
    if let Some(o) = detail.as_object_mut() {
        o.insert("status".into(), json!(status));
        o.insert("aggregate_digest".into(), json!(aggregate));
        o.insert("task_count".into(), json!(total));
        o.insert("simulated".into(), json!(true));
    }
    let detail_s = detail.to_string();
    let detail_ref: &str = &detail_s;
    tx.execute(
        "INSERT INTO p3_events (event_id, workflow_id, task_id, event_type, lease_id, lease_owner, \
         node_id, fencing_token, lease_generation, state_version, detail) \
         VALUES ($1::text::uuid, $2, NULL, 'WORKFLOW_FINALIZED', NULL, NULL, NULL, NULL, NULL, NULL, $3::text::jsonb)",
        &[&Uuid::new_v4().to_string(), &workflow_id, &detail_ref],
    )
    .await?;
    Ok(Some((status.to_string(), aggregate, summary_s)))
}

/// Recompute the expected final output for a task payload (independent oracle
/// used by scenario assertions: must equal the committed result's output).
pub fn expected_output(task_id: &str, payload: &Value) -> Value {
    p3_core::execute_pure(task_id, payload)
}

/// Convenience: current task status as `p3_core::TaskStatus` (for assertions).
pub fn parse_status(s: &str) -> Option<TaskStatus> {
    s.parse::<TaskStatus>().ok()
}

/// Convenience: deterministic state at `step` for a task payload.
pub fn state_at_step(task_id: &str, payload: &Value, step: u64) -> Value {
    let mut st = p3_core::initial_state(task_id, payload);
    while st.step < step {
        st = p3_core::advance(task_id, payload, &st);
    }
    p3_core::state_json(&st)
}

/// `task_step_delay_ms` / `task_steps` re-export for lab scenario budgeting.
pub fn payload_budget(payload: &Value) -> (u64, u64) {
    (task_steps(payload), task_step_delay_ms(payload))
}
