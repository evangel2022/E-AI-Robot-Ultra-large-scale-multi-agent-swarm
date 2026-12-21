//! Authoritative lease lifecycle, checkpoints and the fenced result/effect
//! boundary. PostgreSQL `clock_timestamp()` is the sole lease authority and
//! `p3_fencing_counter` is the sole token source.
//!
//! Every fenced transaction locks the task row first, then the lease row,
//! validates the lease against DB time, performs the guarded write (whose DB
//! trigger re-checks the fence as the final boundary) and commits. On any
//! rejection the transaction is rolled back and a `p3_rejections` row is
//! written in a **fresh** transaction, so old-token attempts stay observable
//! while no result/effect/checkpoint is created.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use tokio_postgres::Transaction;
use uuid::Uuid;

use p3_core::{sha256_hex, sha256_value, TaskStatus};

use crate::types::*;
use crate::{
    db_now_ms, default_final_effect_payload, insert_event, insert_outbox, EventInput, PgStore,
    RejectionInput, StoreError, OUTBOX_PUBLISHER, OUTBOX_SUBJECT_RESULT, TASK_COLS,
};

// ---------------------------------------------------------------- constants

pub const EVENT_ACQUIRED: &str = "ACQUIRED";
pub const EVENT_TAKEOVER: &str = "TAKEOVER";
pub const EVENT_RENEWED: &str = "RENEWED";
pub const EVENT_STARTED: &str = "STARTED";
pub const EVENT_CHECKPOINT_SAVED: &str = "CHECKPOINT_SAVED";
pub const EVENT_RESULT_COMMITTED: &str = "RESULT_COMMITTED";
pub const EVENT_EFFECT_COMMITTED: &str = "EFFECT_COMMITTED";
pub const EVENT_TASK_FAILED: &str = "TASK_FAILED";
pub const EVENT_LEASE_EXPIRED: &str = "LEASE_EXPIRED";
pub const EVENT_LEASE_RELEASED: &str = "LEASE_RELEASED";

/// `p3_side_effect_ledger.effect_type` of the final-result effect.
pub const FINAL_EFFECT_TYPE: &str = "final_result";
/// Suffix used for the final-result effect idempotency key:
/// `{task_id}:effect:final`.
pub const FINAL_EFFECT_KEY_SUFFIX: &str = ":effect:final";

/// Maximum accepted lease TTL (1 hour); guards against overflow/typos.
pub const MAX_LEASE_TTL_MS: i64 = 3_600_000;

// ------------------------------------------------------------ snapshots

#[derive(Debug, Clone)]
struct LeaseSnapshot {
    lease_id: Uuid,
    lease_owner: String,
    owner_node_id: String,
    fencing_token: i64,
    lease_generation: i64,
    status: String,
    lease_state_version: i64,
    lease_until_ms: i64,
    expired: bool,
    now_ms: i64,
}

#[derive(Debug)]
enum FenceFailure {
    Expired { lease_until_ms: i64, now_ms: i64 },
    Lost { reason: &'static str, detail: String },
    Rejected { reason: &'static str, detail: String },
}

impl FenceFailure {
    fn detail(&self) -> String {
        match self {
            FenceFailure::Expired {
                lease_until_ms,
                now_ms,
            } => format!("lease_until_ms={lease_until_ms} now_ms={now_ms}"),
            FenceFailure::Lost { detail, .. } | FenceFailure::Rejected { detail, .. } => detail.clone(),
        }
    }
    fn to_error(&self, task_id: &str) -> StoreError {
        match self {
            FenceFailure::Expired {
                lease_until_ms,
                now_ms,
            } => StoreError::LeaseExpired {
                task_id: task_id.to_owned(),
                lease_until_ms: *lease_until_ms,
                now_ms: *now_ms,
            },
            FenceFailure::Lost { reason, detail } => StoreError::LeaseLost {
                task_id: task_id.to_owned(),
                reason: (*reason).to_owned(),
                detail: detail.clone(),
            },
            FenceFailure::Rejected { reason, detail } => StoreError::FencingRejected {
                task_id: task_id.to_owned(),
                reason: (*reason).to_owned(),
                detail: detail.clone(),
            },
        }
    }
}

fn snapshot_json(snap: Option<&LeaseSnapshot>) -> Value {
    match snap {
        None => Value::Null,
        Some(s) => json!({
            "lease_id": s.lease_id.to_string(),
            "lease_owner": s.lease_owner,
            "owner_node_id": s.owner_node_id,
            "fencing_token": s.fencing_token,
            "lease_generation": s.lease_generation,
            "lease_status": s.status,
            "lease_until_ms": s.lease_until_ms,
            "lease_state_version": s.lease_state_version,
            "expired": s.expired,
            "db_now_ms": s.now_ms,
        }),
    }
}

fn caller_json(
    lease_id: Option<Uuid>,
    owner_agent: &str,
    owner_node: &str,
    fencing_token: Option<i64>,
) -> Value {
    json!({
        "lease_owner": owner_agent,
        "owner_node_id": owner_node,
        "lease_id": lease_id.map(|u| u.to_string()),
        "fencing_token": fencing_token,
    })
}

async fn select_task(
    tx: &Transaction<'_>,
    task_id: &str,
    for_update: bool,
) -> Result<Option<TaskRecord>, StoreError> {
    let sql = if for_update {
        format!("SELECT {TASK_COLS} FROM p3_tasks t WHERE t.task_id = $1 FOR UPDATE")
    } else {
        format!("SELECT {TASK_COLS} FROM p3_tasks t WHERE t.task_id = $1")
    };
    let row = tx.query_opt(&sql, &[&task_id]).await?;
    row.as_ref().map(task_from_row).transpose()
}

async fn fetch_lease(tx: &Transaction<'_>, task_id: &str) -> Result<Option<LeaseSnapshot>, StoreError> {
    let row = tx
        .query_opt(
            "SELECT lease_id, lease_owner, owner_node_id, fencing_token, lease_generation, status, \
             state_version, \
             (extract(epoch from lease_until) * 1000)::bigint AS lease_until_ms, \
             (clock_timestamp() >= lease_until) AS expired, \
             (extract(epoch from clock_timestamp()) * 1000)::bigint AS now_ms \
             FROM p3_leases WHERE task_id = $1 FOR UPDATE",
            &[&task_id],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(LeaseSnapshot {
        lease_id: row.try_get("lease_id")?,
        lease_owner: row.try_get("lease_owner")?,
        owner_node_id: row.try_get("owner_node_id")?,
        fencing_token: row.try_get("fencing_token")?,
        lease_generation: row.try_get("lease_generation")?,
        status: row.try_get("status")?,
        lease_state_version: row.try_get("state_version")?,
        lease_until_ms: row.try_get("lease_until_ms")?,
        expired: row.try_get("expired")?,
        now_ms: row.try_get("now_ms")?,
    }))
}

async fn fetch_lease_grant(tx: &Transaction<'_>, task_id: &str) -> Result<Option<LeaseGrant>, StoreError> {
    let row = tx
        .query_opt(
            &format!(
                "SELECT {LEASE_COLS} FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                 WHERE l.task_id = $1"
            ),
            &[&task_id],
        )
        .await?;
    row.as_ref().map(lease_from_row).transpose()
}

/// Validates lease ownership/fence against DB time. `allowed_statuses` are the
/// task states in which the fenced operation is legal.
fn check_fence(
    task: &TaskRecord,
    snap: Option<&LeaseSnapshot>,
    lease_id: Uuid,
    owner_agent: &str,
    owner_node: &str,
    fencing_token: i64,
    allowed_statuses: &[TaskStatus],
) -> Result<(), FenceFailure> {
    if task.status.is_terminal() {
        return Err(FenceFailure::Lost {
            reason: "task_terminal",
            detail: format!("task status={}", task.status),
        });
    }
    let Some(lease) = snap else {
        return Err(FenceFailure::Lost {
            reason: "lease_missing",
            detail: "no p3_leases row for task".into(),
        });
    };
    if fencing_token != task.fencing_token || fencing_token != lease.fencing_token {
        return Err(FenceFailure::Rejected {
            reason: "stale_fencing_token",
            detail: format!(
                "token={fencing_token} task_token={} lease_token={}",
                task.fencing_token, lease.fencing_token
            ),
        });
    }
    if lease.lease_generation != task.lease_generation {
        return Err(FenceFailure::Rejected {
            reason: "stale_fencing_token",
            detail: format!(
                "lease_generation={} task_lease_generation={}",
                lease.lease_generation, task.lease_generation
            ),
        });
    }
    if lease.lease_id != lease_id {
        return Err(FenceFailure::Lost {
            reason: "lease_id_mismatch",
            detail: format!("lease_id={lease_id} current_lease_id={}", lease.lease_id),
        });
    }
    if lease.lease_owner != owner_agent {
        return Err(FenceFailure::Lost {
            reason: "owner_mismatch",
            detail: format!("owner={owner_agent} current_owner={}", lease.lease_owner),
        });
    }
    if lease.owner_node_id != owner_node {
        return Err(FenceFailure::Lost {
            reason: "node_mismatch",
            detail: format!("node={owner_node} current_node={}", lease.owner_node_id),
        });
    }
    if lease.status != "ACTIVE" {
        return Err(FenceFailure::Lost {
            reason: "lease_not_active",
            detail: format!("lease_status={}", lease.status),
        });
    }
    if lease.expired {
        return Err(FenceFailure::Expired {
            lease_until_ms: lease.lease_until_ms,
            now_ms: lease.now_ms,
        });
    }
    if !allowed_statuses.contains(&task.status) {
        return Err(FenceFailure::Lost {
            reason: "task_state",
            detail: format!("task status={} not in {allowed_statuses:?}", task.status),
        });
    }
    Ok(())
}

fn map_db_error(task_id: &str, e: tokio_postgres::Error, conflict: bool) -> StoreError {
    let sqlstate = e.code().map(|c| c.code().to_owned());
    if sqlstate.as_deref() == Some("23505") || sqlstate.as_deref() == Some("23503") {
        let detail = e
            .as_db_error()
            .map(|d| d.message().to_owned())
            .unwrap_or_else(|| e.to_string());
        return if conflict {
            StoreError::EffectConflict {
                task_id: task_id.to_owned(),
                detail: format!("unique conflict: {detail}"),
            }
        } else {
            StoreError::ResultConflict {
                task_id: task_id.to_owned(),
                detail: format!("unique conflict: {detail}"),
            }
        };
    }
    if let Some(db) = e.as_db_error() {
        let msg = db.message().to_owned();
        if msg.contains("p3_fencing_rejected")
            || msg.contains("fence mismatch")
            || msg.contains("after lease expiry")
            || msg.contains("non-RUNNING")
            || msg.contains("p3 checkpoint")
            || msg.contains("p3 illegal task transition")
            || msg.contains("p3 lease ")
            || msg.contains("p3 task ")
            || msg.contains("p3 fencing")
        {
            return StoreError::FencingRejected {
                task_id: task_id.to_owned(),
                reason: "db_fence_rejected".to_owned(),
                detail: msg,
            };
        }
    }
    StoreError::Postgres(e)
}

fn validate_lease_args(
    task_id: &str,
    owner_agent: &str,
    owner_node: &str,
    ttl_ms: i64,
) -> Result<(), StoreError> {
    if task_id.trim().is_empty() {
        return Err(StoreError::Invalid("task_id must be non-empty".into()));
    }
    if owner_agent.trim().is_empty() {
        return Err(StoreError::Invalid("owner_agent must be non-empty".into()));
    }
    if owner_node.trim().is_empty() {
        return Err(StoreError::Invalid("owner_node must be non-empty".into()));
    }
    if ttl_ms <= 0 || ttl_ms > MAX_LEASE_TTL_MS {
        return Err(StoreError::Invalid(format!(
            "ttl_ms must be in 1..={MAX_LEASE_TTL_MS}, got {ttl_ms}"
        )));
    }
    Ok(())
}

impl PgStore {
    // ==================================================================
    // Acquire
    // ==================================================================

    /// Acquires (or takes over) the lease for `task_id`.
    ///
    /// One transaction: lock task row -> reject if terminal -> if an ACTIVE
    /// lease has `clock_timestamp() < lease_until` reject with `LeaseHeld` ->
    /// increment `p3_fencing_counter` (row lock; token is unique and strictly
    /// increasing) -> update task (`fencing_token`, `lease_generation + 1`,
    /// `attempt + 1`, `state_version + 1`, status `LEASED`) -> upsert lease
    /// ACTIVE (`lease_until = clock_timestamp() + ttl`) -> event `ACQUIRED`
    /// (first grant) or `TAKEOVER` (previous lease expired/released or task was
    /// LEASED/RUNNING) -> commit.
    ///
    /// Held conflicts roll back and record `p3_rejections` (`op=acquire`,
    /// `reason=lease_held`) in a fresh transaction, then return `LeaseHeld`.
    /// Concurrent acquirers are serialized by the task row lock, so exactly one
    /// wins and every later winner gets a strictly higher token.
    pub async fn acquire_lease(
        &self,
        task_id: &str,
        owner_agent: &str,
        owner_node: &str,
        ttl_ms: i64,
    ) -> Result<LeaseGrant, StoreError> {
        validate_lease_args(task_id, owner_agent, owner_node, ttl_ms)?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            let _ = self
                .record_rejection(RejectionInput {
                    task_id: Some(task_id),
                    operation: "acquire",
                    lease_owner: Some(owner_agent),
                    owner_node_id: Some(owner_node),
                    lease_id: None,
                    fencing_token: None,
                    lease_generation: None,
                    reason: "task_not_found",
                    detail: json!({ "ttl_ms": ttl_ms }),
                })
                .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        if task.status.is_terminal() {
            let err = StoreError::TaskTerminal {
                task_id: task_id.to_owned(),
                status: task.status.as_str().to_owned(),
            };
            let _ = tx.rollback().await;
            drop(client);
            let _ = self
                .record_rejection(RejectionInput {
                    task_id: Some(task_id),
                    operation: "acquire",
                    lease_owner: Some(owner_agent),
                    owner_node_id: Some(owner_node),
                    lease_id: None,
                    fencing_token: Some(task.fencing_token),
                    lease_generation: Some(task.lease_generation),
                    reason: "task_terminal",
                    detail: json!({ "status": task.status.as_str(), "ttl_ms": ttl_ms }),
                })
                .await;
            return Err(err);
        }
        let existing = fetch_lease(&tx, task_id).await?;
        if let Some(l) = &existing {
            if l.status == "ACTIVE" && !l.expired {
                let err = StoreError::LeaseHeld {
                    task_id: task_id.to_owned(),
                    owner: Some(l.lease_owner.clone()),
                    lease_until_ms: Some(l.lease_until_ms),
                    detail: format!(
                        "active lease held by {}@{} token={} lease_generation={}",
                        l.lease_owner, l.owner_node_id, l.fencing_token, l.lease_generation
                    ),
                };
                let _ = tx.rollback().await;
                drop(client);
                let _ = self
                    .record_rejection(RejectionInput {
                        task_id: Some(task_id),
                        operation: "acquire",
                        lease_owner: Some(owner_agent),
                        owner_node_id: Some(owner_node),
                        lease_id: None,
                        fencing_token: None,
                        lease_generation: None,
                        reason: "lease_held",
                        detail: json!({
                            "holder": snapshot_json(Some(l)),
                            "caller": caller_json(None, owner_agent, owner_node, None),
                            "requested_ttl_ms": ttl_ms,
                        }),
                    })
                    .await;
                return Err(err);
            }
        }

        // Transactional monotonic token: row lock on the single counter row.
        let token: i64 = tx
            .query_one(
                "UPDATE p3_fencing_counter SET value = value + 1 WHERE id = 1 RETURNING value",
                &[],
            )
            .await?
            .try_get(0)?;
        let previous_owner = existing.as_ref().map(|l| l.lease_owner.clone());
        let previous_token: Option<i64> = existing.as_ref().map(|l| l.fencing_token);
        let previous_lease_id: Option<Uuid> = existing.as_ref().map(|l| l.lease_id);
        let previous_status = task.status;
        let takeover = !matches!(task.status, TaskStatus::Pending) || existing.is_some();

        let gen_row = tx
            .query_one(
                "UPDATE p3_tasks SET status = 'LEASED', fencing_token = $2, \
                 lease_generation = lease_generation + 1, attempt = attempt + 1, \
                 state_version = state_version + 1, last_error = NULL, \
                 updated_at = clock_timestamp() WHERE task_id = $1 \
                 RETURNING lease_generation, attempt, state_version",
                &[&task_id, &token],
            )
            .await?;
        let lease_generation: i64 = gen_row.try_get(0)?;
        let attempt: i32 = gen_row.try_get(1)?;
        let task_state_version: i64 = gen_row.try_get(2)?;
        let new_lease_id = Uuid::new_v4();
        tx.execute(
            "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, \
             lease_generation, fencing_token, state_version, heartbeat_at, attempt, status, \
             acquired_at, updated_at) \
             SELECT $1, $2, $3, $4, s.now + ($5::double precision * interval '1 millisecond'), \
             $6, $7, $8, s.now, $9, 'ACTIVE', s.now, s.now \
             FROM (SELECT clock_timestamp() AS now) s \
             ON CONFLICT (task_id) DO UPDATE SET lease_id = EXCLUDED.lease_id, \
             lease_owner = EXCLUDED.lease_owner, owner_node_id = EXCLUDED.owner_node_id, \
             lease_until = EXCLUDED.lease_until, lease_generation = EXCLUDED.lease_generation, \
             fencing_token = EXCLUDED.fencing_token, state_version = EXCLUDED.state_version, \
             heartbeat_at = EXCLUDED.heartbeat_at, attempt = EXCLUDED.attempt, \
             status = 'ACTIVE', acquired_at = EXCLUDED.acquired_at, updated_at = EXCLUDED.updated_at",
            &[
                &task_id,
                &new_lease_id,
                &owner_agent,
                &owner_node,
                &(ttl_ms as f64),
                &lease_generation,
                &token,
                &task_state_version,
                &attempt,
            ],
        )
        .await?;
        let grant = fetch_lease_grant(&tx, task_id)
            .await?
            .ok_or_else(|| StoreError::Serialization("lease vanished after acquire".into()))?;
        let event_type = if takeover { EVENT_TAKEOVER } else { EVENT_ACQUIRED };
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type,
                lease_id: Some(grant.lease_id),
                lease_owner: Some(owner_agent),
                node_id: Some(owner_node),
                fencing_token: Some(token),
                lease_generation: Some(lease_generation),
                state_version: Some(task_state_version),
                detail: json!({
                    "ttl_ms": ttl_ms,
                    "attempt": attempt,
                    "takeover": takeover,
                    "previous_status": previous_status.as_str(),
                    "previous_owner": previous_owner,
                    "previous_owner_node": existing.as_ref().map(|l| l.owner_node_id.clone()),
                    "previous_lease_id": previous_lease_id.map(|u| u.to_string()),
                    "previous_fencing_token": previous_token,
                    "lease_until_ms": grant.lease_until_ms,
                    "acquired_at_ms": grant.acquired_at_ms,
                    "lease_generation": lease_generation,
                    "fencing_token": token,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(grant)
    }

    // ==================================================================
    // Renew
    // ==================================================================

    /// Renews the lease strictly for the current owner:
    /// ACTIVE + matching `lease_id`/owner/node/token + `task.fencing_token ==
    /// token` + DB now < `lease_until` + task LEASED/RUNNING. Updates
    /// `lease_until = clock_timestamp() + ttl`, `heartbeat_at`, lease
    /// `state_version + 1`, emits `RENEWED`.
    ///
    /// Renewal after expiry is rejected (`LeaseExpired`; must re-acquire /
    /// take over). An old owner after takeover gets `FencingRejected
    /// stale_fencing_token`. Every failure rolls back, records
    /// `p3_rejections` (`op=renew`) in a fresh transaction and returns a typed
    /// error.
    pub async fn renew_lease(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        ttl_ms: i64,
    ) -> Result<LeaseGrant, StoreError> {
        validate_lease_args(task_id, owner_agent, owner_node, ttl_ms)?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "renew",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                None,
                "task_not_found",
                json!({ "ttl_ms": ttl_ms }),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        if let Err(f) = check_fence(
            &task,
            snap.as_ref(),
            lease_id,
            owner_agent,
            owner_node,
            fencing_token,
            &[TaskStatus::Leased, TaskStatus::Running],
        ) {
            let old_until = snap.as_ref().map(|s| s.lease_until_ms);
            let err = f.to_error(task_id);
            let reason = err.reason().unwrap_or("lease_lost").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "failure": f.detail(),
                "ttl_ms": ttl_ms,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "renew",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            let _ = old_until;
            return Err(err);
        }

        tx.execute(
            "UPDATE p3_leases SET lease_until = s.now + ($2::double precision * interval '1 millisecond'), \
             heartbeat_at = s.now, state_version = state_version + 1, updated_at = s.now \
             FROM (SELECT clock_timestamp() AS now) s WHERE task_id = $1",
            &[&task_id, &(ttl_ms as f64)],
        )
        .await?;
        let grant = fetch_lease_grant(&tx, task_id)
            .await?
            .ok_or_else(|| StoreError::Serialization("lease vanished after renew".into()))?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: EVENT_RENEWED,
                lease_id: Some(grant.lease_id),
                lease_owner: Some(owner_agent),
                node_id: Some(owner_node),
                fencing_token: Some(fencing_token),
                lease_generation: Some(grant.lease_generation),
                state_version: Some(grant.state_version),
                detail: json!({
                    "ttl_ms": ttl_ms,
                    "lease_until_ms": grant.lease_until_ms,
                    "heartbeat_at_ms": grant.heartbeat_at_ms,
                    "previous_lease_until_ms": snap.as_ref().map(|s| s.lease_until_ms),
                    "lease_state_version": grant.lease_state_version,
                    "attempt": grant.attempt,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(grant)
    }

    // ==================================================================
    // Mark running
    // ==================================================================

    /// Transitions `LEASED -> RUNNING` for the current valid owner, emitting
    /// `STARTED`. Calling it again while already `RUNNING` with a valid lease
    /// is idempotent (returns the grant, no extra event/state change).
    pub async fn mark_running(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
    ) -> Result<LeaseGrant, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "mark_running",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                None,
                "task_not_found",
                json!({}),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        if let Err(f) = check_fence(
            &task,
            snap.as_ref(),
            lease_id,
            owner_agent,
            owner_node,
            fencing_token,
            &[TaskStatus::Leased, TaskStatus::Running],
        ) {
            let err = f.to_error(task_id);
            let reason = err.reason().unwrap_or("lease_lost").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "failure": f.detail(),
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "mark_running",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(err);
        }

        if task.status == TaskStatus::Leased {
            let row = tx
                .query_one(
                    "UPDATE p3_tasks SET status = 'RUNNING', state_version = state_version + 1, \
                     updated_at = clock_timestamp() WHERE task_id = $1 RETURNING state_version",
                    &[&task_id],
                )
                .await?;
            let state_version: i64 = row.try_get(0)?;
            let _ = insert_event(
                &*tx,
                &EventInput {
                    workflow_id: Some(&task.workflow_id),
                    task_id: Some(task_id),
                    event_type: EVENT_STARTED,
                    lease_id: Some(lease_id),
                    lease_owner: Some(owner_agent),
                    node_id: Some(owner_node),
                    fencing_token: Some(fencing_token),
                    lease_generation: Some(task.lease_generation),
                    state_version: Some(state_version),
                    detail: json!({
                        "previous_status": "LEASED",
                        "attempt": task.attempt,
                        "lease_until_ms": snap.as_ref().map(|s| s.lease_until_ms),
                    }),
                },
            )
            .await?;
        }
        let grant = fetch_lease_grant(&tx, task_id)
            .await?
            .ok_or_else(|| StoreError::Serialization("lease vanished after mark_running".into()))?;
        tx.commit().await?;
        Ok(grant)
    }

    // ==================================================================
    // Release (optional)
    // ==================================================================

    /// Optionally releases the current lease (`status = RELEASED`,
    /// `LEASE_RELEASED` event). The task stays `LEASED` and becomes claimable
    /// for takeover; an old token can never commit. Strict match on
    /// `lease_id`/owner/token/task token; a released or mismatched lease is
    /// rejected and recorded (`op=release`).
    pub async fn release_lease(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        fencing_token: i64,
    ) -> Result<LeaseGrant, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "release",
                task_id,
                owner_agent,
                "",
                Some(lease_id),
                Some(fencing_token),
                None,
                "task_not_found",
                json!({}),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        let fail: Option<FenceFailure> = if task.status.is_terminal() {
            Some(FenceFailure::Lost {
                reason: "task_terminal",
                detail: format!("task status={}", task.status),
            })
        } else {
            match &snap {
                None => Some(FenceFailure::Lost {
                    reason: "lease_missing",
                    detail: "no p3_leases row for task".into(),
                }),
                Some(l) => {
                    if fencing_token != task.fencing_token || fencing_token != l.fencing_token {
                        Some(FenceFailure::Rejected {
                            reason: "stale_fencing_token",
                            detail: format!(
                                "token={fencing_token} task_token={} lease_token={}",
                                task.fencing_token, l.fencing_token
                            ),
                        })
                    } else if l.lease_id != lease_id {
                        Some(FenceFailure::Lost {
                            reason: "lease_id_mismatch",
                            detail: format!("lease_id={lease_id} current_lease_id={}", l.lease_id),
                        })
                    } else if l.lease_owner != owner_agent {
                        Some(FenceFailure::Lost {
                            reason: "owner_mismatch",
                            detail: format!("owner={owner_agent} current_owner={}", l.lease_owner),
                        })
                    } else if l.status != "ACTIVE" {
                        Some(FenceFailure::Lost {
                            reason: "lease_not_active",
                            detail: format!("lease_status={}", l.status),
                        })
                    } else if !matches!(task.status, TaskStatus::Leased | TaskStatus::Running) {
                        Some(FenceFailure::Lost {
                            reason: "task_state",
                            detail: format!("task status={}", task.status),
                        })
                    } else {
                        None
                    }
                }
            }
        };
        if let Some(f) = fail {
            let err = f.to_error(task_id);
            let reason = err.reason().unwrap_or("lease_lost").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, "", Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "failure": f.detail(),
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "release",
                task_id,
                owner_agent,
                "",
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(err);
        }
        tx.execute(
            "UPDATE p3_leases SET status = 'RELEASED', state_version = state_version + 1, \
             updated_at = clock_timestamp() WHERE task_id = $1",
            &[&task_id],
        )
        .await?;
        let grant = fetch_lease_grant(&tx, task_id)
            .await?
            .ok_or_else(|| StoreError::Serialization("lease vanished after release".into()))?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: EVENT_LEASE_RELEASED,
                lease_id: Some(lease_id),
                lease_owner: Some(owner_agent),
                node_id: None,
                fencing_token: Some(fencing_token),
                lease_generation: Some(task.lease_generation),
                state_version: Some(grant.state_version),
                detail: json!({
                    "lease_until_ms": grant.lease_until_ms,
                    "released_at_ms": grant.updated_at_ms,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(grant)
    }

    // ==================================================================
    // Lease queries / expiry
    // ==================================================================

    /// Latest lease row for a task (any status), or `None` when never leased.
    pub async fn get_lease(&self, task_id: &str) -> Result<Option<LeaseGrant>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!(
                    "SELECT {LEASE_COLS} FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                     WHERE l.task_id = $1"
                ),
                &[&task_id],
            )
            .await?;
        row.as_ref().map(lease_from_row).transpose()
    }

    /// All latest lease rows (one per task) ordered by task_id. `p3_leases` has
    /// `task_id` as primary key, so historical ownership is reconstructed from
    /// `p3_events` (ACQUIRED/TAKEOVER/RENEWED/...) plus `p3_rejections`,
    /// checkpoints and results.
    pub async fn list_leases(&self) -> Result<Vec<LeaseGrant>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {LEASE_COLS} FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                     ORDER BY l.task_id"
                ),
                &[],
            )
            .await?;
        rows.iter().map(lease_from_row).collect()
    }

    /// Leases currently valid (ACTIVE, DB now < lease_until, task LEASED or
    /// RUNNING) owned by `node_id`, ordered by lease_until then task_id.
    pub async fn active_leases_for_node(&self, node_id: &str) -> Result<Vec<LeaseGrant>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {LEASE_COLS} FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                     WHERE l.owner_node_id = $1 AND l.status = 'ACTIVE' \
                     AND clock_timestamp() < l.lease_until AND t.status IN ('LEASED','RUNNING') \
                     ORDER BY l.lease_until, l.task_id"
                ),
                &[&node_id],
            )
            .await?;
        rows.iter().map(lease_from_row).collect()
    }

    /// Leases currently valid owned by `agent_id`.
    pub async fn active_leases_for_owner(&self, agent_id: &str) -> Result<Vec<LeaseGrant>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {LEASE_COLS} FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                     WHERE l.lease_owner = $1 AND l.status = 'ACTIVE' \
                     AND clock_timestamp() < l.lease_until AND t.status IN ('LEASED','RUNNING') \
                     ORDER BY l.lease_until, l.task_id"
                ),
                &[&agent_id],
            )
            .await?;
        rows.iter().map(lease_from_row).collect()
    }

    /// All currently valid leases (ACTIVE, unexpired by DB clock, task
    /// LEASED/RUNNING), ordered by lease_until then task_id.
    pub async fn list_active_leases(&self) -> Result<Vec<LeaseGrant>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {LEASE_COLS} FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                     WHERE l.status = 'ACTIVE' AND clock_timestamp() < l.lease_until \
                     AND t.status IN ('LEASED','RUNNING') ORDER BY l.lease_until, l.task_id"
                ),
                &[],
            )
            .await?;
        rows.iter().map(lease_from_row).collect()
    }

    /// Number of currently valid leases per (agent, node) — for scheduler
    /// capacity selection in one round trip.
    pub async fn active_lease_counts(&self) -> Result<Vec<AgentLeaseCount>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT l.lease_owner, l.owner_node_id, count(*)::bigint \
                 FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                 WHERE l.status = 'ACTIVE' AND clock_timestamp() < l.lease_until \
                 AND t.status IN ('LEASED','RUNNING') \
                 GROUP BY l.lease_owner, l.owner_node_id ORDER BY l.lease_owner, l.owner_node_id",
                &[],
            )
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(AgentLeaseCount {
                agent_id: row.try_get(0)?,
                node_id: row.try_get(1)?,
                active_leases: row.try_get(2)?,
            });
        }
        Ok(out)
    }

    /// Tasks a scheduler may try to claim: PENDING tasks whose `available_at`
    /// has passed, plus LEASED/RUNNING tasks whose lease is missing, not
    /// ACTIVE, or expired by DB `clock_timestamp()`. Ordered oldest first.
    pub async fn claimable_tasks(&self, limit: i64) -> Result<Vec<TaskRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {TASK_COLS} FROM p3_tasks t LEFT JOIN p3_leases l ON l.task_id = t.task_id \
                     WHERE t.available_at <= clock_timestamp() AND ( \
                       t.status = 'PENDING' OR (t.status IN ('LEASED','RUNNING') AND ( \
                         l.task_id IS NULL OR l.status <> 'ACTIVE' OR l.lease_until <= clock_timestamp() \
                       )) \
                     ) ORDER BY t.created_at, t.task_id LIMIT $1"
                ),
                &[&limit.clamp(0, 10_000)],
            )
            .await?;
        rows.iter().map(task_from_row).collect()
    }

    /// Marks ACTIVE leases past `lease_until` (DB clock) as `EXPIRED`, emits
    /// `LEASE_EXPIRED` events and returns what expired. Task status is left
    /// `LEASED`/`RUNNING` so `claimable_tasks`/`acquire_lease` can take over.
    /// Purely a housekeeping/evidence helper — validity never depends on it.
    pub async fn expire_leases(&self) -> Result<ExpireReport, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let now_ms = db_now_ms(&*tx).await?;
        let rows = tx
            .query(
                "SELECT l.task_id, l.lease_id, l.lease_owner, l.owner_node_id, l.fencing_token, \
                 l.lease_generation, t.workflow_id, \
                 (extract(epoch from l.lease_until) * 1000)::bigint AS lease_until_ms \
                 FROM p3_leases l JOIN p3_tasks t ON t.task_id = l.task_id \
                 WHERE l.status = 'ACTIVE' AND (l.lease_until <= clock_timestamp() \
                   OR t.status IN ('SUCCEEDED','FAILED','CANCELLED')) \
                 ORDER BY l.task_id FOR UPDATE OF l",
                &[],
            )
            .await?;
        let mut expired = Vec::with_capacity(rows.len());
        for row in &rows {
            let task_id: String = row.try_get("task_id")?;
            let lease_id: Uuid = row.try_get("lease_id")?;
            let lease_owner: String = row.try_get("lease_owner")?;
            let owner_node_id: String = row.try_get("owner_node_id")?;
            let fencing_token: i64 = row.try_get("fencing_token")?;
            let lease_generation: i64 = row.try_get("lease_generation")?;
            let workflow_id: String = row.try_get("workflow_id")?;
            let lease_until_ms: i64 = row.try_get("lease_until_ms")?;
            tx.execute(
                "UPDATE p3_leases SET status = 'EXPIRED', state_version = state_version + 1, \
                 updated_at = clock_timestamp() WHERE task_id = $1",
                &[&task_id],
            )
            .await?;
            let _ = insert_event(
                &*tx,
                &EventInput {
                    workflow_id: Some(&workflow_id),
                    task_id: Some(&task_id),
                    event_type: EVENT_LEASE_EXPIRED,
                    lease_id: Some(lease_id),
                    lease_owner: Some(&lease_owner),
                    node_id: Some(&owner_node_id),
                    fencing_token: Some(fencing_token),
                    lease_generation: Some(lease_generation),
                    state_version: None,
                    detail: json!({
                        "lease_until_ms": lease_until_ms,
                        "expired_at_ms": now_ms,
                        "reason": "lease_expired",
                    }),
                },
            )
            .await?;
            expired.push(ExpiredLease {
                task_id,
                lease_id,
                lease_owner,
                owner_node_id,
                fencing_token,
                lease_generation,
                lease_until_ms,
            });
        }
        tx.commit().await?;
        Ok(ExpireReport {
            count: expired.len(),
            expired,
            now_ms,
        })
    }

    // ==================================================================
    // Checkpoints
    // ==================================================================

    /// Saves a checkpoint at `expected_version + 1`.
    ///
    /// Requires: current valid lease (ACTIVE, matching lease_id/owner/node/
    /// token, DB now < lease_until), task `RUNNING`, `expected_version ==
    /// task.current_checkpoint_version`, and state valid per
    /// `p3_core::state_from_json` + `validate_state`. The checkpoint row,
    /// canonical blob, task current-checkpoint pointer and `CHECKPOINT_SAVED`
    /// event are written atomically. DB triggers enforce the fence/version as
    /// the final boundary.
    ///
    /// On any rejection the txn rolls back, `p3_rejections`
    /// (`op=checkpoint_save`) is recorded and a typed error is returned:
    /// fence failures (`LeaseLost`/`LeaseExpired`/`FencingRejected`), state
    /// failures (`StoreError::Checkpoint { code: StateInvalid }`), version
    /// conflicts (`VersionConflict`).
    #[allow(clippy::too_many_arguments)]
    pub async fn save_checkpoint(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        expected_version: i32,
        state: &Value,
        executor_type: &str,
        executor_version: &str,
    ) -> Result<CheckpointInfo, StoreError> {
        if task_id.trim().is_empty() || owner_agent.trim().is_empty() || owner_node.trim().is_empty() {
            return Err(StoreError::Invalid(
                "task_id/owner_agent/owner_node must be non-empty".into(),
            ));
        }
        if executor_type.trim().is_empty() || executor_version.trim().is_empty() {
            return Err(StoreError::Invalid(
                "executor_type/executor_version must be non-empty".into(),
            ));
        }
        let parsed = match p3_core::state_from_json(state) {
            Ok(s) => s,
            Err(e) => {
                let err = StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::StateInvalid,
                    detail: format!("invalid checkpoint state json: {e}"),
                };
                self.record_op_rejection(
                    "checkpoint_save",
                    task_id,
                    owner_agent,
                    owner_node,
                    Some(lease_id),
                    Some(fencing_token),
                    None,
                    "checkpoint_state_invalid",
                    json!({ "detail": e }),
                )
                .await;
                return Err(err);
            }
        };
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "checkpoint_save",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                None,
                "task_not_found",
                json!({ "expected_version": expected_version }),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        let fail = |f: FenceFailure| -> (StoreError, String, Value) {
            let err = f.to_error(task_id);
            let reason = err.reason().unwrap_or("lease_lost").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "failure": f.detail(),
                "expected_version": expected_version,
            });
            (err, reason, detail)
        };
        if let Err(f) = check_fence(
            &task,
            snap.as_ref(),
            lease_id,
            owner_agent,
            owner_node,
            fencing_token,
            &[TaskStatus::Running],
        ) {
            let (err, reason, detail) = fail(f);
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "checkpoint_save",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(err);
        }
        if expected_version != task.current_checkpoint_version {
            let current = task.current_checkpoint_version;
            let err = StoreError::VersionConflict {
                task_id: task_id.to_owned(),
                expected: expected_version,
                current,
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "expected_version": expected_version,
                "current_checkpoint_version": current,
                "current_checkpoint_id": task.current_checkpoint_id.map(|u| u.to_string()),
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "checkpoint_save",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                "checkpoint_version_mismatch",
                detail,
            )
            .await;
            return Err(err);
        }
        if let Err(e) = p3_core::validate_state(task_id, &task.payload, &parsed) {
            let err = StoreError::Checkpoint {
                task_id: task_id.to_owned(),
                code: CheckpointErrorCode::StateInvalid,
                detail: e.clone(),
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "expected_version": expected_version,
                "detail": e,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "checkpoint_save",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                "checkpoint_state_invalid",
                detail,
            )
            .await;
            return Err(err);
        }

        let checkpoint_id = Uuid::new_v4();
        let new_version = expected_version + 1;
        let state_value = p3_core::state_json(&parsed);
        let state_digest = p3_core::state_digest(&parsed);
        let content = p3_core::canonical_json(&state_value);
        debug_assert_eq!(sha256_hex(content.as_bytes()), state_digest);
        let resume_metadata = json!({
            "agent_id": owner_agent,
            "owner_node_id": owner_node,
            "executor_type": executor_type,
            "executor_version": executor_version,
            "expected_version": expected_version,
            "checkpoint_version": new_version,
            "task_id": task_id,
            "fencing_token": fencing_token,
            "lease_id": lease_id.to_string(),
        });
        let cp_insert = tx
            .execute(
                "INSERT INTO p3_checkpoints (checkpoint_id, task_id, workflow_id, checkpoint_version, \
                 executor_type, executor_version, input_digest, state_digest, fencing_token, lease_id, \
                 source_node_id, resume_metadata) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                &[
                    &checkpoint_id,
                    &task_id,
                    &task.workflow_id,
                    &new_version,
                    &executor_type,
                    &executor_version,
                    &task.input_digest,
                    &state_digest,
                    &fencing_token,
                    &lease_id,
                    &owner_node,
                    &resume_metadata,
                ],
            )
            .await;
        if let Err(e) = cp_insert {
            let mapped = map_db_error(task_id, e, false);
            let reason = mapped.reason().unwrap_or("db_fence_rejected").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "expected_version": expected_version,
                "checkpoint_version": new_version,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "checkpoint_save",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(mapped);
        }
        let blob_insert = tx
            .execute(
                "INSERT INTO p3_checkpoint_blobs (checkpoint_id, content, content_sha256) \
                 VALUES ($1, $2, $3)",
                &[&checkpoint_id, &content, &state_digest],
            )
            .await;
        if let Err(e) = blob_insert {
            let mapped = map_db_error(task_id, e, false);
            let _ = tx.rollback().await;
            drop(client);
            return Err(mapped);
        }
        let task_row = tx
            .query_one(
                "UPDATE p3_tasks SET current_checkpoint_id = $2, current_checkpoint_version = $3, \
                 state_version = state_version + 1, updated_at = clock_timestamp() \
                 WHERE task_id = $1 RETURNING state_version",
                &[&task_id, &checkpoint_id, &new_version],
            )
            .await?;
        let task_state_version: i64 = task_row.try_get(0)?;
        let cp_row = tx
            .query_one(
                &format!("SELECT {CHECKPOINT_COLS} FROM p3_checkpoints c WHERE c.checkpoint_id = $1"),
                &[&checkpoint_id],
            )
            .await?;
        let info = checkpoint_from_row(&cp_row)?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: EVENT_CHECKPOINT_SAVED,
                lease_id: Some(lease_id),
                lease_owner: Some(owner_agent),
                node_id: Some(owner_node),
                fencing_token: Some(fencing_token),
                lease_generation: Some(task.lease_generation),
                state_version: Some(task_state_version),
                detail: json!({
                    "checkpoint_id": checkpoint_id.to_string(),
                    "checkpoint_version": new_version,
                    "expected_version": expected_version,
                    "state_digest": info.state_digest,
                    "input_digest": info.input_digest,
                    "executor_type": executor_type,
                    "executor_version": executor_version,
                    "step": parsed.step,
                    "value": parsed.value,
                    "source_node_id": owner_node,
                    "lease_until_ms": snap.as_ref().map(|s| s.lease_until_ms),
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(info)
    }

    /// Loads and fail-closed-validates the task's current checkpoint.
    ///
    /// First validates the caller's current lease (ACTIVE, matching
    /// lease_id/owner/node/token, DB now < lease_until; task LEASED or RUNNING)
    /// and rejects cancelled/terminal tasks. If the task has no checkpoint yet
    /// (`current_checkpoint_version == 0`) returns `Ok(None)`.
    ///
    /// Otherwise the checkpoint row + blob are checked in order: metadata
    /// exists for `current_checkpoint_id` and version matches, blob exists,
    /// `sha256(content) == state_digest == blob.content_sha256`, state JSON
    /// parses, recomputed state digest matches, `p3_core::validate_state`
    /// recomputes the chain from step 0, executor type/version match what the
    /// caller expects and are supported, input/workflow match. Any failure is
    /// fail-closed: `StoreError::Checkpoint { code }` with stable reasons
    /// (`checkpoint_missing`, `checkpoint_corrupt`, `checkpoint_version_mismatch`,
    /// `executor_version_incompatible`, `input_mismatch`, `task_cancelled`,
    /// `checkpoint_task_state_invalid`), a `p3_rejections` row
    /// (`op=checkpoint_load`) and no state change.
    ///
    /// Old-token/expired/wrong-owner loaders are rejected with the typed lease
    /// error (and recorded); a checkpoint written under an older token is
    /// accepted for the current valid owner (takeover/resume).
    #[allow(clippy::too_many_arguments)]
    pub async fn load_checkpoint(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        expected_executor_type: &str,
        expected_executor_version: &str,
    ) -> Result<Option<CheckpointState>, StoreError> {
        if task_id.trim().is_empty() || owner_agent.trim().is_empty() || owner_node.trim().is_empty() {
            return Err(StoreError::Invalid(
                "task_id/owner_agent/owner_node must be non-empty".into(),
            ));
        }
        if expected_executor_type.trim().is_empty() || expected_executor_version.trim().is_empty() {
            return Err(StoreError::Invalid(
                "expected executor type/version must be non-empty".into(),
            ));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "checkpoint_load",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                None,
                "task_not_found",
                json!({}),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        let reject_detail = |extra: Value| -> Value {
            let mut d = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "expected_executor_type": expected_executor_type,
                "expected_executor_version": expected_executor_version,
                "task_status": task.status.as_str(),
                "current_checkpoint_version": task.current_checkpoint_version,
                "current_checkpoint_id": task.current_checkpoint_id.map(|u| u.to_string()),
            });
            if let (Some(base), Some(extra_obj)) = (d.as_object_mut(), extra.as_object()) {
                for (k, v) in extra_obj {
                    base.insert(k.clone(), v.clone());
                }
            }
            d
        };

        let outcome: Result<Option<CheckpointState>, StoreError> = 'checks: {
            if task.status == TaskStatus::Cancelled {
                break 'checks Err(StoreError::cancelled(
                    task_id,
                    "task was cancelled; refusing to load checkpoint",
                ));
            }
            if task.status.is_terminal() {
                break 'checks Err(StoreError::LeaseLost {
                    task_id: task_id.to_owned(),
                    reason: "task_terminal".into(),
                    detail: format!("task status={}", task.status),
                });
            }
            if let Err(f) = check_fence(
                &task,
                snap.as_ref(),
                lease_id,
                owner_agent,
                owner_node,
                fencing_token,
                &[TaskStatus::Leased, TaskStatus::Running],
            ) {
                break 'checks Err(f.to_error(task_id));
            }
            if task.current_checkpoint_version == 0 {
                break 'checks Ok(None);
            }
            let Some(cp_id) = task.current_checkpoint_id else {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Missing,
                    detail: format!(
                        "task current_checkpoint_version={} but current_checkpoint_id is NULL",
                        task.current_checkpoint_version
                    ),
                });
            };
            let cp_row = tx
                .query_opt(
                    "SELECT c.checkpoint_id, c.task_id, c.workflow_id, c.checkpoint_version, \
                     c.executor_type, c.executor_version, c.input_digest, c.state_digest, \
                     c.fencing_token, c.lease_id, c.source_node_id, c.resume_metadata, \
                     (extract(epoch from c.created_at) * 1000)::bigint AS created_at_ms, \
                     b.content AS blob_content, b.content_sha256 AS blob_content_sha256 \
                     FROM p3_checkpoints c LEFT JOIN p3_checkpoint_blobs b \
                     ON b.checkpoint_id = c.checkpoint_id \
                     WHERE c.checkpoint_id = $1 AND c.task_id = $2",
                    &[&cp_id, &task_id],
                )
                .await?;
            let Some(cp_row) = cp_row else {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Missing,
                    detail: format!("checkpoint row {cp_id} (current) not found"),
                });
            };
            // Fail-closed against a stale/rolled-back task pointer: the task's
            // current_checkpoint_version must equal the newest checkpoint row
            // that actually exists for this task. A newer checkpoint that the
            // task no longer points at (e.g. direct-SQL pointer tamper) must
            // never be silently ignored in favour of an older state.
            let max_version: Option<i32> = tx
                .query_one(
                    "SELECT max(checkpoint_version) FROM p3_checkpoints WHERE task_id = $1",
                    &[&task_id],
                )
                .await?
                .try_get(0)?;
            if max_version != Some(task.current_checkpoint_version) {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::VersionMismatch,
                    detail: format!(
                        "task current_checkpoint_version={} but newest checkpoint_version for task is {:?} \
                         (stale/rolled-back task pointer)",
                        task.current_checkpoint_version, max_version
                    ),
                });
            }
            let cp_checkpoint_id: Uuid = cp_row.try_get("checkpoint_id")?;
            let cp_task_id: String = cp_row.try_get("task_id")?;
            let cp_workflow_id: String = cp_row.try_get("workflow_id")?;
            let cp_version: i32 = cp_row.try_get("checkpoint_version")?;
            let cp_executor_type: String = cp_row.try_get("executor_type")?;
            let cp_executor_version: String = cp_row.try_get("executor_version")?;
            let cp_input_digest: String = cp_row.try_get("input_digest")?;
            let cp_state_digest: String = cp_row.try_get("state_digest")?;
            let cp_fencing_token: i64 = cp_row.try_get("fencing_token")?;
            let cp_lease_id: Uuid = cp_row.try_get("lease_id")?;
            let cp_source_node: String = cp_row.try_get("source_node_id")?;
            let cp_resume_metadata: Value = cp_row.try_get("resume_metadata")?;
            let cp_created_at_ms: i64 = cp_row.try_get("created_at_ms")?;
            let blob_content: Option<String> = cp_row.try_get("blob_content")?;
            let blob_content_sha256: Option<String> = cp_row.try_get("blob_content_sha256")?;

            if cp_task_id != task_id || cp_checkpoint_id != cp_id {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Corrupt,
                    detail: format!(
                        "checkpoint identity mismatch: row task={cp_task_id} id={cp_checkpoint_id}"
                    ),
                });
            }
            if cp_version != task.current_checkpoint_version {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::VersionMismatch,
                    detail: format!(
                        "checkpoint row version={cp_version} task current_checkpoint_version={}",
                        task.current_checkpoint_version
                    ),
                });
            }
            if cp_input_digest != task.input_digest {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::InputMismatch,
                    detail: format!(
                        "checkpoint input_digest={cp_input_digest} task input_digest={}",
                        task.input_digest
                    ),
                });
            }
            if cp_workflow_id != task.workflow_id {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::InputMismatch,
                    detail: format!(
                        "checkpoint workflow_id={cp_workflow_id} task workflow_id={}",
                        task.workflow_id
                    ),
                });
            }
            // Executor compatibility: must match what this loader expects and
            // be supported by the current p3-core.
            if expected_executor_type != p3_core::EXECUTOR_TYPE
                || cp_executor_type != p3_core::EXECUTOR_TYPE
                || cp_executor_type != expected_executor_type
                || cp_executor_version != expected_executor_version
                || !p3_core::SUPPORTED_EXECUTOR_VERSIONS.contains(&cp_executor_version.as_str())
            {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::ExecutorVersionIncompatible,
                    detail: format!(
                        "checkpoint executor {cp_executor_type}/{cp_executor_version} vs expected \
                         {expected_executor_type}/{expected_executor_version}; supported versions {:?}",
                        p3_core::SUPPORTED_EXECUTOR_VERSIONS
                    ),
                });
            }
            let (Some(content), Some(blob_sha)) = (blob_content, blob_content_sha256) else {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Corrupt,
                    detail: format!("checkpoint blob missing for {cp_id}"),
                });
            };
            let content_sha = sha256_hex(content.as_bytes());
            if content_sha != cp_state_digest || blob_sha != cp_state_digest || blob_sha != content_sha {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Corrupt,
                    detail: format!(
                        "digest mismatch: sha256(content)={content_sha} blob.content_sha256={blob_sha} state_digest={cp_state_digest}"
                    ),
                });
            }
            let state_value: Value = match serde_json::from_str(&content) {
                Ok(v) => v,
                Err(e) => {
                    break 'checks Err(StoreError::Checkpoint {
                        task_id: task_id.to_owned(),
                        code: CheckpointErrorCode::Corrupt,
                        detail: format!("blob content is not valid JSON: {e}"),
                    })
                }
            };
            let chain = match p3_core::state_from_json(&state_value) {
                Ok(s) => s,
                Err(e) => {
                    break 'checks Err(StoreError::Checkpoint {
                        task_id: task_id.to_owned(),
                        code: CheckpointErrorCode::Corrupt,
                        detail: format!("blob content is not a valid chain state: {e}"),
                    })
                }
            };
            if p3_core::state_digest(&chain) != cp_state_digest {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Corrupt,
                    detail: format!(
                        "recomputed state digest {} != metadata state_digest {cp_state_digest}",
                        p3_core::state_digest(&chain)
                    ),
                });
            }
            if let Err(e) = p3_core::validate_state(task_id, &task.payload, &chain) {
                break 'checks Err(StoreError::Checkpoint {
                    task_id: task_id.to_owned(),
                    code: CheckpointErrorCode::Corrupt,
                    detail: format!("state fails p3_core::validate_state: {e}"),
                });
            }
            Ok(Some(CheckpointState {
                task_id: task_id.to_owned(),
                workflow_id: task.workflow_id.clone(),
                checkpoint_id: cp_id,
                checkpoint_version: cp_version,
                state: p3_core::state_json(&chain),
                chain_state: chain,
                payload: task.payload.clone(),
                steps: p3_core::task_steps(&task.payload),
                state_digest: cp_state_digest,
                input_digest: cp_input_digest,
                executor_type: cp_executor_type,
                executor_version: cp_executor_version,
                fencing_token: cp_fencing_token,
                lease_id: cp_lease_id,
                source_node_id: cp_source_node,
                resume_metadata: cp_resume_metadata,
                created_at_ms: cp_created_at_ms,
            }))
        };

        match outcome {
            Ok(value) => {
                tx.commit().await?;
                Ok(value)
            }
            Err(err) => {
                let reason = err.reason().unwrap_or("checkpoint_load_failed").to_owned();
                let detail = reject_detail(json!({ "reason": reason, "error": err.to_string() }));
                let _ = tx.rollback().await;
                drop(client);
                if err.checkpoint_failure_reason().is_some() || err.is_lease_lost() {
                    self.record_op_rejection(
                        "checkpoint_load",
                        task_id,
                        owner_agent,
                        owner_node,
                        Some(lease_id),
                        Some(fencing_token),
                        snap.as_ref().map(|s| s.lease_generation),
                        &reason,
                        detail,
                    )
                    .await;
                }
                Err(err)
            }
        }
    }

    /// Deletes old, unreferenced checkpoints of a task (blobs cascade).
    ///
    /// * The task's current checkpoint (`current_checkpoint_id`) is always kept.
    /// * `keep_latest = true`: keep the highest-version checkpoint and delete
    ///   older ones; `false`: delete all non-current checkpoints.
    /// * Guard: refused with `CleanupBlocked` while the task has an ACTIVE
    ///   lease; the DB immutable-checkpoint trigger independently blocks
    ///   deleting referenced/active-task checkpoints.
    ///
    /// Returns the number of checkpoint rows deleted.
    pub async fn checkpoint_cleanup(&self, task_id: &str, keep_latest: bool) -> Result<u64, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let active = tx
            .query_opt(
                "SELECT 1 FROM p3_leases WHERE task_id = $1 AND status = 'ACTIVE'",
                &[&task_id],
            )
            .await?
            .is_some();
        if active {
            let _ = tx.rollback().await;
            return Err(StoreError::CleanupBlocked(format!(
                "task {task_id} still has an ACTIVE lease; expire/release it or finish the task first"
            )));
        }
        let rows = tx
            .query(
                "SELECT checkpoint_id, checkpoint_version FROM p3_checkpoints \
                 WHERE task_id = $1 ORDER BY checkpoint_version DESC FOR UPDATE",
                &[&task_id],
            )
            .await?;
        let mut delete_ids: Vec<Uuid> = Vec::new();
        for (idx, row) in rows.iter().enumerate() {
            let id: Uuid = row.try_get(0)?;
            if Some(id) == task.current_checkpoint_id {
                continue;
            }
            if keep_latest && idx == 0 {
                continue;
            }
            delete_ids.push(id);
        }
        if delete_ids.is_empty() {
            tx.commit().await?;
            return Ok(0);
        }
        let deleted = match tx
            .execute(
                "DELETE FROM p3_checkpoints WHERE checkpoint_id = ANY($1)",
                &[&delete_ids],
            )
            .await
        {
            Ok(n) => n,
            Err(e) => {
                let msg = e
                    .as_db_error()
                    .map(|d| d.message().to_owned())
                    .unwrap_or_else(|| e.to_string());
                let _ = tx.rollback().await;
                return Err(StoreError::CleanupBlocked(format!(
                    "DB checkpoint cleanup guard rejected delete: {msg}"
                )));
            }
        };
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: "CHECKPOINTS_CLEANED",
                lease_id: None,
                lease_owner: None,
                node_id: None,
                fencing_token: None,
                lease_generation: None,
                state_version: Some(task.state_version),
                detail: json!({
                    "deleted_count": deleted,
                    "deleted_checkpoint_ids": delete_ids.iter().map(|u| u.to_string()).collect::<Vec<_>>(),
                    "keep_latest": keep_latest,
                    "current_checkpoint_id": task.current_checkpoint_id.map(|u| u.to_string()),
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(deleted)
    }

    // ==================================================================
    // Fenced result boundary
    // ==================================================================

    /// Commits the final result and its final side-effect ledger entry in ONE
    /// transaction, fenced by the current lease and DB clock.
    ///
    /// Steps: lock task + lease; handle an existing result first (same
    /// token+lease+owner+idempotency+output digest -> `Duplicate`, no new
    /// rows; otherwise stale/conflict rejection); require task `RUNNING`, lease
    /// ACTIVE matching lease_id/owner/node/token/generation and DB now <
    /// `lease_until`; insert `p3_results` (trigger enforces fence);
    /// insert/reuse `p3_side_effect_ledger` for `{task_id}:effect:final`
    /// (trigger enforces fence); update task `SUCCEEDED`, `result_ref =
    /// task_id`, `state_version+1`, `completed_at`; mark lease `EXPIRED`; emit
    /// `RESULT_COMMITTED` + outbox (`p3.events.result_committed`); call
    /// `finalize_workflow_if_complete` in the same txn; commit.
    ///
    /// Any fence/lease failure or stale token rolls back, records
    /// `p3_rejections` (`op=result_commit`) in a fresh transaction, and returns
    /// `FencingRejected` (or `LeaseExpired`/`LeaseLost`); an old token can
    /// never create a result or an effect.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_result_fenced(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        output: &Value,
        effect_payload: Option<&Value>,
    ) -> Result<CommitOutcome, StoreError> {
        if task_id.trim().is_empty() || owner_agent.trim().is_empty() || owner_node.trim().is_empty() {
            return Err(StoreError::Invalid(
                "task_id/owner_agent/owner_node must be non-empty".into(),
            ));
        }
        let output_digest = p3_core::output_digest(output);
        let effect_key = format!("{task_id}{FINAL_EFFECT_KEY_SUFFIX}");
        let effect_value = match effect_payload {
            Some(p) => p.clone(),
            None => default_final_effect_payload(&output_digest),
        };
        let effect_digest = sha256_value(&effect_value);

        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_result_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                None,
                "task_not_found",
                json!({ "output_digest": output_digest }),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;

        // ---- existing result: Duplicate vs stale/conflict -----------------
        let existing_row = tx
            .query_opt(
                &format!("SELECT {RESULT_COLS} FROM p3_results r WHERE r.task_id = $1"),
                &[&task_id],
            )
            .await?;
        if let Some(row) = existing_row {
            let rec = result_from_row(&row)?;
            let same_origin = match snap.as_ref() {
                Some(s) => {
                    s.lease_id == lease_id
                        && s.fencing_token == fencing_token
                        && s.lease_owner == owner_agent
                        && s.owner_node_id == owner_node
                        && s.lease_generation == rec.lease_generation
                }
                None => false,
            };
            let same_fence = same_origin
                && rec.fencing_token == fencing_token
                && rec.lease_id == lease_id
                && rec.agent_id == owner_agent
                && rec.node_id == owner_node
                && rec.lease_generation == task.lease_generation
                && rec.idempotency_key == task.idempotency_key
                && rec.input_digest == task.input_digest
                && rec.workflow_id == task.workflow_id;
            if same_fence && rec.output_digest == output_digest {
                let eff = fetch_effect_by_key(&tx, &effect_key).await?;
                let (wf_status, wf_done) = workflow_state(&tx, &task.workflow_id).await?;
                let receipt = CommitReceipt {
                    task_id: rec.task_id.clone(),
                    workflow_id: rec.workflow_id.clone(),
                    lease_id: rec.lease_id,
                    lease_owner: rec.agent_id.clone(),
                    owner_node_id: rec.node_id.clone(),
                    lease_generation: rec.lease_generation,
                    fencing_token: rec.fencing_token,
                    idempotency_key: rec.idempotency_key.clone(),
                    input_digest: rec.input_digest.clone(),
                    output_digest: rec.output_digest.clone(),
                    output: rec.output.clone(),
                    effect_id: eff.as_ref().map(|e| e.effect_id).unwrap_or(Uuid::nil()),
                    effect_idempotency_key: effect_key.clone(),
                    effect_type: eff
                        .as_ref()
                        .map(|e| e.effect_type.clone())
                        .unwrap_or_else(|| FINAL_EFFECT_TYPE.to_owned()),
                    state_version: task.state_version,
                    attempt: task.attempt,
                    completed_at_ms: task.completed_at_ms.unwrap_or(rec.created_at_ms),
                    workflow_status: wf_status,
                    workflow_finalized: wf_done,
                    committed_at_ms: rec.created_at_ms,
                };
                tx.commit().await?;
                return Ok(CommitOutcome::Duplicate(receipt));
            }
            let (err, reason) = if same_fence {
                (
                    StoreError::ResultConflict {
                        task_id: task_id.to_owned(),
                        detail: format!(
                            "existing result output_digest={} differs from submitted {}",
                            rec.output_digest, output_digest
                        ),
                    },
                    "result_conflict",
                )
            } else {
                let reason = if rec.fencing_token != fencing_token
                    || snap.as_ref().map(|s| s.fencing_token) != Some(fencing_token)
                {
                    "stale_fencing_token"
                } else {
                    "result_fence_mismatch"
                };
                (
                    StoreError::FencingRejected {
                        task_id: task_id.to_owned(),
                        reason: reason.to_owned(),
                        detail: format!(
                            "existing result token={} lease_id={} owner={}@{}, caller token={} lease_id={} owner={}@{}",
                            rec.fencing_token, rec.lease_id, rec.agent_id, rec.node_id,
                            fencing_token, lease_id, owner_agent, owner_node
                        ),
                    },
                    reason,
                )
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "existing_result": {
                    "fencing_token": rec.fencing_token,
                    "lease_id": rec.lease_id.to_string(),
                    "agent_id": rec.agent_id,
                    "node_id": rec.node_id,
                    "lease_generation": rec.lease_generation,
                    "output_digest": rec.output_digest,
                    "created_at_ms": rec.created_at_ms,
                },
                "submitted_output_digest": output_digest,
                "task_status": task.status.as_str(),
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_result_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                reason,
                detail,
            )
            .await;
            return Err(err);
        }

        // ---- no existing result: task must not be terminal ----------------
        if task.status.is_terminal() {
            let err = StoreError::FencingRejected {
                task_id: task_id.to_owned(),
                reason: "task_terminal".to_owned(),
                detail: format!("task status={} and no result row exists", task.status),
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "task_status": task.status.as_str(),
                "submitted_output_digest": output_digest,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_result_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                "task_terminal",
                detail,
            )
            .await;
            return Err(err);
        }
        if let Err(f) = check_fence(
            &task,
            snap.as_ref(),
            lease_id,
            owner_agent,
            owner_node,
            fencing_token,
            &[TaskStatus::Running],
        ) {
            let err = f.to_error(task_id);
            // Only the task-status check maps to `task_not_running`; a stale
            // token / wrong owner / expired lease keeps its specific reason even
            // when the task is still LEASED.
            let not_running = matches!(
                &f,
                FenceFailure::Lost {
                    reason: "task_state",
                    ..
                }
            ) && task.status == TaskStatus::Leased;
            let reason = if not_running {
                "task_not_running"
            } else {
                err.reason().unwrap_or("lease_lost")
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "task_status": task.status.as_str(),
                "failure": f.detail(),
                "submitted_output_digest": output_digest,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_result_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                reason,
                detail.clone(),
            )
            .await;
            // Preserve the typed lease error except when the task was merely
            // LEASED: report FencingRejected(task_not_running).
            if not_running {
                return Err(StoreError::FencingRejected {
                    task_id: task_id.to_owned(),
                    reason: "task_not_running".to_owned(),
                    detail: format!("task status=LEASED; mark_running required ({})", f.detail()),
                });
            }
            return Err(err);
        }

        // ---- final effect: insert or verify existing (unique key) ---------
        let effect_id: Uuid;
        let mut effect_reused = false;
        match fetch_effect_by_key(&tx, &effect_key).await? {
            Some(eff) => {
                let same = eff.task_id == task_id
                    && eff.lease_id == lease_id
                    && eff.lease_owner == owner_agent
                    && eff.owner_node_id == owner_node
                    && eff.fencing_token == fencing_token
                    && eff.lease_generation == task.lease_generation
                    && eff.effect_type == FINAL_EFFECT_TYPE
                    && eff.payload_digest == effect_digest;
                if same {
                    effect_id = eff.effect_id;
                    effect_reused = true;
                } else {
                    let err = StoreError::ResultConflict {
                        task_id: task_id.to_owned(),
                        detail: format!(
                            "final effect key {effect_key} already exists with a different fence/payload \
                             (token={} owner={} lease_id={})",
                            eff.fencing_token, eff.lease_owner, eff.lease_id
                        ),
                    };
                    let detail = json!({
                        "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                        "current_lease": snapshot_json(snap.as_ref()),
                        "existing_effect": {
                            "effect_id": eff.effect_id.to_string(),
                            "fencing_token": eff.fencing_token,
                            "lease_id": eff.lease_id.to_string(),
                            "lease_owner": eff.lease_owner,
                            "owner_node_id": eff.owner_node_id,
                            "payload_digest": eff.payload_digest,
                            "effect_type": eff.effect_type,
                        },
                        "effect_idempotency_key": effect_key,
                    });
                    let _ = tx.rollback().await;
                    drop(client);
                    self.record_result_rejection(
                        task_id,
                        owner_agent,
                        owner_node,
                        lease_id,
                        fencing_token,
                        snap.as_ref().map(|s| s.lease_generation),
                        "effect_key_conflict",
                        detail,
                    )
                    .await;
                    return Err(err);
                }
            }
            None => {
                effect_id = Uuid::new_v4();
                let insert = tx
                    .execute(
                        "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, \
                         lease_id, lease_owner, owner_node_id, lease_generation, fencing_token, \
                         effect_type, payload_digest, payload_json) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                        &[
                            &effect_id,
                            &effect_key,
                            &task_id,
                            &lease_id,
                            &owner_agent,
                            &owner_node,
                            &task.lease_generation,
                            &fencing_token,
                            &FINAL_EFFECT_TYPE,
                            &effect_digest,
                            &effect_value,
                        ],
                    )
                    .await;
                if let Err(e) = insert {
                    let mapped = map_db_error(task_id, e, false);
                    let reason = mapped.reason().unwrap_or("db_fence_rejected").to_owned();
                    let detail = json!({
                        "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                        "current_lease": snapshot_json(snap.as_ref()),
                        "effect_idempotency_key": effect_key,
                        "failure": mapped.to_string(),
                    });
                    let _ = tx.rollback().await;
                    drop(client);
                    self.record_result_rejection(
                        task_id,
                        owner_agent,
                        owner_node,
                        lease_id,
                        fencing_token,
                        snap.as_ref().map(|s| s.lease_generation),
                        &reason,
                        detail,
                    )
                    .await;
                    return Err(mapped);
                }
            }
        }

        // ---- insert result (DB trigger is the final fence boundary) -------
        let result_insert = tx
            .execute(
                "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, \
                 lease_generation, fencing_token, idempotency_key, input_digest, output_digest, \
                 output_json) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &task_id,
                    &task.workflow_id,
                    &owner_agent,
                    &owner_node,
                    &lease_id,
                    &task.lease_generation,
                    &fencing_token,
                    &task.idempotency_key,
                    &task.input_digest,
                    &output_digest,
                    output,
                ],
            )
            .await;
        if let Err(e) = result_insert {
            let mapped = map_db_error(task_id, e, false);
            let reason = mapped.reason().unwrap_or("db_fence_rejected").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "failure": mapped.to_string(),
                "output_digest": output_digest,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_result_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(mapped);
        }

        // ---- task SUCCEEDED + lease EXPIRED --------------------------------
        let task_row = tx
            .query_one(
                "UPDATE p3_tasks SET status = 'SUCCEEDED', result_ref = $2, \
                 state_version = state_version + 1, last_error = NULL, \
                 completed_at = clock_timestamp(), updated_at = clock_timestamp() \
                 WHERE task_id = $1 RETURNING state_version, attempt, \
                 (extract(epoch from completed_at) * 1000)::bigint AS completed_at_ms",
                &[&task_id, &task_id],
            )
            .await?;
        let new_state_version: i64 = task_row.try_get("state_version")?;
        let new_attempt: i32 = task_row.try_get("attempt")?;
        let completed_at_ms: i64 = task_row.try_get("completed_at_ms")?;
        tx.execute(
            "UPDATE p3_leases SET status = 'EXPIRED', state_version = state_version + 1, \
             updated_at = clock_timestamp() WHERE task_id = $1",
            &[&task_id],
        )
        .await?;

        // ---- RESULT_COMMITTED event + outbox -------------------------------
        let now_ms = db_now_ms(&*tx).await?;
        let event_id = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: EVENT_RESULT_COMMITTED,
                lease_id: Some(lease_id),
                lease_owner: Some(owner_agent),
                node_id: Some(owner_node),
                fencing_token: Some(fencing_token),
                lease_generation: Some(task.lease_generation),
                state_version: Some(new_state_version),
                detail: json!({
                    "result_ref": task_id,
                    "output_digest": output_digest,
                    "input_digest": task.input_digest,
                    "idempotency_key": task.idempotency_key,
                    "effect_id": effect_id.to_string(),
                    "effect_idempotency_key": effect_key,
                    "effect_type": FINAL_EFFECT_TYPE,
                    "effect_payload_digest": effect_digest,
                    "effect_reused": effect_reused,
                    "attempt": new_attempt,
                    "completed_at_ms": completed_at_ms,
                    "lease_until_ms": snap.as_ref().map(|s| s.lease_until_ms),
                }),
            },
        )
        .await?;
        let envelope = json!({
            "event_id": event_id.to_string(),
            "event_type": EVENT_RESULT_COMMITTED,
            "workflow_id": task.workflow_id,
            "task_id": task_id,
            "lease_id": lease_id.to_string(),
            "lease_owner": owner_agent,
            "owner_node_id": owner_node,
            "lease_generation": task.lease_generation,
            "fencing_token": fencing_token,
            "state_version": new_state_version,
            "attempt": new_attempt,
            "result_ref": task_id,
            "idempotency_key": task.idempotency_key,
            "input_digest": task.input_digest,
            "output_digest": output_digest,
            "effect_id": effect_id.to_string(),
            "effect_idempotency_key": effect_key,
            "occurred_at_ms": now_ms,
        });
        insert_outbox(&*tx, event_id, OUTBOX_PUBLISHER, OUTBOX_SUBJECT_RESULT, &envelope).await?;

        // ---- workflow finalize in the same transaction ---------------------
        let wf_result = crate::workflow::finalize_workflow_tx(&tx, &task.workflow_id).await?;
        let (workflow_status, workflow_finalized) = match &wf_result {
            Some(res) => (Some(res.status.clone()), true),
            None => (workflow_state(&tx, &task.workflow_id).await?.0, false),
        };
        // Receipt timestamp = p3_results.created_at (DB), consistent with the
        // Duplicate path which returns the existing row's created_at.
        let result_created_at_ms: i64 = tx
            .query_one(
                "SELECT (extract(epoch from created_at) * 1000)::bigint FROM p3_results WHERE task_id = $1",
                &[&task_id],
            )
            .await?
            .try_get(0)?;
        tx.commit().await?;

        Ok(CommitOutcome::Committed(CommitReceipt {
            task_id: task_id.to_owned(),
            workflow_id: task.workflow_id.clone(),
            lease_id,
            lease_owner: owner_agent.to_owned(),
            owner_node_id: owner_node.to_owned(),
            lease_generation: task.lease_generation,
            fencing_token,
            idempotency_key: task.idempotency_key.clone(),
            input_digest: task.input_digest.clone(),
            output_digest: output_digest.clone(),
            output: output.clone(),
            effect_id,
            effect_idempotency_key: effect_key,
            effect_type: FINAL_EFFECT_TYPE.to_owned(),
            state_version: new_state_version,
            attempt: new_attempt,
            completed_at_ms,
            workflow_status,
            workflow_finalized,
            committed_at_ms: result_created_at_ms,
        }))
    }

    // ==================================================================
    // Generic fenced effect gateway
    // ==================================================================

    /// Generic controlled side-effect gateway. Validates the caller's current
    /// lease/token against DB time and the task status (`LEASED`/`RUNNING`),
    /// then inserts into `p3_side_effect_ledger` (DB trigger enforces the fence
    /// as the final boundary):
    /// * new key -> insert + `EFFECT_COMMITTED` event -> `Committed`;
    /// * existing key with identical payload digest, effect type, task and
    ///   **same valid fence** -> `Duplicate` (no new row/event);
    /// * existing key with different payload/type/fence while the caller's
    ///   lease is valid -> `EffectConflict` + rejection;
    /// * stale/old token, expired lease, owner mismatch -> rollback,
    ///   `FencingRejected`/`LeaseExpired`/`LeaseLost`, rejection recorded
    ///   (`op=effect_commit`), **no ledger row**.
    ///
    /// `effect_idempotency_key` is globally unique; callers should namespace
    /// it with the task id (e.g. `{task_id}:effect:{name}`).
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_effect_fenced(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        effect_idempotency_key: &str,
        effect_type: &str,
        payload: &Value,
    ) -> Result<EffectOutcome, StoreError> {
        if task_id.trim().is_empty() || owner_agent.trim().is_empty() || owner_node.trim().is_empty() {
            return Err(StoreError::Invalid(
                "task_id/owner_agent/owner_node must be non-empty".into(),
            ));
        }
        if effect_idempotency_key.trim().is_empty() {
            return Err(StoreError::Invalid(
                "effect_idempotency_key must be non-empty".into(),
            ));
        }
        if effect_type.trim().is_empty() {
            return Err(StoreError::Invalid("effect_type must be non-empty".into()));
        }
        let payload_digest = sha256_value(payload);
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_effect_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                None,
                "task_not_found",
                json!({ "effect_idempotency_key": effect_idempotency_key, "effect_type": effect_type }),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        if let Err(f) = check_fence(
            &task,
            snap.as_ref(),
            lease_id,
            owner_agent,
            owner_node,
            fencing_token,
            &[TaskStatus::Leased, TaskStatus::Running],
        ) {
            let err = f.to_error(task_id);
            let reason = err.reason().unwrap_or("lease_lost").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "task_status": task.status.as_str(),
                "failure": f.detail(),
                "effect_idempotency_key": effect_idempotency_key,
                "effect_type": effect_type,
                "payload_digest": payload_digest,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_effect_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(err);
        }

        if let Some(existing) = fetch_effect_by_key(&tx, effect_idempotency_key).await? {
            let same = existing.task_id == task_id
                && existing.lease_id == lease_id
                && existing.lease_owner == owner_agent
                && existing.owner_node_id == owner_node
                && existing.fencing_token == fencing_token
                && existing.lease_generation == task.lease_generation
                && existing.effect_type == effect_type
                && existing.payload_digest == payload_digest;
            if same {
                tx.commit().await?;
                return Ok(EffectOutcome::Duplicate(existing));
            }
            let err = StoreError::EffectConflict {
                task_id: task_id.to_owned(),
                detail: format!(
                    "effect key {effect_idempotency_key} already exists with different \
                     payload/type/fence (existing token={} owner={} type={} digest={})",
                    existing.fencing_token,
                    existing.lease_owner,
                    existing.effect_type,
                    existing.payload_digest
                ),
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "existing_effect": {
                    "effect_id": existing.effect_id.to_string(),
                    "task_id": existing.task_id,
                    "fencing_token": existing.fencing_token,
                    "lease_id": existing.lease_id.to_string(),
                    "lease_owner": existing.lease_owner,
                    "owner_node_id": existing.owner_node_id,
                    "lease_generation": existing.lease_generation,
                    "effect_type": existing.effect_type,
                    "payload_digest": existing.payload_digest,
                },
                "effect_idempotency_key": effect_idempotency_key,
                "effect_type": effect_type,
                "payload_digest": payload_digest,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_effect_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                "effect_conflict",
                detail,
            )
            .await;
            return Err(err);
        }

        let effect_id = Uuid::new_v4();
        let insert = tx
            .execute(
                "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, \
                 lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, \
                 payload_digest, payload_json) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &effect_id,
                    &effect_idempotency_key,
                    &task_id,
                    &lease_id,
                    &owner_agent,
                    &owner_node,
                    &task.lease_generation,
                    &fencing_token,
                    &effect_type,
                    &payload_digest,
                    payload,
                ],
            )
            .await;
        if let Err(e) = insert {
            let mapped = map_db_error(task_id, e, true);
            let reason = mapped.reason().unwrap_or("db_fence_rejected").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "effect_idempotency_key": effect_idempotency_key,
                "effect_type": effect_type,
                "payload_digest": payload_digest,
                "failure": mapped.to_string(),
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_effect_rejection(
                task_id,
                owner_agent,
                owner_node,
                lease_id,
                fencing_token,
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(mapped);
        }
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: EVENT_EFFECT_COMMITTED,
                lease_id: Some(lease_id),
                lease_owner: Some(owner_agent),
                node_id: Some(owner_node),
                fencing_token: Some(fencing_token),
                lease_generation: Some(task.lease_generation),
                state_version: Some(task.state_version),
                detail: json!({
                    "effect_id": effect_id.to_string(),
                    "idempotency_key": effect_idempotency_key,
                    "effect_type": effect_type,
                    "payload_digest": payload_digest,
                    "lease_until_ms": snap.as_ref().map(|s| s.lease_until_ms),
                }),
            },
        )
        .await?;
        let row = tx
            .query_one(
                &format!("SELECT {EFFECT_COLS} FROM p3_side_effect_ledger e WHERE e.effect_id = $1"),
                &[&effect_id],
            )
            .await?;
        let record = effect_from_row(&row)?;
        tx.commit().await?;
        Ok(EffectOutcome::Committed(record))
    }

    // ==================================================================
    // Fenced task failure
    // ==================================================================

    /// Fails a task (`RUNNING`/`LEASED` -> `FAILED`) under the current valid
    /// lease/fence, records `last_error = error`, emits `TASK_FAILED`, expires
    /// the lease and finalizes the workflow if complete — all in one
    /// transaction. No result/effect is ever written. Old tokens / expired
    /// leases are rejected and recorded (`op=fail_task`).
    ///
    /// Returns the updated task row (`status = FAILED`).
    #[allow(clippy::too_many_arguments)]
    pub async fn fail_task_fenced(
        &self,
        task_id: &str,
        lease_id: Uuid,
        owner_agent: &str,
        owner_node: &str,
        fencing_token: i64,
        error: &str,
    ) -> Result<TaskRecord, StoreError> {
        if task_id.trim().is_empty() || owner_agent.trim().is_empty() || owner_node.trim().is_empty() {
            return Err(StoreError::Invalid(
                "task_id/owner_agent/owner_node must be non-empty".into(),
            ));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let Some(task) = select_task(&tx, task_id, true).await? else {
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "fail_task",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                None,
                "task_not_found",
                json!({ "error": error }),
            )
            .await;
            return Err(StoreError::NotFound(format!("task {task_id}")));
        };
        let snap = fetch_lease(&tx, task_id).await?;
        if task.status.is_terminal() {
            let err = StoreError::TaskTerminal {
                task_id: task_id.to_owned(),
                status: task.status.as_str().to_owned(),
            };
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "task_status": task.status.as_str(),
                "error": error,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "fail_task",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                "task_terminal",
                detail,
            )
            .await;
            return Err(err);
        }
        if let Err(f) = check_fence(
            &task,
            snap.as_ref(),
            lease_id,
            owner_agent,
            owner_node,
            fencing_token,
            &[TaskStatus::Leased, TaskStatus::Running],
        ) {
            let err = f.to_error(task_id);
            let reason = err.reason().unwrap_or("lease_lost").to_owned();
            let detail = json!({
                "caller": caller_json(Some(lease_id), owner_agent, owner_node, Some(fencing_token)),
                "current_lease": snapshot_json(snap.as_ref()),
                "task_status": task.status.as_str(),
                "failure": f.detail(),
                "error": error,
            });
            let _ = tx.rollback().await;
            drop(client);
            self.record_op_rejection(
                "fail_task",
                task_id,
                owner_agent,
                owner_node,
                Some(lease_id),
                Some(fencing_token),
                snap.as_ref().map(|s| s.lease_generation),
                &reason,
                detail,
            )
            .await;
            return Err(err);
        }

        let row = tx
            .query_one(
                "UPDATE p3_tasks SET status = 'FAILED', state_version = state_version + 1, \
                 last_error = $2, completed_at = clock_timestamp(), updated_at = clock_timestamp() \
                 WHERE task_id = $1 RETURNING state_version, \
                 (extract(epoch from completed_at) * 1000)::bigint AS completed_at_ms",
                &[&task_id, &error],
            )
            .await?;
        let new_state_version: i64 = row.try_get(0)?;
        let completed_at_ms: i64 = row.try_get(1)?;
        tx.execute(
            "UPDATE p3_leases SET status = 'EXPIRED', state_version = state_version + 1, \
             updated_at = clock_timestamp() WHERE task_id = $1",
            &[&task_id],
        )
        .await?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(&task.workflow_id),
                task_id: Some(task_id),
                event_type: EVENT_TASK_FAILED,
                lease_id: Some(lease_id),
                lease_owner: Some(owner_agent),
                node_id: Some(owner_node),
                fencing_token: Some(fencing_token),
                lease_generation: Some(task.lease_generation),
                state_version: Some(new_state_version),
                detail: json!({
                    "error": error,
                    "attempt": task.attempt,
                    "completed_at_ms": completed_at_ms,
                    "lease_until_ms": snap.as_ref().map(|s| s.lease_until_ms),
                }),
            },
        )
        .await?;
        let wf_result = crate::workflow::finalize_workflow_tx(&tx, &task.workflow_id).await?;
        let _ = wf_result;
        let updated = select_task(&tx, task_id, false)
            .await?
            .ok_or_else(|| StoreError::Serialization("task vanished after fail".into()))?;
        tx.commit().await?;
        Ok(updated)
    }

    // ==================================================================
    // Internal rejection helpers (fresh transaction after rollback)
    // ==================================================================

    #[allow(clippy::too_many_arguments)]
    async fn record_op_rejection(
        &self,
        operation: &str,
        task_id: &str,
        owner_agent: &str,
        owner_node: &str,
        lease_id: Option<Uuid>,
        fencing_token: Option<i64>,
        lease_generation: Option<i64>,
        reason: &str,
        detail: Value,
    ) {
        let _ = self
            .record_rejection(RejectionInput {
                task_id: Some(task_id),
                operation,
                lease_owner: Some(owner_agent),
                owner_node_id: Some(owner_node),
                lease_id,
                fencing_token,
                lease_generation,
                reason,
                detail,
            })
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_result_rejection(
        &self,
        task_id: &str,
        owner_agent: &str,
        owner_node: &str,
        lease_id: Uuid,
        fencing_token: i64,
        lease_generation: Option<i64>,
        reason: &str,
        detail: Value,
    ) {
        self.record_op_rejection(
            "result_commit",
            task_id,
            owner_agent,
            owner_node,
            Some(lease_id),
            Some(fencing_token),
            lease_generation,
            reason,
            detail,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_effect_rejection(
        &self,
        task_id: &str,
        owner_agent: &str,
        owner_node: &str,
        lease_id: Uuid,
        fencing_token: i64,
        lease_generation: Option<i64>,
        reason: &str,
        detail: Value,
    ) {
        self.record_op_rejection(
            "effect_commit",
            task_id,
            owner_agent,
            owner_node,
            Some(lease_id),
            Some(fencing_token),
            lease_generation,
            reason,
            detail,
        )
        .await;
    }
}

async fn fetch_effect_by_key(tx: &Transaction<'_>, key: &str) -> Result<Option<EffectRecord>, StoreError> {
    let row = tx
        .query_opt(
            &format!("SELECT {EFFECT_COLS} FROM p3_side_effect_ledger e WHERE e.idempotency_key = $1"),
            &[&key],
        )
        .await?;
    row.as_ref().map(effect_from_row).transpose()
}

async fn workflow_state(
    tx: &Transaction<'_>,
    workflow_id: &str,
) -> Result<(Option<String>, bool), StoreError> {
    let row = tx
        .query_opt(
            "SELECT status, (SELECT count(*) FROM p3_workflow_results w WHERE w.workflow_id = $1)::bigint \
             FROM p3_workflows WHERE workflow_id = $1",
            &[&workflow_id],
        )
        .await?;
    match row {
        Some(r) => {
            let status: String = r.try_get(0)?;
            let count: i64 = r.try_get(1)?;
            Ok((Some(status), count > 0))
        }
        None => Ok((None, false)),
    }
}

/// Reference helper: given a task's payload, verify a submitted output equals
/// `p3_core::execute_pure(task_id, payload)` and return its digest. The store
/// itself only computes the digest (it does not block generic task types); the
/// verifier recomputes outputs independently.
pub fn verify_output(task_id: &str, payload: &Value, output: &Value) -> bool {
    p3_core::execute_pure(task_id, payload) == *output
}

/// Helper for tests/bench: compare two digests (constant-time not required).
pub fn digest_eq(a: &str, b: &str) -> bool {
    a == b
}

/// Reference map from event type to the operation that emits it (for docs).
pub fn event_types() -> BTreeMap<&'static str, &'static str> {
    let mut m = BTreeMap::new();
    m.insert(EVENT_ACQUIRED, "acquire_lease (first grant / PENDING)");
    m.insert(
        EVENT_TAKEOVER,
        "acquire_lease (expired/released lease or LEASED/RUNNING task)",
    );
    m.insert(EVENT_RENEWED, "renew_lease");
    m.insert(EVENT_STARTED, "mark_running (LEASED -> RUNNING)");
    m.insert(EVENT_LEASE_EXPIRED, "expire_leases");
    m.insert(EVENT_LEASE_RELEASED, "release_lease");
    m.insert(EVENT_CHECKPOINT_SAVED, "save_checkpoint");
    m.insert(EVENT_RESULT_COMMITTED, "commit_result_fenced");
    m.insert(EVENT_EFFECT_COMMITTED, "commit_effect_fenced (non-final effect)");
    m.insert(EVENT_TASK_FAILED, "fail_task_fenced");
    m
}
