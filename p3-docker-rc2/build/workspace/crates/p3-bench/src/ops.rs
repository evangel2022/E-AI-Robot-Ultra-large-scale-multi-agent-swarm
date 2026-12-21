//! Direct fenced SQL operations used by the bench for fault campaigns that need
//! precise control (F01 concurrent acquire, F04/F05 old-token attempts, F22
//! outbox rows). These mirror INTERFACES §2 semantics and rely on the real DB
//! triggers as the final boundary. The normal workload is executed by real
//! `p3-node` / `p3-scheduler` processes through `p3-store`.
//!
//! Event names used by these bench-driven operations: `LEASE_ACQUIRED`,
//! `LEASE_TAKEOVER`, `LEASE_RENEWED`, `TASK_STARTED`, `CHECKPOINT_SAVED`,
//! `RESULT_COMMITTED`, `EFFECT_COMMITTED`, `TASK_FAILED`. Rejection reasons:
//! `lease_held`, `lease_expired`, `stale_fencing_token`, `task_terminal`,
//! `task_not_running`.

use crate::db::Db;
use crate::util::{now_ms, R};
use p3_core::{
    canonical_json, output_digest as core_output_digest, sha256_value, state_digest, state_json,
    validate_state, ChainState,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseInfo {
    pub task_id: String,
    pub lease_id: String,
    pub owner: String,
    pub node: String,
    pub token: i64,
    pub generation: i64,
    pub attempt: i32,
    pub workflow_id: String,
}

#[derive(Clone, Debug)]
pub enum AcquireOutcome {
    Granted(LeaseInfo),
    Held {
        token: i64,
        owner: String,
        lease_id: String,
    },
    Terminal {
        status: String,
    },
    Error(String),
}

#[derive(Clone, Debug)]
pub struct CommitOutcome {
    pub committed: bool,
    pub duplicate: bool,
    pub reason: Option<String>,
}

async fn record_rejection(
    dsn: &str,
    task_id: &str,
    operation: &str,
    owner: Option<&str>,
    node: Option<&str>,
    lease_id: Option<&str>,
    token: Option<i64>,
    generation: Option<i64>,
    reason: &str,
    detail: Value,
) -> R<i64> {
    let c = crate::db::connect(dsn).await?;
    let row = c
        .query_one(
            "INSERT INTO p3_rejections(rejection_id, task_id, operation, lease_owner, owner_node_id, lease_id, fencing_token, lease_generation, reason, detail, occurred_at) \
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6::text::uuid, $7, $8, $9, $10, clock_timestamp()) RETURNING seq",
            &[
                &Uuid::new_v4().to_string(),
                &task_id,
                &operation,
                &owner,
                &node,
                &lease_id,
                &token,
                &generation,
                &reason,
                &detail,
            ],
        )
        .await
        .map_err(|e| format!("record rejection: {e}"))?;
    Ok(row.get::<_, i64>(0))
}

/// Record a rejection from outside (fresh transaction, used after rollback).
pub async fn record_rejection_pub(
    dsn: &str,
    task_id: &str,
    operation: &str,
    owner: Option<&str>,
    node: Option<&str>,
    lease_id: Option<&str>,
    token: Option<i64>,
    generation: Option<i64>,
    reason: &str,
    detail: Value,
) -> R<i64> {
    record_rejection(
        dsn, task_id, operation, owner, node, lease_id, token, generation, reason, detail,
    )
    .await
}

struct TaskRow {
    status: String,
    token: i64,
    generation: i64,
    attempt: i32,
    workflow_id: String,
    input_digest: String,
    idempotency_key: String,
    payload: Value,
    current_checkpoint_version: i32,
    current_checkpoint_id: Option<String>,
}

async fn lock_task(tx: &tokio_postgres::Transaction<'_>, task_id: &str) -> R<Option<TaskRow>> {
    let row = tx
        .query_opt(
            "SELECT status, fencing_token, lease_generation, attempt, workflow_id, input_digest, idempotency_key, payload, current_checkpoint_version, current_checkpoint_id::text \
             FROM p3_tasks WHERE task_id = $1 FOR UPDATE",
            &[&task_id],
        )
        .await
        .map_err(|e| format!("lock task: {e}"))?;
    Ok(row.map(|r| TaskRow {
        status: r.get(0),
        token: r.get(1),
        generation: r.get(2),
        attempt: r.get(3),
        workflow_id: r.get(4),
        input_digest: r.get(5),
        idempotency_key: r.get(6),
        payload: r.get(7),
        current_checkpoint_version: r.get(8),
        current_checkpoint_id: r.get(9),
    }))
}

struct LeaseRow {
    lease_id: String,
    owner: String,
    node: String,
    token: i64,
    generation: i64,
    status: String,
    live: bool,
    attempt: i32,
}

async fn lock_lease(tx: &tokio_postgres::Transaction<'_>, task_id: &str) -> R<Option<LeaseRow>> {
    let row = tx
        .query_opt(
            "SELECT lease_id::text, lease_owner, owner_node_id, fencing_token, lease_generation, status, (clock_timestamp() < lease_until) AS live, attempt \
             FROM p3_leases WHERE task_id = $1 FOR UPDATE",
            &[&task_id],
        )
        .await
        .map_err(|e| format!("lock lease: {e}"))?;
    Ok(row.map(|r| LeaseRow {
        lease_id: r.get(0),
        owner: r.get(1),
        node: r.get(2),
        token: r.get(3),
        generation: r.get(4),
        status: r.get(5),
        live: r.get(6),
        attempt: r.get(7),
    }))
}

/// Acquire (or take over an expired) lease for a task in one transaction.
/// Concurrent callers on separate connections: exactly one wins; losers get
/// `Held` and an `op=acquire reason=lease_held` rejection row is recorded.
pub async fn acquire(db: &Db, task_id: &str, owner: &str, node: &str, ttl_ms: i64) -> R<AcquireOutcome> {
    let mut c = db.connect().await?;
    let tx = c.transaction().await.map_err(|e| e.to_string())?;
    let Some(t) = lock_task(&tx, task_id).await? else {
        tx.rollback().await.ok();
        return Ok(AcquireOutcome::Error("task_not_found".into()));
    };
    if matches!(t.status.as_str(), "SUCCEEDED" | "FAILED" | "CANCELLED") {
        tx.rollback().await.ok();
        return Ok(AcquireOutcome::Terminal { status: t.status });
    }
    let prior = lock_lease(&tx, task_id).await?;
    if let Some(l) = &prior {
        if l.status == "ACTIVE" && l.live {
            let (token, owner_c, lid) = (l.token, l.owner.clone(), l.lease_id.clone());
            tx.rollback().await.ok();
            record_rejection(
                &db.dsn,
                task_id,
                "acquire",
                Some(owner),
                Some(node),
                None,
                None,
                None,
                "lease_held",
                json!({"current_owner": owner_c, "current_token": token, "current_lease_id": lid, "contender": owner, "contender_node": node}),
            )
            .await?;
            return Ok(AcquireOutcome::Held {
                token,
                owner: owner_c,
                lease_id: lid,
            });
        }
    }
    let token: i64 = tx
        .query_one(
            "UPDATE p3_fencing_counter SET value = value + 1 WHERE id = 1 RETURNING value",
            &[],
        )
        .await
        .map_err(|e| format!("fence counter: {e}"))?
        .get(0);
    let generation = t.generation + 1;
    let attempt = t.attempt + 1;
    let lease_id = Uuid::new_v4().to_string();
    let sv: i64 = tx
        .query_one(
            "UPDATE p3_tasks SET status='LEASED', fencing_token=$2, lease_generation=$3, attempt=$4, state_version=state_version+1, updated_at=clock_timestamp() WHERE task_id=$1 RETURNING state_version",
            &[&task_id, &token, &generation, &attempt],
        )
        .await
        .map_err(|e| format!("update task for lease: {e}"))?
        .get(0);
    tx.execute(
        "INSERT INTO p3_leases(task_id, lease_id, lease_owner, owner_node_id, lease_until, lease_generation, fencing_token, state_version, heartbeat_at, attempt, status, acquired_at, updated_at) \
         VALUES ($1, $2::text::uuid, $3, $4, clock_timestamp() + ($5::bigint * interval '1 millisecond'), $6, $7, 1, clock_timestamp(), $8, 'ACTIVE', clock_timestamp(), clock_timestamp()) \
         ON CONFLICT (task_id) DO UPDATE SET lease_id=EXCLUDED.lease_id, lease_owner=EXCLUDED.lease_owner, owner_node_id=EXCLUDED.owner_node_id, \
           lease_until=EXCLUDED.lease_until, lease_generation=EXCLUDED.lease_generation, fencing_token=EXCLUDED.fencing_token, state_version=p3_leases.state_version+1, \
           heartbeat_at=EXCLUDED.heartbeat_at, attempt=EXCLUDED.attempt, status='ACTIVE', acquired_at=EXCLUDED.acquired_at, updated_at=EXCLUDED.updated_at",
        &[&task_id, &lease_id, &owner, &node, &ttl_ms, &generation, &token, &attempt],
    )
    .await
    .map_err(|e| format!("upsert lease: {e}"))?;
    let until_ms: i64 = tx
        .query_one(
            "SELECT (extract(epoch from lease_until)*1000)::bigint FROM p3_leases WHERE task_id=$1",
            &[&task_id],
        )
        .await
        .map_err(|e| format!("lease until time: {e}"))?
        .get(0);
    let acquired_at_ms: i64 = tx
        .query_one(
            "SELECT (extract(epoch from acquired_at)*1000)::bigint FROM p3_leases WHERE task_id=$1",
            &[&task_id],
        )
        .await
        .map_err(|e| format!("lease acquired time: {e}"))?
        .get(0);
    let takeover = prior.is_some();
    let ev = if takeover { "TAKEOVER" } else { "ACQUIRED" };
    let prior_token = prior.as_ref().map(|p| p.token);
    let prior_owner = prior.as_ref().map(|p| p.owner.clone());
    let prior_node = prior.as_ref().map(|p| p.node.clone());
    let prior_lease = prior.as_ref().map(|p| p.lease_id.clone());
    tx.execute(
        "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, state_version, detail, occurred_at) \
         VALUES ($1::text::uuid, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10, $11, clock_timestamp())",
        &[
            &Uuid::new_v4().to_string(),
            &t.workflow_id,
            &task_id,
            &ev,
            &lease_id,
            &owner,
            &node,
            &token,
            &generation,
            &sv,
            &json!({
                "ttl_ms": ttl_ms, "attempt": attempt, "takeover": takeover,
                "previous_status": t.status, "previous_owner": prior_owner, "previous_owner_node": prior_node,
                "previous_lease_id": prior_lease, "previous_fencing_token": prior_token,
                "lease_until_ms": until_ms, "acquired_at_ms": acquired_at_ms,
                "lease_generation": generation, "fencing_token": token,
            }),
        ],
    )
    .await
    .map_err(|e| format!("lease event: {e}"))?;
    tx.commit().await.map_err(|e| format!("acquire commit: {e}"))?;
    Ok(AcquireOutcome::Granted(LeaseInfo {
        task_id: task_id.to_string(),
        lease_id,
        owner: owner.to_string(),
        node: node.to_string(),
        token,
        generation,
        attempt,
        workflow_id: t.workflow_id,
    }))
}

/// Renew a lease in DB time. On failure records `op=renew` rejection.
pub async fn renew(db: &Db, li: &LeaseInfo, ttl_ms: i64) -> R<Result<i64, String>> {
    let mut c = db.connect().await?;
    let tx = c.transaction().await.map_err(|e| e.to_string())?;
    let t = lock_task(&tx, &li.task_id).await?.ok_or("task missing")?;
    let l = lock_lease(&tx, &li.task_id).await?;
    let m = l.as_ref();
    let mismatch = match m {
        Some(l) => {
            l.lease_id != li.lease_id
                || l.owner != li.owner
                || l.node != li.node
                || l.token != li.token
                || l.status != "ACTIVE"
                || t.token != li.token
                || t.generation != li.generation
                || !matches!(t.status.as_str(), "LEASED" | "RUNNING")
        }
        None => true,
    };
    if mismatch {
        let (reason, _lid, _tok) = match m {
            Some(l) if l.token == li.token && l.lease_id == li.lease_id && !l.live => {
                ("lease_expired", Some(l.lease_id.clone()), Some(l.token))
            }
            Some(l) if !l.live => ("lease_expired", Some(l.lease_id.clone()), Some(l.token)),
            _ => (
                "stale_fencing_token",
                m.map(|l| l.lease_id.clone()),
                m.map(|l| l.token),
            ),
        };
        tx.rollback().await.ok();
        record_rejection(&db.dsn, &li.task_id, "renew", Some(&li.owner), Some(&li.node), Some(&li.lease_id), Some(li.token), Some(li.generation), reason, json!({"attempted_token": li.token, "attempted_lease_id": li.lease_id, "current_token": t.token, "current_status": t.status})).await?;
        return Ok(Err(reason.to_string()));
    }
    let until_ms: i64 = tx
        .query_one(
            "UPDATE p3_leases SET lease_until = clock_timestamp() + ($2::bigint * interval '1 millisecond'), heartbeat_at = clock_timestamp(), state_version = state_version + 1, updated_at = clock_timestamp() WHERE task_id = $1 RETURNING (extract(epoch from lease_until)*1000)::bigint",
            &[&li.task_id, &ttl_ms],
        )
        .await
        .map_err(|e| format!("renew update: {e}"))?
        .get(0);
    tx.execute(
        "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, detail, occurred_at) \
         VALUES ($1::text::uuid, $2, $3, 'RENEWED', $4::text::uuid, $5, $6, $7, $8, $9, clock_timestamp())",
        &[
            &Uuid::new_v4().to_string(),
            &li.workflow_id,
            &li.task_id,
            &li.lease_id,
            &li.owner,
            &li.node,
            &li.token,
            &li.generation,
            &json!({"ttl_ms": ttl_ms, "lease_until_ms": until_ms}),
        ],
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(Ok(until_ms))
}

/// LEASED -> RUNNING (fenced). Returns true when the transition happened.
pub async fn mark_running(db: &Db, li: &LeaseInfo) -> R<Result<bool, String>> {
    let mut c = db.connect().await?;
    let tx = c.transaction().await.map_err(|e| e.to_string())?;
    let t = lock_task(&tx, &li.task_id).await?.ok_or("task missing")?;
    let l = lock_lease(&tx, &li.task_id).await?;
    let ok = matches!(l.as_ref(), Some(l) if l.lease_id == li.lease_id && l.owner == li.owner && l.node == li.node && l.token == li.token && l.status == "ACTIVE" && l.live && t.token == li.token && t.generation == li.generation && matches!(t.status.as_str(), "LEASED" | "RUNNING"));
    if !ok {
        tx.rollback().await.ok();
        let reason = match l.as_ref() {
            Some(l) if !l.live => "lease_expired",
            _ => "stale_fencing_token",
        };
        record_rejection(
            &db.dsn,
            &li.task_id,
            "mark_running",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            reason,
            json!({"attempted_token": li.token, "current_token": t.token, "current_status": t.status}),
        )
        .await?;
        return Ok(Err(reason.to_string()));
    }
    if t.status == "LEASED" {
        tx.execute(
            "UPDATE p3_tasks SET status='RUNNING', state_version=state_version+1, updated_at=clock_timestamp() WHERE task_id=$1",
            &[&li.task_id],
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE p3_leases SET state_version=state_version+1, updated_at=clock_timestamp() WHERE task_id=$1",
            &[&li.task_id],
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, detail, occurred_at) \
             VALUES ($1::text::uuid, $2, $3, 'STARTED', $4::text::uuid, $5, $6, $7, $8, $9, clock_timestamp())",
            &[
                &Uuid::new_v4().to_string(),
                &li.workflow_id,
                &li.task_id,
                &li.lease_id,
                &li.owner,
                &li.node,
                &li.token,
                &li.generation,
                &json!({"attempt": li.attempt}),
            ],
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(Ok(t.status == "LEASED"))
}

/// Save a checkpoint for a chain state (fenced). Returns the new checkpoint version.
pub async fn save_checkpoint(
    db: &Db,
    li: &LeaseInfo,
    state: &ChainState,
    executor_version: &str,
) -> R<Result<i32, String>> {
    let mut c = db.connect().await?;
    let tx = c.transaction().await.map_err(|e| e.to_string())?;
    let Some(t) = lock_task(&tx, &li.task_id).await? else {
        tx.rollback().await.ok();
        return Ok(Err("task_missing".into()));
    };
    let l = lock_lease(&tx, &li.task_id).await?;
    let lease_ok = matches!(l.as_ref(), Some(l) if l.lease_id == li.lease_id && l.owner == li.owner && l.node == li.node && l.token == li.token && l.status == "ACTIVE" && l.live && t.token == li.token && t.generation == li.generation);
    if !lease_ok || t.status != "RUNNING" {
        let reason = if !lease_ok {
            match l.as_ref() {
                Some(l) if !l.live => "lease_expired",
                _ => "stale_fencing_token",
            }
        } else {
            "task_not_running"
        };
        tx.rollback().await.ok();
        record_rejection(
            &db.dsn,
            &li.task_id,
            "checkpoint_save",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            reason,
            json!({"attempted_token": li.token, "current_token": t.token, "current_status": t.status}),
        )
        .await?;
        return Ok(Err(reason.to_string()));
    }
    if let Err(e) = validate_state(&li.task_id, &t.payload, state) {
        tx.rollback().await.ok();
        record_rejection(
            &db.dsn,
            &li.task_id,
            "checkpoint_save",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            "invalid_state",
            json!({"error": e}),
        )
        .await?;
        return Ok(Err("invalid_state".into()));
    }
    let version = t.current_checkpoint_version + 1;
    let cp_id = Uuid::new_v4().to_string();
    let st = state_json(state);
    let digest = state_digest(state);
    let content = canonical_json(&st);
    tx.execute(
        "INSERT INTO p3_checkpoints(checkpoint_id, task_id, workflow_id, checkpoint_version, executor_type, executor_version, input_digest, state_digest, fencing_token, lease_id, source_node_id, resume_metadata, created_at) \
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::uuid, $11, $12, clock_timestamp())",
        &[
            &cp_id,
            &li.task_id,
            &t.workflow_id,
            &version,
            &p3_core::EXECUTOR_TYPE,
            &executor_version,
            &t.input_digest,
            &digest,
            &li.token,
            &li.lease_id,
            &li.node,
            &json!({"agent_id": li.owner, "owner_node_id": li.node, "executor_type": p3_core::EXECUTOR_TYPE, "executor_version": executor_version, "expected_version": version, "bench_old_executor": true}),
        ],
    )
    .await
    .map_err(|e| format!("insert checkpoint: {e}"))?;
    tx.execute(
        "INSERT INTO p3_checkpoint_blobs(checkpoint_id, content, content_sha256, created_at) VALUES ($1::text::uuid, $2, $3, clock_timestamp())",
        &[&cp_id, &content, &digest],
    )
    .await
    .map_err(|e| format!("insert blob: {e}"))?;
    tx.execute(
        "UPDATE p3_tasks SET current_checkpoint_id=$2::text::uuid, current_checkpoint_version=$3, state_version=state_version+1, updated_at=clock_timestamp() WHERE task_id=$1",
        &[&li.task_id, &cp_id, &version],
    )
    .await
    .map_err(|e| format!("update task checkpoint: {e}"))?;
    tx.execute(
        "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, detail, occurred_at) \
         VALUES ($1::text::uuid, $2, $3, 'CHECKPOINT_SAVED', $4::text::uuid, $5, $6, $7, $8, $9, clock_timestamp())",
        &[
            &Uuid::new_v4().to_string(),
            &t.workflow_id,
            &li.task_id,
            &li.lease_id,
            &li.owner,
            &li.node,
            &li.token,
            &li.generation,
            &json!({"checkpoint_version": version, "checkpoint_id": cp_id, "state_digest": digest, "step": state.step, "bench_old_executor": true}),
        ],
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| format!("checkpoint commit: {e}"))?;
    Ok(Ok(version))
}

pub async fn record_effect_committed(db: &Db, li: &LeaseInfo, effect_key: &str, payload: &Value) -> R<()> {
    let c = db.connect().await?;
    c.execute(
        "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, detail, occurred_at) \
         VALUES ($1::text::uuid, $2, $3, 'EFFECT_COMMITTED', $4::text::uuid, $5, $6, $7, $8, $9, clock_timestamp())",
        &[
            &Uuid::new_v4().to_string(),
            &li.workflow_id,
            &li.task_id,
            &li.lease_id,
            &li.owner,
            &li.node,
            &li.token,
            &li.generation,
            &json!({"effect_key": effect_key, "payload_digest": sha256_value(payload)}),
        ],
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub struct OldTokenAttempt {
    pub operation: String,
    pub rejection_seq: Option<i64>,
    pub reason: String,
    pub trigger_error: Option<String>,
}

/// Attempt an old-token fenced result commit directly against the DB triggers.
/// Always fails for a stale token: the trigger rejects the INSERT (or the
/// pre-check if the result already exists); a fresh-transaction rejection row
/// is recorded. No writes from the failed transaction survive.
pub async fn attempt_old_result_commit(db: &Db, li: &LeaseInfo, output: &Value) -> R<OldTokenAttempt> {
    let mut c = db.connect().await?;
    let tx = c.transaction().await.map_err(|e| e.to_string())?;
    let t = lock_task(&tx, &li.task_id).await?.ok_or("task missing")?;
    let od = core_output_digest(output);
    let eff = json!({"output_digest": od});
    let trigger_err: Option<String> = match tx
        .execute(
            "INSERT INTO p3_results(task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json, created_at) \
             VALUES ($1, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10, $11, clock_timestamp())",
            &[
                &li.task_id,
                &t.workflow_id,
                &li.owner,
                &li.node,
                &li.lease_id,
                &li.generation,
                &li.token,
                &t.idempotency_key,
                &t.input_digest,
                &od,
                &output,
            ],
        )
        .await
    {
        Ok(_) => {
            // Unexpected: old token should never pass the fence trigger.
            tx.rollback().await.ok();
            record_rejection(&db.dsn, &li.task_id, "result_commit", Some(&li.owner), Some(&li.node), Some(&li.lease_id), Some(li.token), Some(li.generation), "old_token_unexpectedly_passed", json!({"attempted_token": li.token})).await?;
            return Ok(OldTokenAttempt { operation: "result_commit".into(), rejection_seq: None, reason: "old_token_unexpectedly_passed".into(), trigger_error: None });
        }
        Err(e) => Some(e.as_db_error().map(|d| d.message().to_string()).unwrap_or_else(|| e.to_string())),
    };
    tx.rollback().await.ok();
    let msg = trigger_err.unwrap_or_default();
    let reason = if msg.contains("lease expired") || msg.contains("lease_expired") {
        "lease_expired"
    } else if msg.contains("stale result") || msg.contains("fencing") {
        "stale_fencing_token"
    } else if msg.contains("non-RUNNING") || msg.contains("terminal") {
        "task_not_running"
    } else {
        "fence_rejected"
    };
    // Also attempt the effect ledger insert from the old token in a separate
    // transaction so the effect boundary is exercised as well.
    let mut c2 = db.connect().await?;
    let tx2 = c2.transaction().await.map_err(|e| e.to_string())?;
    let effect_err: Option<String> = match tx2
        .execute(
            "INSERT INTO p3_side_effect_ledger(effect_id, idempotency_key, task_id, lease_id, lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json, committed_at) \
             VALUES ($1::text::uuid, $2, $3, $4::text::uuid, $5, $6, $7, $8, 'final_result', $9, $10, clock_timestamp())",
            &[
                &Uuid::new_v4().to_string(),
                &format!("{}:effect:final", li.task_id),
                &li.task_id,
                &li.lease_id,
                &li.owner,
                &li.node,
                &li.generation,
                &li.token,
                &sha256_value(&eff),
                &eff,
            ],
        )
        .await
    {
        Ok(_) => None,
        Err(e) => Some(e.as_db_error().map(|d| d.message().to_string()).unwrap_or_else(|| e.to_string())),
    };
    tx2.rollback().await.ok();
    let effect_msg = effect_err.unwrap_or_default();
    let effect_reason = if effect_msg.contains("stale effect") || effect_msg.contains("fencing") {
        "stale_fencing_token"
    } else if effect_msg.contains("lease expired") {
        "lease_expired"
    } else if effect_msg.contains("terminal") || effect_msg.contains("non-active") {
        "task_not_running"
    } else {
        "fence_rejected"
    };
    let seq = record_rejection(
        &db.dsn,
        &li.task_id,
        "result_commit",
        Some(&li.owner),
        Some(&li.node),
        Some(&li.lease_id),
        Some(li.token),
        Some(li.generation),
        reason,
        json!({"attempted_token": li.token, "attempted_lease_id": li.lease_id, "current_token": t.token, "current_status": t.status, "trigger_error": msg, "source": "bench_old_executor"}),
    )
    .await?;
    let eff_seq = record_rejection(
        &db.dsn,
        &li.task_id,
        "effect_commit",
        Some(&li.owner),
        Some(&li.node),
        Some(&li.lease_id),
        Some(li.token),
        Some(li.generation),
        effect_reason,
        json!({"attempted_token": li.token, "attempted_lease_id": li.lease_id, "current_token": t.token, "current_status": t.status, "trigger_error": effect_msg, "source": "bench_old_executor"}),
    )
    .await?;
    Ok(OldTokenAttempt {
        operation: "result_commit+effect_commit".into(),
        rejection_seq: Some(seq),
        reason: format!("{reason};effect:{effect_reason};seqs:{seq},{eff_seq}"),
        trigger_error: Some(msg),
    })
}

/// Fenced result commit (real DB triggers enforce lease/token/expiry). On
/// failure a rejection row is recorded in a fresh transaction.
pub async fn commit_result(db: &Db, li: &LeaseInfo, output: &Value) -> R<CommitOutcome> {
    let mut c = db.connect().await?;
    let tx = c.transaction().await.map_err(|e| e.to_string())?;
    let Some(t) = lock_task(&tx, &li.task_id).await? else {
        tx.rollback().await.ok();
        return Ok(CommitOutcome {
            committed: false,
            duplicate: false,
            reason: Some("task_missing".into()),
        });
    };
    let od = core_output_digest(output);
    // duplicate detection: existing result from same token/lease/output
    if let Some(r) = tx
        .query_opt(
            "SELECT fencing_token, lease_id::text, output_digest FROM p3_results WHERE task_id=$1",
            &[&li.task_id],
        )
        .await
        .map_err(|e| e.to_string())?
    {
        let etok: i64 = r.get(0);
        let elid: String = r.get(1);
        let eod: String = r.get(2);
        tx.rollback().await.ok();
        if etok == li.token && elid == li.lease_id && eod == od {
            return Ok(CommitOutcome {
                committed: false,
                duplicate: true,
                reason: None,
            });
        }
        record_rejection(
            &db.dsn,
            &li.task_id,
            "result_commit",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            "duplicate_conflict",
            json!({"attempted_token": li.token, "existing_token": etok, "existing_digest": eod}),
        )
        .await?;
        return Ok(CommitOutcome {
            committed: false,
            duplicate: false,
            reason: Some("duplicate_conflict".into()),
        });
    }
    let l = lock_lease(&tx, &li.task_id).await?;
    let lease_ok = matches!(l.as_ref(), Some(l) if l.lease_id == li.lease_id && l.owner == li.owner && l.node == li.node && l.token == li.token && l.status == "ACTIVE" && l.live && t.token == li.token && t.generation == li.generation);
    if !lease_ok || t.status != "RUNNING" {
        let reason = if !lease_ok {
            match l.as_ref() {
                Some(l) if !l.live => "lease_expired",
                _ => "stale_fencing_token",
            }
        } else {
            "task_not_running"
        };
        tx.rollback().await.ok();
        record_rejection(
            &db.dsn,
            &li.task_id,
            "result_commit",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            reason,
            json!({"attempted_token": li.token, "current_token": t.token, "current_status": t.status}),
        )
        .await?;
        return Ok(CommitOutcome {
            committed: false,
            duplicate: false,
            reason: Some(reason.into()),
        });
    }
    let lease_until_ms: i64 = tx
        .query_one(
            "SELECT (extract(epoch from lease_until)*1000)::bigint FROM p3_leases WHERE task_id=$1",
            &[&li.task_id],
        )
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    let effect = json!({"output_digest": od});
    let eff_key = format!("{}:effect:final", li.task_id);
    let eff_id = Uuid::new_v4().to_string();
    let res = tx
        .execute(
            "INSERT INTO p3_results(task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json, created_at) \
             VALUES ($1, $2, $3, $4, $5::text::uuid, $6, $7, $8, $9, $10, $11, clock_timestamp())",
            &[&li.task_id, &t.workflow_id, &li.owner, &li.node, &li.lease_id, &li.generation, &li.token, &t.idempotency_key, &t.input_digest, &od, output],
        )
        .await;
    if let Err(e) = res {
        let msg = e.to_string();
        tx.rollback().await.ok();
        let reason = if msg.contains("lease expired") {
            "lease_expired"
        } else {
            "stale_fencing_token"
        };
        record_rejection(
            &db.dsn,
            &li.task_id,
            "result_commit",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            reason,
            json!({"attempted_token": li.token, "trigger_error": msg}),
        )
        .await?;
        return Ok(CommitOutcome {
            committed: false,
            duplicate: false,
            reason: Some(reason.into()),
        });
    }
    let eff = tx
        .execute(
            "INSERT INTO p3_side_effect_ledger(effect_id, idempotency_key, task_id, lease_id, lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json, committed_at) \
             VALUES ($1::text::uuid, $2, $3, $4::text::uuid, $5, $6, $7, $8, 'final_result', $9, $10, clock_timestamp())",
            &[&eff_id, &eff_key, &li.task_id, &li.lease_id, &li.owner, &li.node, &li.generation, &li.token, &sha256_value(&effect), &effect],
        )
        .await;
    if let Err(e) = eff {
        let msg = e.to_string();
        tx.rollback().await.ok();
        record_rejection(
            &db.dsn,
            &li.task_id,
            "effect_commit",
            Some(&li.owner),
            Some(&li.node),
            Some(&li.lease_id),
            Some(li.token),
            Some(li.generation),
            "stale_fencing_token",
            json!({"attempted_token": li.token, "trigger_error": msg}),
        )
        .await?;
        return Ok(CommitOutcome {
            committed: false,
            duplicate: false,
            reason: Some("effect_fence_rejected".into()),
        });
    }
    let completed_at_ms: i64 = tx
        .query_one("SELECT (extract(epoch from clock_timestamp())*1000)::bigint", &[])
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    let sv2: i64 = tx
        .query_one(
            "UPDATE p3_tasks SET status='SUCCEEDED', result_ref=$2, state_version=state_version+1, completed_at=clock_timestamp(), updated_at=clock_timestamp() WHERE task_id=$1 RETURNING state_version",
            &[&li.task_id, &li.task_id],
        )
        .await
        .map_err(|e| format!("update task succeeded: {e}"))?
        .get(0);
    tx.execute(
        "UPDATE p3_leases SET status='EXPIRED', updated_at=clock_timestamp() WHERE task_id=$1 AND status='ACTIVE'",
        &[&li.task_id],
    )
    .await
    .map_err(|e| format!("expire completed lease: {e}"))?;
    let result_event_id = Uuid::new_v4().to_string();
    let result_detail = json!({
        "result_ref": li.task_id, "output_digest": od, "input_digest": t.input_digest,
        "idempotency_key": t.idempotency_key, "effect_id": eff_id, "effect_idempotency_key": eff_key,
        "effect_type": "final_result", "effect_payload_digest": sha256_value(&effect), "effect_reused": false,
        "attempt": t.attempt, "completed_at_ms": completed_at_ms, "lease_until_ms": lease_until_ms,
        "source": "bench_direct_executor",
    });
    tx.execute(
        "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, state_version, detail, occurred_at) \
         VALUES ($1::text::uuid, $2, $3, 'RESULT_COMMITTED', $4::text::uuid, $5, $6, $7, $8, $9, $10, clock_timestamp())",
        &[&result_event_id, &t.workflow_id, &li.task_id, &li.lease_id, &li.owner, &li.node, &li.token, &li.generation, &sv2, &result_detail],
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO p3_events(event_id, workflow_id, task_id, event_type, lease_id, lease_owner, node_id, fencing_token, lease_generation, detail, occurred_at) \
         VALUES ($1::text::uuid, $2, $3, 'EFFECT_COMMITTED', $4::text::uuid, $5, $6, $7, $8, $9, clock_timestamp())",
        &[&Uuid::new_v4().to_string(), &t.workflow_id, &li.task_id, &li.lease_id, &li.owner, &li.node, &li.token, &li.generation, &json!({"effect_key": eff_key, "payload_digest": sha256_value(&effect)})],
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO p3_outbox(event_id, publisher, subject, envelope_json, created_at, published_at, attempts) VALUES ($1::text::uuid, $2, 'p3.events.result_committed', $3, clock_timestamp(), NULL, 0)",
        &[
            &result_event_id,
            &format!("p3-bench:{}", li.owner),
            &json!({
                "event_id": result_event_id, "event_type": "RESULT_COMMITTED", "workflow_id": t.workflow_id,
                "task_id": li.task_id, "lease_id": li.lease_id, "lease_owner": li.owner, "owner_node_id": li.node,
                "lease_generation": li.generation, "fencing_token": li.token, "state_version": sv2, "attempt": t.attempt,
                "result_ref": li.task_id, "idempotency_key": t.idempotency_key, "input_digest": t.input_digest,
                "output_digest": od, "effect_id": eff_id, "effect_idempotency_key": eff_key,
                "occurred_at_ms": completed_at_ms,
            }),
        ],
    )
    .await
    .map_err(|e| format!("insert outbox: {e}"))?;
    finalize_workflow_tx(&tx, &t.workflow_id).await?;
    tx.commit().await.map_err(|e| format!("commit result txn: {e}"))?;
    Ok(CommitOutcome {
        committed: true,
        duplicate: false,
        reason: None,
    })
}

/// Finalize a workflow when all tasks are terminal, mirroring p3-store:
/// SUCCEEDED if all SUCCEEDED, else FAILED if any FAILED, else CANCELLED.
/// aggregate digest = sha256_value of the sorted `[{task_id, output_digest}]`
/// array when all succeeded, else sha256_value of
/// `{workflow_id,status,task_count,succeeded_count,failed_count,cancelled_count}`.
/// summary_json and outbox subject/event follow p3-store's contract.
pub async fn finalize_workflow_tx(tx: &tokio_postgres::Transaction<'_>, workflow_id: &str) -> R<bool> {
    let Some(wf) = tx
        .query_opt(
            "SELECT status FROM p3_workflows WHERE workflow_id=$1 FOR UPDATE",
            &[&workflow_id],
        )
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    let status: String = wf.get(0);
    if status != "RUNNING" {
        return Ok(false);
    }
    let rows = tx
        .query(
            "SELECT t.task_id, t.status, r.output_digest FROM p3_tasks t LEFT JOIN p3_results r ON r.task_id=t.task_id WHERE t.workflow_id=$1 ORDER BY t.task_id",
            &[&workflow_id],
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut total = 0i64;
    let mut succ = 0i64;
    let mut failed = 0i64;
    let mut cancelled = 0i64;
    let mut agg_items: Vec<Value> = Vec::new();
    for r in &rows {
        total += 1;
        let tid: String = r.get(0);
        let st: String = r.get(1);
        let od: Option<String> = r.get(2);
        match st.as_str() {
            "SUCCEEDED" => {
                succ += 1;
                agg_items.push(json!({"task_id": tid, "output_digest": od.unwrap_or_default()}));
            }
            "FAILED" => {
                failed += 1;
                agg_items.push(json!({"task_id": tid, "status": "FAILED"}));
            }
            "CANCELLED" => {
                cancelled += 1;
                agg_items.push(json!({"task_id": tid, "status": "CANCELLED"}));
            }
            _ => return Ok(false),
        }
    }
    let (new_status, agg_input) = if total > 0 && succ == total {
        ("SUCCEEDED", Value::Array(agg_items.clone()))
    } else if failed > 0 {
        (
            "FAILED",
            json!({"workflow_id": workflow_id, "status": "FAILED", "task_count": total, "succeeded_count": succ, "failed_count": failed, "cancelled_count": cancelled}),
        )
    } else {
        (
            "CANCELLED",
            json!({"workflow_id": workflow_id, "status": "CANCELLED", "task_count": total, "succeeded_count": succ, "failed_count": failed, "cancelled_count": cancelled}),
        )
    };
    let agg = sha256_value(&agg_input);
    let upd = tx
        .execute(
            "UPDATE p3_workflows SET status=$2, state_version=state_version+1, updated_at=clock_timestamp(), finished_at=clock_timestamp() WHERE workflow_id=$1 AND status='RUNNING'",
            &[&workflow_id, &new_status],
        )
        .await
        .map_err(|e| format!("finalize workflow update: {e}"))?;
    if upd == 0 {
        return Ok(false);
    }
    let summary = json!({
        "workflow_id": workflow_id, "status": new_status, "task_count": total,
        "succeeded_count": succ, "failed_count": failed, "cancelled_count": cancelled,
        "aggregate_digest": agg, "source": "p3-bench-direct",
        "tasks": rows.iter().map(|r| {
            let tid: String = r.get(0);
            let st: String = r.get(1);
            let od: Option<String> = r.get(2);
            match od {
                Some(d) => json!({"task_id": tid, "status": st, "output_digest": d}),
                None => json!({"task_id": tid, "status": st}),
            }
        }).collect::<Vec<_>>(),
    });
    tx.execute(
        "INSERT INTO p3_workflow_results(workflow_id, status, task_count, succeeded_count, failed_count, cancelled_count, aggregate_digest, summary_json, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp()) ON CONFLICT (workflow_id) DO NOTHING",
        &[&workflow_id, &new_status, &(total as i32), &(succ as i32), &(failed as i32), &(cancelled as i32), &agg, &summary],
    )
    .await
    .map_err(|e| format!("insert workflow result: {e}"))?;
    let wf_event_id = Uuid::new_v4().to_string();
    let occurred_ms = now_ms();
    tx.execute(
        "INSERT INTO p3_events(event_id, workflow_id, event_type, detail, occurred_at) VALUES ($1::text::uuid, $2, 'WORKFLOW_FINALIZED', $3, clock_timestamp())",
        &[&wf_event_id, &workflow_id, &json!({"status": new_status, "task_count": total, "succeeded_count": succ, "failed_count": failed, "cancelled_count": cancelled, "aggregate_digest": agg, "summary": summary})],
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO p3_outbox(event_id, publisher, subject, envelope_json, created_at, published_at, attempts) VALUES ($1::text::uuid, 'p3-bench', 'p3.events.workflow_finalized', $2, clock_timestamp(), NULL, 0)",
        &[&wf_event_id, &json!({"event_id": wf_event_id, "event_type": "WORKFLOW_FINALIZED", "workflow_id": workflow_id, "status": new_status, "task_count": total, "succeeded_count": succ, "failed_count": failed, "cancelled_count": cancelled, "aggregate_digest": agg, "occurred_at_ms": occurred_ms})],
    )
    .await
    .map_err(|e| format!("insert workflow outbox: {e}"))?;
    Ok(true)
}

/// Read a task's chain state through p3-core helpers (for bench-side old executor).
pub fn state_at(task_id: &str, payload: &Value, step: u64) -> ChainState {
    let mut s = p3_core::initial_state(task_id, payload);
    while s.step < step {
        s = p3_core::advance(task_id, payload, &s);
    }
    s
}

pub fn run_remaining(task_id: &str, payload: &Value, mut state: ChainState) -> ChainState {
    let steps = p3_core::task_steps(payload);
    while state.step < steps {
        state = p3_core::advance(task_id, payload, &state);
    }
    state
}

pub fn ms_now() -> i64 {
    now_ms()
}
