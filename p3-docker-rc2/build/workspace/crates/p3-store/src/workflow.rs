//! Workflow and aggregate lifecycle: creation, cancellation, finalization,
//! counts and the workflow result aggregate.
//!
//! # Aggregate digest contract (stable, for independent verification)
//! * All tasks `SUCCEEDED`:
//!   `aggregate_digest = sha256_value(&json!([{"task_id": id, "output_digest": d}, ...]))`
//!   where the array is sorted by `task_id` and contains every task of the
//!   workflow (each `output_digest` copied from `p3_results.output_digest`).
//! * Otherwise (any `FAILED` or `CANCELLED`):
//!   `aggregate_digest = sha256_value(&json!({"workflow_id": wf, "status": status,
//!   "task_count": n, "succeeded_count": s, "failed_count": f, "cancelled_count": c}))`
//!   with `status` = `FAILED` if any task failed, else `CANCELLED`.
//! * Final workflow status: all terminal -> `SUCCEEDED` iff all succeeded; else
//!   `FAILED` iff any failed; else `CANCELLED`.
//! * `summary_json` always carries `workflow_id`, `status`, the four counts,
//!   `aggregate_digest` and `tasks` (`[{task_id, status, output_digest?}]`
//!   sorted by task_id).

use serde_json::{json, Value};
use uuid::Uuid;

use p3_core::{input_digest, sha256_value, TaskStatus};

use crate::types::*;
use crate::{
    db_now_ms, insert_event, insert_outbox, EventInput, PgStore, StoreError, OUTBOX_PUBLISHER,
    OUTBOX_SUBJECT_WORKFLOW, TASK_COLS, WORKFLOW_COLS, WORKFLOW_RESULT_COLS,
};

impl PgStore {
    /// Creates a workflow and its tasks in one transaction. Every task starts
    /// `PENDING` with `attempt = 0`, `fencing_token = 0`, `lease_generation = 0`,
    /// `state_version = 1`, `input_digest = p3_core::input_digest(payload)` and
    /// `idempotency_key = spec.idempotency_key.unwrap_or("{task_id}:result")`.
    ///
    /// Emits one `WORKFLOW_CREATED` event. Rejects empty task lists, duplicate
    /// task ids / idempotency keys and already-existing workflow or task ids.
    pub async fn create_workflow(
        &self,
        workflow_id: &str,
        title: &str,
        tasks: &[TaskSpec],
    ) -> Result<WorkflowRecord, StoreError> {
        if workflow_id.trim().is_empty() {
            return Err(StoreError::Invalid("workflow_id must be non-empty".into()));
        }
        if title.trim().is_empty() {
            return Err(StoreError::Invalid("title must be non-empty".into()));
        }
        if tasks.is_empty() {
            return Err(StoreError::Invalid(
                "workflow must contain at least one task".into(),
            ));
        }
        let mut seen_ids = std::collections::BTreeSet::new();
        let mut seen_keys = std::collections::BTreeSet::new();
        #[allow(clippy::type_complexity)]
        let mut prepared: Vec<(String, String, Value, String, bool, i32, i32, String)> =
            Vec::with_capacity(tasks.len());
        for spec in tasks {
            if spec.task_id.trim().is_empty() {
                return Err(StoreError::Invalid("task_id must be non-empty".into()));
            }
            if spec.task_type.trim().is_empty() {
                return Err(StoreError::Invalid(format!(
                    "task {} task_type must be non-empty",
                    spec.task_id
                )));
            }
            if spec.max_attempts < 1 {
                return Err(StoreError::Invalid(format!(
                    "task {} max_attempts must be >= 1",
                    spec.task_id
                )));
            }
            if !seen_ids.insert(spec.task_id.clone()) {
                return Err(StoreError::Invalid(format!(
                    "duplicate task_id in workflow: {}",
                    spec.task_id
                )));
            }
            let key = spec
                .idempotency_key
                .clone()
                .filter(|k| !k.trim().is_empty())
                .unwrap_or_else(|| spec.default_idempotency_key());
            if !seen_keys.insert(key.clone()) {
                return Err(StoreError::Invalid(format!(
                    "duplicate idempotency_key in workflow: {key}"
                )));
            }
            let digest = input_digest(&spec.payload);
            prepared.push((
                spec.task_id.clone(),
                spec.task_type.clone(),
                spec.payload.clone(),
                digest,
                spec.checkpointable,
                spec.steps as i32,
                spec.max_attempts,
                key,
            ));
        }

        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        if tx
            .query_opt(
                "SELECT 1 FROM p3_workflows WHERE workflow_id = $1 FOR UPDATE",
                &[&workflow_id],
            )
            .await?
            .is_some()
        {
            return Err(StoreError::AlreadyExists(format!("workflow {workflow_id}")));
        }
        let task_ids: Vec<String> = prepared.iter().map(|p| p.0.clone()).collect();
        let existing: Vec<String> = tx
            .query(
                "SELECT task_id FROM p3_tasks WHERE task_id = ANY($1) ORDER BY task_id",
                &[&task_ids],
            )
            .await?
            .iter()
            .map(|r| r.try_get::<_, String>(0))
            .collect::<Result<Vec<_>, _>>()?;
        if !existing.is_empty() {
            return Err(StoreError::AlreadyExists(format!(
                "task(s) already exist: {}",
                existing.join(", ")
            )));
        }
        tx.execute(
            "INSERT INTO p3_workflows (workflow_id, title, status, state_version) \
             VALUES ($1, $2, 'RUNNING', 1)",
            &[&workflow_id, &title],
        )
        .await?;
        for (task_id, task_type, payload, digest, checkpointable, steps, max_attempts, key) in &prepared {
            tx.execute(
                "INSERT INTO p3_tasks (task_id, workflow_id, task_type, status, payload, \
                 input_digest, checkpointable, steps, attempt, max_attempts, fencing_token, \
                 lease_generation, current_checkpoint_version, state_version, idempotency_key) \
                 VALUES ($1, $2, $3, 'PENDING', $4, $5, $6, $7, 0, $8, 0, 0, 0, 1, $9)",
                &[
                    task_id,
                    &workflow_id,
                    task_type,
                    payload,
                    digest,
                    checkpointable,
                    steps,
                    max_attempts,
                    key,
                ],
            )
            .await?;
        }
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(workflow_id),
                task_id: None,
                event_type: "WORKFLOW_CREATED",
                lease_id: None,
                lease_owner: None,
                node_id: None,
                fencing_token: None,
                lease_generation: None,
                state_version: Some(1),
                detail: json!({
                    "title": title,
                    "task_count": prepared.len(),
                    "task_ids": task_ids,
                }),
            },
        )
        .await?;
        let row = tx
            .query_one(
                &format!("SELECT {WORKFLOW_COLS} FROM p3_workflows w WHERE w.workflow_id = $1"),
                &[&workflow_id],
            )
            .await?;
        let wf = workflow_from_row(&row)?;
        tx.commit().await?;
        Ok(wf)
    }

    /// One workflow, or `None`.
    pub async fn get_workflow(&self, workflow_id: &str) -> Result<Option<WorkflowRecord>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {WORKFLOW_COLS} FROM p3_workflows w WHERE w.workflow_id = $1"),
                &[&workflow_id],
            )
            .await?;
        row.as_ref().map(workflow_from_row).transpose()
    }

    /// All workflows ordered by creation time, workflow_id.
    pub async fn list_workflows(&self) -> Result<Vec<WorkflowRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {WORKFLOW_COLS} FROM p3_workflows w ORDER BY w.created_at, w.workflow_id"),
                &[],
            )
            .await?;
        rows.iter().map(workflow_from_row).collect()
    }

    /// All workflow result rows ordered by workflow_id.
    pub async fn list_workflow_results(&self) -> Result<Vec<WorkflowResult>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {WORKFLOW_RESULT_COLS} FROM p3_workflow_results w ORDER BY w.workflow_id"),
                &[],
            )
            .await?;
        rows.iter().map(workflow_result_from_row).collect()
    }

    /// One workflow result, or `None`.
    pub async fn get_workflow_result(&self, workflow_id: &str) -> Result<Option<WorkflowResult>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {WORKFLOW_RESULT_COLS} FROM p3_workflow_results w WHERE w.workflow_id = $1"),
                &[&workflow_id],
            )
            .await?;
        row.as_ref().map(workflow_result_from_row).transpose()
    }

    /// Task counts by status (single SQL aggregate).
    pub async fn task_counts(&self) -> Result<TaskCounts, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT count(*)::bigint, \
                 count(*) FILTER (WHERE status = 'PENDING')::bigint, \
                 count(*) FILTER (WHERE status = 'LEASED')::bigint, \
                 count(*) FILTER (WHERE status = 'RUNNING')::bigint, \
                 count(*) FILTER (WHERE status = 'SUCCEEDED')::bigint, \
                 count(*) FILTER (WHERE status = 'FAILED')::bigint, \
                 count(*) FILTER (WHERE status = 'CANCELLED')::bigint \
                 FROM p3_tasks",
                &[],
            )
            .await?;
        Ok(TaskCounts {
            total: row.try_get(0)?,
            pending: row.try_get(1)?,
            leased: row.try_get(2)?,
            running: row.try_get(3)?,
            succeeded: row.try_get(4)?,
            failed: row.try_get(5)?,
            cancelled: row.try_get(6)?,
        })
    }

    /// Workflow counts by status (single SQL aggregate).
    pub async fn workflow_counts(&self) -> Result<WorkflowCounts, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT count(*)::bigint, \
                 count(*) FILTER (WHERE status = 'RUNNING')::bigint, \
                 count(*) FILTER (WHERE status = 'SUCCEEDED')::bigint, \
                 count(*) FILTER (WHERE status = 'FAILED')::bigint, \
                 count(*) FILTER (WHERE status = 'CANCELLED')::bigint \
                 FROM p3_workflows",
                &[],
            )
            .await?;
        Ok(WorkflowCounts {
            total: row.try_get(0)?,
            running: row.try_get(1)?,
            succeeded: row.try_get(2)?,
            failed: row.try_get(3)?,
            cancelled: row.try_get(4)?,
        })
    }

    /// Finalizes a workflow once every task is terminal:
    /// * all tasks `SUCCEEDED` -> workflow `SUCCEEDED`, aggregate digest over
    ///   sorted `[{task_id, output_digest}]`;
    /// * otherwise `FAILED` (any failed) or `CANCELLED`, aggregate digest over
    ///   the status/counts object.
    ///
    /// Inserts `p3_workflow_results`, emits `WORKFLOW_FINALIZED` + one outbox
    /// row (`p3.events.workflow_finalized`) in the same transaction. Idempotent:
    /// repeated calls return the existing result and write no new event/outbox
    /// rows. Returns `Ok(None)` while tasks are still non-terminal.
    /// Called inside `commit_result_fenced` / `fail_task_fenced` transactions
    /// as well.
    pub async fn finalize_workflow_if_complete(
        &self,
        workflow_id: &str,
    ) -> Result<Option<WorkflowResult>, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let res = finalize_workflow_tx(&tx, workflow_id).await?;
        tx.commit().await?;
        Ok(res)
    }

    /// Cancels a workflow: every non-terminal task becomes `CANCELLED`
    /// (`state_version + 1`, `completed_at`, `last_error = reason`), its
    /// ACTIVE lease becomes `EXPIRED`, `TASK_CANCELLED` events are emitted,
    /// workflow metadata records `cancel_reason`, and the workflow is finalized
    /// through the normal aggregate path (`WORKFLOW_FINALIZED` + outbox;
    /// `WORKFLOW_CANCELLED` event). If the workflow was already terminal, it is
    /// returned unchanged (idempotent). Returns the workflow result row.
    pub async fn cancel_workflow(
        &self,
        workflow_id: &str,
        reason: &str,
    ) -> Result<WorkflowResult, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        // Lock order: tasks (ordered) first, then workflow -- consistent with
        // commit_result_fenced/fail_task_fenced (task -> workflow via finalize).
        let task_rows = tx
            .query(
                "SELECT task_id, status FROM p3_tasks WHERE workflow_id = $1 ORDER BY task_id FOR UPDATE",
                &[&workflow_id],
            )
            .await?;
        let wf_row = tx
            .query_opt(
                "SELECT status, state_version FROM p3_workflows WHERE workflow_id = $1 FOR UPDATE",
                &[&workflow_id],
            )
            .await?;
        let Some(wf_row) = wf_row else {
            return Err(StoreError::NotFound(format!("workflow {workflow_id}")));
        };
        let wf_status: String = wf_row.try_get(0)?;

        if wf_status != "RUNNING" {
            // Already terminal: idempotent; fill result row if it is missing.
            let res = finalize_workflow_tx(&tx, workflow_id).await?.ok_or_else(|| {
                StoreError::Serialization(format!(
                    "workflow {workflow_id} terminal but not all tasks terminal"
                ))
            })?;
            tx.commit().await?;
            return Ok(res);
        }

        let mut cancelled_ids: Vec<String> = Vec::new();
        for row in &task_rows {
            let task_id: String = row.try_get(0)?;
            let status: String = row.try_get(1)?;
            if matches!(status.as_str(), "SUCCEEDED" | "FAILED" | "CANCELLED") {
                continue;
            }
            let lease = tx
                .query_opt(
                    "SELECT lease_id, lease_owner, owner_node_id, fencing_token, lease_generation \
                     FROM p3_leases WHERE task_id = $1 FOR UPDATE",
                    &[&task_id],
                )
                .await?;
            let (lease_id, lease_owner, owner_node, token, generation) = match &lease {
                Some(l) => (
                    l.try_get::<_, Uuid>(0).ok(),
                    l.try_get::<_, String>(1).ok(),
                    l.try_get::<_, String>(2).ok(),
                    l.try_get::<_, i64>(3).ok(),
                    l.try_get::<_, i64>(4).ok(),
                ),
                None => (None, None, None, None, None),
            };
            let updated = tx
                .query_one(
                    "UPDATE p3_tasks SET status = 'CANCELLED', state_version = state_version + 1, \
                     last_error = $2, completed_at = clock_timestamp(), updated_at = clock_timestamp() \
                     WHERE task_id = $1 RETURNING state_version",
                    &[&task_id, &reason],
                )
                .await?;
            let state_version: i64 = updated.try_get(0)?;
            tx.execute(
                "UPDATE p3_leases SET status = 'EXPIRED', state_version = state_version + 1, \
                 updated_at = clock_timestamp() WHERE task_id = $1 AND status = 'ACTIVE'",
                &[&task_id],
            )
            .await?;
            let _ = insert_event(
                &*tx,
                &EventInput {
                    workflow_id: Some(workflow_id),
                    task_id: Some(&task_id),
                    event_type: "TASK_CANCELLED",
                    lease_id,
                    lease_owner: lease_owner.as_deref(),
                    node_id: owner_node.as_deref(),
                    fencing_token: token,
                    lease_generation: generation,
                    state_version: Some(state_version),
                    detail: json!({ "reason": reason }),
                },
            )
            .await?;
            cancelled_ids.push(task_id);
        }

        tx.execute(
            "UPDATE p3_workflows SET updated_at = clock_timestamp(), \
             metadata = metadata || jsonb_build_object('cancel_reason', $2::text) \
             WHERE workflow_id = $1",
            &[&workflow_id, &reason],
        )
        .await?;

        let res = finalize_workflow_tx(&tx, workflow_id).await?.ok_or_else(|| {
            StoreError::Serialization(format!(
                "workflow {workflow_id} still has non-terminal tasks after cancel"
            ))
        })?;

        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: Some(workflow_id),
                task_id: None,
                event_type: "WORKFLOW_CANCELLED",
                lease_id: None,
                lease_owner: None,
                node_id: None,
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({
                    "reason": reason,
                    "status": res.status,
                    "cancelled_task_ids": cancelled_ids,
                    "task_count": res.task_count,
                    "succeeded_count": res.succeeded_count,
                    "failed_count": res.failed_count,
                    "cancelled_count": res.cancelled_count,
                    "aggregate_digest": res.aggregate_digest,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(res)
    }
}

/// In-transaction workflow finalize. Locks the workflow row, computes counts
/// and the aggregate digest, updates the workflow if still RUNNING, inserts
/// `p3_workflow_results` (`ON CONFLICT DO NOTHING`), and emits
/// `WORKFLOW_FINALIZED` + one outbox row exactly once.
pub(crate) async fn finalize_workflow_tx(
    tx: &tokio_postgres::Transaction<'_>,
    workflow_id: &str,
) -> Result<Option<WorkflowResult>, StoreError> {
    let wf_row = tx
        .query_opt(
            "SELECT status, state_version FROM p3_workflows WHERE workflow_id = $1 FOR UPDATE",
            &[&workflow_id],
        )
        .await?;
    let Some(wf_row) = wf_row else {
        return Err(StoreError::NotFound(format!("workflow {workflow_id}")));
    };
    let wf_status: String = wf_row.try_get(0)?;

    let task_rows = tx
        .query(
            "SELECT task_id, status, result_ref FROM p3_tasks WHERE workflow_id = $1 ORDER BY task_id",
            &[&workflow_id],
        )
        .await?;
    let mut task_count = 0i32;
    let mut succeeded = 0i32;
    let mut failed = 0i32;
    let mut cancelled = 0i32;
    let mut pending = 0i32;
    let mut task_entries: Vec<(String, String)> = Vec::with_capacity(task_rows.len());
    for row in &task_rows {
        let task_id: String = row.try_get(0)?;
        let status: String = row.try_get(1)?;
        task_count += 1;
        match status.as_str() {
            "SUCCEEDED" => succeeded += 1,
            "FAILED" => failed += 1,
            "CANCELLED" => cancelled += 1,
            _ => pending += 1,
        }
        task_entries.push((task_id, status));
    }
    if pending > 0 {
        return Ok(None);
    }

    let final_status = if failed > 0 {
        "FAILED"
    } else if cancelled > 0 {
        "CANCELLED"
    } else {
        "SUCCEEDED"
    };

    // Fetch result digests for succeeded tasks.
    let mut digests: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let result_rows = tx
        .query(
            "SELECT task_id, output_digest FROM p3_results WHERE workflow_id = $1 ORDER BY task_id",
            &[&workflow_id],
        )
        .await?;
    for row in &result_rows {
        digests.insert(row.try_get(0)?, row.try_get(1)?);
    }

    let aggregate_digest = if final_status == "SUCCEEDED" {
        let mut list: Vec<Value> = Vec::with_capacity(task_entries.len());
        for (task_id, _) in &task_entries {
            let d = digests.get(task_id).ok_or_else(|| {
                StoreError::Serialization(format!(
                    "succeeded task {task_id} has no p3_results row while finalizing {workflow_id}"
                ))
            })?;
            list.push(json!({ "task_id": task_id, "output_digest": d }));
        }
        sha256_value(&Value::Array(list))
    } else {
        sha256_value(&json!({
            "workflow_id": workflow_id,
            "status": final_status,
            "task_count": task_count,
            "succeeded_count": succeeded,
            "failed_count": failed,
            "cancelled_count": cancelled,
        }))
    };

    let tasks_summary: Vec<Value> = task_entries
        .iter()
        .map(|(task_id, status)| {
            let mut obj = json!({ "task_id": task_id, "status": status });
            if let Some(d) = digests.get(task_id) {
                obj["output_digest"] = json!(d);
            }
            obj
        })
        .collect();
    let summary = json!({
        "workflow_id": workflow_id,
        "status": final_status,
        "task_count": task_count,
        "succeeded_count": succeeded,
        "failed_count": failed,
        "cancelled_count": cancelled,
        "aggregate_digest": aggregate_digest,
        "tasks": tasks_summary,
    });

    // If a result row already exists, finalize is idempotent: return it and do
    // not emit another event/outbox row.
    let existing_row = tx
        .query_opt(
            &format!("SELECT {WORKFLOW_RESULT_COLS} FROM p3_workflow_results w WHERE w.workflow_id = $1"),
            &[&workflow_id],
        )
        .await?;
    if let Some(row) = existing_row {
        // Ensure the workflow itself is terminal if it was still RUNNING (the
        // result row implies finalization); otherwise leave as-is.
        if wf_status == "RUNNING" {
            tx.execute(
                "UPDATE p3_workflows SET status = $2, state_version = state_version + 1, \
                 updated_at = clock_timestamp(), finished_at = clock_timestamp() \
                 WHERE workflow_id = $1",
                &[&workflow_id, &final_status],
            )
            .await?;
        }
        let res = workflow_result_from_row(&row)?;
        return Ok(Some(res));
    }

    if wf_status == "RUNNING" {
        tx.execute(
            "UPDATE p3_workflows SET status = $2, state_version = state_version + 1, \
             updated_at = clock_timestamp(), finished_at = clock_timestamp() \
             WHERE workflow_id = $1",
            &[&workflow_id, &final_status],
        )
        .await?;
    }

    let inserted = tx
        .query_opt(
            "INSERT INTO p3_workflow_results (workflow_id, status, task_count, succeeded_count, \
             failed_count, cancelled_count, aggregate_digest, summary_json) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (workflow_id) DO NOTHING \
             RETURNING workflow_id",
            &[
                &workflow_id,
                &final_status,
                &task_count,
                &succeeded,
                &failed,
                &cancelled,
                &aggregate_digest,
                &summary,
            ],
        )
        .await?;
    let row = tx
        .query_one(
            &format!("SELECT {WORKFLOW_RESULT_COLS} FROM p3_workflow_results w WHERE w.workflow_id = $1"),
            &[&workflow_id],
        )
        .await?;
    let res = workflow_result_from_row(&row)?;

    if inserted.is_some() {
        let now_ms = db_now_ms(tx).await?;
        let event_id = insert_event(
            tx,
            &EventInput {
                workflow_id: Some(workflow_id),
                task_id: None,
                event_type: "WORKFLOW_FINALIZED",
                lease_id: None,
                lease_owner: None,
                node_id: None,
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({
                    "status": final_status,
                    "task_count": task_count,
                    "succeeded_count": succeeded,
                    "failed_count": failed,
                    "cancelled_count": cancelled,
                    "aggregate_digest": aggregate_digest,
                    "summary": summary,
                }),
            },
        )
        .await?;
        let envelope = json!({
            "event_id": event_id.to_string(),
            "event_type": "WORKFLOW_FINALIZED",
            "workflow_id": workflow_id,
            "status": final_status,
            "task_count": task_count,
            "succeeded_count": succeeded,
            "failed_count": failed,
            "cancelled_count": cancelled,
            "aggregate_digest": aggregate_digest,
            "occurred_at_ms": now_ms,
        });
        insert_outbox(tx, event_id, OUTBOX_PUBLISHER, OUTBOX_SUBJECT_WORKFLOW, &envelope).await?;
    }
    Ok(Some(res))
}

/// Convenience: verify a workflow result aggregate from raw task/result data.
/// Used by tests and available to verifiers as a reference implementation.
pub fn compute_workflow_aggregate(
    workflow_id: &str,
    tasks: &[(String, TaskStatus)],
    result_digests: &std::collections::BTreeMap<String, String>,
) -> Result<(String, String, Value), StoreError> {
    let mut task_count = 0i32;
    let mut succeeded = 0i32;
    let mut failed = 0i32;
    let mut cancelled = 0i32;
    let mut entries: Vec<(String, TaskStatus)> = tasks.to_vec();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, st) in &entries {
        task_count += 1;
        match st {
            TaskStatus::Succeeded => succeeded += 1,
            TaskStatus::Failed => failed += 1,
            TaskStatus::Cancelled => cancelled += 1,
            _ => {
                return Err(StoreError::Invalid(
                    "compute_workflow_aggregate requires all tasks terminal".into(),
                ))
            }
        }
    }
    let status = if failed > 0 {
        "FAILED"
    } else if cancelled > 0 {
        "CANCELLED"
    } else {
        "SUCCEEDED"
    };
    let aggregate_digest = if status == "SUCCEEDED" {
        let mut list: Vec<Value> = Vec::new();
        for (task_id, _) in &entries {
            let d = result_digests
                .get(task_id)
                .ok_or_else(|| StoreError::Serialization(format!("missing result digest for {task_id}")))?;
            list.push(json!({ "task_id": task_id, "output_digest": d }));
        }
        sha256_value(&Value::Array(list))
    } else {
        sha256_value(&json!({
            "workflow_id": workflow_id,
            "status": status,
            "task_count": task_count,
            "succeeded_count": succeeded,
            "failed_count": failed,
            "cancelled_count": cancelled,
        }))
    };
    let mut tasks_json: Vec<Value> = Vec::new();
    for (task_id, st) in &entries {
        let mut obj = json!({ "task_id": task_id, "status": st.as_str() });
        if let Some(d) = result_digests.get(task_id) {
            obj["output_digest"] = json!(d);
        }
        tasks_json.push(obj);
    }
    let summary = json!({
        "workflow_id": workflow_id,
        "status": status,
        "task_count": task_count,
        "succeeded_count": succeeded,
        "failed_count": failed,
        "cancelled_count": cancelled,
        "aggregate_digest": aggregate_digest,
        "tasks": tasks_json,
    });
    Ok((status.to_owned(), aggregate_digest, summary))
}

/// Re-export so callers can use the same task-column list when building custom
/// read-only queries through `pool()`.
pub const TASK_EXPORT_COLUMNS: &str = TASK_COLS;
