//! Read/export helpers: tasks, results, checkpoints + blobs, effects, events,
//! rejections and leases. All queries are ordered deterministically for
//! artifact export and independent verification.

use uuid::Uuid;

use crate::types::*;
use crate::{
    PgStore, StoreError, CHECKPOINT_COLS, EFFECT_COLS, EVENT_COLS, REJECTION_COLS, RESULT_COLS, TASK_COLS,
};

impl PgStore {
    // ---------------------------------------------------------------- tasks

    /// One task by id, or `None`.
    pub async fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {TASK_COLS} FROM p3_tasks t WHERE t.task_id = $1"),
                &[&task_id],
            )
            .await?;
        row.as_ref().map(task_from_row).transpose()
    }

    /// All tasks ordered by creation time, then task_id.
    pub async fn list_tasks(&self) -> Result<Vec<TaskRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {TASK_COLS} FROM p3_tasks t ORDER BY t.created_at, t.task_id"),
                &[],
            )
            .await?;
        rows.iter().map(task_from_row).collect()
    }

    /// Tasks of one workflow ordered by task_id.
    pub async fn list_tasks_for_workflow(&self, workflow_id: &str) -> Result<Vec<TaskRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {TASK_COLS} FROM p3_tasks t WHERE t.workflow_id = $1 ORDER BY t.task_id"),
                &[&workflow_id],
            )
            .await?;
        rows.iter().map(task_from_row).collect()
    }

    /// Tasks in one status ordered by created_at, task_id (e.g. for evidence).
    pub async fn list_tasks_by_status(
        &self,
        status: p3_core::TaskStatus,
    ) -> Result<Vec<TaskRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {TASK_COLS} FROM p3_tasks t WHERE t.status = $1 ORDER BY t.created_at, t.task_id"
                ),
                &[&status.as_str()],
            )
            .await?;
        rows.iter().map(task_from_row).collect()
    }

    // -------------------------------------------------------------- results

    /// Result of a task, or `None`.
    pub async fn get_result(&self, task_id: &str) -> Result<Option<ResultRecord>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {RESULT_COLS} FROM p3_results r WHERE r.task_id = $1"),
                &[&task_id],
            )
            .await?;
        row.as_ref().map(result_from_row).transpose()
    }

    /// All results ordered by task_id.
    pub async fn list_results(&self) -> Result<Vec<ResultRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {RESULT_COLS} FROM p3_results r ORDER BY r.task_id"),
                &[],
            )
            .await?;
        rows.iter().map(result_from_row).collect()
    }

    /// Results of one workflow ordered by task_id.
    pub async fn list_results_for_workflow(
        &self,
        workflow_id: &str,
    ) -> Result<Vec<ResultRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {RESULT_COLS} FROM p3_results r WHERE r.workflow_id = $1 ORDER BY r.task_id"
                ),
                &[&workflow_id],
            )
            .await?;
        rows.iter().map(result_from_row).collect()
    }

    // ---------------------------------------------------------- checkpoints

    /// All checkpoints ordered by task_id, checkpoint_version.
    pub async fn list_checkpoints(&self) -> Result<Vec<CheckpointInfo>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {CHECKPOINT_COLS} FROM p3_checkpoints c ORDER BY c.task_id, c.checkpoint_version"
                ),
                &[],
            )
            .await?;
        rows.iter().map(checkpoint_from_row).collect()
    }

    /// Checkpoints of one task ordered by checkpoint_version ascending.
    pub async fn list_checkpoints_for_task(&self, task_id: &str) -> Result<Vec<CheckpointInfo>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {CHECKPOINT_COLS} FROM p3_checkpoints c WHERE c.task_id = $1 \
                     ORDER BY c.checkpoint_version"
                ),
                &[&task_id],
            )
            .await?;
        rows.iter().map(checkpoint_from_row).collect()
    }

    /// One checkpoint by id, or `None`.
    pub async fn get_checkpoint(&self, checkpoint_id: Uuid) -> Result<Option<CheckpointInfo>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {CHECKPOINT_COLS} FROM p3_checkpoints c WHERE c.checkpoint_id = $1"),
                &[&checkpoint_id],
            )
            .await?;
        row.as_ref().map(checkpoint_from_row).transpose()
    }

    /// Checkpoint blob (raw canonical content + sha256), or `None`.
    pub async fn get_checkpoint_blob(
        &self,
        checkpoint_id: Uuid,
    ) -> Result<Option<CheckpointBlob>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT checkpoint_id, content, content_sha256, \
                 (extract(epoch from created_at) * 1000)::bigint AS created_at_ms \
                 FROM p3_checkpoint_blobs WHERE checkpoint_id = $1",
                &[&checkpoint_id],
            )
            .await?;
        Ok(match row {
            Some(row) => Some(CheckpointBlob {
                checkpoint_id: row.try_get("checkpoint_id")?,
                content: row.try_get("content")?,
                content_sha256: row.try_get("content_sha256")?,
                created_at_ms: row.try_get("created_at_ms")?,
            }),
            None => None,
        })
    }

    /// All blobs ordered by checkpoint_id (for evidence export / verification).
    pub async fn list_checkpoint_blobs(&self) -> Result<Vec<CheckpointBlob>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT checkpoint_id, content, content_sha256, \
                 (extract(epoch from created_at) * 1000)::bigint AS created_at_ms \
                 FROM p3_checkpoint_blobs ORDER BY checkpoint_id",
                &[],
            )
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(CheckpointBlob {
                checkpoint_id: row.try_get("checkpoint_id")?,
                content: row.try_get("content")?,
                content_sha256: row.try_get("content_sha256")?,
                created_at_ms: row.try_get("created_at_ms")?,
            });
        }
        Ok(out)
    }

    // --------------------------------------------------------------- effects

    /// One ledger row by idempotency key, or `None`.
    pub async fn get_effect_by_key(&self, idempotency_key: &str) -> Result<Option<EffectRecord>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {EFFECT_COLS} FROM p3_side_effect_ledger e WHERE e.idempotency_key = $1"),
                &[&idempotency_key],
            )
            .await?;
        row.as_ref().map(effect_from_row).transpose()
    }

    /// All side-effect ledger rows ordered by committed_at, effect_id.
    pub async fn list_effects(&self) -> Result<Vec<EffectRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {EFFECT_COLS} FROM p3_side_effect_ledger e ORDER BY e.committed_at, e.effect_id"
                ),
                &[],
            )
            .await?;
        rows.iter().map(effect_from_row).collect()
    }

    /// Effects of one task ordered by committed_at, effect_id.
    pub async fn list_effects_for_task(&self, task_id: &str) -> Result<Vec<EffectRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {EFFECT_COLS} FROM p3_side_effect_ledger e WHERE e.task_id = $1 \
                     ORDER BY e.committed_at, e.effect_id"
                ),
                &[&task_id],
            )
            .await?;
        rows.iter().map(effect_from_row).collect()
    }

    // ---------------------------------------------------------------- events

    /// All events ordered by seq ascending.
    pub async fn list_events(&self) -> Result<Vec<EventRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {EVENT_COLS} FROM p3_events e ORDER BY e.seq"),
                &[],
            )
            .await?;
        rows.iter().map(event_from_row).collect()
    }

    /// Events of one task ordered by seq.
    pub async fn list_events_for_task(&self, task_id: &str) -> Result<Vec<EventRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {EVENT_COLS} FROM p3_events e WHERE e.task_id = $1 ORDER BY e.seq"),
                &[&task_id],
            )
            .await?;
        rows.iter().map(event_from_row).collect()
    }

    /// Events of one workflow ordered by seq.
    pub async fn list_events_for_workflow(&self, workflow_id: &str) -> Result<Vec<EventRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {EVENT_COLS} FROM p3_events e WHERE e.workflow_id = $1 ORDER BY e.seq"),
                &[&workflow_id],
            )
            .await?;
        rows.iter().map(event_from_row).collect()
    }

    // ------------------------------------------------------------ rejections

    /// All rejections ordered by seq ascending.
    pub async fn list_rejections(&self) -> Result<Vec<RejectionRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {REJECTION_COLS} FROM p3_rejections r ORDER BY r.seq"),
                &[],
            )
            .await?;
        rows.iter().map(rejection_from_row).collect()
    }

    /// Rejections of one task ordered by seq.
    pub async fn list_rejections_for_task(&self, task_id: &str) -> Result<Vec<RejectionRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {REJECTION_COLS} FROM p3_rejections r WHERE r.task_id = $1 ORDER BY r.seq"),
                &[&task_id],
            )
            .await?;
        rows.iter().map(rejection_from_row).collect()
    }

    /// Rejections for one task/operation ordered by seq.
    pub async fn list_rejections_for(
        &self,
        task_id: &str,
        operation: &str,
    ) -> Result<Vec<RejectionRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {REJECTION_COLS} FROM p3_rejections r \
                     WHERE r.task_id = $1 AND r.operation = $2 ORDER BY r.seq"
                ),
                &[&task_id, &operation],
            )
            .await?;
        rows.iter().map(rejection_from_row).collect()
    }
}
