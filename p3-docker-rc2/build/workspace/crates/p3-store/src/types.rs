//! Public data types, error taxonomy and row mappers for `p3-store`.
//!
//! All timestamps exposed by this crate are **epoch milliseconds derived from
//! PostgreSQL timestamps** (`(extract(epoch from col) * 1000)::bigint`). No
//! client clock value ever participates in a lease/fence decision.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio_postgres::Row;
use uuid::Uuid;

use p3_core::TaskStatus;

/// Default DSN for the isolated P3 test database.
pub const DEFAULT_TEST_DSN: &str = "postgres://p1@127.0.0.1:55432/p3test?sslmode=disable";
/// Default DSN for the official local P3 database.
pub const DEFAULT_DSN: &str = "postgres://p1@127.0.0.1:55432/p3swarm?sslmode=disable";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Fail-closed checkpoint failure codes (stable snake_case strings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointErrorCode {
    /// No checkpoint exists for the task's current checkpoint version.
    Missing,
    /// Blob missing, digest mismatch, non-canonical content, invalid state or
    /// state that does not recompute from step 0.
    Corrupt,
    /// The requested/current checkpoint version does not match the task row.
    VersionMismatch,
    /// Executor type/version differs from what the loading node expects or is
    /// not in `p3_core::SUPPORTED_EXECUTOR_VERSIONS`.
    ExecutorVersionIncompatible,
    /// Checkpoint input digest differs from the task input digest.
    InputMismatch,
    /// Task was cancelled; the worker must stop and must not fail the task.
    TaskCancelled,
    /// Task is in a state that cannot load a checkpoint (e.g. SUCCEEDED/FAILED).
    TaskStateInvalid,
    /// State supplied to `save_checkpoint` failed `p3_core::validate_state`.
    StateInvalid,
}

impl CheckpointErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckpointErrorCode::Missing => "checkpoint_missing",
            CheckpointErrorCode::Corrupt => "checkpoint_corrupt",
            CheckpointErrorCode::VersionMismatch => "checkpoint_version_mismatch",
            CheckpointErrorCode::ExecutorVersionIncompatible => "executor_version_incompatible",
            CheckpointErrorCode::InputMismatch => "input_mismatch",
            CheckpointErrorCode::TaskCancelled => "task_cancelled",
            CheckpointErrorCode::TaskStateInvalid => "checkpoint_task_state_invalid",
            CheckpointErrorCode::StateInvalid => "checkpoint_state_invalid",
        }
    }
}

impl std::fmt::Display for CheckpointErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned by [`crate::PgStore`].
///
/// Domain errors are typed so nodes/schedulers can react without parsing
/// strings; the helper predicates below are the stable contract:
/// * `is_lease_held()` — acquire lost a race; do not treat as failure.
/// * `is_lease_lost()` — worker must stop: lease lost/expired, stale fence,
///   terminal task. Never call `fail_task_fenced` for these.
/// * `is_fencing_rejected()` — stale/old-token attempt was rejected and a
///   `p3_rejections` row was recorded.
/// * `checkpoint_failure_reason()` — fail-closed checkpoint reason
///   (`checkpoint_corrupt`, `executor_version_incompatible`, ...). For
///   `task_cancelled` the worker must stop without failing the task; for the
///   others call `fail_task_fenced(reason)`.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid PostgreSQL DSN: {0}")]
    Config(String),
    #[error("failed to build PostgreSQL pool: {0}")]
    Build(#[from] deadpool_postgres::BuildError),
    #[error("PostgreSQL pool error: {0}")]
    Pool(#[from] deadpool_postgres::PoolError),
    #[error("PostgreSQL error: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("reset refused: {0}")]
    ResetGuard(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("transaction retries exhausted: {0}")]
    RetriesExhausted(String),

    /// `acquire_lease` found a live (unexpired, ACTIVE) lease held by another
    /// owner. A rejection row `op=acquire reason=lease_held` was recorded.
    #[error("lease held for task {task_id} by {owner:?} until {lease_until_ms:?}: {detail}")]
    LeaseHeld {
        task_id: String,
        owner: Option<String>,
        lease_until_ms: Option<i64>,
        detail: String,
    },
    /// Lease ownership was lost (released, missing, owner/lease-id mismatch or
    /// task terminal) but the token was not necessarily stale.
    #[error("lease lost for task {task_id}: {reason} ({detail})")]
    LeaseLost {
        task_id: String,
        reason: String,
        detail: String,
    },
    /// The lease existed and matched but DB `clock_timestamp()` reached
    /// `lease_until`; the caller must re-acquire/take over.
    #[error("lease expired for task {task_id} (lease_until_ms={lease_until_ms}, now_ms={now_ms})")]
    LeaseExpired {
        task_id: String,
        lease_until_ms: i64,
        now_ms: i64,
    },
    /// Stale/old fencing token, mismatched lease identity or non-active task
    /// state rejected the fenced operation; a rejection row was recorded and
    /// no result/effect/checkpoint/state change was committed.
    #[error("fencing rejected for task {task_id}: {reason} ({detail})")]
    FencingRejected {
        task_id: String,
        reason: String,
        detail: String,
    },
    /// Task is in a terminal state (`SUCCEEDED`/`FAILED`/`CANCELLED`).
    #[error("task {task_id} is terminal ({status})")]
    TaskTerminal { task_id: String, status: String },
    /// Fail-closed checkpoint validation failure.
    #[error("checkpoint error for task {task_id}: {code} ({detail})")]
    Checkpoint {
        task_id: String,
        code: CheckpointErrorCode,
        detail: String,
    },
    /// `expected_version` passed to `save_checkpoint` did not equal the task's
    /// current checkpoint version.
    #[error("checkpoint version conflict for task {task_id}: expected {expected}, current {current}")]
    VersionConflict {
        task_id: String,
        expected: i32,
        current: i32,
    },
    /// A result already exists for this task and differs from this attempt
    /// (same token different output, or a polluted effect key).
    #[error("result conflict for task {task_id}: {detail}")]
    ResultConflict { task_id: String, detail: String },
    /// Effect idempotency key already exists with a different payload/type or
    /// fence while the caller's lease is valid.
    #[error("effect conflict for task {task_id}: {detail}")]
    EffectConflict { task_id: String, detail: String },
    /// `checkpoint_cleanup` was blocked by the DB cleanup guard (referenced by
    /// the current task state or task still has an ACTIVE lease).
    #[error("checkpoint cleanup blocked: {0}")]
    CleanupBlocked(String),
    /// Unknown status string read from the database.
    #[error("unknown status: {0}")]
    UnknownStatus(String),
}

impl StoreError {
    /// SQLSTATE of the underlying PostgreSQL error, when there is one.
    pub fn sqlstate(&self) -> Option<String> {
        match self {
            StoreError::Postgres(e) => e.code().map(|c| c.code().to_owned()),
            _ => None,
        }
    }

    fn sqlstate_is(&self, codes: &[&str]) -> bool {
        self.sqlstate()
            .map(|c| codes.iter().any(|x| *x == c))
            .unwrap_or(false)
    }

    /// True for pool/connection-class problems worth retrying at the operation
    /// level: pool acquire failures, IO/connection errors (no SQLSTATE),
    /// deadlock, serialization failure, server shutdown, too many connections.
    pub fn is_transient(&self) -> bool {
        match self {
            StoreError::Pool(_) | StoreError::RetriesExhausted(_) => true,
            StoreError::Postgres(e) => match e.code() {
                None => true,
                Some(code) => {
                    let c = code.code();
                    c.starts_with("08")
                        || matches!(
                            c,
                            "40001" | "40P01" | "57P01" | "57P02" | "57P03" | "53300" | "55P03"
                        )
                }
            },
            _ => false,
        }
    }

    /// Deadlock or serialization failure: the transaction was definitely
    /// aborted, so re-running the whole transaction is safe.
    pub fn is_retryable_transaction(&self) -> bool {
        self.sqlstate_is(&["40P01", "40001"])
    }

    pub fn is_unique_violation(&self) -> bool {
        self.sqlstate_is(&["23505"])
    }
    pub fn is_foreign_key_violation(&self) -> bool {
        self.sqlstate_is(&["23503"])
    }
    pub fn is_check_violation(&self) -> bool {
        self.sqlstate_is(&["23514"])
    }
    pub fn is_not_found(&self) -> bool {
        matches!(self, StoreError::NotFound(_))
    }

    /// `acquire_lease` conflict: a live lease exists for the task.
    pub fn is_lease_held(&self) -> bool {
        matches!(self, StoreError::LeaseHeld { .. })
    }

    /// Worker/owner must stop: lease lost/expired, stale fence or terminal
    /// task. Do **not** call `fail_task_fenced` when this is true.
    pub fn is_lease_lost(&self) -> bool {
        matches!(
            self,
            StoreError::LeaseLost { .. }
                | StoreError::LeaseExpired { .. }
                | StoreError::FencingRejected { .. }
                | StoreError::TaskTerminal { .. }
        )
    }

    /// A stale/old-token (or otherwise fenced) operation was rejected and a
    /// `p3_rejections` row was recorded; nothing was committed.
    pub fn is_fencing_rejected(&self) -> bool {
        matches!(self, StoreError::FencingRejected { .. })
    }

    pub fn is_lease_expired(&self) -> bool {
        matches!(self, StoreError::LeaseExpired { .. })
    }

    pub fn is_task_terminal(&self) -> bool {
        matches!(self, StoreError::TaskTerminal { .. })
    }

    pub fn is_task_cancelled(&self) -> bool {
        match self {
            StoreError::Checkpoint { code, .. } => *code == CheckpointErrorCode::TaskCancelled,
            StoreError::TaskTerminal { status, .. } => status == "CANCELLED",
            _ => false,
        }
    }

    /// True for any fail-closed checkpoint validation failure.
    pub fn is_checkpoint_failure(&self) -> bool {
        matches!(
            self,
            StoreError::Checkpoint { .. } | StoreError::VersionConflict { .. }
        )
    }

    /// Stable fail-closed checkpoint reason string, or `None` when this is not
    /// a checkpoint validation failure. `task_cancelled` means "stop"; other
    /// reasons are passed to `fail_task_fenced(reason)`.
    pub fn checkpoint_failure_reason(&self) -> Option<&'static str> {
        match self {
            StoreError::Checkpoint { code, .. } => Some(code.as_str()),
            StoreError::VersionConflict { .. } => Some("checkpoint_version_mismatch"),
            _ => None,
        }
    }

    /// Reason string for rejections / logs, when this error carried one.
    pub fn reason(&self) -> Option<&str> {
        match self {
            StoreError::LeaseHeld { .. } => Some("lease_held"),
            StoreError::LeaseLost { reason, .. } => Some(reason),
            StoreError::LeaseExpired { .. } => Some("lease_expired"),
            StoreError::FencingRejected { reason, .. } => Some(reason),
            StoreError::TaskTerminal { .. } => Some("task_terminal"),
            StoreError::Checkpoint { code, .. } => Some(code.as_str()),
            StoreError::VersionConflict { .. } => Some("checkpoint_version_mismatch"),
            StoreError::ResultConflict { .. } => Some("result_conflict"),
            StoreError::EffectConflict { .. } => Some("effect_conflict"),
            StoreError::NotFound(_) => Some("not_found"),
            StoreError::Invalid(_) => Some("invalid"),
            _ => None,
        }
    }
}

impl StoreError {
    pub(crate) fn cancelled(task_id: &str, detail: &str) -> StoreError {
        StoreError::Checkpoint {
            task_id: task_id.to_owned(),
            code: CheckpointErrorCode::TaskCancelled,
            detail: detail.to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tasks / workflows
// ---------------------------------------------------------------------------

/// Input specification for one task in [`crate::PgStore::create_workflow`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSpec {
    pub task_id: String,
    pub task_type: String,
    pub payload: Value,
    pub checkpointable: bool,
    /// Mirrored into `p3_tasks.steps`; the executor reads `payload.steps`.
    pub steps: u32,
    pub max_attempts: i32,
    /// Defaults to `{task_id}:result` (globally unique) when `None`.
    pub idempotency_key: Option<String>,
}

impl TaskSpec {
    /// Convenience constructor for the standard checkpointable chain task.
    /// `steps` is taken from `payload.steps` (default 4).
    pub fn new(task_id: impl Into<String>, payload: Value) -> Self {
        let task_id = task_id.into();
        let steps = p3_core::task_steps(&payload) as u32;
        let checkpointable = payload
            .get("checkpointable")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        TaskSpec {
            task_id,
            task_type: "checkpointable_chain".to_owned(),
            payload,
            checkpointable,
            steps,
            max_attempts: 3,
            idempotency_key: None,
        }
    }

    /// Default idempotency key used when `idempotency_key` is `None`.
    pub fn default_idempotency_key(&self) -> String {
        format!("{}:result", self.task_id)
    }
}

/// A row of `p3_tasks`. Timestamps are DB-derived epoch milliseconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub task_id: String,
    pub workflow_id: String,
    pub task_type: String,
    pub status: TaskStatus,
    pub payload: Value,
    pub input_digest: String,
    pub checkpointable: bool,
    pub steps: i32,
    pub attempt: i32,
    pub max_attempts: i32,
    pub fencing_token: i64,
    pub lease_generation: i64,
    pub current_checkpoint_id: Option<Uuid>,
    pub current_checkpoint_version: i32,
    pub state_version: i64,
    pub idempotency_key: String,
    pub result_ref: Option<String>,
    pub last_error: Option<String>,
    pub available_at_ms: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub completed_at_ms: Option<i64>,
}

/// A row of `p3_workflows`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowRecord {
    pub workflow_id: String,
    pub title: String,
    pub status: String,
    pub state_version: i64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub metadata: Value,
}

/// A row of `p3_workflow_results`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowResult {
    pub workflow_id: String,
    pub status: String,
    pub task_count: i32,
    pub succeeded_count: i32,
    pub failed_count: i32,
    pub cancelled_count: i32,
    pub aggregate_digest: String,
    pub summary: Value,
    pub created_at_ms: i64,
}

/// Task counts grouped by status (plus total).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskCounts {
    pub total: i64,
    pub pending: i64,
    pub leased: i64,
    pub running: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
}

/// Workflow counts grouped by status (plus total).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowCounts {
    pub total: i64,
    pub running: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
}

// ---------------------------------------------------------------------------
// Leases
// ---------------------------------------------------------------------------

/// Authoritative lease grant returned by acquire/renew/mark_running and by
/// lease queries. Every timestamp is DB-derived epoch milliseconds.
///
/// `state_version` is the **task** state version; `lease_state_version` is the
/// lease row's own version. `ttl_ms` is the effective remaining/granted TTL
/// computed from DB timestamps (`lease_until_ms - acquired_at_ms` for stored
/// rows; for `acquire`/`renew` it is at least the requested TTL, since the
/// timestamps are taken from DB `clock_timestamp()`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseGrant {
    pub task_id: String,
    pub workflow_id: String,
    pub lease_id: Uuid,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub lease_generation: i64,
    pub fencing_token: i64,
    /// Task state version after the operation.
    pub state_version: i64,
    /// Lease row state version.
    pub lease_state_version: i64,
    pub attempt: i32,
    /// Task status (`LEASED`/`RUNNING`/...).
    pub status: TaskStatus,
    /// Lease row status: `ACTIVE`, `RELEASED` or `EXPIRED`.
    pub lease_status: String,
    pub acquired_at_ms: i64,
    pub heartbeat_at_ms: i64,
    pub lease_until_ms: i64,
    pub updated_at_ms: i64,
    pub ttl_ms: i64,
    /// True iff `lease_status == ACTIVE` and DB `clock_timestamp() < lease_until`.
    pub is_active: bool,
    /// True iff `!is_active`.
    pub is_expired: bool,
}

/// Active lease count per agent (for scheduler capacity selection).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentLeaseCount {
    pub agent_id: String,
    pub node_id: String,
    pub active_leases: i64,
}

/// One expired lease returned by [`crate::PgStore::expire_leases`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpiredLease {
    pub task_id: String,
    pub lease_id: Uuid,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub fencing_token: i64,
    pub lease_generation: i64,
    pub lease_until_ms: i64,
}

/// Result of [`crate::PgStore::expire_leases`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExpireReport {
    pub count: usize,
    pub expired: Vec<ExpiredLease>,
    pub now_ms: i64,
}

// ---------------------------------------------------------------------------
// Checkpoints
// ---------------------------------------------------------------------------

/// Metadata of a saved checkpoint (`p3_checkpoints` row).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub checkpoint_id: Uuid,
    pub task_id: String,
    pub workflow_id: String,
    pub checkpoint_version: i32,
    pub executor_type: String,
    pub executor_version: String,
    pub input_digest: String,
    pub state_digest: String,
    pub fencing_token: i64,
    pub lease_id: Uuid,
    pub source_node_id: String,
    pub resume_metadata: Value,
    pub created_at_ms: i64,
}

/// Validated checkpoint returned by [`crate::PgStore::load_checkpoint`].
///
/// `state` is the canonical `{ "step": u64, "value": u64 }` JSON and
/// `chain_state` its typed form. `payload` is the task payload, so a resuming
/// node can continue without another round trip. `fencing_token`/`lease_id`
/// are those of the checkpoint's *original* writer (they may be older than the
/// loading owner's); ownership is validated against the current lease.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointState {
    pub task_id: String,
    pub workflow_id: String,
    pub checkpoint_id: Uuid,
    pub checkpoint_version: i32,
    pub state: Value,
    pub chain_state: p3_core::ChainState,
    pub payload: Value,
    pub steps: u64,
    pub state_digest: String,
    pub input_digest: String,
    pub executor_type: String,
    pub executor_version: String,
    pub fencing_token: i64,
    pub lease_id: Uuid,
    pub source_node_id: String,
    pub resume_metadata: Value,
    pub created_at_ms: i64,
}

/// A `p3_checkpoint_blobs` row (raw canonical content + sha256).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointBlob {
    pub checkpoint_id: Uuid,
    pub content: String,
    pub content_sha256: String,
    pub created_at_ms: i64,
}

// ---------------------------------------------------------------------------
// Fenced result / effect boundary
// ---------------------------------------------------------------------------

/// Receipt for a fenced result commit (new commit or idempotent duplicate).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitReceipt {
    pub task_id: String,
    pub workflow_id: String,
    pub lease_id: Uuid,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub lease_generation: i64,
    pub fencing_token: i64,
    pub idempotency_key: String,
    pub input_digest: String,
    pub output_digest: String,
    pub output: Value,
    pub effect_id: Uuid,
    pub effect_idempotency_key: String,
    pub effect_type: String,
    pub state_version: i64,
    pub attempt: i32,
    pub completed_at_ms: i64,
    /// Workflow status after the in-transaction finalize attempt (if any).
    pub workflow_status: Option<String>,
    pub workflow_finalized: bool,
    pub committed_at_ms: i64,
}

/// Outcome of [`crate::PgStore::commit_result_fenced`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CommitOutcome {
    /// First successful commit: result + effect + SUCCEEDED + event + outbox
    /// (+ workflow finalize) were committed atomically.
    Committed(CommitReceipt),
    /// Idempotent retry by the same fence (token/lease/owner) with identical
    /// output digest; no new rows were written.
    Duplicate(CommitReceipt),
}

impl CommitOutcome {
    pub fn is_committed(&self) -> bool {
        matches!(self, CommitOutcome::Committed(_))
    }
    pub fn is_duplicate(&self) -> bool {
        matches!(self, CommitOutcome::Duplicate(_))
    }
    pub fn receipt(&self) -> &CommitReceipt {
        match self {
            CommitOutcome::Committed(r) | CommitOutcome::Duplicate(r) => r,
        }
    }
    pub fn outcome_str(&self) -> &'static str {
        match self {
            CommitOutcome::Committed(_) => "committed",
            CommitOutcome::Duplicate(_) => "duplicate",
        }
    }
}

/// A row of `p3_results`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultRecord {
    pub task_id: String,
    pub workflow_id: String,
    pub agent_id: String,
    pub node_id: String,
    pub lease_id: Uuid,
    pub lease_generation: i64,
    pub fencing_token: i64,
    pub idempotency_key: String,
    pub input_digest: String,
    pub output_digest: String,
    pub output: Value,
    pub created_at_ms: i64,
}

/// A row of `p3_side_effect_ledger`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectRecord {
    pub effect_id: Uuid,
    pub idempotency_key: String,
    pub task_id: String,
    pub lease_id: Uuid,
    pub lease_owner: String,
    pub owner_node_id: String,
    pub lease_generation: i64,
    pub fencing_token: i64,
    pub effect_type: String,
    pub payload_digest: String,
    pub payload: Value,
    pub committed_at_ms: i64,
}

/// Outcome of [`crate::PgStore::commit_effect_fenced`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum EffectOutcome {
    Committed(EffectRecord),
    /// Same idempotency key + payload + effect type under the **same valid
    /// fence**: the existing ledger row is returned, nothing new inserted.
    Duplicate(EffectRecord),
}

impl EffectOutcome {
    pub fn is_committed(&self) -> bool {
        matches!(self, EffectOutcome::Committed(_))
    }
    pub fn is_duplicate(&self) -> bool {
        matches!(self, EffectOutcome::Duplicate(_))
    }
    pub fn record(&self) -> &EffectRecord {
        match self {
            EffectOutcome::Committed(r) | EffectOutcome::Duplicate(r) => r,
        }
    }
    pub fn outcome_str(&self) -> &'static str {
        match self {
            EffectOutcome::Committed(_) => "committed",
            EffectOutcome::Duplicate(_) => "duplicate",
        }
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// Input for [`crate::PgStore::register_agents`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSpec {
    pub agent_id: String,
    /// Defaults to `"general"` in [`AgentSpec::new`].
    pub team: String,
    pub concurrency_limit: i32,
}

impl AgentSpec {
    /// `team = "general"`, `concurrency_limit = 1`.
    pub fn new(agent_id: impl Into<String>) -> Self {
        AgentSpec {
            agent_id: agent_id.into(),
            team: "general".to_owned(),
            concurrency_limit: 1,
        }
    }
    pub fn with_team(mut self, team: impl Into<String>) -> Self {
        self.team = team.into();
        self
    }
    pub fn with_concurrency_limit(mut self, limit: i32) -> Self {
        self.concurrency_limit = limit;
        self
    }
}

/// A row of `p3_nodes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    pub node_id: String,
    pub host_label: String,
    pub boot_id: Uuid,
    pub status: String,
    pub agents_total: i32,
    pub restart_count: i32,
    pub started_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub stopped_at_ms: Option<i64>,
    pub metadata: Value,
}

/// A row of `p3_agents`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub node_id: String,
    pub team: String,
    pub concurrency_limit: i32,
    pub status: String,
    pub registered_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub metadata: Value,
}

/// A row of `p3_schedulers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerRecord {
    pub scheduler_id: String,
    pub boot_id: Uuid,
    pub status: String,
    pub started_at_ms: i64,
    pub last_seen_at_ms: i64,
    pub stopped_at_ms: Option<i64>,
    pub restart_count: i32,
    pub claim_wins: i32,
    pub claim_rejections: i32,
}

/// Result of [`crate::PgStore::mark_stale_nodes`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StaleReport {
    pub offline_ms: i64,
    pub nodes_marked: Vec<String>,
    pub agents_marked: i64,
}

// ---------------------------------------------------------------------------
// Events / rejections / outbox
// ---------------------------------------------------------------------------

/// A row of `p3_events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub seq: i64,
    pub event_id: Uuid,
    pub workflow_id: Option<String>,
    pub task_id: Option<String>,
    pub event_type: String,
    pub lease_id: Option<Uuid>,
    pub lease_owner: Option<String>,
    pub node_id: Option<String>,
    pub fencing_token: Option<i64>,
    pub lease_generation: Option<i64>,
    pub state_version: Option<i64>,
    pub detail: Value,
    pub occurred_at_ms: i64,
}

/// A row of `p3_rejections`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectionRecord {
    pub seq: i64,
    pub rejection_id: Uuid,
    pub task_id: Option<String>,
    pub operation: String,
    pub lease_owner: Option<String>,
    pub owner_node_id: Option<String>,
    pub lease_id: Option<Uuid>,
    pub fencing_token: Option<i64>,
    pub lease_generation: Option<i64>,
    pub reason: String,
    pub detail: Value,
    pub occurred_at_ms: i64,
}

/// A row of `p3_outbox`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub event_id: Uuid,
    pub publisher: String,
    pub subject: String,
    pub envelope: Value,
    pub created_at_ms: i64,
    pub published_at_ms: Option<i64>,
    pub attempts: i32,
    pub last_error: Option<String>,
}

/// Outbox summary counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxCounts {
    pub total: i64,
    pub pending: i64,
    pub published: i64,
}

// ---------------------------------------------------------------------------
// SQL column lists (shared so row mappers and queries stay in lockstep)
// ---------------------------------------------------------------------------

pub(crate) const TASK_COLS: &str = "t.task_id, t.workflow_id, t.task_type, t.status, t.payload, \
    t.input_digest, t.checkpointable, t.steps, t.attempt, t.max_attempts, t.fencing_token, \
    t.lease_generation, t.current_checkpoint_id, t.current_checkpoint_version, t.state_version, \
    t.idempotency_key, t.result_ref, t.last_error, \
    (extract(epoch from t.available_at) * 1000)::bigint AS available_at_ms, \
    (extract(epoch from t.created_at) * 1000)::bigint AS created_at_ms, \
    (extract(epoch from t.updated_at) * 1000)::bigint AS updated_at_ms, \
    (extract(epoch from t.completed_at) * 1000)::bigint AS completed_at_ms";

pub(crate) const LEASE_COLS: &str = "l.task_id, t.workflow_id, l.lease_id, l.lease_owner, \
    l.owner_node_id, l.lease_generation, l.fencing_token, l.attempt, l.status AS lease_status, \
    t.status AS task_status, t.state_version AS task_state_version, l.state_version AS lease_state_version, \
    (extract(epoch from l.acquired_at) * 1000)::bigint AS acquired_at_ms, \
    (extract(epoch from l.heartbeat_at) * 1000)::bigint AS heartbeat_at_ms, \
    (extract(epoch from l.lease_until) * 1000)::bigint AS lease_until_ms, \
    (extract(epoch from l.updated_at) * 1000)::bigint AS updated_at_ms, \
    (l.status = 'ACTIVE' AND clock_timestamp() < l.lease_until) AS is_active";

pub(crate) const EVENT_COLS: &str = "e.seq, e.event_id, e.workflow_id, e.task_id, e.event_type, \
    e.lease_id, e.lease_owner, e.node_id, e.fencing_token, e.lease_generation, e.state_version, \
    e.detail, (extract(epoch from e.occurred_at) * 1000)::bigint AS occurred_at_ms";

pub(crate) const REJECTION_COLS: &str = "r.seq, r.rejection_id, r.task_id, r.operation, \
    r.lease_owner, r.owner_node_id, r.lease_id, r.fencing_token, r.lease_generation, r.reason, \
    r.detail, (extract(epoch from r.occurred_at) * 1000)::bigint AS occurred_at_ms";

pub(crate) const RESULT_COLS: &str = "r.task_id, r.workflow_id, r.agent_id, r.node_id, r.lease_id, \
    r.lease_generation, r.fencing_token, r.idempotency_key, r.input_digest, r.output_digest, \
    r.output_json, (extract(epoch from r.created_at) * 1000)::bigint AS created_at_ms";

pub(crate) const CHECKPOINT_COLS: &str = "c.checkpoint_id, c.task_id, c.workflow_id, \
    c.checkpoint_version, c.executor_type, c.executor_version, c.input_digest, c.state_digest, \
    c.fencing_token, c.lease_id, c.source_node_id, c.resume_metadata, \
    (extract(epoch from c.created_at) * 1000)::bigint AS created_at_ms";

pub(crate) const WORKFLOW_COLS: &str = "w.workflow_id, w.title, w.status, w.state_version, \
    w.metadata, (extract(epoch from w.created_at) * 1000)::bigint AS created_at_ms, \
    (extract(epoch from w.updated_at) * 1000)::bigint AS updated_at_ms, \
    (extract(epoch from w.finished_at) * 1000)::bigint AS finished_at_ms";

pub(crate) const WORKFLOW_RESULT_COLS: &str = "w.workflow_id, w.status, w.task_count, \
    w.succeeded_count, w.failed_count, w.cancelled_count, w.aggregate_digest, w.summary_json, \
    (extract(epoch from w.created_at) * 1000)::bigint AS created_at_ms";

pub(crate) const NODE_COLS: &str = "n.node_id, n.host_label, n.boot_id, n.status, n.agents_total, \
    n.restart_count, n.metadata, \
    (extract(epoch from n.started_at) * 1000)::bigint AS started_at_ms, \
    (extract(epoch from n.last_seen_at) * 1000)::bigint AS last_seen_at_ms, \
    (extract(epoch from n.stopped_at) * 1000)::bigint AS stopped_at_ms";

pub(crate) const AGENT_COLS: &str = "a.agent_id, a.node_id, a.team, a.concurrency_limit, a.status, \
    a.metadata, (extract(epoch from a.registered_at) * 1000)::bigint AS registered_at_ms, \
    (extract(epoch from a.last_seen_at) * 1000)::bigint AS last_seen_at_ms";

pub(crate) const SCHEDULER_COLS: &str = "s.scheduler_id, s.boot_id, s.status, s.restart_count, \
    s.claim_wins, s.claim_rejections, \
    (extract(epoch from s.started_at) * 1000)::bigint AS started_at_ms, \
    (extract(epoch from s.last_seen_at) * 1000)::bigint AS last_seen_at_ms, \
    (extract(epoch from s.stopped_at) * 1000)::bigint AS stopped_at_ms";

pub(crate) const OUTBOX_COLS: &str = "o.event_id, o.publisher, o.subject, o.envelope_json, \
    o.attempts, o.last_error, \
    (extract(epoch from o.created_at) * 1000)::bigint AS created_at_ms, \
    (extract(epoch from o.published_at) * 1000)::bigint AS published_at_ms";

pub(crate) const EFFECT_COLS: &str = "e.effect_id, e.idempotency_key, e.task_id, e.lease_id, \
    e.lease_owner, e.owner_node_id, e.lease_generation, e.fencing_token, e.effect_type, \
    e.payload_digest, e.payload_json, \
    (extract(epoch from e.committed_at) * 1000)::bigint AS committed_at_ms";

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

fn parse_task_status(s: &str) -> Result<TaskStatus, StoreError> {
    s.parse::<TaskStatus>()
        .map_err(|e| StoreError::UnknownStatus(format!("{s}: {e}")))
}

pub(crate) fn task_from_row(row: &Row) -> Result<TaskRecord, StoreError> {
    let status: String = row.try_get("status")?;
    Ok(TaskRecord {
        task_id: row.try_get("task_id")?,
        workflow_id: row.try_get("workflow_id")?,
        task_type: row.try_get("task_type")?,
        status: parse_task_status(&status)?,
        payload: row.try_get("payload")?,
        input_digest: row.try_get("input_digest")?,
        checkpointable: row.try_get("checkpointable")?,
        steps: row.try_get("steps")?,
        attempt: row.try_get("attempt")?,
        max_attempts: row.try_get("max_attempts")?,
        fencing_token: row.try_get("fencing_token")?,
        lease_generation: row.try_get("lease_generation")?,
        current_checkpoint_id: row.try_get("current_checkpoint_id")?,
        current_checkpoint_version: row.try_get("current_checkpoint_version")?,
        state_version: row.try_get("state_version")?,
        idempotency_key: row.try_get("idempotency_key")?,
        result_ref: row.try_get("result_ref")?,
        last_error: row.try_get("last_error")?,
        available_at_ms: row.try_get("available_at_ms")?,
        created_at_ms: row.try_get("created_at_ms")?,
        updated_at_ms: row.try_get("updated_at_ms")?,
        completed_at_ms: row.try_get("completed_at_ms")?,
    })
}

pub(crate) fn lease_from_row(row: &Row) -> Result<LeaseGrant, StoreError> {
    let task_status: String = row.try_get("task_status")?;
    let lease_status: String = row.try_get("lease_status")?;
    let acquired_at_ms: i64 = row.try_get("acquired_at_ms")?;
    let lease_until_ms: i64 = row.try_get("lease_until_ms")?;
    let is_active: bool = row.try_get("is_active")?;
    Ok(LeaseGrant {
        task_id: row.try_get("task_id")?,
        workflow_id: row.try_get("workflow_id")?,
        lease_id: row.try_get("lease_id")?,
        lease_owner: row.try_get("lease_owner")?,
        owner_node_id: row.try_get("owner_node_id")?,
        lease_generation: row.try_get("lease_generation")?,
        fencing_token: row.try_get("fencing_token")?,
        state_version: row.try_get("task_state_version")?,
        lease_state_version: row.try_get("lease_state_version")?,
        attempt: row.try_get("attempt")?,
        status: parse_task_status(&task_status)?,
        lease_status: lease_status.clone(),
        acquired_at_ms,
        heartbeat_at_ms: row.try_get("heartbeat_at_ms")?,
        lease_until_ms,
        updated_at_ms: row.try_get("updated_at_ms")?,
        ttl_ms: (lease_until_ms - acquired_at_ms).max(0),
        is_active,
        is_expired: !is_active,
    })
}

pub(crate) fn event_from_row(row: &Row) -> Result<EventRecord, StoreError> {
    Ok(EventRecord {
        seq: row.try_get("seq")?,
        event_id: row.try_get("event_id")?,
        workflow_id: row.try_get("workflow_id")?,
        task_id: row.try_get("task_id")?,
        event_type: row.try_get("event_type")?,
        lease_id: row.try_get("lease_id")?,
        lease_owner: row.try_get("lease_owner")?,
        node_id: row.try_get("node_id")?,
        fencing_token: row.try_get("fencing_token")?,
        lease_generation: row.try_get("lease_generation")?,
        state_version: row.try_get("state_version")?,
        detail: row.try_get("detail")?,
        occurred_at_ms: row.try_get("occurred_at_ms")?,
    })
}

pub(crate) fn rejection_from_row(row: &Row) -> Result<RejectionRecord, StoreError> {
    Ok(RejectionRecord {
        seq: row.try_get("seq")?,
        rejection_id: row.try_get("rejection_id")?,
        task_id: row.try_get("task_id")?,
        operation: row.try_get("operation")?,
        lease_owner: row.try_get("lease_owner")?,
        owner_node_id: row.try_get("owner_node_id")?,
        lease_id: row.try_get("lease_id")?,
        fencing_token: row.try_get("fencing_token")?,
        lease_generation: row.try_get("lease_generation")?,
        reason: row.try_get("reason")?,
        detail: row.try_get("detail")?,
        occurred_at_ms: row.try_get("occurred_at_ms")?,
    })
}

pub(crate) fn result_from_row(row: &Row) -> Result<ResultRecord, StoreError> {
    Ok(ResultRecord {
        task_id: row.try_get("task_id")?,
        workflow_id: row.try_get("workflow_id")?,
        agent_id: row.try_get("agent_id")?,
        node_id: row.try_get("node_id")?,
        lease_id: row.try_get("lease_id")?,
        lease_generation: row.try_get("lease_generation")?,
        fencing_token: row.try_get("fencing_token")?,
        idempotency_key: row.try_get("idempotency_key")?,
        input_digest: row.try_get("input_digest")?,
        output_digest: row.try_get("output_digest")?,
        output: row.try_get("output_json")?,
        created_at_ms: row.try_get("created_at_ms")?,
    })
}

pub(crate) fn effect_from_row(row: &Row) -> Result<EffectRecord, StoreError> {
    Ok(EffectRecord {
        effect_id: row.try_get("effect_id")?,
        idempotency_key: row.try_get("idempotency_key")?,
        task_id: row.try_get("task_id")?,
        lease_id: row.try_get("lease_id")?,
        lease_owner: row.try_get("lease_owner")?,
        owner_node_id: row.try_get("owner_node_id")?,
        lease_generation: row.try_get("lease_generation")?,
        fencing_token: row.try_get("fencing_token")?,
        effect_type: row.try_get("effect_type")?,
        payload_digest: row.try_get("payload_digest")?,
        payload: row.try_get("payload_json")?,
        committed_at_ms: row.try_get("committed_at_ms")?,
    })
}

pub(crate) fn checkpoint_from_row(row: &Row) -> Result<CheckpointInfo, StoreError> {
    Ok(CheckpointInfo {
        checkpoint_id: row.try_get("checkpoint_id")?,
        task_id: row.try_get("task_id")?,
        workflow_id: row.try_get("workflow_id")?,
        checkpoint_version: row.try_get("checkpoint_version")?,
        executor_type: row.try_get("executor_type")?,
        executor_version: row.try_get("executor_version")?,
        input_digest: row.try_get("input_digest")?,
        state_digest: row.try_get("state_digest")?,
        fencing_token: row.try_get("fencing_token")?,
        lease_id: row.try_get("lease_id")?,
        source_node_id: row.try_get("source_node_id")?,
        resume_metadata: row.try_get("resume_metadata")?,
        created_at_ms: row.try_get("created_at_ms")?,
    })
}

pub(crate) fn workflow_from_row(row: &Row) -> Result<WorkflowRecord, StoreError> {
    Ok(WorkflowRecord {
        workflow_id: row.try_get("workflow_id")?,
        title: row.try_get("title")?,
        status: row.try_get("status")?,
        state_version: row.try_get("state_version")?,
        created_at_ms: row.try_get("created_at_ms")?,
        updated_at_ms: row.try_get("updated_at_ms")?,
        finished_at_ms: row.try_get("finished_at_ms")?,
        metadata: row.try_get("metadata")?,
    })
}

pub(crate) fn workflow_result_from_row(row: &Row) -> Result<WorkflowResult, StoreError> {
    Ok(WorkflowResult {
        workflow_id: row.try_get("workflow_id")?,
        status: row.try_get("status")?,
        task_count: row.try_get("task_count")?,
        succeeded_count: row.try_get("succeeded_count")?,
        failed_count: row.try_get("failed_count")?,
        cancelled_count: row.try_get("cancelled_count")?,
        aggregate_digest: row.try_get("aggregate_digest")?,
        summary: row.try_get("summary_json")?,
        created_at_ms: row.try_get("created_at_ms")?,
    })
}

pub(crate) fn node_from_row(row: &Row) -> Result<NodeRecord, StoreError> {
    Ok(NodeRecord {
        node_id: row.try_get("node_id")?,
        host_label: row.try_get("host_label")?,
        boot_id: row.try_get("boot_id")?,
        status: row.try_get("status")?,
        agents_total: row.try_get("agents_total")?,
        restart_count: row.try_get("restart_count")?,
        started_at_ms: row.try_get("started_at_ms")?,
        last_seen_at_ms: row.try_get("last_seen_at_ms")?,
        stopped_at_ms: row.try_get("stopped_at_ms")?,
        metadata: row.try_get("metadata")?,
    })
}

pub(crate) fn agent_from_row(row: &Row) -> Result<AgentRecord, StoreError> {
    Ok(AgentRecord {
        agent_id: row.try_get("agent_id")?,
        node_id: row.try_get("node_id")?,
        team: row.try_get("team")?,
        concurrency_limit: row.try_get("concurrency_limit")?,
        status: row.try_get("status")?,
        registered_at_ms: row.try_get("registered_at_ms")?,
        last_seen_at_ms: row.try_get("last_seen_at_ms")?,
        metadata: row.try_get("metadata")?,
    })
}

pub(crate) fn scheduler_from_row(row: &Row) -> Result<SchedulerRecord, StoreError> {
    Ok(SchedulerRecord {
        scheduler_id: row.try_get("scheduler_id")?,
        boot_id: row.try_get("boot_id")?,
        status: row.try_get("status")?,
        started_at_ms: row.try_get("started_at_ms")?,
        last_seen_at_ms: row.try_get("last_seen_at_ms")?,
        stopped_at_ms: row.try_get("stopped_at_ms")?,
        restart_count: row.try_get("restart_count")?,
        claim_wins: row.try_get("claim_wins")?,
        claim_rejections: row.try_get("claim_rejections")?,
    })
}

pub(crate) fn outbox_from_row(row: &Row) -> Result<OutboxRecord, StoreError> {
    Ok(OutboxRecord {
        event_id: row.try_get("event_id")?,
        publisher: row.try_get("publisher")?,
        subject: row.try_get("subject")?,
        envelope: row.try_get("envelope_json")?,
        created_at_ms: row.try_get("created_at_ms")?,
        published_at_ms: row.try_get("published_at_ms")?,
        attempts: row.try_get("attempts")?,
        last_error: row.try_get("last_error")?,
    })
}
