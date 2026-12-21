//! Worker execution for one active lease.
//!
//! Flow: `mark_running` → (if checkpointable) fail-closed `load_checkpoint` →
//! resume state → deterministic step loop (interruptible step delay) → save a
//! checkpoint after each step with the expected version → optional crash hooks
//! → `commit_result_fenced`.
//!
//! A renewal task renews the lease every `--renew-interval-ms`. Any renewal
//! failure marks the lease as lost; the worker then stops **before** the next
//! checkpoint save or final commit and never calls `fail_task_fenced` (that
//! would be a stale-token attempt). Stale/old-token commit rejections are
//! logged as `stale_token_rejected` and counted; the worker never retries with
//! an old token.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use p3_core::{
    advance, final_output, initial_state, state_json, task_step_delay_ms, task_steps, EXECUTOR_TYPE,
};
use p3_store::{CommitOutcome, LeaseGrant, PgStore, StoreError};
use serde_json::Value;
use tokio::sync::watch;

use crate::fault::{FaultRuntime, FaultSpec, MAX_ERROR_CHARS};
use crate::log::truncate;
use crate::state::{InProgressGuard, NodeState, SharedState};

/// Maximum number of transient-error retries for fenced operations.
const MAX_TRANSIENT_RETRIES: u32 = 5;
/// Base retry backoff in milliseconds (doubles, capped).
const RETRY_BASE_MS: u64 = 60;
/// Cap for retry backoff in milliseconds.
const RETRY_CAP_MS: u64 = 800;

/// Terminal outcome of a worker, for the final `worker_stopped` log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerOutcome {
    /// Result committed by this attempt.
    Completed,
    /// Result already existed under the same fence (idempotent duplicate).
    Duplicate,
    /// Task failed fail-closed (checkpoint error / resource cap / invalid state).
    Failed,
    /// Lease lost/expired/stale during mark_running, renew, checkpoint or commit.
    LeaseLost,
    /// Stale-token commit was rejected by the fencing boundary.
    StaleRejected,
    /// Transient/DB or unexpected error; lease is left to expire and be retaken.
    Error,
}

impl WorkerOutcome {
    /// Stable string for logs/stats.
    pub fn as_str(self) -> &'static str {
        match self {
            WorkerOutcome::Completed => "completed",
            WorkerOutcome::Duplicate => "duplicate",
            WorkerOutcome::Failed => "failed",
            WorkerOutcome::LeaseLost => "lease_lost",
            WorkerOutcome::StaleRejected => "stale_rejected",
            WorkerOutcome::Error => "error",
        }
    }
}

/// Lease-loss flag shared between the renewal task and the worker.
struct LeaseWatch {
    lost: AtomicBool,
    tx: watch::Sender<bool>,
}

impl LeaseWatch {
    fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let (tx, rx) = watch::channel(false);
        (
            Arc::new(Self {
                lost: AtomicBool::new(false),
                tx,
            }),
            rx,
        )
    }

    fn mark_lost(&self) {
        self.lost.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }
}

/// Resolves when the lease has been marked lost (immediately if already lost).
async fn wait_lost(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    let _ = rx.changed().await;
}

/// Aborts the renewal task when the worker exits (normal return, error, or
/// cancellation of the worker task).
struct RenewGuard {
    stop: watch::Sender<bool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for RenewGuard {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        self.handle.abort();
    }
}

/// Renewal loop: renews every `--renew-interval-ms`; on any failure marks the
/// lease lost and exits. Never uses the client clock for authority.
async fn renewal_loop(
    state: SharedState,
    lease: LeaseGrant,
    watch: Arc<LeaseWatch>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let interval = Duration::from_millis(state.args.renew_interval_ms.max(1));
    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = stop_rx.changed() => { break; }
        }
        if *stop_rx.borrow() {
            break;
        }
        match state
            .store
            .renew_lease(
                &lease.task_id,
                lease.lease_id,
                &lease.lease_owner,
                &lease.owner_node_id,
                lease.fencing_token,
                state.args.lease_ttl_ms as i64,
            )
            .await
        {
            Ok(grant) => {
                state.counters.renew_ok.fetch_add(1, Ordering::Relaxed);
                crate::nlog!(
                    "info",
                    "lease_renewed",
                    "task_id" => lease.task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "lease_until_ms" => grant.lease_until_ms,
                    "ttl_ms" => grant.ttl_ms,
                );
            }
            Err(error) => {
                state.counters.renew_failed.fetch_add(1, Ordering::Relaxed);
                let lease_lost = error.is_lease_lost();
                if lease_lost {
                    state.counters.lease_lost.fetch_add(1, Ordering::Relaxed);
                }
                watch.mark_lost();
                crate::nlog!(
                    "warn",
                    "lease_renew_failed",
                    "task_id" => lease.task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "reason" => error.reason().unwrap_or("renew_failed"),
                    "lease_lost" => lease_lost,
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
                if lease_lost {
                    crate::nlog!(
                        "warn",
                        "lease_lost",
                        "task_id" => lease.task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "stage" => "renew",
                        "reason" => error.reason().unwrap_or("lease_lost"),
                    );
                }
                break;
            }
        }
    }
}

fn backoff_ms(attempt: u32) -> u64 {
    RETRY_BASE_MS
        .saturating_mul(1u64 << attempt.min(4))
        .min(RETRY_CAP_MS)
}

/// `mark_running` with bounded retries on transient errors (idempotent when
/// already RUNNING under a valid lease).
async fn mark_running_resilient(
    store: &PgStore,
    lease: &LeaseGrant,
    node_id: &str,
) -> Result<LeaseGrant, StoreError> {
    let mut attempt = 0u32;
    loop {
        match store
            .mark_running(
                &lease.task_id,
                lease.lease_id,
                &lease.lease_owner,
                node_id,
                lease.fencing_token,
            )
            .await
        {
            Ok(grant) => return Ok(grant),
            Err(error) if error.is_transient() && attempt < MAX_TRANSIENT_RETRIES => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// `load_checkpoint` with bounded retries on transient errors. Fail-closed
/// checkpoint errors are returned immediately (never retried into success).
async fn load_checkpoint_resilient(
    store: &PgStore,
    lease: &LeaseGrant,
    node_id: &str,
    executor_version: &str,
) -> Result<Option<p3_store::CheckpointState>, StoreError> {
    let mut attempt = 0u32;
    loop {
        match store
            .load_checkpoint(
                &lease.task_id,
                lease.lease_id,
                &lease.lease_owner,
                node_id,
                lease.fencing_token,
                EXECUTOR_TYPE,
                executor_version,
            )
            .await
        {
            Ok(state) => return Ok(state),
            Err(error) if error.is_transient() && attempt < MAX_TRANSIENT_RETRIES => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Result of saving one checkpoint with reconciliation.
enum SaveOutcome {
    /// Checkpoint for `new_version` is durably saved with matching digest.
    Saved { version: i32, reconciled: bool },
    /// Lease lost/expired/stale: worker must stop, no fail_task_fenced.
    LeaseLost(StoreError),
    /// Non-retryable failure: fail the task fail-closed.
    Failed(String),
}

/// Saves a checkpoint at `expected_version + 1`, retrying transient errors and
/// reconciling a possibly-committed save (a retry of an already committed save
/// yields `VersionConflict`; if a checkpoint with the expected version and
/// state digest exists, the save is treated as succeeded).
#[allow(clippy::too_many_arguments)]
async fn save_checkpoint_resilient(
    store: &PgStore,
    lease: &LeaseGrant,
    node_id: &str,
    expected_version: i32,
    state: &Value,
    state_digest: &str,
    executor_version: &str,
) -> SaveOutcome {
    let new_version = expected_version + 1;
    let mut transient_tries = 0u32;
    let mut reconcile_tries = 0u32;
    loop {
        match store
            .save_checkpoint(
                &lease.task_id,
                lease.lease_id,
                &lease.lease_owner,
                node_id,
                lease.fencing_token,
                expected_version,
                state,
                EXECUTOR_TYPE,
                executor_version,
            )
            .await
        {
            Ok(info) => {
                return SaveOutcome::Saved {
                    version: info.checkpoint_version,
                    reconciled: false,
                }
            }
            Err(error) if error.is_lease_lost() => return SaveOutcome::LeaseLost(error),
            Err(error) if error.is_transient() || matches!(error, StoreError::VersionConflict { .. }) => {
                // The save may have committed before the error surfaced (lost
                // response / retry after commit). Check the authoritative rows.
                match reconcile_checkpoint(store, &lease.task_id, new_version, state_digest).await {
                    Some(true) => {
                        return SaveOutcome::Saved {
                            version: new_version,
                            reconciled: true,
                        }
                    }
                    Some(false) => {
                        if matches!(error, StoreError::VersionConflict { .. }) {
                            // Version moved by someone else and no matching
                            // checkpoint exists: fail closed rather than loop.
                            return SaveOutcome::Failed(format!("checkpoint_version_conflict: {error}"));
                        }
                        if transient_tries >= MAX_TRANSIENT_RETRIES {
                            return SaveOutcome::Failed(format!("checkpoint_save_failed: {error}"));
                        }
                        transient_tries += 1;
                        tokio::time::sleep(Duration::from_millis(backoff_ms(transient_tries))).await;
                    }
                    None => {
                        // Reconciliation query itself failed; retry a bounded
                        // number of times without assuming the save landed.
                        if reconcile_tries >= MAX_TRANSIENT_RETRIES {
                            return SaveOutcome::Failed(format!("checkpoint_save_unverified: {error}"));
                        }
                        reconcile_tries += 1;
                        tokio::time::sleep(Duration::from_millis(backoff_ms(reconcile_tries))).await;
                    }
                }
            }
            Err(error) => return SaveOutcome::Failed(format!("checkpoint_save_failed: {error}")),
        }
    }
}

/// Returns `Some(true)` when checkpoint `version` exists for the task with the
/// expected state digest, `Some(false)` when it does not (or differs), `None`
/// when the lookup failed.
async fn reconcile_checkpoint(
    store: &PgStore,
    task_id: &str,
    version: i32,
    state_digest: &str,
) -> Option<bool> {
    match store.list_checkpoints_for_task(task_id).await {
        Ok(checkpoints) => Some(
            checkpoints
                .iter()
                .find(|c| c.checkpoint_version == version)
                .map(|c| c.state_digest == state_digest)
                .unwrap_or(false),
        ),
        Err(_) => None,
    }
}

/// Fails the task under the current fence (fail-closed reasons). Retries
/// transient errors a bounded number of times. Never fails a task when the
/// lease is lost (the store would reject and record a rejection anyway).
async fn fail_task(state: &NodeState, lease: &LeaseGrant, reason: &str) -> WorkerOutcome {
    state.counters.failed.fetch_add(1, Ordering::Relaxed);
    crate::nlog!(
        "warn",
        "task_fail_requested",
        "task_id" => lease.task_id.clone(),
        "agent_id" => lease.lease_owner.clone(),
        "lease_id" => lease.lease_id.to_string(),
        "fencing_token" => lease.fencing_token,
        "reason" => reason,
    );
    let mut attempt = 0u32;
    loop {
        match state
            .store
            .fail_task_fenced(
                &lease.task_id,
                lease.lease_id,
                &lease.lease_owner,
                &state.node_id,
                lease.fencing_token,
                reason,
            )
            .await
        {
            Ok(task) => {
                crate::nlog!(
                    "info",
                    "task_failed_fenced",
                    "task_id" => lease.task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "reason" => reason,
                    "status" => format!("{:?}", task.status),
                    "attempt" => task.attempt,
                );
                return WorkerOutcome::Failed;
            }
            Err(error) if error.is_transient() && attempt < MAX_TRANSIENT_RETRIES => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
            }
            Err(error) if error.is_lease_lost() => {
                state.counters.lease_lost.fetch_add(1, Ordering::Relaxed);
                crate::nlog!(
                    "warn",
                    "lease_lost",
                    "task_id" => lease.task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "stage" => "fail_task",
                    "reason" => error.reason().unwrap_or("lease_lost"),
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
                return WorkerOutcome::LeaseLost;
            }
            Err(error) => {
                state.counters.worker_errors.fetch_add(1, Ordering::Relaxed);
                crate::nlog!(
                    "error",
                    "task_fail_error",
                    "task_id" => lease.task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "reason" => reason,
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
                return WorkerOutcome::Error;
            }
        }
    }
}

/// Attempts the final fenced commit with bounded retries on transient errors.
/// A retry after a lost response is safe: the store returns `Duplicate` when
/// the same token/lease/owner already committed the same output digest.
async fn commit_resilient(
    state: &NodeState,
    lease: &LeaseGrant,
    output: &Value,
) -> Result<CommitOutcome, StoreError> {
    let mut attempt = 0u32;
    loop {
        match state
            .store
            .commit_result_fenced(
                &lease.task_id,
                lease.lease_id,
                &lease.lease_owner,
                &state.node_id,
                lease.fencing_token,
                output,
                None,
            )
            .await
        {
            Ok(outcome) => return Ok(outcome),
            Err(error) if error.is_transient() && attempt < MAX_TRANSIENT_RETRIES => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(backoff_ms(attempt))).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Runs one worker for an active lease. The caller must have marked the task
/// in progress; the guard removes it on exit.
pub async fn run_worker(state: SharedState, lease: LeaseGrant) {
    let _guard = InProgressGuard::new(state.clone(), &lease.task_id);
    state.counters.workers_started.fetch_add(1, Ordering::Relaxed);
    crate::nlog!(
        "info",
        "worker_started",
        "task_id" => lease.task_id.clone(),
        "agent_id" => lease.lease_owner.clone(),
        "lease_id" => lease.lease_id.to_string(),
        "fencing_token" => lease.fencing_token,
        "lease_generation" => lease.lease_generation,
        "attempt" => lease.attempt,
        "lease_until_ms" => lease.lease_until_ms,
        "clock_offset_ms" => state.args.clock_offset_ms,
        "local_clock_ms" => state.args.local_clock_ms(),
    );
    let outcome = run_worker_inner(&state, &lease).await;
    crate::nlog!(
        "info",
        "worker_stopped",
        "task_id" => lease.task_id.clone(),
        "agent_id" => lease.lease_owner.clone(),
        "lease_id" => lease.lease_id.to_string(),
        "fencing_token" => lease.fencing_token,
        "attempt" => lease.attempt,
        "outcome" => outcome.as_str(),
        "clock_offset_ms" => state.args.clock_offset_ms,
    );
}

async fn run_worker_inner(state: &SharedState, lease: &LeaseGrant) -> WorkerOutcome {
    let args = &state.args;
    let store = &state.store;
    let task_id = &lease.task_id;
    let node_id = &state.node_id;

    // ---- mark_running ----------------------------------------------------
    let grant = match mark_running_resilient(store, lease, node_id).await {
        Ok(grant) => grant,
        Err(error) if error.is_lease_lost() => {
            state.counters.lease_lost.fetch_add(1, Ordering::Relaxed);
            crate::nlog!(
                "warn",
                "lease_lost",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "stage" => "mark_running",
                "reason" => error.reason().unwrap_or("lease_lost"),
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            return WorkerOutcome::LeaseLost;
        }
        Err(error) => {
            state.counters.worker_errors.fetch_add(1, Ordering::Relaxed);
            crate::nlog!(
                "error",
                "mark_running_error",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            return WorkerOutcome::Error;
        }
    };
    crate::nlog!(
        "info",
        "mark_running_ok",
        "task_id" => task_id.clone(),
        "agent_id" => lease.lease_owner.clone(),
        "lease_id" => lease.lease_id.to_string(),
        "fencing_token" => lease.fencing_token,
        "attempt" => grant.attempt,
        "state_version" => grant.state_version,
        "status" => format!("{:?}", grant.status),
        "lease_until_ms" => grant.lease_until_ms,
    );

    // ---- task record -----------------------------------------------------
    let task = match store.get_task(task_id).await {
        Ok(Some(task)) => task,
        Ok(None) => {
            state.counters.worker_errors.fetch_add(1, Ordering::Relaxed);
            crate::nlog!("error", "task_missing", "task_id" => task_id.clone());
            return WorkerOutcome::Error;
        }
        Err(error) => {
            state.counters.worker_errors.fetch_add(1, Ordering::Relaxed);
            crate::nlog!(
                "error",
                "get_task_error",
                "task_id" => task_id.clone(),
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            return WorkerOutcome::Error;
        }
    };
    if task.status.is_terminal() {
        crate::nlog!(
            "info",
            "worker_task_terminal",
            "task_id" => task_id.clone(),
            "agent_id" => lease.lease_owner.clone(),
            "status" => format!("{:?}", task.status),
        );
        return WorkerOutcome::LeaseLost;
    }

    let payload = task.payload.clone();
    let checkpointable = task.checkpointable;
    let steps = task_steps(&payload);
    let step_delay_ms = task_step_delay_ms(&payload);

    // ---- resource caps (fail-closed, enforced before any side effect) ----
    let payload_bytes = serde_json::to_vec(&payload)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if payload_bytes > args.max_payload_bytes {
        state.counters.payload_rejected.fetch_add(1, Ordering::Relaxed);
        return fail_task(
            state,
            lease,
            &format!("payload_too_large: {payload_bytes} > {}", args.max_payload_bytes),
        )
        .await;
    }
    let raw_steps = payload.get("steps").and_then(Value::as_u64).unwrap_or(4);
    if raw_steps > args.max_steps {
        state.counters.payload_rejected.fetch_add(1, Ordering::Relaxed);
        return fail_task(
            state,
            lease,
            &format!("steps_exceed_limit: {raw_steps} > {}", args.max_steps),
        )
        .await;
    }
    let raw_delay = payload
        .get("step_delay_ms")
        .and_then(Value::as_u64)
        .unwrap_or(p3_core::DEFAULT_STEP_DELAY_MS);
    if raw_delay > args.max_step_delay_ms {
        state.counters.payload_rejected.fetch_add(1, Ordering::Relaxed);
        return fail_task(
            state,
            lease,
            &format!(
                "step_delay_exceed_limit: {raw_delay} > {}",
                args.max_step_delay_ms
            ),
        )
        .await;
    }

    // ---- start renewal loop ---------------------------------------------
    let (watch, mut lost_rx) = LeaseWatch::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let renew_handle = tokio::spawn(renewal_loop(state.clone(), lease.clone(), watch.clone(), stop_rx));
    let _renew_guard = RenewGuard {
        stop: stop_tx,
        handle: renew_handle,
    };

    // ---- fault hooks (one-shot per task when marker dir configured) ------
    let fault_spec = FaultSpec::from_payload(&payload);
    let faults = FaultRuntime::new(
        args.effective_fault_marker_dir(),
        task_id,
        node_id,
        &state.boot_id,
        grant.attempt,
    );
    if fault_spec.any() {
        crate::nlog!(
            "info",
            "fault_spec_detected",
            "task_id" => task_id.clone(),
            "agent_id" => lease.lease_owner.clone(),
            "attempt" => grant.attempt,
            "fault_attempt" => faults.attempt(),
            "hooks_active" => faults.hooks_active(),
            "marker_consumed" => faults.consumed(),
            "marker_path" => faults.marker_path().map(|p| p.display().to_string()),
        );
    }

    // ---- checkpoint load (fail-closed) -----------------------------------
    let mut chain_state;
    let mut version: i32;
    if checkpointable {
        match load_checkpoint_resilient(store, lease, node_id, &args.executor_version).await {
            Ok(Some(cp)) => {
                chain_state = cp.chain_state.clone();
                version = cp.checkpoint_version;
                state.counters.checkpoint_loaded.fetch_add(1, Ordering::Relaxed);
                crate::nlog!(
                    "info",
                    "checkpoint_loaded",
                    "task_id" => task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "step" => chain_state.step,
                    "version" => version,
                    "checkpoint_id" => cp.checkpoint_id.to_string(),
                    "checkpoint_state_digest" => cp.state_digest.clone(),
                    "checkpoint_fencing_token" => cp.fencing_token,
                    "source_node_id" => cp.source_node_id.clone(),
                    "executor_version" => cp.executor_version.clone(),
                );
                if faults.should_fire_after_load(&fault_spec) {
                    state.counters.fault_aborts.fetch_add(1, Ordering::Relaxed);
                    faults.fire("crash_after_load", chain_state.step);
                }
            }
            Ok(None) => {
                chain_state = initial_state(task_id, &payload);
                version = 0;
            }
            Err(error) => {
                if error.is_lease_lost() {
                    state.counters.lease_lost.fetch_add(1, Ordering::Relaxed);
                    crate::nlog!(
                        "warn",
                        "lease_lost",
                        "task_id" => task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "stage" => "load_checkpoint",
                        "reason" => error.reason().unwrap_or("lease_lost"),
                        "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                    );
                    return WorkerOutcome::LeaseLost;
                }
                if let Some(reason) = error.checkpoint_failure_reason() {
                    state.counters.checkpoint_errors.fetch_add(1, Ordering::Relaxed);
                    crate::nlog!(
                        "error",
                        "checkpoint_load_failed",
                        "task_id" => task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "reason" => reason,
                        "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                    );
                    if reason == "task_cancelled" || reason == "checkpoint_task_state_invalid" {
                        // Task is terminal/cancelled: stop, never fail it.
                        return WorkerOutcome::LeaseLost;
                    }
                    return fail_task(state, lease, reason).await;
                }
                state.counters.checkpoint_errors.fetch_add(1, Ordering::Relaxed);
                crate::nlog!(
                    "error",
                    "checkpoint_load_failed",
                    "task_id" => task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "reason" => "checkpoint_load_error",
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
                return fail_task(state, lease, "checkpoint_load_failed").await;
            }
        }
    } else {
        chain_state = initial_state(task_id, &payload);
        version = 0;
    }

    // A checkpoint may already be at the final step (crash before result):
    // the loop below is skipped and the result is committed from the state.
    if chain_state.step > steps {
        state.counters.checkpoint_errors.fetch_add(1, Ordering::Relaxed);
        return fail_task(state, lease, "checkpoint_step_exceeds_task").await;
    }

    // ---- step loop --------------------------------------------------------
    while chain_state.step < steps {
        let k = chain_state.step + 1;
        if watch.is_lost() {
            crate::nlog!(
                "warn",
                "lease_lost",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "stage" => "before_step",
                "step" => k,
                "reason" => "renewal_failed",
            );
            return WorkerOutcome::LeaseLost;
        }

        // Simulated work delay, interruptible by lease loss: once renewal has
        // failed the worker must not proceed to the next checkpoint/commit.
        if step_delay_ms > 0 {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(step_delay_ms)) => {}
                _ = wait_lost(&mut lost_rx) => {
                    crate::nlog!(
                        "warn",
                        "lease_lost",
                        "task_id" => task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "stage" => "step_delay",
                        "step" => k,
                        "reason" => "renewal_failed",
                    );
                    return WorkerOutcome::LeaseLost;
                }
            }
        }
        if watch.is_lost() {
            return WorkerOutcome::LeaseLost;
        }

        let next = advance(task_id, &payload, &chain_state);

        // crash_before_checkpoint_step: abort before the checkpoint save.
        if checkpointable && faults.should_fire_before_checkpoint(&fault_spec, k) {
            state.counters.fault_aborts.fetch_add(1, Ordering::Relaxed);
            faults.fire("crash_before_checkpoint_step", k);
        }

        if checkpointable {
            let next_json = state_json(&next);
            let digest = p3_core::state_digest(&next);
            let bytes = serde_json::to_vec(&next_json)
                .map(|v| v.len())
                .unwrap_or(usize::MAX);
            if bytes > args.max_checkpoint_bytes {
                state.counters.payload_rejected.fetch_add(1, Ordering::Relaxed);
                return fail_task(
                    state,
                    lease,
                    &format!("checkpoint_too_large: {bytes} > {}", args.max_checkpoint_bytes),
                )
                .await;
            }
            match save_checkpoint_resilient(
                store,
                lease,
                node_id,
                version,
                &next_json,
                &digest,
                &args.executor_version,
            )
            .await
            {
                SaveOutcome::Saved {
                    version: saved_version,
                    reconciled,
                } => {
                    version = saved_version;
                    state.counters.checkpoint_saved.fetch_add(1, Ordering::Relaxed);
                    crate::nlog!(
                        "info",
                        "checkpoint_saved",
                        "task_id" => task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "step" => k,
                        "version" => saved_version,
                        "state_digest" => digest.clone(),
                        "reconciled" => reconciled,
                    );
                }
                SaveOutcome::LeaseLost(error) => {
                    state.counters.lease_lost.fetch_add(1, Ordering::Relaxed);
                    if error.is_fencing_rejected() {
                        state.counters.stale_rejected.fetch_add(1, Ordering::Relaxed);
                    }
                    crate::nlog!(
                        "warn",
                        "lease_lost",
                        "task_id" => task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "stage" => "save_checkpoint",
                        "step" => k,
                        "reason" => error.reason().unwrap_or("lease_lost"),
                        "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                    );
                    if error.is_fencing_rejected() {
                        crate::nlog!(
                            "warn",
                            "stale_token_rejected",
                            "task_id" => task_id.clone(),
                            "agent_id" => lease.lease_owner.clone(),
                            "lease_id" => lease.lease_id.to_string(),
                            "fencing_token" => lease.fencing_token,
                            "stage" => "save_checkpoint",
                            "reason" => error.reason().unwrap_or("stale_token"),
                        );
                    }
                    return WorkerOutcome::LeaseLost;
                }
                SaveOutcome::Failed(reason) => {
                    state.counters.checkpoint_errors.fetch_add(1, Ordering::Relaxed);
                    crate::nlog!(
                        "error",
                        "checkpoint_save_failed",
                        "task_id" => task_id.clone(),
                        "agent_id" => lease.lease_owner.clone(),
                        "lease_id" => lease.lease_id.to_string(),
                        "fencing_token" => lease.fencing_token,
                        "step" => k,
                        "reason" => truncate(&reason, MAX_ERROR_CHARS),
                    );
                    return fail_task(state, lease, &reason).await;
                }
            }
        }

        // crash_after_checkpoint_step: abort right after the save committed.
        if checkpointable && faults.should_fire_after_checkpoint(&fault_spec, k) {
            state.counters.fault_aborts.fetch_add(1, Ordering::Relaxed);
            faults.fire("crash_after_checkpoint_step", k);
        }

        chain_state = next;
        state.counters.steps_done.fetch_add(1, Ordering::Relaxed);
        if checkpointable {
            crate::nlog!(
                "info",
                "step_done",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "step" => k,
                "version" => version,
                "state_digest" => p3_core::state_digest(&chain_state),
            );
        } else {
            crate::nlog!(
                "info",
                "step_done",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "step" => k,
                "checkpointable" => false,
            );
        }
    }

    // ---- final state checks ----------------------------------------------
    if let Err(error) = p3_core::validate_state(task_id, &payload, &chain_state) {
        state.counters.checkpoint_errors.fetch_add(1, Ordering::Relaxed);
        crate::nlog!(
            "error",
            "final_state_invalid",
            "task_id" => task_id.clone(),
            "agent_id" => lease.lease_owner.clone(),
            "fencing_token" => lease.fencing_token,
            "error" => truncate(&error, MAX_ERROR_CHARS),
        );
        return fail_task(state, lease, "final_state_invalid").await;
    }

    let output = final_output(task_id, &payload, &chain_state);
    let output_bytes = serde_json::to_vec(&output).map(|v| v.len()).unwrap_or(usize::MAX);
    if output_bytes > args.max_output_bytes {
        state.counters.payload_rejected.fetch_add(1, Ordering::Relaxed);
        return fail_task(
            state,
            lease,
            &format!("output_too_large: {output_bytes} > {}", args.max_output_bytes),
        )
        .await;
    }

    // crash_before_result: abort after the final step, before the fenced commit.
    if faults.should_fire_before_result(&fault_spec, chain_state.step) {
        state.counters.fault_aborts.fetch_add(1, Ordering::Relaxed);
        faults.fire("crash_before_result", chain_state.step);
    }

    // ---- fenced final commit ---------------------------------------------
    if watch.is_lost() {
        crate::nlog!(
            "warn",
            "lease_lost",
            "task_id" => task_id.clone(),
            "agent_id" => lease.lease_owner.clone(),
            "lease_id" => lease.lease_id.to_string(),
            "fencing_token" => lease.fencing_token,
            "stage" => "before_commit",
            "reason" => "renewal_failed",
        );
        return WorkerOutcome::LeaseLost;
    }

    let output_digest = p3_core::output_digest(&output);
    match commit_resilient(state, lease, &output).await {
        Ok(CommitOutcome::Committed(receipt)) => {
            state.counters.result_commits.fetch_add(1, Ordering::Relaxed);
            state.counters.completed.fetch_add(1, Ordering::Relaxed);
            crate::nlog!(
                "info",
                "result_committed",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "lease_generation" => receipt.lease_generation,
                "attempt" => receipt.attempt,
                "output_digest" => receipt.output_digest.clone(),
                "expected_output_digest" => output_digest,
                "effect_id" => receipt.effect_id.to_string(),
                "effect_idempotency_key" => receipt.effect_idempotency_key.clone(),
                "state_version" => receipt.state_version,
                "workflow_status" => receipt.workflow_status.clone(),
                "workflow_finalized" => receipt.workflow_finalized,
                "completed_at_ms" => receipt.completed_at_ms,
            );
            WorkerOutcome::Completed
        }
        Ok(CommitOutcome::Duplicate(receipt)) => {
            state.counters.result_duplicates.fetch_add(1, Ordering::Relaxed);
            state.counters.completed.fetch_add(1, Ordering::Relaxed);
            crate::nlog!(
                "info",
                "result_duplicate",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "output_digest" => receipt.output_digest.clone(),
                "effect_id" => receipt.effect_id.to_string(),
                "state_version" => receipt.state_version,
            );
            WorkerOutcome::Duplicate
        }
        Err(error) if error.is_lease_lost() => {
            state.counters.lease_lost.fetch_add(1, Ordering::Relaxed);
            state.counters.result_rejected.fetch_add(1, Ordering::Relaxed);
            if error.is_fencing_rejected() {
                state.counters.stale_rejected.fetch_add(1, Ordering::Relaxed);
            }
            crate::nlog!(
                "warn",
                "lease_lost",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "stage" => "commit_result",
                "reason" => error.reason().unwrap_or("lease_lost"),
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            if error.is_fencing_rejected() {
                crate::nlog!(
                    "warn",
                    "stale_token_rejected",
                    "task_id" => task_id.clone(),
                    "agent_id" => lease.lease_owner.clone(),
                    "lease_id" => lease.lease_id.to_string(),
                    "fencing_token" => lease.fencing_token,
                    "stage" => "commit_result",
                    "reason" => error.reason().unwrap_or("stale_token"),
                    "output_digest" => output_digest,
                );
                WorkerOutcome::StaleRejected
            } else {
                WorkerOutcome::LeaseLost
            }
        }
        Err(error) => {
            state.counters.result_errors.fetch_add(1, Ordering::Relaxed);
            crate::nlog!(
                "error",
                "result_commit_error",
                "task_id" => task_id.clone(),
                "agent_id" => lease.lease_owner.clone(),
                "lease_id" => lease.lease_id.to_string(),
                "fencing_token" => lease.fencing_token,
                "reason" => error.reason().unwrap_or("result_commit_error"),
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            WorkerOutcome::Error
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_outcome_names_are_stable() {
        assert_eq!(WorkerOutcome::Completed.as_str(), "completed");
        assert_eq!(WorkerOutcome::Duplicate.as_str(), "duplicate");
        assert_eq!(WorkerOutcome::Failed.as_str(), "failed");
        assert_eq!(WorkerOutcome::LeaseLost.as_str(), "lease_lost");
        assert_eq!(WorkerOutcome::StaleRejected.as_str(), "stale_rejected");
        assert_eq!(WorkerOutcome::Error.as_str(), "error");
    }

    #[test]
    fn backoff_is_bounded_and_monotonic() {
        let b0 = backoff_ms(0);
        let b1 = backoff_ms(1);
        let b2 = backoff_ms(2);
        assert!(b0 <= b1 && b1 <= b2);
        assert!(backoff_ms(20) <= RETRY_CAP_MS);
        assert!(b0 >= RETRY_BASE_MS);
    }

    #[tokio::test]
    async fn lease_watch_marks_and_wakes() {
        let (watch, mut rx) = LeaseWatch::new();
        assert!(!watch.is_lost());
        let w2 = watch.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            w2.mark_lost();
        });
        tokio::time::timeout(Duration::from_secs(2), wait_lost(&mut rx))
            .await
            .expect("wait_lost should resolve");
        assert!(watch.is_lost());
        handle.await.unwrap();
    }
}
