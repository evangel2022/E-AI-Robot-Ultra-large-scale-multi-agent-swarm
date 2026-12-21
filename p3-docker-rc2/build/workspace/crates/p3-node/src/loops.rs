//! Node background loops: registry heartbeat and lease polling/draining.

use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::fault::MAX_ERROR_CHARS;
use crate::log::truncate;
use crate::state::SharedState;
use crate::worker::run_worker;

/// Registry heartbeat loop: refreshes the node row and its agents' rows every
/// `--heartbeat-ms`. Failures are logged and retried on the next tick; the
/// worker's lease renewal (not the node heartbeat) is what keeps a lease alive.
pub async fn run_heartbeat(state: SharedState, mut shutdown_rx: watch::Receiver<bool>) {
    let interval = Duration::from_millis(state.args.heartbeat_ms.max(1));
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown_rx.changed() => { break; }
        }
        if *shutdown_rx.borrow() {
            break;
        }
        match state.store.heartbeat_node(&state.node_id).await {
            Ok(true) => {}
            Ok(false) => {
                crate::nlog!(
                    "warn",
                    "heartbeat_node_missing",
                    "node_id" => state.node_id.clone(),
                );
            }
            Err(error) => {
                crate::nlog!(
                    "warn",
                    "heartbeat_node_failed",
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
            }
        }
        if let Err(error) = state.store.heartbeat_agents(&state.node_id).await {
            crate::nlog!(
                "warn",
                "heartbeat_agents_failed",
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
        }
    }
}

/// Lease poll loop. Every `--poll-ms` it lists the ACTIVE, unexpired leases
/// owned by this node, skips tasks already in progress or terminal, and spawns
/// one worker task per new lease. Workers are tracked in a [`JoinSet`]; on
/// shutdown the loop drains in-flight workers up to `--drain-timeout-ms` and
/// then aborts what remains. No new workers are started once draining.
pub async fn run_poll_loop(state: SharedState, mut shutdown_rx: watch::Receiver<bool>) {
    let poll = Duration::from_millis(state.args.poll_ms.max(1));
    let mut workers: JoinSet<()> = JoinSet::new();
    loop {
        // Reap finished workers so the JoinSet stays small.
        while workers.try_join_next().is_some() {}

        if *shutdown_rx.borrow() || state.is_draining() {
            break;
        }

        match state.store.active_leases_for_node(&state.node_id).await {
            Ok(leases) => {
                for lease in leases {
                    if state.is_draining() || *shutdown_rx.borrow() {
                        break;
                    }
                    // Claim the local in-progress slot atomically; if another
                    // worker already handles this task, skip it.
                    if !state.try_mark_in_progress(&lease.task_id) {
                        continue;
                    }
                    // Skip terminal tasks even if a stale ACTIVE lease row is
                    // still visible (e.g. just before expiry cleanup).
                    match state.store.get_task(&lease.task_id).await {
                        Ok(Some(task)) if !task.status.is_terminal() => {
                            state.counters.leases_seen.fetch_add(1, Ordering::Relaxed);
                            crate::nlog!(
                                "info",
                                "lease_seen",
                                "task_id" => lease.task_id.clone(),
                                "agent_id" => lease.lease_owner.clone(),
                                "lease_id" => lease.lease_id.to_string(),
                                "fencing_token" => lease.fencing_token,
                                "attempt" => lease.attempt,
                                "lease_until_ms" => lease.lease_until_ms,
                                "task_status" => format!("{:?}", task.status),
                            );
                            workers.spawn(run_worker(state.clone(), lease));
                        }
                        Ok(Some(_)) | Ok(None) => {
                            state.clear_in_progress(&lease.task_id);
                        }
                        Err(error) => {
                            state.clear_in_progress(&lease.task_id);
                            crate::nlog!(
                                "warn",
                                "lease_probe_error",
                                "task_id" => lease.task_id.clone(),
                                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                            );
                        }
                    }
                }
            }
            Err(error) => {
                state.counters.worker_errors.fetch_add(1, Ordering::Relaxed);
                crate::nlog!(
                    "warn",
                    "lease_poll_failed",
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            _ = shutdown_rx.changed() => { break; }
        }
    }

    // Drain in-flight workers; no new work is accepted after this point.
    let drain_timeout = Duration::from_millis(state.args.drain_timeout_ms.max(1));
    let deadline = tokio::time::Instant::now() + drain_timeout;
    loop {
        if workers.is_empty() {
            break;
        }
        match tokio::time::timeout_at(deadline, workers.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                let remaining = workers.len();
                crate::nlog!(
                    "warn",
                    "drain_timeout_aborting_workers",
                    "remaining" => remaining,
                    "drain_timeout_ms" => state.args.drain_timeout_ms,
                );
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                break;
            }
        }
    }
    crate::nlog!(
        "info",
        "poll_loop_stopped",
        "remaining_in_progress" => state.active_leases(),
    );
}
