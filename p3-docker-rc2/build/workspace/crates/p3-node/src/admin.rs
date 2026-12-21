//! Admin HTTP surface for `p3-node` (axum 0.8, loopback bind).
//!
//! * `GET  /health`       -> lifecycle status, identity, executor version,
//!   agent/active-lease counts, simulated clock offset.
//! * `GET  /stats`        -> process counters + best-effort DB counts.
//! * `POST /admin/drain`  -> graceful drain (alias `/admin/stop`): stops
//!   heartbeats, marks node/agents OFFLINE, lets in-flight workers finish, then
//!   exits 0.
//!
//! Stats queries are bounded by a short timeout and degrade to an `error`
//! field rather than stalling the caller while PostgreSQL is unavailable.

use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::state::{SharedState, STATUS_ACTIVE, STATUS_DRAINING, STATUS_STOPPED};

/// Timeout for best-effort diagnostics queries inside `GET /stats`.
const STATS_QUERY_TIMEOUT_MS: u64 = 800;

/// Builds the admin router around shared node state.
pub fn router(state: SharedState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/admin/drain", post(drain))
        .route("/admin/stop", post(drain))
        .with_state(state)
}

async fn health(State(state): State<SharedState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "node_id": state.node_id,
        "boot_id": state.boot_id,
        "status": state.status_string(),
        "pid": state.pid(),
        "executor_version": state.args.executor_version,
        "agents_total": state.args.agents,
        "agent_prefix": state.args.agent_prefix,
        "active_leases": state.active_leases(),
        "in_progress_task_ids": state.in_progress_ids(),
        "clock_offset_ms": state.args.clock_offset_ms,
        "local_clock_ms": state.args.local_clock_ms(),
        "restart_count": state.restart_count.load(Ordering::Relaxed),
        "uptime_ms": state.uptime_ms(),
        "draining": state.is_draining(),
        "host_label": state.args.host_label,
        "lease_ttl_ms": state.args.lease_ttl_ms,
        "renew_interval_ms": state.args.renew_interval_ms,
        "fault_marker_dir": state.args.effective_fault_marker_dir().map(|p| p.display().to_string()),
    }))
}

async fn stats(State(state): State<SharedState>) -> Json<Value> {
    let db = match tokio::time::timeout(Duration::from_millis(STATS_QUERY_TIMEOUT_MS), db_stats(&state)).await
    {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => json!({"ok": false, "error": error}),
        Err(_) => json!({"ok": false, "error": "stats query timed out"}),
    };
    let counters = state.counters.snapshot();
    Json(json!({
        "ok": true,
        "node_id": state.node_id,
        "boot_id": state.boot_id,
        "status": state.status_string(),
        "pid": state.pid(),
        "executor_version": state.args.executor_version,
        "agents_total": state.args.agents,
        "active_leases": state.active_leases(),
        "in_progress_task_ids": state.in_progress_ids(),
        "clock_offset_ms": state.args.clock_offset_ms,
        "local_clock_ms": state.args.local_clock_ms(),
        "restart_count": state.restart_count.load(Ordering::Relaxed),
        "uptime_ms": state.uptime_ms(),
        "draining": state.is_draining(),
        "admin_bind": state.args.admin_bind,
        "counters": counters,
        "db": db,
    }))
}

async fn drain(State(state): State<SharedState>) -> (StatusCode, Json<Value>) {
    let already = state.request_drain();
    crate::nlog!(
        "info",
        "admin_drain_requested",
        "already_draining" => already,
        "active_leases" => state.active_leases(),
    );
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "draining": true,
            "already_draining": already,
            "node_id": state.node_id,
            "active_leases": state.active_leases(),
        })),
    )
}

/// Best-effort read-only DB diagnostics for `/stats`.
async fn db_stats(state: &SharedState) -> Result<Value, String> {
    let counts = state
        .store
        .task_counts()
        .await
        .map_err(|e| format!("task counts: {e}"))?;
    let active = state
        .store
        .list_active_leases()
        .await
        .map_err(|e| format!("active leases: {e}"))?;
    let own_active = active.iter().filter(|l| l.owner_node_id == state.node_id).count();
    let node = state
        .store
        .get_node(&state.node_id)
        .await
        .map_err(|e| format!("node row: {e}"))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|e| format!("nodes: {e}"))?;
    let mut active_nodes = 0usize;
    for n in &nodes {
        if n.status == "ACTIVE" {
            active_nodes += 1;
        }
    }
    Ok(json!({
        "ok": true,
        "tasks": counts,
        "active_leases_total": active.len(),
        "active_leases_own_node": own_active,
        "nodes_total": nodes.len(),
        "nodes_active": active_nodes,
        "node": node.map(|n| json!({
            "node_id": n.node_id,
            "status": n.status,
            "restart_count": n.restart_count,
            "agents_total": n.agents_total,
            "last_seen_at_ms": n.last_seen_at_ms,
        })),
    }))
}

/// Status label used in logs for `/admin/drain` responses.
#[allow(dead_code)]
fn _status_labels() -> [&'static str; 3] {
    [
        crate::state::status_str(STATUS_ACTIVE),
        crate::state::status_str(STATUS_DRAINING),
        crate::state::status_str(STATUS_STOPPED),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_type_is_constructible() {
        fn assert_router_fn<F: FnOnce(SharedState) -> Router>(_: F) {}
        assert_router_fn(router);
    }
}
