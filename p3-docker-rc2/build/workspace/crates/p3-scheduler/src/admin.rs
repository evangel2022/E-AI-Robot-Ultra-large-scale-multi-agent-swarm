//! Admin HTTP surface for `p3-scheduler` (axum 0.8, loopback bind).
//!
//! * `GET  /health`         -> lifecycle status, identity, config.
//! * `GET  /stats`          -> process counters + best-effort DB counts.
//! * `POST /admin/drain`    -> graceful stop (alias `/admin/stop`).
//! * `POST /admin/cancel`   -> JSON `{workflow_id, reason?, actor?}`; calls the
//!   store's `cancel_workflow`.
//!
//! Stats queries are bounded by a short timeout and degrade to an `error`
//! field rather than stalling callers while PostgreSQL is unavailable.

use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::state::SharedState;

/// Timeout for best-effort diagnostics queries inside `GET /stats`.
const STATS_QUERY_TIMEOUT_MS: u64 = 800;

/// `POST /admin/cancel` request body.
#[derive(Debug, Deserialize)]
pub struct CancelRequest {
    pub workflow_id: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

/// Builds the admin router around shared scheduler state.
pub fn router(state: SharedState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/admin/cancel", post(cancel))
        .route("/admin/drain", post(drain))
        .route("/admin/stop", post(drain))
        .with_state(state)
}

async fn health(State(state): State<SharedState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "scheduler_id": state.scheduler_id,
        "boot_id": state.boot_id,
        "status": state.status_string(),
        "pid": state.pid(),
        "restart_count": state.restart_count.load(Ordering::Relaxed),
        "tick_ms": state.args.tick_ms,
        "lease_ttl_ms": state.args.lease_ttl_ms,
        "claim_batch": state.args.claim_batch,
        "node_offline_ms": state.args.node_offline_ms,
        "uptime_ms": state.uptime_ms(),
        "stopping": state.is_stopping(),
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
        "scheduler_id": state.scheduler_id,
        "boot_id": state.boot_id,
        "status": state.status_string(),
        "pid": state.pid(),
        "restart_count": state.restart_count.load(Ordering::Relaxed),
        "tick_ms": state.args.tick_ms,
        "lease_ttl_ms": state.args.lease_ttl_ms,
        "claim_batch": state.args.claim_batch,
        "node_offline_ms": state.args.node_offline_ms,
        "uptime_ms": state.uptime_ms(),
        "admin_bind": state.args.admin_bind,
        "counters": counters,
        "db": db,
    }))
}

async fn drain(State(state): State<SharedState>) -> (StatusCode, Json<Value>) {
    let already = state.request_stop();
    crate::slog!("info", "admin_drain_requested", "already_stopping" => already);
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "draining": true,
            "stopping": true,
            "already_stopping": already,
            "scheduler_id": state.scheduler_id,
        })),
    )
}

async fn cancel(
    State(state): State<SharedState>,
    Json(request): Json<CancelRequest>,
) -> (StatusCode, Json<Value>) {
    let workflow_id = request.workflow_id.trim().to_owned();
    if workflow_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "workflow_id must not be empty"})),
        );
    }
    let actor = request
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&state.scheduler_id)
        .to_owned();
    let reason = request
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin_cancel")
        .to_owned();

    crate::slog!(
        "info",
        "admin_cancel_requested",
        "workflow_id" => workflow_id.clone(),
        "actor" => actor.clone(),
        "reason" => reason.clone(),
    );

    match state.store.cancel_workflow(&workflow_id, &reason).await {
        Ok(report) => {
            crate::slog!(
                "info",
                "admin_cancel_applied",
                "workflow_id" => workflow_id.clone(),
                "workflow_status" => report.status.clone(),
                "task_count" => report.task_count,
                "succeeded_count" => report.succeeded_count,
                "failed_count" => report.failed_count,
                "cancelled_count" => report.cancelled_count,
            );
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "workflow_id": report.workflow_id,
                    "status": report.status,
                    "task_count": report.task_count,
                    "succeeded_count": report.succeeded_count,
                    "failed_count": report.failed_count,
                    "cancelled_count": report.cancelled_count,
                    "aggregate_digest": report.aggregate_digest,
                    "actor": actor,
                    "reason": reason,
                })),
            )
        }
        Err(error) => {
            let message = error.to_string();
            let status = if error.is_not_found() {
                StatusCode::NOT_FOUND
            } else if matches!(error, p3_store::StoreError::Invalid(_)) {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            crate::slog!(
                "warn",
                "admin_cancel_failed",
                "workflow_id" => workflow_id.clone(),
                "error" => crate::log::truncate(&message, crate::fault::MAX_ERROR_CHARS),
            );
            (
                status,
                Json(json!({"ok": false, "workflow_id": workflow_id, "error": message})),
            )
        }
    }
}

/// Best-effort read-only DB diagnostics for `/stats`.
async fn db_stats(state: &SharedState) -> Result<Value, String> {
    let tasks = state
        .store
        .task_counts()
        .await
        .map_err(|e| format!("task counts: {e}"))?;
    let workflows = state
        .store
        .workflow_counts()
        .await
        .map_err(|e| format!("workflow counts: {e}"))?;
    let active = state
        .store
        .list_active_leases()
        .await
        .map_err(|e| format!("active leases: {e}"))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|e| format!("nodes: {e}"))?;
    let agents = state
        .store
        .list_agents()
        .await
        .map_err(|e| format!("agents: {e}"))?;
    let schedulers = state
        .store
        .list_schedulers()
        .await
        .map_err(|e| format!("schedulers: {e}"))?;

    let mut nodes_active = 0usize;
    for n in &nodes {
        if n.status == "ACTIVE" {
            nodes_active += 1;
        }
    }
    let mut agents_active = 0usize;
    for a in &agents {
        if a.status == "ACTIVE" {
            agents_active += 1;
        }
    }
    let mut own_row: Option<Value> = None;
    for s in &schedulers {
        if s.scheduler_id == state.scheduler_id {
            own_row = Some(json!({
                "scheduler_id": s.scheduler_id,
                "status": s.status,
                "boot_id": s.boot_id.to_string(),
                "restart_count": s.restart_count,
                "claim_wins": s.claim_wins,
                "claim_rejections": s.claim_rejections,
                "started_at_ms": s.started_at_ms,
                "last_seen_at_ms": s.last_seen_at_ms,
                "stopped_at_ms": s.stopped_at_ms,
            }));
        }
    }
    Ok(json!({
        "ok": true,
        "tasks": tasks,
        "workflows": workflows,
        "active_leases": active.len(),
        "nodes_total": nodes.len(),
        "nodes_active": nodes_active,
        "agents_total": agents.len(),
        "agents_active": agents_active,
        "schedulers": schedulers.len(),
        "scheduler_row": own_row,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_request_defaults_and_required_workflow() {
        let req: CancelRequest = serde_json::from_str(r#"{"workflow_id":"wf-f13"}"#).unwrap();
        assert_eq!(req.workflow_id, "wf-f13");
        assert!(req.reason.is_none());
        assert!(req.actor.is_none());
        let req: CancelRequest =
            serde_json::from_str(r#"{"workflow_id":"wf","reason":"f13","actor":"bench"}"#).unwrap();
        assert_eq!(req.reason.as_deref(), Some("f13"));
        assert!(serde_json::from_str::<CancelRequest>(r#"{"reason":"x"}"#).is_err());
    }

    #[test]
    fn router_type_is_constructible() {
        fn assert_router_fn<F: FnOnce(SharedState) -> Router>(_: F) {}
        assert_router_fn(router);
    }
}
