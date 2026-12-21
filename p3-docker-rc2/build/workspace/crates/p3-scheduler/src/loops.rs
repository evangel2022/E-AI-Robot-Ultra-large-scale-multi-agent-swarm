//! Scheduler loops: registry heartbeat and the DB-authoritative claim tick.
//!
//! Each tick re-reads all authority from PostgreSQL (no in-memory ownership):
//! 1. `mark_stale_nodes(offline_ms)` marks nodes/agents offline after missed
//!    heartbeats;
//! 2. `claimable_tasks(claim_batch)` returns PENDING tasks plus RUNNING/LEASED
//!    tasks whose ACTIVE lease has expired (takeover candidates);
//! 3. `list_active_agents()` gives agents on ACTIVE nodes;
//! 4. `active_lease_counts()` gives current load per agent;
//! 5. for each claimable task the least-loaded active agent below its
//!    concurrency limit is chosen and `acquire_lease` is called. Concurrent
//!    schedulers race on the same task: the DB grant makes exactly one the
//!    active owner; losers receive `LeaseHeld`, record `claim_conflict`, and
//!    the store records an `op=acquire reason=lease_held` rejection.
//!
//! The scheduler never renews leases (nodes do) and keeps no state across
//! restarts; a restart invalidates nothing.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use p3_store::AgentRecord;
use tokio::sync::watch;

use crate::fault::MAX_ERROR_CHARS;
use crate::log::truncate;
use crate::state::{SharedState, STATUS_ACTIVE};

/// Registry heartbeat loop for the scheduler row.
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
        match state.store.heartbeat_scheduler(&state.scheduler_id).await {
            Ok(true) => {}
            Ok(false) => {
                crate::slog!(
                    "warn",
                    "heartbeat_scheduler_missing",
                    "scheduler_id" => state.scheduler_id.clone(),
                );
            }
            Err(error) => {
                crate::slog!(
                    "warn",
                    "heartbeat_scheduler_failed",
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
            }
        }
    }
}

/// Main scheduler loop: run one tick every `--tick-ms` until stop is requested.
pub async fn run_scheduler_loop(state: SharedState, mut shutdown_rx: watch::Receiver<bool>) {
    let tick = Duration::from_millis(state.args.tick_ms.max(1));
    loop {
        if *shutdown_rx.borrow() || state.is_stopping() {
            break;
        }
        tick_once(&state).await;
        tokio::select! {
            _ = tokio::time::sleep(tick) => {}
            _ = shutdown_rx.changed() => { break; }
        }
    }
    crate::slog!(
        "info",
        "scheduler_loop_stopped",
        "ticks" => state.counters.ticks.load(Ordering::Relaxed),
    );
}

/// Chooses the least-loaded eligible active agent (tie-break: agent id).
fn pick_agent<'a>(agents: &'a [AgentRecord], load: &HashMap<String, i64>) -> Option<&'a AgentRecord> {
    let mut best: Option<(&'a AgentRecord, i64)> = None;
    for agent in agents {
        let current = *load.get(&agent.agent_id).unwrap_or(&0);
        if current >= i64::from(agent.concurrency_limit) {
            continue;
        }
        let better = match best {
            None => true,
            Some((best_agent, best_load)) => {
                current < best_load || (current == best_load && agent.agent_id < best_agent.agent_id)
            }
        };
        if better {
            best = Some((agent, current));
        }
    }
    best.map(|(agent, _)| agent)
}

/// Executes one claim tick. Errors are logged and never crash the process.
pub async fn tick_once(state: &SharedState) {
    state.counters.ticks.fetch_add(1, Ordering::Relaxed);

    // 1. Mark stale nodes and their agents OFFLINE (DB clock based).
    match state
        .store
        .mark_stale_nodes(state.args.node_offline_ms as i64)
        .await
    {
        Ok(report) => {
            if !report.nodes_marked.is_empty() {
                state
                    .counters
                    .stale_marked
                    .fetch_add(report.nodes_marked.len() as u64, Ordering::Relaxed);
                crate::slog!(
                    "warn",
                    "stale_nodes_marked",
                    "node_ids" => report.nodes_marked.clone(),
                    "agents_marked" => report.agents_marked,
                    "offline_ms" => report.offline_ms,
                );
            }
        }
        Err(error) => {
            crate::slog!(
                "warn",
                "mark_stale_nodes_failed",
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
        }
    }

    // 2. Claimable tasks (PENDING or expired-lease takeover candidates).
    let tasks = match state.store.claimable_tasks(state.args.claim_batch as i64).await {
        Ok(tasks) => tasks,
        Err(error) => {
            state.counters.claim_errors.fetch_add(1, Ordering::Relaxed);
            crate::slog!(
                "warn",
                "claimable_tasks_failed",
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            return;
        }
    };
    state
        .counters
        .claimable_seen
        .fetch_add(tasks.len() as u64, Ordering::Relaxed);
    if tasks.is_empty() {
        return;
    }

    // 3. Active agents on active nodes.
    let agents = match state.store.list_active_agents().await {
        Ok(agents) => agents,
        Err(error) => {
            state.counters.claim_errors.fetch_add(1, Ordering::Relaxed);
            crate::slog!(
                "warn",
                "list_active_agents_failed",
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            return;
        }
    };
    if agents.is_empty() {
        state
            .counters
            .no_agent_skips
            .fetch_add(tasks.len() as u64, Ordering::Relaxed);
        return;
    }

    // 4. Current active lease load per agent (DB clock, non-expired only).
    let mut load: HashMap<String, i64> = match state.store.active_lease_counts().await {
        Ok(counts) => counts
            .into_iter()
            .map(|c| (c.agent_id, c.active_leases))
            .collect(),
        Err(error) => {
            state.counters.claim_errors.fetch_add(1, Ordering::Relaxed);
            crate::slog!(
                "warn",
                "active_lease_counts_failed",
                "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
            );
            return;
        }
    };

    // 5. Grant leases one task at a time; DB serializes concurrent schedulers.
    let ttl_ms = state.args.lease_ttl_ms as i64;
    for task in &tasks {
        if state.is_stopping() {
            break;
        }
        let Some(agent) = pick_agent(&agents, &load) else {
            state.counters.no_agent_skips.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        match state
            .store
            .acquire_lease(&task.task_id, &agent.agent_id, &agent.node_id, ttl_ms)
            .await
        {
            Ok(grant) => {
                state.counters.claim_wins.fetch_add(1, Ordering::Relaxed);
                state.counters.leases_won.fetch_add(1, Ordering::Relaxed);
                *load.entry(agent.agent_id.clone()).or_insert(0) += 1;
                let _ = state.store.bump_scheduler_claim(&state.scheduler_id, true).await;
                crate::slog!(
                    "info",
                    "claim_win",
                    "task_id" => grant.task_id.clone(),
                    "agent_id" => grant.lease_owner.clone(),
                    "node_id" => grant.owner_node_id.clone(),
                    "lease_id" => grant.lease_id.to_string(),
                    "fencing_token" => grant.fencing_token,
                    "lease_generation" => grant.lease_generation,
                    "attempt" => grant.attempt,
                    "lease_until_ms" => grant.lease_until_ms,
                    "previous_task_status" => format!("{:?}", task.status),
                    "previous_attempt" => task.attempt,
                );
            }
            Err(error) if error.is_lease_held() => {
                state.counters.claim_conflicts.fetch_add(1, Ordering::Relaxed);
                state.counters.lease_conflicts.fetch_add(1, Ordering::Relaxed);
                let _ = state.store.bump_scheduler_claim(&state.scheduler_id, false).await;
                crate::slog!(
                    "info",
                    "claim_conflict",
                    "task_id" => task.task_id.clone(),
                    "agent_id" => agent.agent_id.clone(),
                    "node_id" => agent.node_id.clone(),
                    "reason" => error.reason().unwrap_or("lease_held"),
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
            }
            Err(error) => {
                state.counters.claim_errors.fetch_add(1, Ordering::Relaxed);
                // Non-LeaseHeld failures (e.g. task just terminal, transient
                // DB error) are logged and retried on a later tick.
                let _ = state.store.bump_scheduler_claim(&state.scheduler_id, false).await;
                crate::slog!(
                    "warn",
                    "claim_error",
                    "task_id" => task.task_id.clone(),
                    "agent_id" => agent.agent_id.clone(),
                    "node_id" => agent.node_id.clone(),
                    "reason" => error.reason().unwrap_or("claim_error"),
                    "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                );
            }
        }
    }
}

/// Marks the scheduler ACTIVE once the loops are running.
pub fn mark_active(state: &SharedState) {
    state.set_status(STATUS_ACTIVE);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str, node: &str, limit: i32) -> AgentRecord {
        AgentRecord {
            agent_id: id.to_owned(),
            node_id: node.to_owned(),
            team: "general".to_owned(),
            concurrency_limit: limit,
            status: "ACTIVE".to_owned(),
            registered_at_ms: 0,
            last_seen_at_ms: 0,
            metadata: serde_json::json!({}),
        }
    }

    #[test]
    fn pick_agent_chooses_least_loaded_below_limit() {
        let agents = vec![
            agent("a-1", "n1", 1),
            agent("a-2", "n1", 1),
            agent("a-3", "n2", 2),
        ];
        let mut load = HashMap::new();
        load.insert("a-1".to_owned(), 1);
        load.insert("a-2".to_owned(), 0);
        load.insert("a-3".to_owned(), 1);
        // a-2 and a-3 both have load 0? a-3 has load 1 -> a-2 wins (0).
        assert_eq!(pick_agent(&agents, &load).unwrap().agent_id, "a-2");
        // With a-2 full, a-3 has load 1 < limit 2.
        load.insert("a-2".to_owned(), 1);
        assert_eq!(pick_agent(&agents, &load).unwrap().agent_id, "a-3");
        // Everything full -> none.
        load.insert("a-3".to_owned(), 2);
        assert!(pick_agent(&agents, &load).is_none());
    }

    #[test]
    fn pick_agent_ties_break_by_agent_id() {
        let agents = vec![agent("a-2", "n1", 1), agent("a-1", "n1", 1)];
        let load = HashMap::new();
        assert_eq!(pick_agent(&agents, &load).unwrap().agent_id, "a-1");
    }
}
