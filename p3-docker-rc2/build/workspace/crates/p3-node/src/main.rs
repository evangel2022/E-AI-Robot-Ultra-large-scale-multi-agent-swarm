//! `p3-node`: P3 worker node process.
//!
//! Startup: parse args → connect/migrate PostgreSQL (retry) → register node +
//! logical agents (retry; new boot increments `restart_count`) → bind admin →
//! start heartbeat + lease poll loops → wait for SIGINT or `POST /admin/drain`.
//!
//! Workers (one tokio task per active lease owned by this node) call
//! `mark_running`, load a checkpoint fail-closed (checkpointable tasks), run
//! the deterministic chain with per-step fenced checkpoints, honour one-shot
//! crash hooks, and finish with `commit_result_fenced`. Lease renewal runs in a
//! per-worker task; any renewal failure stops the worker before the next
//! checkpoint/commit. Lease authority is always PostgreSQL `clock_timestamp()`;
//! `--clock-offset-ms` is a simulated *client* clock used for logging only.

mod admin;
mod cli;
mod fault;
mod log;
mod loops;
mod state;
mod worker;

use std::sync::atomic::Ordering;
use std::time::Duration;

use p3_store::{AgentSpec, NodeRecord, PgStore};
use serde_json::json;
use uuid::Uuid;

use crate::cli::Args;
use crate::state::{NodeState, SharedState, STATUS_ACTIVE, STATUS_STARTING, STATUS_STOPPED};

/// Store connect/migrate attempts before giving up (~30 s).
const STORE_INIT_ATTEMPTS: u32 = 60;
/// Registration attempts before giving up (~20 s).
const REGISTER_ATTEMPTS: u32 = 40;
/// Base retry delay for store startup in milliseconds.
const STORE_RETRY_MS: u64 = 500;

async fn init_store(dsn: &str, node_id: &str) -> Result<PgStore, String> {
    let mut last_error = String::from("not attempted");
    for attempt in 1..=STORE_INIT_ATTEMPTS {
        match PgStore::connect(dsn) {
            Ok(store) => match store.migrate().await {
                Ok(()) => {
                    crate::nlog!(
                        "info",
                        "store_ready",
                        "attempt" => attempt,
                        "migrated" => true,
                    );
                    return Ok(store);
                }
                Err(error) => last_error = format!("migrate: {error}"),
            },
            Err(error) => last_error = format!("connect: {error}"),
        }
        if attempt == 1 || attempt % 10 == 0 {
            crate::nlog!(
                "warn",
                "store_init_retry",
                "attempt" => attempt,
                "error" => crate::log::truncate(&last_error, 512),
            );
        }
        tokio::time::sleep(Duration::from_millis(STORE_RETRY_MS)).await;
    }
    let _ = node_id;
    Err(last_error)
}

fn agent_specs(args: &Args) -> Vec<AgentSpec> {
    let mut specs = Vec::with_capacity(args.agents);
    for i in 0..args.agents {
        let agent_id = format!("{}-{}-{i:03}", args.agent_prefix, args.node_id);
        specs.push(AgentSpec::new(agent_id));
    }
    specs
}

/// Registers the node and its agents with retries. Registration is idempotent
/// for the same `boot_id`, so retrying never inflates `restart_count`.
async fn register_with_retry(
    store: &PgStore,
    args: &Args,
    boot_id: Uuid,
    agents: &[AgentSpec],
) -> Result<NodeRecord, String> {
    let mut last_error = String::from("not attempted");
    for attempt in 1..=REGISTER_ATTEMPTS {
        match store
            .register_node(&args.node_id, &args.host_label, boot_id, args.agents as i32)
            .await
        {
            Ok(node) => match store.register_agents(&args.node_id, agents).await {
                Ok(_registered) => return Ok(node),
                Err(error) => last_error = format!("register_agents: {error}"),
            },
            Err(error) => last_error = format!("register_node: {error}"),
        }
        if attempt == 1 || attempt % 10 == 0 {
            crate::nlog!(
                "warn",
                "register_retry",
                "attempt" => attempt,
                "error" => crate::log::truncate(&last_error, 512),
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(last_error)
}

async fn stop_node_with_retry(state: &SharedState) -> bool {
    for attempt in 1..=10 {
        match state.store.stop_node(&state.node_id).await {
            Ok(updated) => {
                crate::nlog!(
                    "info",
                    "node_stop_marked",
                    "updated" => updated,
                    "attempt" => attempt,
                );
                return updated;
            }
            Err(error) => {
                if attempt == 1 || attempt == 10 {
                    crate::nlog!(
                        "warn",
                        "stop_node_error",
                        "attempt" => attempt,
                        "error" => crate::log::truncate(&error.to_string(), 512),
                    );
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    false
}

#[tokio::main]
async fn main() {
    let args = Args::parse_args();
    let boot_id = Uuid::new_v4();
    let node_id = args.node_id.clone();
    crate::log::init(&node_id, &boot_id.to_string());

    if let Err(error) = args.validate() {
        crate::nlog!("error", "invalid_args", "error" => error.clone());
        eprintln!("p3-node: {error}");
        std::process::exit(2);
    }
    if args.renew_interval_ms >= args.lease_ttl_ms {
        crate::nlog!(
            "warn",
            "renew_interval_not_below_ttl",
            "renew_interval_ms" => args.renew_interval_ms,
            "lease_ttl_ms" => args.lease_ttl_ms,
            "note" => "lease may expire before renewal; DB clock remains authoritative",
        );
    }

    let effective_marker_dir = args.effective_fault_marker_dir();
    crate::nlog!(
        "info",
        "node_starting",
        "boot_id" => boot_id.to_string(),
        "pid" => std::process::id(),
        "host_label" => args.host_label.clone(),
        "agents" => args.agents,
        "agent_prefix" => args.agent_prefix.clone(),
        "admin_bind" => args.admin_bind.clone(),
        "executor_version" => args.executor_version.clone(),
        "clock_offset_ms" => args.clock_offset_ms,
        "local_clock_ms" => args.local_clock_ms(),
        "lease_ttl_ms" => args.lease_ttl_ms,
        "renew_interval_ms" => args.renew_interval_ms,
        "heartbeat_ms" => args.heartbeat_ms,
        "poll_ms" => args.poll_ms,
        "fault_marker_dir" => effective_marker_dir.as_ref().map(|p| p.display().to_string()),
        "max_steps" => args.max_steps,
        "max_payload_bytes" => args.max_payload_bytes,
        "max_checkpoint_bytes" => args.max_checkpoint_bytes,
        "max_output_bytes" => args.max_output_bytes,
        "deployment_class" => "LOCAL_MULTI_PROCESS",
    );

    // ---- store -----------------------------------------------------------
    let store = match init_store(&args.dsn, &node_id).await {
        Ok(store) => store,
        Err(error) => {
            crate::nlog!(
                "error",
                "store_init_failed",
                "error" => crate::log::truncate(&error, 512)
            );
            std::process::exit(1);
        }
    };

    // ---- register node + agents -----------------------------------------
    let agents = agent_specs(&args);
    let node = match register_with_retry(&store, &args, boot_id, &agents).await {
        Ok(node) => node,
        Err(error) => {
            crate::nlog!(
                "error",
                "register_failed",
                "error" => crate::log::truncate(&error, 512)
            );
            std::process::exit(1);
        }
    };
    let state: SharedState = NodeState::new(args.clone(), boot_id.to_string(), store.clone());
    state.restart_count.store(node.restart_count, Ordering::Relaxed);
    state.set_status(STATUS_STARTING);
    crate::nlog!(
        "info",
        "node_registered",
        "boot_id" => boot_id.to_string(),
        "restart_count" => node.restart_count,
        "agents_registered" => agents.len(),
        "first_agent" => agents.first().map(|a| a.agent_id.clone()),
        "last_agent" => agents.last().map(|a| a.agent_id.clone()),
        "started_at_ms" => node.started_at_ms,
    );

    // ---- admin ------------------------------------------------------------
    let listener = match tokio::net::TcpListener::bind(&args.admin_bind).await {
        Ok(listener) => listener,
        Err(error) => {
            crate::nlog!(
                "error",
                "admin_bind_failed",
                "admin_bind" => args.admin_bind.clone(),
                "error" => error.to_string(),
            );
            let _ = stop_node_with_retry(&state).await;
            std::process::exit(1);
        }
    };
    let admin_state = state.clone();
    let admin_handle = tokio::spawn(async move {
        let router = admin::router(admin_state);
        if let Err(error) = axum::serve(listener, router).await {
            crate::nlog!("error", "admin_server_error", "error" => error.to_string());
        }
    });

    // ---- loops ------------------------------------------------------------
    let heartbeat_handle = tokio::spawn(loops::run_heartbeat(state.clone(), state.shutdown_rx()));
    let poll_handle = tokio::spawn(loops::run_poll_loop(state.clone(), state.shutdown_rx()));

    state.set_status(STATUS_ACTIVE);
    crate::nlog!(
        "info",
        "node_active",
        "boot_id" => boot_id.to_string(),
        "restart_count" => state.restart_count.load(Ordering::Relaxed),
        "admin_bind" => args.admin_bind.clone(),
        "clock_offset_ms" => args.clock_offset_ms,
        "local_clock_ms" => args.local_clock_ms(),
    );

    // ---- wait for SIGINT or admin drain ----------------------------------
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            match result {
                Ok(()) => crate::nlog!("info", "signal_ctrl_c"),
                Err(error) => crate::nlog!("warn", "signal_handler_error", "error" => error.to_string()),
            }
            state.request_drain();
        }
        _ = state.drained() => {
            crate::nlog!("info", "drain_notified");
        }
    }

    state.request_drain();
    state.set_status(state::STATUS_DRAINING);
    let active_at_drain = state.active_leases();
    crate::nlog!(
        "info",
        "node_draining",
        "active_leases" => active_at_drain,
        "drain_timeout_ms" => args.drain_timeout_ms,
    );

    // Stop heartbeats first, then mark node + agents OFFLINE so the scheduler
    // stops assigning new leases while in-flight workers finish and commit.
    let _ = tokio::time::timeout(Duration::from_secs(3), heartbeat_handle).await;
    let stopped = stop_node_with_retry(&state).await;
    crate::nlog!("info", "node_offline_marked", "updated" => stopped);

    // Wait for the poll loop to drain in-flight workers (bounded by
    // --drain-timeout-ms inside the loop).
    let poll_wait_ms = args.drain_timeout_ms.saturating_add(5_000);
    if tokio::time::timeout(Duration::from_millis(poll_wait_ms), poll_handle)
        .await
        .is_err()
    {
        crate::nlog!("warn", "poll_loop_drain_timeout");
    }

    admin_handle.abort();
    state.set_status(STATUS_STOPPED);
    crate::nlog!(
        "info",
        "node_stopped",
        "boot_id" => boot_id.to_string(),
        "restart_count" => state.restart_count.load(Ordering::Relaxed),
        "uptime_ms" => state.uptime_ms(),
        "counters" => state.counters.snapshot(),
        "remaining_in_progress" => state.active_leases(),
    );
    let _ = json!({});
}
