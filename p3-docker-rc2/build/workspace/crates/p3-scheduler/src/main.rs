//! `p3-scheduler`: P3 lease-granting scheduler process.
//!
//! Startup: parse args → connect/migrate PostgreSQL (retry) → register
//! scheduler (retry; new boot increments `restart_count`) → bind admin → start
//! heartbeat + claim loops → wait for SIGINT or `POST /admin/drain`.
//!
//! Every tick re-reads all ownership authority from PostgreSQL. Multiple
//! schedulers race on the same tasks; the store transaction grants exactly one
//! active owner and records `lease_held` rejections for losers. The scheduler
//! never renews node-owned leases and keeps no state that a restart could
//! invalidate.

mod admin;
mod cli;
mod fault;
mod log;
mod loops;
mod state;

use std::sync::atomic::Ordering;
use std::time::Duration;

use p3_store::PgStore;
use uuid::Uuid;

use crate::cli::Args;
use crate::state::{SchedulerState, SharedState, STATUS_STARTING, STATUS_STOPPED};

/// Store connect/migrate attempts before giving up (~30 s).
const STORE_INIT_ATTEMPTS: u32 = 60;
/// Registration attempts before giving up (~20 s).
const REGISTER_ATTEMPTS: u32 = 40;
/// Base retry delay for store startup in milliseconds.
const STORE_RETRY_MS: u64 = 500;

async fn init_store(dsn: &str) -> Result<PgStore, String> {
    let mut last_error = String::from("not attempted");
    for attempt in 1..=STORE_INIT_ATTEMPTS {
        match PgStore::connect(dsn) {
            Ok(store) => match store.migrate().await {
                Ok(()) => {
                    crate::slog!("info", "store_ready", "attempt" => attempt);
                    return Ok(store);
                }
                Err(error) => last_error = format!("migrate: {error}"),
            },
            Err(error) => last_error = format!("connect: {error}"),
        }
        if attempt == 1 || attempt % 10 == 0 {
            crate::slog!(
                "warn",
                "store_init_retry",
                "attempt" => attempt,
                "error" => crate::log::truncate(&last_error, 512),
            );
        }
        tokio::time::sleep(Duration::from_millis(STORE_RETRY_MS)).await;
    }
    Err(last_error)
}

async fn register_with_retry(
    store: &PgStore,
    scheduler_id: &str,
    boot_id: Uuid,
) -> Result<p3_store::SchedulerRecord, String> {
    let mut last_error = String::from("not attempted");
    for attempt in 1..=REGISTER_ATTEMPTS {
        match store.register_scheduler(scheduler_id, boot_id).await {
            Ok(record) => return Ok(record),
            Err(error) => last_error = format!("register_scheduler: {error}"),
        }
        if attempt == 1 || attempt % 10 == 0 {
            crate::slog!(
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

async fn stop_scheduler_with_retry(state: &SharedState) -> bool {
    for attempt in 1..=10 {
        match state.store.stop_scheduler(&state.scheduler_id).await {
            Ok(updated) => {
                crate::slog!(
                    "info",
                    "scheduler_stop_marked",
                    "updated" => updated,
                    "attempt" => attempt,
                );
                return updated;
            }
            Err(error) => {
                if attempt == 1 || attempt == 10 {
                    crate::slog!(
                        "warn",
                        "stop_scheduler_error",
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
    let scheduler_id = args.scheduler_id.clone();
    crate::log::init(&scheduler_id, &boot_id.to_string());

    if let Err(error) = args.validate() {
        crate::slog!("error", "invalid_args", "error" => error.clone());
        eprintln!("p3-scheduler: {error}");
        std::process::exit(2);
    }

    crate::slog!(
        "info",
        "scheduler_starting",
        "boot_id" => boot_id.to_string(),
        "pid" => std::process::id(),
        "admin_bind" => args.admin_bind.clone(),
        "tick_ms" => args.tick_ms,
        "lease_ttl_ms" => args.lease_ttl_ms,
        "claim_batch" => args.claim_batch,
        "node_offline_ms" => args.node_offline_ms,
        "heartbeat_ms" => args.heartbeat_ms,
        "deployment_class" => "LOCAL_MULTI_PROCESS",
    );

    // ---- store -----------------------------------------------------------
    let store = match init_store(&args.dsn).await {
        Ok(store) => store,
        Err(error) => {
            crate::slog!(
                "error",
                "store_init_failed",
                "error" => crate::log::truncate(&error, 512)
            );
            std::process::exit(1);
        }
    };

    // ---- register scheduler ----------------------------------------------
    let record = match register_with_retry(&store, &scheduler_id, boot_id).await {
        Ok(record) => record,
        Err(error) => {
            crate::slog!(
                "error",
                "register_failed",
                "error" => crate::log::truncate(&error, 512)
            );
            std::process::exit(1);
        }
    };
    let state: SharedState = SchedulerState::new(args.clone(), boot_id.to_string(), store.clone());
    state.restart_count.store(record.restart_count, Ordering::Relaxed);
    state.set_status(STATUS_STARTING);
    crate::slog!(
        "info",
        "scheduler_registered",
        "boot_id" => boot_id.to_string(),
        "restart_count" => record.restart_count,
        "started_at_ms" => record.started_at_ms,
    );

    // ---- admin ------------------------------------------------------------
    let listener = match tokio::net::TcpListener::bind(&args.admin_bind).await {
        Ok(listener) => listener,
        Err(error) => {
            crate::slog!(
                "error",
                "admin_bind_failed",
                "admin_bind" => args.admin_bind.clone(),
                "error" => error.to_string(),
            );
            let _ = stop_scheduler_with_retry(&state).await;
            std::process::exit(1);
        }
    };
    let admin_state = state.clone();
    let admin_handle = tokio::spawn(async move {
        let router = admin::router(admin_state);
        if let Err(error) = axum::serve(listener, router).await {
            crate::slog!("error", "admin_server_error", "error" => error.to_string());
        }
    });

    // ---- loops ------------------------------------------------------------
    let heartbeat_handle = tokio::spawn(loops::run_heartbeat(state.clone(), state.shutdown_rx()));
    let loop_handle = tokio::spawn(loops::run_scheduler_loop(state.clone(), state.shutdown_rx()));

    loops::mark_active(&state);
    crate::slog!(
        "info",
        "scheduler_active",
        "boot_id" => boot_id.to_string(),
        "restart_count" => state.restart_count.load(Ordering::Relaxed),
        "admin_bind" => args.admin_bind.clone(),
    );

    // ---- wait for SIGINT or admin drain ----------------------------------
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            match result {
                Ok(()) => crate::slog!("info", "signal_ctrl_c"),
                Err(error) => crate::slog!("warn", "signal_handler_error", "error" => error.to_string()),
            }
            state.request_stop();
        }
        _ = state.stopped() => {
            crate::slog!("info", "stop_notified");
        }
    }

    state.request_stop();
    crate::slog!("info", "scheduler_stopping", "boot_id" => boot_id.to_string());
    let drain_wait_ms = args.drain_timeout_ms.saturating_add(3_000);
    let _ = tokio::time::timeout(Duration::from_millis(drain_wait_ms), async {
        let _ = loop_handle.await;
        let _ = heartbeat_handle.await;
    })
    .await;

    let stopped = stop_scheduler_with_retry(&state).await;
    admin_handle.abort();
    state.set_status(STATUS_STOPPED);
    crate::slog!(
        "info",
        "scheduler_stopped",
        "boot_id" => boot_id.to_string(),
        "status" => state.status_string(),
        "stopped_marked" => stopped,
        "restart_count" => state.restart_count.load(Ordering::Relaxed),
        "uptime_ms" => state.uptime_ms(),
        "counters" => state.counters.snapshot(),
    );
}
