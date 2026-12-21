//! Shared in-process state for `p3-scheduler`.
//!
//! The scheduler holds no ownership authority in memory: every tick re-reads
//! claimable tasks and active agents from PostgreSQL and grants leases through
//! the store's DB-clock transaction. In-memory data is only counters and
//! lifecycle status.

use std::sync::atomic::{AtomicI32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

use p3_store::PgStore;
use serde_json::{json, Value};
use tokio::sync::{watch, Notify};

use crate::cli::Args;

/// Lifecycle: initialising (store/register/admin bind).
pub const STATUS_STARTING: u8 = 0;
/// Lifecycle: ticking and granting leases.
pub const STATUS_ACTIVE: u8 = 1;
/// Lifecycle: stop requested; loops draining.
pub const STATUS_STOPPING: u8 = 2;
/// Lifecycle: stopped, registry row STOPPED.
pub const STATUS_STOPPED: u8 = 3;

/// Human-readable status name.
pub fn status_str(status: u8) -> &'static str {
    match status {
        STATUS_STARTING => "STARTING",
        STATUS_ACTIVE => "ACTIVE",
        STATUS_STOPPING => "STOPPING",
        STATUS_STOPPED => "STOPPED",
        _ => "UNKNOWN",
    }
}

/// Process-local observability counters (never used for ownership decisions).
#[derive(Debug, Default)]
pub struct Counters {
    pub ticks: AtomicU64,
    pub stale_marked: AtomicU64,
    pub claimable_seen: AtomicU64,
    pub claim_wins: AtomicU64,
    pub claim_conflicts: AtomicU64,
    pub claim_errors: AtomicU64,
    pub lease_conflicts: AtomicU64,
    pub leases_won: AtomicU64,
    pub no_agent_skips: AtomicU64,
    pub stats_record_errors: AtomicU64,
}

impl Counters {
    /// Serializes the current counter values.
    pub fn snapshot(&self) -> Value {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "ticks": get(&self.ticks),
            "stale_marked": get(&self.stale_marked),
            "claimable_seen": get(&self.claimable_seen),
            "claim_wins": get(&self.claim_wins),
            "claim_conflicts": get(&self.claim_conflicts),
            "claim_errors": get(&self.claim_errors),
            "lease_conflicts": get(&self.lease_conflicts),
            "leases_won": get(&self.leases_won),
            "no_agent_skips": get(&self.no_agent_skips),
            "stats_record_errors": get(&self.stats_record_errors),
        })
    }
}

/// Shared scheduler state.
pub struct SchedulerState {
    pub args: Args,
    pub scheduler_id: String,
    pub boot_id: String,
    pub pid: u32,
    pub started: Instant,
    pub status: AtomicU8,
    pub restart_count: AtomicI32,
    /// Notified (one permit) when stop/drain is requested.
    pub stop_notify: Notify,
    /// Broadcast stop flag; `true` asks loops to stop.
    pub shutdown: watch::Sender<bool>,
    pub store: PgStore,
    pub counters: Counters,
}

/// Shared handle to [`SchedulerState`].
pub type SharedState = Arc<SchedulerState>;

impl SchedulerState {
    /// Builds shared state for a boot; registration fills in `restart_count`.
    pub fn new(args: Args, boot_id: String, store: PgStore) -> SharedState {
        let (shutdown, _rx) = watch::channel(false);
        Arc::new(Self {
            scheduler_id: args.scheduler_id.clone(),
            boot_id,
            pid: std::process::id(),
            started: Instant::now(),
            status: AtomicU8::new(STATUS_STARTING),
            restart_count: AtomicI32::new(0),
            stop_notify: Notify::new(),
            shutdown,
            store,
            args,
            counters: Counters::default(),
        })
    }

    /// Current status name.
    pub fn status_string(&self) -> &'static str {
        status_str(self.status.load(Ordering::Relaxed))
    }

    /// Sets the lifecycle status.
    pub fn set_status(&self, status: u8) {
        self.status.store(status, Ordering::Relaxed);
    }

    /// Milliseconds since process start.
    pub fn uptime_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Process id.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether stop has been requested.
    pub fn is_stopping(&self) -> bool {
        self.status.load(Ordering::SeqCst) >= STATUS_STOPPING
    }

    /// Requests stop and wakes main/loops. Idempotent; returns `true` when a
    /// stop was already in progress.
    pub fn request_stop(&self) -> bool {
        let already = self.is_stopping();
        if !already {
            self.status.store(STATUS_STOPPING, Ordering::SeqCst);
            let _ = self.shutdown.send(true);
            self.stop_notify.notify_one();
        }
        already
    }

    /// Subscribes to the shutdown flag.
    pub fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// A fresh receiver for the stop notification.
    pub fn stopped(&self) -> tokio::sync::futures::Notified<'_> {
        self.stop_notify.notified()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names() {
        assert_eq!(status_str(STATUS_STARTING), "STARTING");
        assert_eq!(status_str(STATUS_ACTIVE), "ACTIVE");
        assert_eq!(status_str(STATUS_STOPPING), "STOPPING");
        assert_eq!(status_str(STATUS_STOPPED), "STOPPED");
        assert_eq!(status_str(42), "UNKNOWN");
    }

    #[test]
    fn counters_serialize_all_fields() {
        let c = Counters::default();
        c.claim_wins.fetch_add(2, Ordering::Relaxed);
        let snap = c.snapshot();
        assert_eq!(snap["claim_wins"], 2);
        assert_eq!(snap["claim_conflicts"], 0);
        assert!(snap["ticks"].is_number());
    }
}
