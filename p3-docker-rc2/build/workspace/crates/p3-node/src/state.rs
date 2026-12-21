//! Shared in-process state for `p3-node`.
//!
//! In-memory state is *not* authoritative for ownership: it only tracks local
//! work (in-progress workers) and observability counters. Every lease,
//! checkpoint and result decision is made by the store using database time.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use p3_store::PgStore;
use serde_json::{json, Value};
use tokio::sync::{watch, Notify};

use crate::cli::Args;

/// Lifecycle status: starting (registration/admin bind in progress).
pub const STATUS_STARTING: u8 = 0;
/// Lifecycle status: registered, polling and running workers.
pub const STATUS_ACTIVE: u8 = 1;
/// Lifecycle status: drain requested; no new workers, in-flight draining.
pub const STATUS_DRAINING: u8 = 2;
/// Lifecycle status: stopped, registry marked OFFLINE.
pub const STATUS_STOPPED: u8 = 3;

/// Human-readable status name.
pub fn status_str(status: u8) -> &'static str {
    match status {
        STATUS_STARTING => "STARTING",
        STATUS_ACTIVE => "ACTIVE",
        STATUS_DRAINING => "DRAINING",
        STATUS_STOPPED => "STOPPED",
        _ => "UNKNOWN",
    }
}

/// Process-local observability counters (never used for ownership decisions).
#[derive(Debug, Default)]
pub struct Counters {
    pub leases_seen: AtomicU64,
    pub workers_started: AtomicU64,
    pub completed: AtomicU64,
    pub failed: AtomicU64,
    pub lease_lost: AtomicU64,
    pub stale_rejected: AtomicU64,
    pub checkpoint_errors: AtomicU64,
    pub checkpoint_saved: AtomicU64,
    pub checkpoint_loaded: AtomicU64,
    pub checkpoint_save_retries: AtomicU64,
    pub steps_done: AtomicU64,
    pub renew_ok: AtomicU64,
    pub renew_failed: AtomicU64,
    pub result_commits: AtomicU64,
    pub result_duplicates: AtomicU64,
    pub result_rejected: AtomicU64,
    pub result_errors: AtomicU64,
    pub fault_aborts: AtomicU64,
    pub payload_rejected: AtomicU64,
    pub worker_errors: AtomicU64,
}

impl Counters {
    /// Serializes the current counter values.
    pub fn snapshot(&self) -> Value {
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "leases_seen": get(&self.leases_seen),
            "workers_started": get(&self.workers_started),
            "completed": get(&self.completed),
            "failed": get(&self.failed),
            "lease_lost": get(&self.lease_lost),
            "stale_rejected": get(&self.stale_rejected),
            "checkpoint_errors": get(&self.checkpoint_errors),
            "checkpoint_saved": get(&self.checkpoint_saved),
            "checkpoint_loaded": get(&self.checkpoint_loaded),
            "checkpoint_save_retries": get(&self.checkpoint_save_retries),
            "steps_done": get(&self.steps_done),
            "renew_ok": get(&self.renew_ok),
            "renew_failed": get(&self.renew_failed),
            "result_commits": get(&self.result_commits),
            "result_duplicates": get(&self.result_duplicates),
            "result_rejected": get(&self.result_rejected),
            "result_errors": get(&self.result_errors),
            "fault_aborts": get(&self.fault_aborts),
            "payload_rejected": get(&self.payload_rejected),
            "worker_errors": get(&self.worker_errors),
        })
    }
}

/// Shared node state.
pub struct NodeState {
    pub args: Args,
    pub node_id: String,
    pub boot_id: String,
    pub pid: u32,
    pub started: Instant,
    pub status: AtomicU8,
    pub draining: AtomicBool,
    pub restart_count: AtomicI32,
    /// Notified (one permit) when drain/stop is requested.
    pub drain_notify: Notify,
    /// Broadcast shutdown flag; `true` asks loops to stop.
    pub shutdown: watch::Sender<bool>,
    pub store: PgStore,
    /// Task ids with a live worker task in this process.
    pub in_progress: Mutex<HashSet<String>>,
    pub counters: Counters,
}

/// Shared handle to [`NodeState`].
pub type SharedState = Arc<NodeState>;

impl NodeState {
    /// Builds shared state for a boot; registration fills in `restart_count`.
    pub fn new(args: Args, boot_id: String, store: PgStore) -> SharedState {
        let (shutdown, _rx) = watch::channel(false);
        Arc::new(Self {
            node_id: args.node_id.clone(),
            boot_id,
            pid: std::process::id(),
            started: Instant::now(),
            status: AtomicU8::new(STATUS_STARTING),
            draining: AtomicBool::new(false),
            restart_count: AtomicI32::new(0),
            drain_notify: Notify::new(),
            shutdown,
            store,
            args,
            in_progress: Mutex::new(HashSet::new()),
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

    /// Number of workers currently in progress.
    pub fn active_leases(&self) -> usize {
        lock_set(&self.in_progress).len()
    }

    /// Snapshot of in-progress task ids (sorted).
    pub fn in_progress_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = lock_set(&self.in_progress).iter().cloned().collect();
        ids.sort();
        ids
    }

    /// Atomically marks a task as having a local worker; returns `false` if a
    /// worker is already running for it.
    pub fn try_mark_in_progress(&self, task_id: &str) -> bool {
        lock_set(&self.in_progress).insert(task_id.to_owned())
    }

    /// Removes a task from the in-progress set (worker finished or aborted).
    pub fn clear_in_progress(&self, task_id: &str) {
        lock_set(&self.in_progress).remove(task_id);
    }

    /// Whether this node is draining/stopping (no new workers).
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Requests a graceful drain and wakes the main task and loops. Idempotent.
    pub fn request_drain(&self) -> bool {
        let already = self.draining.swap(true, Ordering::SeqCst);
        if !already {
            self.status.store(STATUS_DRAINING, Ordering::SeqCst);
            let _ = self.shutdown.send(true);
            self.drain_notify.notify_one();
        }
        already
    }

    /// Subscribes to the shutdown flag.
    pub fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// A fresh receiver for the drain notification.
    pub fn drained(&self) -> tokio::sync::futures::Notified<'_> {
        self.drain_notify.notified()
    }
}

/// `std::sync::Mutex` access that tolerates poisoning (no panic in admin).
fn lock_set(mutex: &Mutex<HashSet<String>>) -> std::sync::MutexGuard<'_, HashSet<String>> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Removes the task from `in_progress` when the worker exits (normal, error or
/// abort of the tokio task).
pub struct InProgressGuard {
    state: SharedState,
    task_id: String,
}

impl InProgressGuard {
    /// Creates the guard (the task must already be marked in progress).
    pub fn new(state: SharedState, task_id: &str) -> Self {
        Self {
            state,
            task_id: task_id.to_owned(),
        }
    }
}

impl Drop for InProgressGuard {
    fn drop(&mut self) {
        self.state.clear_in_progress(&self.task_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_and_transitions() {
        assert_eq!(status_str(STATUS_STARTING), "STARTING");
        assert_eq!(status_str(STATUS_ACTIVE), "ACTIVE");
        assert_eq!(status_str(STATUS_DRAINING), "DRAINING");
        assert_eq!(status_str(STATUS_STOPPED), "STOPPED");
        assert_eq!(status_str(99), "UNKNOWN");
    }

    #[test]
    fn counters_serialize_all_fields() {
        let c = Counters::default();
        c.completed.fetch_add(3, Ordering::Relaxed);
        let snap = c.snapshot();
        assert_eq!(snap["completed"], 3);
        assert_eq!(snap["failed"], 0);
        assert!(snap["stale_rejected"].is_number());
        assert!(snap["checkpoint_saved"].is_number());
    }
}
