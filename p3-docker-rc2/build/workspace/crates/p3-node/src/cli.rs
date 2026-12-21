//! Command-line arguments for `p3-node` (see `p3/docs/INTERFACES.md` §3).
//!
//! `--clock-offset-ms` is a *client-side simulated clock* used only for logging
//! and admin display. It is never passed to the store and never influences
//! lease acquisition, renewal, expiry, checkpoint or commit decisions: all of
//! those are decided by PostgreSQL `clock_timestamp()` inside store
//! transactions.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;

/// Environment fallback for the crash-marker directory.
pub const ENV_FAULT_MARKER_DIR: &str = "P3_FAULT_MARKER_DIR";

/// `p3-node` command line.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "p3-node",
    version,
    about = "P3 worker node: hosts logical agents, polls active leases, runs checkpointable chain workers, fenced commit, admin HTTP"
)]
pub struct Args {
    /// Unique node id (e.g. node-a).
    #[arg(long)]
    pub node_id: String,
    /// PostgreSQL DSN (p3swarm / p3test / p3test_runtime* only).
    #[arg(long)]
    pub dsn: String,
    /// Human-readable host label recorded in the registry.
    #[arg(long, default_value = "local-host")]
    pub host_label: String,
    /// Number of logical agents registered by this process (concurrency_limit=1 each).
    #[arg(long, default_value_t = 10)]
    pub agents: usize,
    /// Agent id prefix: ids are `{prefix}-{node_id}-{i:03}`, i = 0..agents-1.
    #[arg(long, default_value = "agent")]
    pub agent_prefix: String,
    /// Lease TTL requested on acquire/renew (milliseconds, DB clock).
    #[arg(long, default_value_t = 3000)]
    pub lease_ttl_ms: u64,
    /// Lease renewal interval (milliseconds).
    #[arg(long, default_value_t = 700)]
    pub renew_interval_ms: u64,
    /// Node/agent registry heartbeat interval (milliseconds).
    #[arg(long, default_value_t = 300)]
    pub heartbeat_ms: u64,
    /// Lease poll interval (milliseconds).
    #[arg(long, default_value_t = 100)]
    pub poll_ms: u64,
    /// Admin HTTP bind address.
    #[arg(long, default_value = "127.0.0.1:19201")]
    pub admin_bind: String,
    /// Executor version passed to checkpoint save/load (supported: 1.0).
    #[arg(long, default_value = "1.0")]
    pub executor_version: String,
    /// Client-side simulated clock offset in milliseconds (logging/admin only;
    /// never used for lease authority).
    #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
    pub clock_offset_ms: i64,
    /// Directory for crash-hook marker files `<task_id>.json` (also
    /// `P3_FAULT_MARKER_DIR`). When set, crash hooks are one-shot per task.
    #[arg(long)]
    pub fault_marker_dir: Option<PathBuf>,
    /// Maximum number of worker tasks drained gracefully on shutdown.
    #[arg(long, default_value_t = 15_000)]
    pub drain_timeout_ms: u64,
    /// Resource cap: reject (fail-closed) tasks whose payload requests more steps.
    #[arg(long, default_value_t = 10_000)]
    pub max_steps: u64,
    /// Resource cap: reject tasks whose per-step delay exceeds this many ms.
    #[arg(long, default_value_t = 60_000)]
    pub max_step_delay_ms: u64,
    /// Resource cap: task payload JSON bytes (fail-closed `payload_too_large`).
    #[arg(long, default_value_t = 1_048_576)]
    pub max_payload_bytes: usize,
    /// Resource cap: checkpoint state JSON bytes (fail-closed `checkpoint_too_large`).
    #[arg(long, default_value_t = 524_288)]
    pub max_checkpoint_bytes: usize,
    /// Resource cap: final output JSON bytes (fail-closed `output_too_large`).
    #[arg(long, default_value_t = 262_144)]
    pub max_output_bytes: usize,
}

impl Args {
    /// Parses arguments from the process environment.
    pub fn parse_args() -> Self {
        Self::parse()
    }

    /// Effective fault-marker directory: flag first, then `P3_FAULT_MARKER_DIR`.
    pub fn effective_fault_marker_dir(&self) -> Option<PathBuf> {
        if let Some(dir) = &self.fault_marker_dir {
            if !dir.as_os_str().is_empty() {
                return Some(dir.clone());
            }
        }
        std::env::var(ENV_FAULT_MARKER_DIR)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }

    /// Validates the configuration. Returns a human-readable error.
    pub fn validate(&self) -> Result<(), String> {
        if self.node_id.trim().is_empty() {
            return Err("--node-id must not be empty".to_owned());
        }
        if self.node_id.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("--node-id must not contain whitespace or control characters".to_owned());
        }
        if self.dsn.trim().is_empty() {
            return Err("--dsn must not be empty".to_owned());
        }
        if self.host_label.trim().is_empty() {
            return Err("--host-label must not be empty".to_owned());
        }
        if self.agent_prefix.trim().is_empty() {
            return Err("--agent-prefix must not be empty".to_owned());
        }
        if self
            .agent_prefix
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("--agent-prefix must not contain whitespace or control characters".to_owned());
        }
        self.admin_bind
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid --admin-bind `{}`: {e}", self.admin_bind))?;
        if self.agents == 0 {
            return Err("--agents must be >= 1".to_owned());
        }
        if self.agents > 100_000 {
            return Err("--agents must be <= 100000".to_owned());
        }
        if self.lease_ttl_ms == 0 {
            return Err("--lease-ttl-ms must be >= 1".to_owned());
        }
        if self.renew_interval_ms == 0 {
            return Err("--renew-interval-ms must be >= 1".to_owned());
        }
        if self.heartbeat_ms == 0 {
            return Err("--heartbeat-ms must be >= 1".to_owned());
        }
        if self.poll_ms == 0 {
            return Err("--poll-ms must be >= 1".to_owned());
        }
        if self.executor_version.trim().is_empty() {
            return Err("--executor-version must not be empty".to_owned());
        }
        if self.drain_timeout_ms == 0 {
            return Err("--drain-timeout-ms must be >= 1".to_owned());
        }
        if self.max_steps == 0 {
            return Err("--max-steps must be >= 1".to_owned());
        }
        if self.max_step_delay_ms == 0 {
            return Err("--max-step-delay-ms must be >= 1".to_owned());
        }
        if self.max_payload_bytes == 0 {
            return Err("--max-payload-bytes must be >= 1".to_owned());
        }
        if self.max_checkpoint_bytes == 0 {
            return Err("--max-checkpoint-bytes must be >= 1".to_owned());
        }
        if self.max_output_bytes == 0 {
            return Err("--max-output-bytes must be >= 1".to_owned());
        }
        Ok(())
    }

    /// Local simulated clock millis: wall clock + offset. Logging/admin only.
    pub fn local_clock_ms(&self) -> i64 {
        crate::log::now_ms().saturating_add(self.clock_offset_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Args {
        Args {
            node_id: "node-a".to_owned(),
            dsn: "postgres://p1@127.0.0.1:55432/p3test?sslmode=disable".to_owned(),
            host_label: "local-host".to_owned(),
            agents: 10,
            agent_prefix: "agent".to_owned(),
            lease_ttl_ms: 3000,
            renew_interval_ms: 700,
            heartbeat_ms: 300,
            poll_ms: 100,
            admin_bind: "127.0.0.1:19201".to_owned(),
            executor_version: "1.0".to_owned(),
            clock_offset_ms: 0,
            fault_marker_dir: None,
            drain_timeout_ms: 15_000,
            max_steps: 10_000,
            max_step_delay_ms: 60_000,
            max_payload_bytes: 1_048_576,
            max_checkpoint_bytes: 524_288,
            max_output_bytes: 262_144,
        }
    }

    #[test]
    fn defaults_validate() {
        assert!(base_args().validate().is_ok());
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let mut a = base_args();
        a.node_id = " ".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.node_id = "node a".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.dsn = " ".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.admin_bind = "not-an-addr".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.agents = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.lease_ttl_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.renew_interval_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.heartbeat_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.poll_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.executor_version = " ".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.max_steps = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.max_payload_bytes = 0;
        assert!(a.validate().is_err());
    }

    #[test]
    fn clock_offset_is_simulated_only() {
        let mut a = base_args();
        a.clock_offset_ms = 30_000;
        let local = a.local_clock_ms();
        let wall = crate::log::now_ms();
        assert!((local - wall - 30_000).abs() < 1_000);
    }

    #[test]
    fn fault_marker_dir_prefers_flag() {
        let mut a = base_args();
        a.fault_marker_dir = Some(PathBuf::from("C:/tmp/markers"));
        assert_eq!(
            a.effective_fault_marker_dir(),
            Some(PathBuf::from("C:/tmp/markers"))
        );
        a.fault_marker_dir = None;
        let _ = a.effective_fault_marker_dir();
    }
}
