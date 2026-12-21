//! Command-line arguments for `p3-scheduler` (see `p3/docs/INTERFACES.md` §4).

use std::net::SocketAddr;

use clap::Parser;

/// `p3-scheduler` command line.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "p3-scheduler",
    version,
    about = "P3 scheduler: DB-authoritative lease grants/takeovers, stale-node marking, scheduler registry heartbeat, admin HTTP"
)]
pub struct Args {
    /// Unique scheduler id (e.g. scheduler-1).
    #[arg(long)]
    pub scheduler_id: String,
    /// PostgreSQL DSN (p3swarm / p3test / p3test_runtime* only).
    #[arg(long)]
    pub dsn: String,
    /// Scheduler tick interval in milliseconds.
    #[arg(long, default_value_t = 60)]
    pub tick_ms: u64,
    /// Lease TTL requested from the store (milliseconds, DB clock).
    #[arg(long, default_value_t = 3000)]
    pub lease_ttl_ms: u64,
    /// Admin HTTP bind address.
    #[arg(long, default_value = "127.0.0.1:19301")]
    pub admin_bind: String,
    /// Maximum tasks considered/claimed per tick.
    #[arg(long, default_value_t = 16)]
    pub claim_batch: usize,
    /// Node/agent is marked stale after this long without a heartbeat (ms).
    #[arg(long, default_value_t = 2500)]
    pub node_offline_ms: u64,
    /// Scheduler registry heartbeat interval (milliseconds).
    #[arg(long, default_value_t = 300)]
    pub heartbeat_ms: u64,
    /// Maximum time to wait for in-flight ticks on shutdown (milliseconds).
    #[arg(long, default_value_t = 5000)]
    pub drain_timeout_ms: u64,
}

impl Args {
    /// Parses arguments from the process environment.
    pub fn parse_args() -> Self {
        Self::parse()
    }

    /// Validates the configuration. Returns a human-readable error.
    pub fn validate(&self) -> Result<(), String> {
        if self.scheduler_id.trim().is_empty() {
            return Err("--scheduler-id must not be empty".to_owned());
        }
        if self
            .scheduler_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err("--scheduler-id must not contain whitespace or control characters".to_owned());
        }
        if self.dsn.trim().is_empty() {
            return Err("--dsn must not be empty".to_owned());
        }
        self.admin_bind
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid --admin-bind `{}`: {e}", self.admin_bind))?;
        if self.tick_ms == 0 {
            return Err("--tick-ms must be >= 1".to_owned());
        }
        if self.lease_ttl_ms == 0 {
            return Err("--lease-ttl-ms must be >= 1".to_owned());
        }
        if self.claim_batch == 0 {
            return Err("--claim-batch must be >= 1".to_owned());
        }
        if self.claim_batch > 10_000 {
            return Err("--claim-batch must be <= 10000".to_owned());
        }
        if self.node_offline_ms == 0 {
            return Err("--node-offline-ms must be >= 1".to_owned());
        }
        if self.heartbeat_ms == 0 {
            return Err("--heartbeat-ms must be >= 1".to_owned());
        }
        if self.drain_timeout_ms == 0 {
            return Err("--drain-timeout-ms must be >= 1".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Args {
        Args {
            scheduler_id: "scheduler-1".to_owned(),
            dsn: "postgres://p1@127.0.0.1:55432/p3test?sslmode=disable".to_owned(),
            tick_ms: 60,
            lease_ttl_ms: 3000,
            admin_bind: "127.0.0.1:19301".to_owned(),
            claim_batch: 16,
            node_offline_ms: 2500,
            heartbeat_ms: 300,
            drain_timeout_ms: 5000,
        }
    }

    #[test]
    fn defaults_validate() {
        assert!(base_args().validate().is_ok());
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let mut a = base_args();
        a.scheduler_id = " ".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.scheduler_id = "sched 1".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.dsn = " ".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.admin_bind = "nope".into();
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.tick_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.lease_ttl_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.claim_batch = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.node_offline_ms = 0;
        assert!(a.validate().is_err());
        let mut a = base_args();
        a.heartbeat_ms = 0;
        assert!(a.validate().is_err());
    }
}
