//! `p3-netlab` — application-level network/clock lab, security negative tests,
//! log redaction and resource-isolation policy for P3.
//!
//! Scope and honesty:
//! * Everything in this crate runs on a **single Windows host** against the
//!   real WSL2 PostgreSQL (`p3test`) and the real P3 SQL schema/triggers.
//! * Clock skew is **simulated client-side**: actors compute a fake client
//!   clock (`system_now + offset`) and use it only for logging/assertions; all
//!   lease/ownership decisions are made by PostgreSQL `clock_timestamp()`.
//! * Partition is **simulated at the application layer**: a `PartitionGate`
//!   suppresses an actor's DB calls before they reach PostgreSQL. No host
//!   networking, firewall, `tc`, packet capture or system clock is touched.
//! * Real cross-host network partition (P3-F11/F12/F13) and real host clock
//!   skew (P3-F14/F15) are **BLOCKED** (no multi-host infrastructure) and are
//!   never claimed as PASS by this crate.
//! * `p3-store` was still under construction when this crate was written, so
//!   [`db::Db`] issues SQL directly against the real `p3/sql/001_init.sql`
//!   schema and mirrors the transactional lease/fencing semantics of
//!   `p3/docs/INTERFACES.md` §2. The DB triggers in `001_init.sql` remain the
//!   final authority: even a harness bug that skips a validation is rejected
//!   by the database.

pub mod db;
pub mod lab;
pub mod limits;
pub mod redact;
pub mod security;

/// Fixed classification used in every evidence file produced by this crate.
pub const SCOPE: &str = "LOCAL_LAB/SIMULATED";
pub const REAL_HOST_NETWORK_PARTITION: &str = "BLOCKED";
pub const REAL_HOST_CLOCK_SKEW: &str = "BLOCKED";
pub const MULTI_HOST: &str = "BLOCKED";
