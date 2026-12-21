//! Scheduler crash/restart safety notes.
//!
//! The scheduler has no persistent in-memory authority and no fault-injection
//! hooks: a hard-killed or restarted scheduler invalidates nothing. Leases are
//! owned by nodes, which keep renewing them; any expired lease is discovered
//! from PostgreSQL (`claimable_tasks`) by whichever scheduler ticks next, and
//! the store's transactional `acquire_lease` selects the single winner. On
//! restart `register_scheduler` with a new `boot_id` increments `restart_count`
//! and returns the row to ACTIVE.

/// Maximum characters of error text included in a log line.
pub const MAX_ERROR_CHARS: usize = 512;
