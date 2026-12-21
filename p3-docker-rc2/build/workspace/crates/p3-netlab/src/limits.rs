//! Resource-isolation policy + bounded-execution helpers for P3.
//!
//! These are the **defaults recommended to and aligned with `p3-node`**
//! (see `p3/docs/12-resource-isolation.md` for the enforced-vs-configured
//! matrix). `p3-node` is a separate crate/process and enforces the payload,
//! checkpoint, output, step and delay caps itself; this module is the lab-side
//! policy implementation used to prove the boundary arithmetic, bounded retry
//! backoff, bounded concurrency and bounded execution on the shared
//! `p3-core` executor. Nothing here changes OS limits (no cgroups/job objects).
//!
//! Two kinds of entries are deliberately distinguished:
//! * **enforced in p3-core today**: `task_steps` clamps to 10_000, and
//!   `task_step_delay_ms` clamps to 60_000;
//! * **enforced in p3-node (per runtime-dev)**: payload/checkpoint/output byte
//!   caps, `--max-steps` fail-closed check, `--max-step-delay-ms`;
//! * **lab policy / configured only**: per-step wall-clock timeout, retries
//!   (node never retries a failed task itself; expiry/takeover is scheduler +
//!   DB authority), global worker semaphore and OS sandboxing.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Default maximum serialized task payload accepted by the node (1 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1_048_576;
/// Default maximum serialized final output (256 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 262_144;
/// Default maximum serialized checkpoint state (512 KiB).
pub const DEFAULT_MAX_CHECKPOINT_BYTES: usize = 524_288;
/// Maximum task steps (aligned with `p3_core::task_steps` clamp).
pub const DEFAULT_MAX_STEPS: u64 = 10_000;
/// Maximum per-step delay (aligned with `p3_core::task_step_delay_ms` clamp).
pub const DEFAULT_MAX_STEP_DELAY_MS: u64 = 60_000;
/// One active lease/worker per logical agent (`p3_agents.concurrency_limit = 1`).
pub const DEFAULT_AGENT_CONCURRENCY_LIMIT: u32 = 1;
/// Default task `max_attempts` in `p3/sql/001_init.sql`.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;

/// Resource policy. All byte caps are measured on compact `serde_json` bytes
/// of the value (`serde_json::to_vec`), which is what the node serializes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LimitPolicy {
    pub max_payload_bytes: usize,
    pub max_output_bytes: usize,
    pub max_checkpoint_bytes: usize,
    pub max_steps: u64,
    pub max_step_delay_ms: u64,
    pub agent_concurrency_limit: u32,
    pub max_attempts: u32,
    /// Maximum retry attempts for a failed/transient operation (bounded).
    pub max_retries: u32,
    pub retry_base_backoff_ms: u64,
    pub retry_max_backoff_ms: u64,
    /// Scheduler claim batch (bounded; `p3-scheduler --claim-batch 16`).
    pub max_claim_batch: usize,
    /// Lab worker semaphore bound when a harness fans out jobs.
    pub max_workers_per_node: usize,
    /// Grace added to a step delay before declaring a step timeout (lab policy).
    pub step_timeout_grace_ms: u64,
    pub max_step_timeout_ms: u64,
}

impl Default for LimitPolicy {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_checkpoint_bytes: DEFAULT_MAX_CHECKPOINT_BYTES,
            max_steps: DEFAULT_MAX_STEPS,
            max_step_delay_ms: DEFAULT_MAX_STEP_DELAY_MS,
            agent_concurrency_limit: DEFAULT_AGENT_CONCURRENCY_LIMIT,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            max_retries: 3,
            retry_base_backoff_ms: 100,
            retry_max_backoff_ms: 2_000,
            max_claim_batch: 16,
            max_workers_per_node: 8,
            step_timeout_grace_ms: 5_000,
            max_step_timeout_ms: 120_000,
        }
    }
}

/// A rejected resource-limit violation (machine-readable reason + numbers).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LimitViolation {
    pub reason: String,
    pub actual: u64,
    pub limit: u64,
}

impl std::fmt::Display for LimitViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: actual {} exceeds limit {}",
            self.reason, self.actual, self.limit
        )
    }
}
impl std::error::Error for LimitViolation {}

fn violation(reason: &str, actual: u64, limit: u64) -> LimitViolation {
    LimitViolation {
        reason: reason.to_string(),
        actual,
        limit,
    }
}

/// Budget consumed by a task before execution starts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskBudget {
    pub payload_bytes: usize,
    pub steps: u64,
    pub step_delay_ms: u64,
}

fn compact_len(value: &serde_json::Value) -> usize {
    serde_json::to_vec(value).map(|v| v.len()).unwrap_or(usize::MAX)
}

impl LimitPolicy {
    /// Validate the whole task payload (bytes, steps, per-step delay).
    ///
    /// Byte check runs first so an attacker cannot force step-walking of a
    /// huge payload. `p3_core::task_steps` / `task_step_delay_ms` clamp to
    /// 10_000 / 60_000, so with the default policy the step checks can only
    /// reject when the operator configures a stricter cap.
    pub fn validate_task(&self, payload: &serde_json::Value) -> Result<TaskBudget, LimitViolation> {
        let payload_bytes = compact_len(payload);
        if payload_bytes > self.max_payload_bytes {
            return Err(violation(
                "payload_too_large",
                payload_bytes as u64,
                self.max_payload_bytes as u64,
            ));
        }
        let steps = p3_core::task_steps(payload);
        if steps > self.max_steps {
            return Err(violation("steps_exceed_limit", steps, self.max_steps));
        }
        let step_delay_ms = p3_core::task_step_delay_ms(payload);
        if step_delay_ms > self.max_step_delay_ms {
            return Err(violation(
                "step_delay_exceeds_limit",
                step_delay_ms,
                self.max_step_delay_ms,
            ));
        }
        Ok(TaskBudget {
            payload_bytes,
            steps,
            step_delay_ms,
        })
    }

    pub fn validate_payload_bytes(&self, payload: &serde_json::Value) -> Result<usize, LimitViolation> {
        let n = compact_len(payload);
        if n > self.max_payload_bytes {
            return Err(violation(
                "payload_too_large",
                n as u64,
                self.max_payload_bytes as u64,
            ));
        }
        Ok(n)
    }

    pub fn validate_output_bytes(&self, output: &serde_json::Value) -> Result<usize, LimitViolation> {
        let n = compact_len(output);
        if n > self.max_output_bytes {
            return Err(violation(
                "output_too_large",
                n as u64,
                self.max_output_bytes as u64,
            ));
        }
        Ok(n)
    }

    pub fn validate_checkpoint_bytes(&self, state: &serde_json::Value) -> Result<usize, LimitViolation> {
        let n = compact_len(state);
        if n > self.max_checkpoint_bytes {
            return Err(violation(
                "checkpoint_too_large",
                n as u64,
                self.max_checkpoint_bytes as u64,
            ));
        }
        Ok(n)
    }

    /// Effective per-agent concurrency (`p3_agents.concurrency_limit`, capped).
    pub fn effective_agent_concurrency(&self, configured: u32) -> u32 {
        configured.clamp(1, self.agent_concurrency_limit.max(1))
    }

    /// Effective scheduler claim batch, bounded so one tick cannot claim an
    /// unbounded number of tasks.
    pub fn effective_claim_batch(&self, configured: usize) -> usize {
        configured.clamp(1, self.max_claim_batch.max(1))
    }

    /// Bounded exponential backoff for retry attempt `attempt` (1-based).
    /// Attempt 0 returns 0; the result never exceeds `retry_max_backoff_ms`
    /// and never overflows for extreme attempt numbers.
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        if attempt == 0 {
            return 0;
        }
        let shift = (attempt - 1).min(31);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        self.retry_base_backoff_ms
            .saturating_mul(factor)
            .min(self.retry_max_backoff_ms)
    }

    /// Whether another retry is allowed after `attempts_made` attempts.
    pub fn retry_allowed(&self, attempts_made: u32) -> bool {
        attempts_made < self.max_retries
    }

    /// Lab per-step wall-clock timeout: `step_delay + grace`, capped.
    /// NOTE: `p3-node` currently does not enforce a per-step wall timeout; this
    /// is a bounded policy helper used by the lab/tests and documented as a
    /// configured-only recommendation in docs/12.
    pub fn step_timeout_ms(&self, step_delay_ms: u64) -> u64 {
        step_delay_ms
            .saturating_add(self.step_timeout_grace_ms)
            .min(self.max_step_timeout_ms)
    }

    pub fn step_timeout(&self, step_delay_ms: u64) -> Duration {
        Duration::from_millis(self.step_timeout_ms(step_delay_ms))
    }

    /// Attempt budget for expired-lease takeover loops: bounded by
    /// `max_attempts` (schema CHECK `max_attempts >= 1`).
    pub fn attempts_exhausted(&self, attempts_made: u32) -> bool {
        attempts_made >= self.max_attempts.max(1)
    }
}

/// Run jobs with a hard semaphore bound; returns results in completion order
/// and the observed peak number of in-flight jobs (which must be <= `limit`).
///
/// The semaphore is acquired *before* the job increments the in-flight
/// counter, so queued tasks do not count as executing work.
pub async fn run_bounded<F, Fut, T>(limit: usize, jobs: Vec<F>) -> (Vec<T>, usize)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let limit = limit.max(1);
    let sem = Arc::new(Semaphore::new(limit));
    let current = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut set = JoinSet::new();
    for job in jobs {
        let sem = sem.clone();
        let current = current.clone();
        let peak = peak.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore closed");
            let now = current.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            let out = job().await;
            current.fetch_sub(1, Ordering::SeqCst);
            out
        });
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        out.push(res.expect("bounded job panicked"));
    }
    (out, peak.load(Ordering::SeqCst))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_match_node_and_core_contract() {
        let p = LimitPolicy::default();
        assert_eq!(p.max_payload_bytes, 1_048_576);
        assert_eq!(p.max_output_bytes, 262_144);
        assert_eq!(p.max_checkpoint_bytes, 524_288);
        assert_eq!(p.max_steps, 10_000);
        assert_eq!(p.max_step_delay_ms, 60_000);
        assert_eq!(p.agent_concurrency_limit, 1);
        assert_eq!(p.max_attempts, 3);
        assert_eq!(p.max_claim_batch, 16);
    }

    #[test]
    fn payload_byte_cap_is_exact_boundary() {
        let payload = json!({"steps": 2, "base": 9, "data": "x".repeat(100)});
        let len = serde_json::to_vec(&payload).unwrap().len();
        let mut p = LimitPolicy {
            max_payload_bytes: len,
            ..LimitPolicy::default()
        };
        assert_eq!(p.validate_payload_bytes(&payload).unwrap(), len);
        assert!(p.validate_task(&payload).is_ok());
        p.max_payload_bytes = len - 1;
        let err = p.validate_payload_bytes(&payload).unwrap_err();
        assert_eq!(err.reason, "payload_too_large");
        assert_eq!(err.actual, len as u64);
        assert!(p.validate_task(&payload).is_err());
    }

    #[test]
    fn output_byte_cap_is_exact_boundary() {
        let output = json!({"value": 123, "blob": "y".repeat(64)});
        let len = serde_json::to_vec(&output).unwrap().len();
        let mut p = LimitPolicy {
            max_output_bytes: len,
            ..LimitPolicy::default()
        };
        assert!(p.validate_output_bytes(&output).is_ok());
        p.max_output_bytes = len - 1;
        let err = p.validate_output_bytes(&output).unwrap_err();
        assert_eq!(err.reason, "output_too_large");
    }

    #[test]
    fn checkpoint_byte_cap_is_exact_boundary() {
        let state = json!({"step": 3, "value": 18446744073709551615u64});
        let len = serde_json::to_vec(&state).unwrap().len();
        let mut p = LimitPolicy {
            max_checkpoint_bytes: len,
            ..LimitPolicy::default()
        };
        assert!(p.validate_checkpoint_bytes(&state).is_ok());
        p.max_checkpoint_bytes = len - 1;
        let err = p.validate_checkpoint_bytes(&state).unwrap_err();
        assert_eq!(err.reason, "checkpoint_too_large");
    }

    #[test]
    fn oversized_default_payload_is_rejected() {
        let p = LimitPolicy::default();
        let payload = json!({"steps": 1, "data": "z".repeat(1_048_576)});
        let err = p.validate_task(&payload).unwrap_err();
        assert_eq!(err.reason, "payload_too_large");
        assert!(err.actual > 1_048_576);
    }

    #[test]
    fn steps_are_bounded_and_default_matches_core_clamp() {
        let p = LimitPolicy::default();
        // Core clamps steps to 10_000 before policy sees it.
        let huge = json!({"steps": 100_000});
        assert_eq!(p3_core::task_steps(&huge), 10_000);
        let budget = p.validate_task(&huge).unwrap();
        assert_eq!(budget.steps, 10_000);
        // A stricter operator policy fails closed before execution.
        let strict = LimitPolicy {
            max_steps: 8,
            ..LimitPolicy::default()
        };
        let err = strict.validate_task(&json!({"steps": 9})).unwrap_err();
        assert_eq!(err.reason, "steps_exceed_limit");
        assert_eq!(err.actual, 9);
        assert_eq!(err.limit, 8);
        assert!(strict.validate_task(&json!({"steps": 8})).is_ok());
    }

    #[test]
    fn step_delay_is_bounded_and_clamped_by_core() {
        let p = LimitPolicy::default();
        assert_eq!(
            p3_core::task_step_delay_ms(&json!({"step_delay_ms": 999_999})),
            60_000
        );
        assert!(p.validate_task(&json!({"step_delay_ms": 999_999})).is_ok());
        let strict = LimitPolicy {
            max_step_delay_ms: 1_000,
            ..LimitPolicy::default()
        };
        let err = strict
            .validate_task(&json!({"step_delay_ms": 1_001}))
            .unwrap_err();
        assert_eq!(err.reason, "step_delay_exceeds_limit");
        assert!(strict.validate_task(&json!({"step_delay_ms": 1_000})).is_ok());
    }

    #[test]
    fn default_core_step_cap_actually_terminates_unbounded_input() {
        // "no unbounded loops": 100k requested steps are clamped to 10k by core.
        let payload = json!({"steps": 100_000, "base": 1});
        let t0 = std::time::Instant::now();
        let out = p3_core::execute_pure("nl-unbounded-check", &payload);
        let elapsed = t0.elapsed();
        assert_eq!(out["steps"], 10_000);
        assert!(elapsed.as_secs() < 5, "10k-step clamp took too long: {elapsed:?}");
        let state = p3_core::run_from(
            "nl-unbounded-check",
            &payload,
            p3_core::initial_state("nl-unbounded-check", &payload),
        );
        assert_eq!(state.step, 10_000);
        p3_core::validate_state("nl-unbounded-check", &payload, &state).unwrap();
    }

    #[test]
    fn retry_backoff_is_bounded_monotonic_and_overflow_safe() {
        let p = LimitPolicy {
            max_retries: 3,
            retry_base_backoff_ms: 100,
            retry_max_backoff_ms: 1_000,
            ..LimitPolicy::default()
        };
        assert_eq!(p.backoff_ms(0), 0);
        assert_eq!(p.backoff_ms(1), 100);
        assert_eq!(p.backoff_ms(2), 200);
        assert_eq!(p.backoff_ms(3), 400);
        assert_eq!(p.backoff_ms(4), 800);
        assert_eq!(p.backoff_ms(5), 1_000);
        assert_eq!(p.backoff_ms(6), 1_000);
        assert_eq!(p.backoff_ms(u32::MAX), 1_000);
        assert!(p.retry_allowed(0));
        assert!(p.retry_allowed(1));
        assert!(p.retry_allowed(2));
        assert!(!p.retry_allowed(3));
        assert!(!p.retry_allowed(u32::MAX));
    }

    #[test]
    fn attempt_budget_is_bounded_by_max_attempts() {
        let p = LimitPolicy::default();
        assert!(!p.attempts_exhausted(0));
        assert!(!p.attempts_exhausted(2));
        assert!(p.attempts_exhausted(3));
        assert!(p.attempts_exhausted(99));
    }

    #[test]
    fn claim_batch_and_concurrency_are_clamped() {
        let p = LimitPolicy::default();
        assert_eq!(p.effective_claim_batch(0), 1);
        assert_eq!(p.effective_claim_batch(4), 4);
        assert_eq!(p.effective_claim_batch(1_000_000), 16);
        assert_eq!(p.effective_agent_concurrency(0), 1);
        assert_eq!(p.effective_agent_concurrency(1), 1);
        assert_eq!(p.effective_agent_concurrency(64), 1);
    }

    #[test]
    fn step_timeout_is_bounded() {
        let p = LimitPolicy::default();
        assert_eq!(p.step_timeout_ms(120), 5_120);
        assert_eq!(p.step_timeout_ms(60_000), 65_000);
        let tight = LimitPolicy {
            max_step_timeout_ms: 10_000,
            ..LimitPolicy::default()
        };
        assert_eq!(tight.step_timeout_ms(60_000), 10_000);
        assert_eq!(tight.step_timeout(0), Duration::from_millis(5_000));
        assert_eq!(
            LimitPolicy::default().step_timeout(u64::MAX),
            Duration::from_millis(120_000)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn worker_semaphore_bounds_actual_concurrency() {
        let jobs = (0..9)
            .map(|i| {
                move || async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    i
                }
            })
            .collect::<Vec<_>>();
        let (mut out, peak) = run_bounded(3, jobs).await;
        out.sort_unstable();
        assert_eq!(out, (0..9).collect::<Vec<_>>());
        assert_eq!(peak, 3, "peak in-flight work must equal the semaphore bound");
        assert!(peak <= LimitPolicy::default().max_workers_per_node);
    }
}
