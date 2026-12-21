//! P3 shared types and the deterministic checkpointable chain executor.
//!
//! The executor is intentionally simple and deterministic: a task has payload
//! `{ "steps": N, "base": i64, "step_delay_ms": u64, "fault": {...} }`.
//! State is `{ "step": k, "value": u64 }`; each step advances `value` with a
//! wrapping linear-congruential transform seeded by the task id and step.
//! A task may be resumed from any valid checkpoint state (step k) by running
//! steps k..N; `execute_pure` recomputes the whole chain from step 0 and is
//! used by the independent verifier.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

pub const EXECUTOR_TYPE: &str = "p3_checkpointable_chain";
pub const EXECUTOR_VERSION: &str = "1.0";
pub const SUPPORTED_EXECUTOR_VERSIONS: &[&str] = &["1.0"];
pub const DEFAULT_LEASE_TTL_MS: u64 = 3_000;
pub const DEFAULT_RENEW_INTERVAL_MS: u64 = 700;
pub const DEFAULT_HEARTBEAT_MS: u64 = 300;
pub const DEFAULT_NODE_OFFLINE_MS: u64 = 2_500;
pub const DEFAULT_STEP_DELAY_MS: u64 = 120;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Canonical JSON with recursively sorted object keys.
pub fn canonical_json(value: &Value) -> String {
    fn canon(v: &Value, out: &mut String) {
        match v {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                out.push_str(&serde_json::to_string(v).expect("scalar"))
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    canon(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(*k).expect("key"));
                    out.push(':');
                    canon(&map[*k], out);
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    canon(value, &mut out);
    out
}

pub fn sha256_value(value: &Value) -> String {
    sha256_hex(canonical_json(value).as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Pending,
    Leased,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub const ALL: [TaskStatus; 6] = [
        TaskStatus::Pending,
        TaskStatus::Leased,
        TaskStatus::Running,
        TaskStatus::Succeeded,
        TaskStatus::Failed,
        TaskStatus::Cancelled,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            TaskStatus::Pending => "PENDING",
            TaskStatus::Leased => "LEASED",
            TaskStatus::Running => "RUNNING",
            TaskStatus::Succeeded => "SUCCEEDED",
            TaskStatus::Failed => "FAILED",
            TaskStatus::Cancelled => "CANCELLED",
        }
    }
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TaskStatus::Succeeded | TaskStatus::Failed | TaskStatus::Cancelled
        )
    }
    pub fn allowed_next(self) -> &'static [TaskStatus] {
        use TaskStatus::*;
        match self {
            Pending => &[Leased, Failed, Cancelled],
            Leased => &[Running, Failed, Cancelled],
            Running => &[Succeeded, Failed, Cancelled, Leased],
            Succeeded | Failed | Cancelled => &[],
        }
    }
    pub fn can_transition(self, next: TaskStatus) -> bool {
        self.allowed_next().contains(&next)
    }
}
impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl FromStr for TaskStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PENDING" => Ok(TaskStatus::Pending),
            "LEASED" => Ok(TaskStatus::Leased),
            "RUNNING" => Ok(TaskStatus::Running),
            "SUCCEEDED" => Ok(TaskStatus::Succeeded),
            "FAILED" => Ok(TaskStatus::Failed),
            "CANCELLED" => Ok(TaskStatus::Cancelled),
            other => Err(format!("unknown P3 task status: {other}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainState {
    pub step: u64,
    pub value: u64,
}

pub fn task_steps(payload: &Value) -> u64 {
    payload
        .get("steps")
        .and_then(Value::as_u64)
        .unwrap_or(4)
        .min(10_000)
}

pub fn task_step_delay_ms(payload: &Value) -> u64 {
    payload
        .get("step_delay_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_STEP_DELAY_MS)
        .min(60_000)
}

pub fn task_base(task_id: &str, payload: &Value) -> u64 {
    payload
        .get("base")
        .and_then(Value::as_i64)
        .map(|v| v as u64)
        .unwrap_or_else(|| {
            let h = sha256_hex(task_id.as_bytes());
            u64::from_str_radix(&h[..16], 16).unwrap_or(0)
        })
}

pub fn input_digest(payload: &Value) -> String {
    sha256_value(payload)
}

/// Deterministic initial state for a task.
pub fn initial_state(task_id: &str, payload: &Value) -> ChainState {
    ChainState {
        step: 0,
        value: task_base(task_id, payload),
    }
}

/// Advance one deterministic step. `state.step` is the number of completed
/// steps; the next step computes value for step `state.step + 1`.
pub fn advance(task_id: &str, payload: &Value, state: &ChainState) -> ChainState {
    let steps = task_steps(payload);
    let k = state.step.saturating_add(1).min(steps);
    let seed = {
        let h = sha256_hex(format!("{task_id}:{k}").as_bytes());
        u64::from_str_radix(&h[..16], 16).unwrap_or(0)
    };
    // SplitMix-style mixing; deterministic across platforms (wrapping u64).
    let mut x = state
        .value
        .wrapping_add(seed)
        .wrapping_add(k.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    ChainState { step: k, value: x }
}

pub fn state_json(state: &ChainState) -> Value {
    serde_json::json!({"step": state.step, "value": state.value})
}

pub fn state_from_json(v: &Value) -> Result<ChainState, String> {
    let step = v
        .get("step")
        .and_then(Value::as_u64)
        .ok_or_else(|| "checkpoint state missing integer step".to_string())?;
    let value = v
        .get("value")
        .and_then(Value::as_u64)
        .ok_or_else(|| "checkpoint state missing integer value".to_string())?;
    Ok(ChainState { step, value })
}

pub fn state_digest(state: &ChainState) -> String {
    sha256_value(&state_json(state))
}

/// Run the remaining steps from `state` to completion.
pub fn run_from(task_id: &str, payload: &Value, mut state: ChainState) -> ChainState {
    let steps = task_steps(payload);
    while state.step < steps {
        state = advance(task_id, payload, &state);
    }
    state
}

/// Final deterministic output for a completed state.
pub fn final_output(task_id: &str, payload: &Value, state: &ChainState) -> Value {
    serde_json::json!({
        "executor_type": EXECUTOR_TYPE,
        "executor_version": EXECUTOR_VERSION,
        "task_id": task_id,
        "steps": task_steps(payload),
        "value": state.value,
        "input_digest": input_digest(payload),
    })
}

pub fn output_digest(output: &Value) -> String {
    sha256_value(output)
}

/// Recompute the whole output from scratch (independent of any checkpoint).
pub fn execute_pure(task_id: &str, payload: &Value) -> Value {
    let state = run_from(task_id, payload, initial_state(task_id, payload));
    final_output(task_id, payload, &state)
}

/// Validate a checkpoint state's step/value range for task payload.
pub fn validate_state(task_id: &str, payload: &Value, state: &ChainState) -> Result<(), String> {
    let steps = task_steps(payload);
    if state.step > steps {
        return Err(format!(
            "checkpoint step {} exceeds task steps {}",
            state.step, steps
        ));
    }
    // Recompute from initial state to the checkpoint step and require exact
    // value match (detects forged/inconsistent state even if digest matches).
    let mut s = initial_state(task_id, payload);
    while s.step < state.step {
        s = advance(task_id, payload, &s);
    }
    if s.value != state.value {
        return Err(format!(
            "checkpoint value mismatch at step {}: got {}, recomputed {}",
            state.step, state.value, s.value
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn chain_is_deterministic_and_resume_matches_full_run() {
        let payload = json!({"steps": 7, "base": 41});
        let full = execute_pure("t1", &payload);
        let mut s = initial_state("t1", &payload);
        while s.step < 3 {
            s = advance("t1", &payload, &s);
        }
        let resumed = final_output("t1", &payload, &run_from("t1", &payload, s));
        assert_eq!(full, resumed);
        assert_eq!(full["value"], execute_pure("t1", &payload)["value"]);
        assert_eq!(output_digest(&full).len(), 64);
    }

    #[test]
    fn checkpoint_state_validation_detects_tamper() {
        let payload = json!({"steps": 5, "base": 7});
        let mut s = initial_state("t2", &payload);
        s = advance("t2", &payload, &s);
        validate_state("t2", &payload, &s).unwrap();
        let bad = ChainState {
            step: s.step,
            value: s.value.wrapping_add(1),
        };
        assert!(validate_state("t2", &payload, &bad).is_err());
        let too_far = ChainState { step: 9, value: 0 };
        assert!(validate_state("t2", &payload, &too_far).is_err());
    }

    #[test]
    fn canonical_digest_is_key_order_independent() {
        let a = json!({"b": 2, "a": [1, {"z": true, "y": null}]});
        let b = json!({"a": [1, {"y": null, "z": true}], "b": 2});
        assert_eq!(sha256_value(&a), sha256_value(&b));
    }

    #[test]
    fn status_transitions_are_bounded() {
        assert!(TaskStatus::Pending.can_transition(TaskStatus::Leased));
        assert!(TaskStatus::Running.can_transition(TaskStatus::Leased));
        assert!(TaskStatus::Running.can_transition(TaskStatus::Succeeded));
        assert!(!TaskStatus::Succeeded.can_transition(TaskStatus::Running));
        assert!(!TaskStatus::Pending.can_transition(TaskStatus::Succeeded));
    }
}
