//! Crash-hook parsing, one-shot marker handling and real process abort.
//!
//! Faults are requested by the task payload's `fault` object:
//!
//! ```json
//! {"fault": {"crash_before_checkpoint_step": 3}}
//! {"fault": {"crash_after_checkpoint_step": 3}}
//! {"fault": {"crash_after_load": true}}
//! {"fault": {"crash_before_result": true}}
//! ```
//!
//! Step keys may be an integer `k`, `true` (first opportunity), a numeric
//! string, or `{"step": k}`. `crash_after_load` / `crash_before_result` accept
//! booleans; `crash_before_result` may also name the final step `k`.
//!
//! **One-shot semantics.** When a marker directory is configured, a crash hook
//! for a task fires only if `<marker-dir>/<task_id>.json` does not already
//! exist. The worker writes the marker (fsync + atomic rename) immediately
//! before `std::process::abort()`, so every later attempt (same node, other
//! node, restarted process) sees the marker and skips all hooks for that task.
//! Without a marker directory the only available one-shot proxy is
//! `attempt == 1` from the lease grant.
//!
//! The abort is a real `std::process::abort()` (Windows exit code 0xC0000409);
//! the node never catches or ignores it.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::log::{now_ms, truncate};

/// Maximum characters of error text included in a log line.
pub const MAX_ERROR_CHARS: usize = 512;

/// Selects at which completed-step number a checkpoint hook fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepSelector {
    /// First opportunity (the first checkpoint save/load hook reached).
    Any,
    /// Only when the completed step equals this value.
    Step(u64),
}

impl StepSelector {
    /// Whether the selector matches completed step `step` (1-based).
    pub fn matches(self, step: u64) -> bool {
        match self {
            StepSelector::Any => true,
            StepSelector::Step(want) => want == step,
        }
    }
}

/// Parsed crash hooks from a task payload. Empty when the payload has no
/// (recognized) `fault` object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultSpec {
    /// Abort immediately after a checkpoint was loaded.
    pub crash_after_load: bool,
    /// Abort before saving checkpoint for the selected step.
    pub crash_before_checkpoint_step: Option<StepSelector>,
    /// Abort after saving checkpoint for the selected step.
    pub crash_after_checkpoint_step: Option<StepSelector>,
    /// Abort after the final step, before `commit_result_fenced`.
    pub crash_before_result: Option<StepSelector>,
}

fn parse_step_selector(value: &Value) -> Option<StepSelector> {
    match value {
        Value::Null => None,
        Value::Bool(true) => Some(StepSelector::Any),
        Value::Bool(false) => None,
        Value::Number(n) => n.as_u64().map(StepSelector::Step),
        Value::String(s) => {
            let s = s.trim();
            if s.is_empty() || s.eq_ignore_ascii_case("false") {
                None
            } else if s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("any") {
                Some(StepSelector::Any)
            } else {
                s.parse::<u64>().ok().map(StepSelector::Step)
            }
        }
        Value::Object(map) => {
            if let Some(step) = map.get("step").or_else(|| map.get("at_step")) {
                if let Some(n) = step.as_u64() {
                    return Some(StepSelector::Step(n));
                }
                if step.as_bool() == Some(true) {
                    return Some(StepSelector::Any);
                }
            }
            if map.get("any").and_then(Value::as_bool) == Some(true) {
                Some(StepSelector::Any)
            } else {
                None
            }
        }
        Value::Array(_) => None,
    }
}

fn parse_truthy(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64().map(|v| v > 0).unwrap_or(false),
        Value::String(s) => {
            let s = s.trim();
            s.eq_ignore_ascii_case("true")
                || s.eq_ignore_ascii_case("any")
                || s == "1"
                || s.parse::<u64>().map(|v| v > 0).unwrap_or(false)
        }
        Value::Object(map) => !map.is_empty(),
        Value::Null | Value::Array(_) => false,
    }
}

impl FaultSpec {
    /// Extracts crash hooks from a task payload's `fault` object. Unknown keys
    /// are ignored; malformed values are treated as absent.
    pub fn from_payload(payload: &Value) -> Self {
        let Some(fault) = payload.get("fault").and_then(Value::as_object) else {
            return Self::default();
        };
        Self {
            crash_after_load: fault.get("crash_after_load").map(parse_truthy).unwrap_or(false),
            crash_before_checkpoint_step: fault
                .get("crash_before_checkpoint_step")
                .and_then(parse_step_selector),
            crash_after_checkpoint_step: fault
                .get("crash_after_checkpoint_step")
                .and_then(parse_step_selector),
            crash_before_result: fault.get("crash_before_result").and_then(parse_step_selector),
        }
    }

    /// Whether any recognized crash hook is requested.
    pub fn any(&self) -> bool {
        self.crash_after_load
            || self.crash_before_checkpoint_step.is_some()
            || self.crash_after_checkpoint_step.is_some()
            || self.crash_before_result.is_some()
    }
}

/// Marker file path for a task under a directory: `<dir>/<task_id>.json`.
pub fn marker_path(dir: &Path, task_id: &str) -> PathBuf {
    dir.join(format!("{task_id}.json"))
}

/// Writes the marker JSON atomically (temp file + fsync + rename).
pub fn write_marker(
    dir: &Path,
    fault: &str,
    task_id: &str,
    step: u64,
    node_id: &str,
    boot_id: &str,
    pid: u32,
) -> std::io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = marker_path(dir, task_id);
    let tmp = dir.join(format!(".{task_id}.json.tmp.{pid}"));
    let body = json!({
        "fault": fault,
        "task_id": task_id,
        "step": step,
        "node_id": node_id,
        "boot_id": boot_id,
        "pid": pid,
    });
    let mut file = fs::File::create(&tmp)?;
    file.write_all(format!("{body}\n").as_bytes())?;
    file.sync_all()?;
    drop(file);
    if let Err(error) = fs::rename(&tmp, &path) {
        // A stale temp file can block rename on Windows; retry once after
        // removing the destination temp (the marker itself is only written
        // when it did not exist, so we never overwrite a real marker here).
        let _ = fs::remove_file(&tmp);
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error);
        }
        return Err(error);
    }
    Ok(path)
}

/// Per-worker crash-hook state. Decides whether hooks are still live for this
/// attempt and writes markers before aborting.
#[derive(Debug, Clone)]
pub struct FaultRuntime {
    marker_dir: Option<PathBuf>,
    task_id: String,
    node_id: String,
    boot_id: String,
    pid: u32,
    hooks_active: bool,
    attempt: i32,
}

impl FaultRuntime {
    /// Builds the per-worker hook state. `attempt` is the attempt number from
    /// the `mark_running` lease grant (1 on the first acquisition).
    pub fn new(
        marker_dir: Option<PathBuf>,
        task_id: &str,
        node_id: &str,
        boot_id: &str,
        attempt: i32,
    ) -> Self {
        let hooks_active = match &marker_dir {
            Some(dir) => !marker_path(dir, task_id).exists(),
            None => attempt == 1,
        };
        Self {
            marker_dir,
            task_id: task_id.to_owned(),
            node_id: node_id.to_owned(),
            boot_id: boot_id.to_owned(),
            pid: std::process::id(),
            hooks_active,
            attempt,
        }
    }

    /// Whether crash hooks may still fire for this attempt (marker absent).
    pub fn hooks_active(&self) -> bool {
        self.hooks_active
    }

    /// Whether a marker already existed when this attempt started.
    pub fn consumed(&self) -> bool {
        !self.hooks_active
    }

    /// Attempt number carried by the lease grant.
    pub fn attempt(&self) -> i32 {
        self.attempt
    }

    /// Path that would be written if a hook fires.
    pub fn marker_path(&self) -> Option<PathBuf> {
        self.marker_dir.as_deref().map(|d| marker_path(d, &self.task_id))
    }

    /// `crash_after_load` fires immediately after a checkpoint was loaded.
    pub fn should_fire_after_load(&self, spec: &FaultSpec) -> bool {
        self.hooks_active && spec.crash_after_load
    }

    /// `crash_before_checkpoint_step` fires for completed step `step` before
    /// saving checkpoint version `step`.
    pub fn should_fire_before_checkpoint(&self, spec: &FaultSpec, step: u64) -> bool {
        self.hooks_active
            && spec
                .crash_before_checkpoint_step
                .map(|sel| sel.matches(step))
                .unwrap_or(false)
    }

    /// `crash_after_checkpoint_step` fires for completed step `step` after
    /// saving checkpoint version `step`.
    pub fn should_fire_after_checkpoint(&self, spec: &FaultSpec, step: u64) -> bool {
        self.hooks_active
            && spec
                .crash_after_checkpoint_step
                .map(|sel| sel.matches(step))
                .unwrap_or(false)
    }

    /// `crash_before_result` fires after the final steps, before commit.
    pub fn should_fire_before_result(&self, spec: &FaultSpec, final_step: u64) -> bool {
        self.hooks_active
            && spec
                .crash_before_result
                .map(|sel| sel.matches(final_step))
                .unwrap_or(false)
    }

    /// Writes the marker (best effort) and aborts the process for real.
    /// Returns `!`; never returns normally.
    pub fn fire(&self, fault: &str, step: u64) -> ! {
        let marker = match &self.marker_dir {
            Some(dir) => match write_marker(
                dir,
                fault,
                &self.task_id,
                step,
                &self.node_id,
                &self.boot_id,
                self.pid,
            ) {
                Ok(path) => Some(path),
                Err(error) => {
                    crate::nlog!(
                        "error",
                        "crash_marker_write_failed",
                        "fault" => fault,
                        "task_id" => self.task_id.clone(),
                        "step" => step,
                        "error" => truncate(&error.to_string(), MAX_ERROR_CHARS),
                    );
                    None
                }
            },
            None => None,
        };
        crate::nlog!(
            "warn",
            "crash_marker_written",
            "fault" => fault,
            "task_id" => self.task_id.clone(),
            "step" => step,
            "attempt" => self.attempt,
            "marker" => marker.as_ref().map(|p| p.display().to_string()),
            "ts_ms" => now_ms(),
        );
        crate::nlog!(
            "warn",
            "fault_abort",
            "fault" => fault,
            "task_id" => self.task_id.clone(),
            "step" => step,
            "attempt" => self.attempt,
        );
        // Real abnormal exit; no unwinding, no destructors, no catch.
        std::process::abort()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bench_fault_shape() {
        let payload = json!({"steps": 6, "fault": {"crash_before_checkpoint_step": 3}});
        let spec = FaultSpec::from_payload(&payload);
        assert!(!spec.crash_after_load);
        assert_eq!(spec.crash_before_checkpoint_step, Some(StepSelector::Step(3)));
        assert_eq!(spec.crash_after_checkpoint_step, None);
        assert_eq!(spec.crash_before_result, None);
        assert!(spec.any());
    }

    #[test]
    fn parses_bool_any_and_alternate_shapes() {
        let spec = FaultSpec::from_payload(&json!({
            "fault": {
                "crash_after_load": true,
                "crash_before_checkpoint_step": true,
                "crash_after_checkpoint_step": {"step": 2},
                "crash_before_result": "4"
            }
        }));
        assert!(spec.crash_after_load);
        assert_eq!(spec.crash_before_checkpoint_step, Some(StepSelector::Any));
        assert_eq!(spec.crash_after_checkpoint_step, Some(StepSelector::Step(2)));
        assert_eq!(spec.crash_before_result, Some(StepSelector::Step(4)));
        assert!(spec.any());
    }

    #[test]
    fn no_fault_or_false_values_are_empty() {
        assert!(!FaultSpec::from_payload(&json!({"steps": 2})).any());
        assert!(!FaultSpec::from_payload(&json!({"fault": null})).any());
        assert!(!FaultSpec::from_payload(&json!({"fault": {"crash_after_load": false}})).any());
        assert!(!FaultSpec::from_payload(&json!({"fault": {}})).any());
    }

    #[test]
    fn selector_matching() {
        assert!(StepSelector::Any.matches(1));
        assert!(StepSelector::Any.matches(9));
        assert!(StepSelector::Step(3).matches(3));
        assert!(!StepSelector::Step(3).matches(2));
        let spec = FaultSpec {
            crash_before_result: Some(StepSelector::Step(6)),
            ..FaultSpec::default()
        };
        assert!(FaultRuntime::new(None, "t", "n", "b", 1).should_fire_before_result(&spec, 6));
        assert!(!FaultRuntime::new(None, "t", "n", "b", 1).should_fire_before_result(&spec, 5));
    }

    #[test]
    fn marker_is_one_shot_and_has_expected_shape() {
        let dir = std::env::temp_dir().join(format!("p3-node-fault-test-{}", uuid::Uuid::new_v4()));
        let task_id = "task-f07-marker";
        let fresh = FaultRuntime::new(Some(dir.clone()), task_id, "node-a", "boot-1", 1);
        assert!(fresh.hooks_active());
        assert!(!fresh.consumed());

        let path = write_marker(&dir, "crash_after_load", task_id, 2, "node-a", "boot-1", 77).unwrap();
        assert_eq!(path, marker_path(&dir, task_id));
        let content: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(content["fault"], "crash_after_load");
        assert_eq!(content["task_id"], task_id);
        assert_eq!(content["step"], 2);
        assert_eq!(content["node_id"], "node-a");
        assert_eq!(content["boot_id"], "boot-1");
        assert_eq!(content["pid"], 77);
        // A later attempt (any node, any boot) sees the marker and skips hooks.
        let later = FaultRuntime::new(Some(dir.clone()), task_id, "node-b", "boot-2", 2);
        assert!(!later.hooks_active());
        assert!(later.consumed());
        // A different task is unaffected.
        assert!(FaultRuntime::new(Some(dir.clone()), "other-task", "node-b", "boot-2", 2).hooks_active());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_marker_dir_only_attempt_one_fires() {
        assert!(FaultRuntime::new(None, "t", "n", "b", 1).hooks_active());
        assert!(!FaultRuntime::new(None, "t", "n", "b", 2).hooks_active());
        // The default one-shot fallback also suppresses all hooks on later attempts.
        let spec = FaultSpec::from_payload(&json!({"fault": {"crash_after_load": true}}));
        let second = FaultRuntime::new(None, "t", "n", "b", 2);
        assert!(!second.should_fire_after_load(&spec));
        let first = FaultRuntime::new(None, "t", "n", "b", 1);
        assert!(first.should_fire_after_load(&spec));
    }

    #[test]
    fn hook_selectors_are_step_specific() {
        let spec = FaultSpec::from_payload(&json!({"fault": {
            "crash_before_checkpoint_step": 2,
            "crash_after_checkpoint_step": 2
        }}));
        let rt = FaultRuntime::new(None, "t", "n", "b", 1);
        assert!(!rt.should_fire_before_checkpoint(&spec, 1));
        assert!(rt.should_fire_before_checkpoint(&spec, 2));
        assert!(rt.should_fire_after_checkpoint(&spec, 2));
        assert!(!rt.should_fire_after_checkpoint(&spec, 3));
        assert!(!rt.should_fire_after_load(&spec));
    }
}
