//! Verification check records and machine/text report output.
//!
//! P3 has two verdicts that must never be conflated:
//! * `local_verdict` — PASS/FAIL of the checks that can be executed locally
//!   (raw artifacts, read-only live DB, local labs).
//! * `p3_verdict` — the final P3 verdict. It is **BLOCKED** regardless of local
//!   results, because real 3-host infrastructure and a real 24h multi-host soak
//!   are unavailable. The verifier never emits PASS for P3.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub passed: bool,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
}

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub checks: Vec<Check>,
    pub reservations: Vec<String>,
    pub blocked_reasons: Vec<String>,
    pub sections: BTreeMap<String, Value>,
}

impl Report {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check(
        &mut self,
        id: &str,
        category: &str,
        severity: &str,
        passed: bool,
        detail: impl Into<String>,
        evidence: Option<Value>,
    ) {
        self.checks.push(Check {
            id: id.to_string(),
            category: category.to_string(),
            severity: severity.to_string(),
            passed,
            detail: detail.into(),
            evidence,
        });
    }

    pub fn critical(&mut self, id: &str, category: &str, passed: bool, detail: impl Into<String>) {
        self.check(id, category, "critical", passed, detail, None);
    }

    pub fn critical_ev(
        &mut self,
        id: &str,
        category: &str,
        passed: bool,
        detail: impl Into<String>,
        evidence: Value,
    ) {
        self.check(id, category, "critical", passed, detail, Some(evidence));
    }

    pub fn warning(&mut self, id: &str, category: &str, passed: bool, detail: impl Into<String>) {
        self.check(id, category, "warning", passed, detail, None);
    }

    pub fn warning_ev(
        &mut self,
        id: &str,
        category: &str,
        passed: bool,
        detail: impl Into<String>,
        evidence: Value,
    ) {
        self.check(id, category, "warning", passed, detail, Some(evidence));
    }

    pub fn reserve(&mut self, text: impl Into<String>) {
        self.reservations.push(text.into());
    }

    pub fn block(&mut self, text: impl Into<String>) {
        let t = text.into();
        if !self.blocked_reasons.contains(&t) {
            self.blocked_reasons.push(t);
        }
    }

    pub fn section(&mut self, name: &str, value: Value) {
        self.sections.insert(name.to_string(), value);
    }

    pub fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for ch in &self.checks {
            c.total += 1;
            if ch.passed {
                c.passed += 1;
            } else {
                c.failed += 1;
                if ch.severity == "critical" {
                    c.critical_failed += 1;
                } else {
                    c.warnings_failed += 1;
                }
            }
            match ch.severity.as_str() {
                "critical" => c.critical += 1,
                _ => c.warnings += 1,
            }
        }
        c
    }

    /// PASS only when no critical check failed. Warnings are listed as
    /// reservations; a failed warning is a local FAIL too (so tamper cases
    /// cannot hide in warnings).
    pub fn local_verdict(&self) -> &'static str {
        let c = self.counts();
        if c.critical_failed > 0 || c.warnings_failed > 0 {
            "FAIL"
        } else {
            "PASS"
        }
    }

    pub fn failed_checks(&self) -> Vec<&Check> {
        self.checks.iter().filter(|c| !c.passed).collect()
    }

    pub fn to_json(&self, mode: &str, run_dir: &Path, extra: Option<Value>) -> Value {
        let c = self.counts();
        let local = self.local_verdict();
        let mut out = json!({
            "schema_version": 1,
            "tool": "p3-verify",
            "version": env!("CARGO_PKG_VERSION"),
            "mode": mode,
            "run_dir": run_dir.display().to_string(),
            "p3_verdict": "BLOCKED",
            "overall_p3_verdict": "BLOCKED",
            "p3_verdict_note": "Final P3 verdict is BLOCKED: real 3-independent-host infrastructure, real cross-host network/clock/HA and a real 24h multi-host soak are unavailable. Local checks are reported separately and can never upgrade P3 to PASS.",
            "local_verdict": local,
            "local_kernel_checks": local,
            "counts": c,
            "blocked_reasons": self.blocked_reasons,
            "reservations": self.reservations,
            "checks": self.checks,
            "sections": self.sections,
        });
        if let Some(Value::Object(extra)) = extra {
            if let Some(obj) = out.as_object_mut() {
                for (k, v) in extra {
                    obj.insert(k, v);
                }
            }
        }
        out
    }

    pub fn render_text(&self, header: &str) -> String {
        let mut out = String::new();
        out.push_str(header);
        out.push('\n');
        let c = self.counts();
        for ch in &self.checks {
            out.push_str(&format!(
                "[{}] {:<8} {:<42} {}\n",
                if ch.passed { "PASS" } else { "FAIL" },
                ch.severity,
                ch.id,
                ch.detail
            ));
        }
        out.push('\n');
        if !self.blocked_reasons.is_empty() {
            out.push_str("BLOCKED reasons (final P3 verdict = BLOCKED):\n");
            for r in &self.blocked_reasons {
                out.push_str(&format!("  - {r}\n"));
            }
            out.push('\n');
        }
        if !self.reservations.is_empty() {
            out.push_str("Reservations / non-blocking limitations:\n");
            for r in &self.reservations {
                out.push_str(&format!("  - {r}\n"));
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "Summary: {} checks ({} critical, {} warning) — passed {}, failed {} (critical failed {}, warnings failed {})\n",
            c.total, c.critical, c.warnings, c.passed, c.failed, c.critical_failed, c.warnings_failed
        ));
        out.push_str(&format!("LOCAL VERDICT: {}\n", self.local_verdict()));
        out.push_str("FINAL P3 VERDICT: BLOCKED\n");
        out
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Counts {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub critical: usize,
    pub warnings: usize,
    pub critical_failed: usize,
    pub warnings_failed: usize,
}

/// Accumulates issue messages for a single check.
#[derive(Debug)]
pub struct Issues {
    pub items: Vec<String>,
    pub total: usize,
    cap: usize,
}

impl Default for Issues {
    fn default() -> Self {
        Self::new(80)
    }
}

impl Issues {
    pub fn new(cap: usize) -> Self {
        Self {
            items: Vec::new(),
            total: 0,
            cap,
        }
    }

    pub fn push(&mut self, msg: impl Into<String>) {
        self.total += 1;
        if self.items.len() < self.cap {
            self.items.push(msg.into());
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn render(&self, sep: &str) -> String {
        let mut s = self.items.join(sep);
        if self.total > self.items.len() {
            s.push_str(&format!("{sep}... and {} more", self.total - self.items.len()));
        }
        s
    }
}
