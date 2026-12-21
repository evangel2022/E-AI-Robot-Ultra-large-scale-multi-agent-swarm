//! Artifact discovery/loading.
//!
//! Canonical evidence is `db_export/p3_*.jsonl` (one JSON object per row, SQL
//! column names). Top-level aliases (`tasks.jsonl`, ...) are loaded too and
//! cross-checked. A full JSON-array export is accepted as a fallback. Missing
//! or malformed artifacts are recorded as load issues and turned into failed
//! checks by `verify`.

use crate::util::{get, walk_files};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const LOGICAL_TABLES: &[&str] = &[
    "run_meta",
    "fencing_counter",
    "nodes",
    "agents",
    "schedulers",
    "workflows",
    "tasks",
    "leases",
    "checkpoints",
    "checkpoint_blobs",
    "results",
    "side_effect_ledger",
    "events",
    "rejections",
    "outbox",
    "workflow_results",
];

pub fn normalize_table(stem: &str) -> String {
    let s = stem.trim_start_matches("p3_");
    match s {
        "effect_ledger" | "effects" | "p3_effect_ledger" => "side_effect_ledger".to_string(),
        other => other.to_string(),
    }
}

pub fn parse_jsonl_text(text: &str, label: &str, issues: &mut Vec<String>) -> Vec<Value> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(arr)) => return arr,
            Ok(_) => {
                issues.push(format!("{label}: top-level JSON is not an array"));
                return Vec::new();
            }
            Err(e) => {
                issues.push(format!("{label}: JSON array parse error: {e}"));
                return Vec::new();
            }
        }
    }
    let mut rows = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(v) => rows.push(v),
            Err(e) => {
                if issues.len() < 40 {
                    issues.push(format!("{label}:{}: JSON parse error: {e}", i + 1));
                }
            }
        }
    }
    rows
}

fn read_rows(path: &Path, issues: &mut Vec<String>) -> Vec<Value> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse_jsonl_text(&t, &path.display().to_string(), issues),
        Err(e) => {
            issues.push(format!("read {}: {e}", path.display()));
            Vec::new()
        }
    }
}

fn read_json(path: &Path, issues: &mut Vec<String>) -> Value {
    match std::fs::read_to_string(path) {
        Ok(t) => match serde_json::from_str::<Value>(&t) {
            Ok(v) => v,
            Err(e) => {
                issues.push(format!("{}: JSON parse error: {e}", path.display()));
                Value::Null
            }
        },
        Err(e) => {
            issues.push(format!("read {}: {e}", path.display()));
            Value::Null
        }
    }
}

#[derive(Debug, Default)]
pub struct Artifacts {
    pub run_dir: PathBuf,
    pub repo_root: Option<PathBuf>,
    pub files: Vec<String>,
    /// Logical table -> canonical file path.
    pub table_paths: BTreeMap<String, PathBuf>,
    /// Logical table -> all alias file paths that exist (canonical first).
    pub table_alias_paths: BTreeMap<String, Vec<PathBuf>>,
    /// Canonical rows.
    pub tables: BTreeMap<String, Vec<Value>>,
    /// Alias copies: logical -> (rel path, rows) for every candidate file.
    pub alias_rows: BTreeMap<String, Vec<(String, Vec<Value>)>>,
    pub summary: Value,
    pub fault: Value,
    pub environment: Value,
    pub audit_baseline: Value,
    pub layout: String,
    /// Parsed `evidence/*.json` (rel path -> value).
    pub evidence: BTreeMap<String, Value>,
    /// Candidate scale evidence objects (from summary.scale and evidence/scale-*.json).
    pub scale: Vec<Value>,
    pub soak: Value,
    pub ha_lab: Value,
    pub nats_lab: Value,
    pub lab_references: Value,
    pub ha_lab_dir: Option<PathBuf>,
    pub nats_lab_dir: Option<PathBuf>,
    pub load_issues: Vec<String>,
    pub has_db_export: bool,
}

impl Artifacts {
    pub fn rows(&self, table: &str) -> &[Value] {
        self.tables.get(table).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn has_table(&self, table: &str) -> bool {
        self.table_paths.contains_key(table) && !self.rows(table).is_empty()
    }

    pub fn count(&self, table: &str) -> usize {
        self.rows(table).len()
    }

    pub fn required_tables_present(&self) -> Vec<String> {
        let mut missing = Vec::new();
        for t in LOGICAL_TABLES {
            if !self.table_paths.contains_key(*t) {
                missing.push(t.to_string());
            }
        }
        missing
    }
}

fn candidate_tables(files: &[String]) -> BTreeMap<String, Vec<(u8, String)>> {
    let mut map: BTreeMap<String, Vec<(u8, String)>> = BTreeMap::new();
    for f in files {
        if !f.ends_with(".jsonl") {
            continue;
        }
        let (priority, stem) = if let Some(rest) = f.strip_prefix("db_export/") {
            if let Some(stem) = rest.strip_suffix(".jsonl") {
                (if stem.starts_with("p3_") { 0u8 } else { 1u8 }, stem.to_string())
            } else {
                continue;
            }
        } else if let Some(rest) = f.strip_prefix("db_export_post_drain/") {
            if let Some(stem) = rest.strip_suffix(".jsonl") {
                (3u8, stem.to_string())
            } else {
                continue;
            }
        } else if !f.contains('/') {
            (2u8, f.trim_end_matches(".jsonl").to_string())
        } else {
            continue;
        };
        let logical = normalize_table(&stem);
        map.entry(logical).or_default().push((priority, f.clone()));
    }
    for v in map.values_mut() {
        v.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    }
    map
}

fn find_first(files: &[String], candidates: &[&str]) -> Option<String> {
    for c in candidates {
        if files.iter().any(|f| f == c) {
            return Some((*c).to_string());
        }
    }
    None
}

pub fn load(run_dir: &Path) -> Artifacts {
    let mut a = Artifacts {
        run_dir: run_dir.to_path_buf(),
        ..Default::default()
    };
    a.repo_root = crate::baseline::repo_root_for(run_dir);
    a.files = match walk_files(run_dir) {
        Ok(f) => f,
        Err(e) => {
            a.load_issues.push(format!("walk run dir: {e}"));
            Vec::new()
        }
    };
    a.has_db_export = a.files.iter().any(|f| f.starts_with("db_export/"));

    // ---- tables
    let cands = candidate_tables(&a.files);
    for logical in LOGICAL_TABLES {
        let Some(list) = cands.get(*logical) else {
            continue;
        };
        let mut parsed: Vec<(String, Vec<Value>)> = Vec::new();
        for (_prio, rel) in list {
            let full = run_dir.join(rel);
            let rows = read_rows(&full, &mut a.load_issues);
            parsed.push((rel.clone(), rows.clone()));
            if !a.table_paths.contains_key(*logical) {
                a.table_paths.insert((*logical).to_string(), full.clone());
                a.tables.insert((*logical).to_string(), rows);
            }
        }
        a.table_alias_paths.insert(
            (*logical).to_string(),
            parsed.iter().map(|(r, _)| run_dir.join(r)).collect(),
        );
        a.alias_rows.insert((*logical).to_string(), parsed);
    }
    // lease_events is a derived alias of events (not part of LOGICAL_TABLES).
    if cands.contains_key("lease_events") || a.files.iter().any(|f| f == "lease_events.jsonl") {
        let full = run_dir.join("lease_events.jsonl");
        if full.is_file() {
            let rows = read_rows(&full, &mut a.load_issues);
            a.table_paths.insert("lease_events".to_string(), full.clone());
            a.alias_rows.insert(
                "lease_events".to_string(),
                vec![("lease_events.jsonl".into(), rows.clone())],
            );
            a.tables.insert("lease_events".to_string(), rows);
        }
    }

    // ---- top-level json docs
    a.summary = read_json(&run_dir.join("summary.json"), &mut a.load_issues);
    a.fault = read_json(&run_dir.join("fault_injection.json"), &mut a.load_issues);
    a.environment = read_json(&run_dir.join("environment.json"), &mut a.load_issues);
    a.audit_baseline = read_json(&run_dir.join("baseline.json"), &mut a.load_issues);
    a.lab_references = read_json(&run_dir.join("lab_references.json"), &mut a.load_issues);
    if let Ok(t) = std::fs::read_to_string(run_dir.join("LAYOUT.md")) {
        a.layout = t;
    }

    // ---- evidence/*.json
    for f in &a.files {
        if f.starts_with("evidence/") && f.ends_with(".json") {
            let v = read_json(&run_dir.join(f), &mut a.load_issues);
            a.evidence.insert(f.clone(), v);
        }
    }

    // ---- scale / soak
    if let Some(arr) = get(&a.summary, "scale").and_then(|v| v.as_array()) {
        a.scale = arr.clone();
    }
    if a.scale.is_empty() {
        for (rel, v) in &a.evidence {
            if rel.contains("scale") {
                if let Some(arr) = v.as_array() {
                    a.scale.extend(arr.iter().cloned());
                } else if v.is_object() {
                    a.scale.push(v.clone());
                }
            }
        }
    }
    if let Some(s) = get(&a.summary, "soak") {
        a.soak = s.clone();
    }
    if a.soak.is_null() || a.soak.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        for (rel, v) in &a.evidence {
            if rel.contains("soak") && v.is_object() {
                a.soak = v.clone();
                break;
            }
        }
    }

    // ---- HA / NATS local-lab evidence (sibling p3/artifacts dirs, read-only)
    if let Some(root) = &a.repo_root {
        let ha_dir = root.join("p3/artifacts/ha-lab");
        let nats_dir = root.join("p3/artifacts/nats-lab");
        if ha_dir.join("summary.json").is_file() {
            a.ha_lab = read_json(&ha_dir.join("summary.json"), &mut a.load_issues);
            a.ha_lab_dir = Some(ha_dir);
        }
        if nats_dir.join("summary.json").is_file() {
            a.nats_lab = read_json(&nats_dir.join("summary.json"), &mut a.load_issues);
            a.nats_lab_dir = Some(nats_dir);
        }
    }
    a
}
