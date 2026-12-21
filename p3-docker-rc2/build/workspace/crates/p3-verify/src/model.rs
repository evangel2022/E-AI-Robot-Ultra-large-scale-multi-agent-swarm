//! Parsed, task-scoped view of P3 evidence: rows grouped by task, lease
//! grants/renewals reconstructed from `p3_events`, and tolerant field access.

use crate::load::Artifacts;
use crate::util::{as_json, get, gi, gjson, gs, gts, parse_ts_ms};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvKind {
    Acquired,
    Takeover,
    Renewed,
    Started,
    Released,
    Expired,
    CheckpointSaved,
    ResultCommitted,
    Failed,
    Cancelled,
    Workflow,
    NodeRegistered,
    NodeStopped,
    Scheduler,
    Other,
}

impl EvKind {
    pub fn label(self) -> &'static str {
        match self {
            EvKind::Acquired => "ACQUIRED",
            EvKind::Takeover => "TAKEOVER",
            EvKind::Renewed => "RENEWED",
            EvKind::Started => "STARTED",
            EvKind::Released => "RELEASED",
            EvKind::Expired => "EXPIRED",
            EvKind::CheckpointSaved => "CHECKPOINT_SAVED",
            EvKind::ResultCommitted => "RESULT_COMMITTED",
            EvKind::Failed => "FAILED",
            EvKind::Cancelled => "CANCELLED",
            EvKind::Workflow => "WORKFLOW",
            EvKind::NodeRegistered => "NODE_REGISTERED",
            EvKind::NodeStopped => "NODE_STOPPED",
            EvKind::Scheduler => "SCHEDULER",
            EvKind::Other => "OTHER",
        }
    }
}

/// Classify a `p3_events.event_type`. Tolerant to prefixes such as
/// `LEASE_ACQUIRED`, `TASK_RESULT_COMMITTED`, ...
pub fn ev_kind(et: &str) -> EvKind {
    let u = et.trim().to_ascii_uppercase();
    if u.contains("CHECKPOINT") {
        if u.contains("CLEAN") {
            return EvKind::Other;
        }
        return EvKind::CheckpointSaved;
    }
    if u.contains("WORKFLOW") {
        return EvKind::Workflow;
    }
    if u.contains("RESULT") {
        if u.contains("REJECT") || u.contains("DUP") || u.contains("FAIL") {
            return EvKind::Other;
        }
        return EvKind::ResultCommitted;
    }
    if u.contains("RENEW") {
        return EvKind::Renewed;
    }
    if u.contains("TAKEOVER") {
        return EvKind::Takeover;
    }
    if u.contains("ACQUIR") || u.contains("GRANT") {
        return EvKind::Acquired;
    }
    if u.contains("RELEASE") {
        return EvKind::Released;
    }
    if u.contains("EXPIRE") {
        return EvKind::Expired;
    }
    if u.contains("START") || u.contains("RUNNING") {
        return EvKind::Started;
    }
    if u.contains("CANCEL") {
        return EvKind::Cancelled;
    }
    if u.contains("FAIL") {
        return EvKind::Failed;
    }
    if u.contains("SCHEDULER") {
        return EvKind::Scheduler;
    }
    if u.contains("NODE") && u.contains("STOP") {
        return EvKind::NodeStopped;
    }
    if u.contains("NODE") {
        return EvKind::NodeRegistered;
    }
    EvKind::Other
}

/// Recursively search for an integer field in a row and common nested JSONB
/// columns (`detail`, `resume_metadata`, `metadata`, `envelope_json`).
pub fn find_i64(v: &Value, keys: &[&str]) -> Option<i64> {
    fn walk(v: &Value, keys: &[&str], depth: u8) -> Option<i64> {
        if depth > 3 {
            return None;
        }
        for k in keys {
            if let Some(x) = get(v, k) {
                if let Some(n) = x.as_i64() {
                    return Some(n);
                }
                if let Some(s) = x.as_str() {
                    if let Ok(n) = s.trim().parse::<i64>() {
                        return Some(n);
                    }
                }
            }
        }
        for cand in ["detail", "resume_metadata", "metadata", "envelope_json"] {
            if let Some(x) = get(v, cand) {
                let j = as_json(x);
                if j.is_object() {
                    if let Some(n) = walk(&j, keys, depth + 1) {
                        return Some(n);
                    }
                }
            }
        }
        None
    }
    walk(v, keys, 0)
}

/// Recursively search for a timestamp field (epoch ms or RFC3339).
pub fn find_ts_ms(v: &Value, keys: &[&str]) -> Option<i64> {
    fn walk(v: &Value, keys: &[&str], depth: u8) -> Option<i64> {
        if depth > 3 {
            return None;
        }
        for k in keys {
            if let Some(x) = get(v, k) {
                if let Some(t) = parse_ts_ms(x) {
                    return Some(t);
                }
            }
        }
        for cand in ["detail", "resume_metadata", "metadata", "envelope_json"] {
            if let Some(x) = get(v, cand) {
                let j = as_json(x);
                if j.is_object() {
                    if let Some(t) = walk(&j, keys, depth + 1) {
                        return Some(t);
                    }
                }
            }
        }
        None
    }
    walk(v, keys, 0)
}

pub fn find_str(v: &Value, keys: &[&str]) -> Option<String> {
    fn walk(v: &Value, keys: &[&str], depth: u8) -> Option<String> {
        if depth > 3 {
            return None;
        }
        for k in keys {
            if let Some(x) = gs(v, k) {
                if !x.is_empty() {
                    return Some(x);
                }
            }
        }
        for cand in ["detail", "resume_metadata", "metadata", "envelope_json"] {
            if let Some(x) = get(v, cand) {
                let j = as_json(x);
                if j.is_object() {
                    if let Some(s) = walk(&j, keys, depth + 1) {
                        return Some(s);
                    }
                }
            }
        }
        None
    }
    walk(v, keys, 0)
}

/// Best-effort `lease_until` for a grant/renewal event: explicit fields first,
/// then `occurred_at + ttl`.
pub fn event_lease_until(ev: &Value, occurred_at: i64) -> Option<i64> {
    if let Some(t) = find_ts_ms(
        ev,
        &[
            "lease_until_ms",
            "lease_until",
            "new_lease_until_ms",
            "new_lease_until",
            "expires_at_ms",
            "expires_at",
            "until_ms",
        ],
    ) {
        return Some(t);
    }
    if let Some(ttl) = find_i64(
        ev,
        &["ttl_ms", "lease_ttl_ms", "lease_ttl", "ttl", "lease_duration_ms"],
    ) {
        return Some(occurred_at + ttl);
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct Grant {
    pub seq: i64,
    pub event_type: String,
    pub occurred_at: i64,
    pub lease_id: String,
    pub owner: String,
    pub node: String,
    pub token: i64,
    pub generation: i64,
    pub lease_until: Option<i64>,
    /// Raw event type classification (Acquired vs Takeover).
    pub kind: Option<EvKind>,
}

#[derive(Debug, Clone, Default)]
pub struct Renew {
    pub seq: i64,
    pub occurred_at: i64,
    pub lease_id: String,
    pub owner: String,
    pub node: String,
    pub token: i64,
    pub generation: i64,
    pub lease_until: Option<i64>,
}

impl Grant {
    pub fn owner_desc(&self) -> String {
        format!("{}@{}", self.owner, self.node)
    }
}

/// Task-scoped index of all P3 evidence rows.
#[derive(Debug, Default)]
pub struct Index {
    pub tasks: HashMap<String, Value>,
    pub leases: HashMap<String, Value>,
    pub results: HashMap<String, Value>,
    pub effects: HashMap<String, Vec<Value>>,
    pub checkpoints: HashMap<String, Vec<Value>>,
    pub blobs: HashMap<String, Value>,
    pub workflows: HashMap<String, Value>,
    pub wf_results: HashMap<String, Value>,
    pub events_by_task: HashMap<String, Vec<Value>>,
    pub rejections_by_task: HashMap<String, Vec<Value>>,
    pub grants: HashMap<String, Vec<Grant>>,
    pub renewals: HashMap<String, Vec<Renew>>,
    pub grant_order: Vec<String>,
    pub event_types: BTreeMap<String, usize>,
    pub rejection_ops: BTreeMap<String, usize>,
    pub rejection_reasons: BTreeMap<String, usize>,
    pub task_ids: Vec<String>,
    pub result_task_ids: Vec<String>,
}

fn sort_by_seq(rows: &mut [Value]) {
    rows.sort_by_key(|r| gi(r, "seq").unwrap_or(i64::MAX / 2));
}

pub fn parse_events(
    a: &Artifacts,
) -> (
    HashMap<String, Vec<Value>>,
    HashMap<String, Vec<Grant>>,
    HashMap<String, Vec<Renew>>,
    BTreeMap<String, usize>,
) {
    let mut by_task: HashMap<String, Vec<Value>> = HashMap::new();
    let mut grants: HashMap<String, Vec<Grant>> = HashMap::new();
    let mut renewals: HashMap<String, Vec<Renew>> = HashMap::new();
    let mut types: BTreeMap<String, usize> = BTreeMap::new();
    for ev in a.rows("events") {
        let et = gs(ev, "event_type").unwrap_or_else(|| "<missing>".to_string());
        *types.entry(et.clone()).or_insert(0) += 1;
        let Some(task_id) = gs(ev, "task_id") else {
            continue;
        };
        by_task.entry(task_id.clone()).or_default().push(ev.clone());
        let kind = ev_kind(&et);
        let seq = gi(ev, "seq").unwrap_or(0);
        let occurred_at = gts(ev, "occurred_at").unwrap_or(0);
        match kind {
            EvKind::Acquired | EvKind::Takeover => {
                let g = Grant {
                    seq,
                    event_type: et.clone(),
                    occurred_at,
                    lease_id: gs(ev, "lease_id").unwrap_or_default(),
                    owner: find_str(ev, &["lease_owner", "owner", "agent_id"]).unwrap_or_default(),
                    node: find_str(ev, &["node_id", "owner_node_id", "source_node_id"]).unwrap_or_default(),
                    token: gi(ev, "fencing_token").unwrap_or(-1),
                    generation: gi(ev, "lease_generation").unwrap_or(-1),
                    lease_until: event_lease_until(ev, occurred_at),
                    kind: Some(kind),
                };
                grants.entry(task_id).or_default().push(g);
            }
            EvKind::Renewed => {
                let r = Renew {
                    seq,
                    occurred_at,
                    lease_id: gs(ev, "lease_id").unwrap_or_default(),
                    owner: find_str(ev, &["lease_owner", "owner", "agent_id"]).unwrap_or_default(),
                    node: find_str(ev, &["node_id", "owner_node_id"]).unwrap_or_default(),
                    token: gi(ev, "fencing_token").unwrap_or(-1),
                    generation: gi(ev, "lease_generation").unwrap_or(-1),
                    lease_until: event_lease_until(ev, occurred_at),
                };
                renewals.entry(task_id).or_default().push(r);
            }
            _ => {}
        }
    }
    for rows in by_task.values_mut() {
        sort_by_seq(rows);
    }
    for rows in grants.values_mut() {
        rows.sort_by_key(|g| (g.occurred_at, g.seq));
    }
    for rows in renewals.values_mut() {
        rows.sort_by_key(|r| (r.occurred_at, r.seq));
    }
    (by_task, grants, renewals, types)
}

impl Index {
    pub fn build(a: &Artifacts) -> Index {
        let mut ix = Index::default();
        for t in a.rows("tasks") {
            if let Some(id) = gs(t, "task_id") {
                ix.task_ids.push(id.clone());
                ix.tasks.insert(id, t.clone());
            }
        }
        ix.task_ids.sort();
        for l in a.rows("leases") {
            if let Some(id) = gs(l, "task_id") {
                ix.leases.insert(id, l.clone());
            }
        }
        for r in a.rows("results") {
            if let Some(id) = gs(r, "task_id") {
                ix.result_task_ids.push(id.clone());
                ix.results.insert(id, r.clone());
            }
        }
        ix.result_task_ids.sort();
        for e in a.rows("side_effect_ledger") {
            if let Some(id) = gs(e, "task_id") {
                ix.effects.entry(id).or_default().push(e.clone());
            }
        }
        for c in a.rows("checkpoints") {
            if let Some(id) = gs(c, "task_id") {
                ix.checkpoints.entry(id).or_default().push(c.clone());
            }
        }
        for rows in ix.checkpoints.values_mut() {
            rows.sort_by_key(|c| gi(c, "checkpoint_version").unwrap_or(0));
        }
        for b in a.rows("checkpoint_blobs") {
            if let Some(id) = gs(b, "checkpoint_id") {
                ix.blobs.insert(id, b.clone());
            }
        }
        for w in a.rows("workflows") {
            if let Some(id) = gs(w, "workflow_id") {
                ix.workflows.insert(id, w.clone());
            }
        }
        for w in a.rows("workflow_results") {
            if let Some(id) = gs(w, "workflow_id") {
                ix.wf_results.insert(id, w.clone());
            }
        }
        for r in a.rows("rejections") {
            let op = gs(r, "operation").unwrap_or_else(|| "<missing>".into());
            let reason = gs(r, "reason").unwrap_or_else(|| "<missing>".into());
            *ix.rejection_ops.entry(op).or_insert(0) += 1;
            *ix.rejection_reasons.entry(reason).or_insert(0) += 1;
            if let Some(id) = gs(r, "task_id") {
                ix.rejections_by_task.entry(id).or_default().push(r.clone());
            }
        }
        for rows in ix.rejections_by_task.values_mut() {
            sort_by_seq(rows);
        }
        let (by_task, grants, renewals, types) = parse_events(a);
        ix.events_by_task = by_task;
        ix.grants = grants;
        ix.renewals = renewals;
        ix.event_types = types;
        ix.grant_order = ix.grants.keys().cloned().collect();
        ix.grant_order.sort();
        ix
    }

    pub fn task(&self, id: &str) -> Option<&Value> {
        self.tasks.get(id)
    }

    pub fn lease(&self, id: &str) -> Option<&Value> {
        self.leases.get(id)
    }

    pub fn result(&self, id: &str) -> Option<&Value> {
        self.results.get(id)
    }

    pub fn task_status(&self, id: &str) -> String {
        self.tasks
            .get(id)
            .and_then(|t| gs(t, "status"))
            .unwrap_or_else(|| "<missing>".into())
    }

    pub fn grants_of(&self, id: &str) -> &[Grant] {
        self.grants.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn last_grant(&self, id: &str) -> Option<&Grant> {
        self.grants.get(id).and_then(|v| v.last())
    }

    pub fn rejections_of(&self, id: &str) -> &[Value] {
        self.rejections_by_task
            .get(id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn effects_of(&self, id: &str) -> &[Value] {
        self.effects.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn checkpoints_of(&self, id: &str) -> &[Value] {
        self.checkpoints.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn events_of(&self, id: &str) -> &[Value] {
        self.events_by_task.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn tasks_in_workflow(&self, wf: &str) -> Vec<&Value> {
        self.tasks
            .values()
            .filter(|t| gs(t, "workflow_id").as_deref() == Some(wf))
            .collect()
    }

    pub fn count_events(&self, kind: EvKind) -> usize {
        self.event_types
            .iter()
            .filter(|(k, _)| ev_kind(k) == kind)
            .map(|(_, v)| *v)
            .sum()
    }
}

/// Check whether `value` (e.g. a `detail` JSONB) contains `needle` as a string
/// value or inside a string (reason codes, error text).
pub fn value_mentions(v: &Value, needle: &str) -> bool {
    let n = needle.to_ascii_lowercase();
    fn rec(v: &Value, n: &str, depth: u8) -> bool {
        if depth > 6 {
            return false;
        }
        match v {
            Value::String(s) => s.to_ascii_lowercase().contains(n),
            Value::Array(a) => a.iter().any(|x| rec(x, n, depth + 1)),
            Value::Object(o) => o.values().any(|x| rec(x, n, depth + 1)),
            _ => false,
        }
    }
    rec(v, &n, 0)
}

/// Canonical JSON string for equality comparisons.
pub fn canon(v: &Value) -> String {
    p3_core::canonical_json(v)
}

/// Compare a JSONB-exported value with an expected JSON value (auto-parsing
/// JSON strings from DB exports).
pub fn json_eq(a: &Value, b: &Value) -> bool {
    canon(&as_json(a)) == canon(b)
}

pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "pass" | "passed" | "ok"
        ),
        Some(Value::Number(n)) => n.as_i64().map(|x| x != 0).unwrap_or(false),
        _ => false,
    }
}

/// Extract a JSON field that may be nested under `detail`.
#[allow(dead_code)]
pub fn detail_of(v: &Value) -> Value {
    gjson(v, "detail").unwrap_or(Value::Null)
}
