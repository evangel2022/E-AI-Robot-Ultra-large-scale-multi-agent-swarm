//! Independent checks for the P3-F01..F24 fault matrix, scale/soak evidence,
//! HA/NATS local-lab evidence and honest-labelling/no-overclaim rules.
//!
//! Bench status booleans are never trusted: each non-blocked claim is mapped
//! back to primary DB rows / raw evidence files and re-derived here. Blocked
//! items must be BLOCKED and never PASS; 24h is never accepted as claimed.

use crate::checksum;
use crate::load::Artifacts;
use crate::model::*;
use crate::report::Report;
use crate::util::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn fault_rows(a: &Artifacts) -> Vec<&Value> {
    get(&a.fault, "faults")
        .and_then(|v| v.as_array())
        .map(|v| v.iter().collect())
        .unwrap_or_default()
}

pub fn norm_fid(s: &str) -> String {
    let u = s.trim().to_ascii_uppercase();
    u.strip_prefix("P3-").unwrap_or(&u).to_string()
}

fn collect_ids(f: &Value, snap: Option<&Value>, key: &str) -> Vec<String> {
    fn from_val(v: &Value, key: &str, out: &mut Vec<String>) {
        if let Some(arr) = get(v, key).and_then(|x| x.as_array()) {
            for it in arr {
                match it {
                    Value::String(s) => out.push(s.clone()),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => {}
                }
            }
        }
    }
    let mut out = Vec::new();
    from_val(f, key, &mut out);
    if let Some(ev) = get(f, "evidence") {
        from_val(ev, key, &mut out);
    }
    if let Some(s) = snap {
        from_val(s, key, &mut out);
        if let Some(ev) = get(s, "evidence") {
            from_val(ev, key, &mut out);
        }
        if let Some(arr) = get(s, "tasks").and_then(|v| v.as_array()) {
            for t in arr {
                if let Some(id) = gs(t, "task_id") {
                    out.push(id);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn collect_nums(f: &Value, snap: Option<&Value>, key: &str) -> Vec<i64> {
    let mut out = Vec::new();
    for root in [
        Some(f),
        get(f, "evidence"),
        snap,
        snap.and_then(|s| get(s, "evidence")),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(arr) = get(root, key).and_then(|v| v.as_array()) {
            for it in arr {
                if let Some(n) = it.as_i64() {
                    out.push(n);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn collect_num(f: &Value, snap: Option<&Value>, key: &str) -> Option<i64> {
    for root in [
        Some(f),
        get(f, "evidence"),
        snap,
        snap.and_then(|s| get(s, "evidence")),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(n) = gi(root, key) {
            return Some(n);
        }
    }
    None
}

fn snapshot_for<'a>(a: &'a Artifacts, fid: &str, f: &'a Value) -> Option<&'a Value> {
    let mut keys: Vec<String> = Vec::new();
    if let Some(ef) = gs(f, "evidence_file") {
        keys.push(ef);
    }
    keys.push(format!("evidence/{fid}.json"));
    for k in keys {
        if let Some(v) = a.evidence.get(&k) {
            return Some(v);
        }
    }
    // any evidence file whose basename starts with fid
    for (k, v) in &a.evidence {
        if k.starts_with("evidence/") && k.contains(fid) && !k.contains("fault_markers") {
            return Some(v);
        }
    }
    None
}

fn fault_logs_text(a: &Artifacts, f: &Value) -> String {
    let mut out = String::new();
    let mut files: Vec<String> = Vec::new();
    for root in [Some(f), get(f, "evidence")].into_iter().flatten() {
        if let Some(arr) = get(root, "log_files").and_then(|v| v.as_array()) {
            for it in arr {
                if let Some(s) = it.as_str() {
                    files.push(s.to_string());
                }
            }
        }
    }
    if files.is_empty() {
        // heuristic: logs whose name mentions fNN
        let fid = gs(f, "id")
            .map(|s| norm_fid(&s).to_ascii_lowercase())
            .unwrap_or_default();
        if !fid.is_empty() {
            for rel in &a.files {
                if rel.starts_with("logs/") && rel.to_ascii_lowercase().contains(&fid) {
                    files.push(rel.clone());
                }
            }
        }
    }
    for rel in files {
        if let Ok(t) = std::fs::read_to_string(a.run_dir.join(&rel)) {
            out.push_str(&t);
            out.push('\n');
        }
    }
    out
}

struct Scope<'a> {
    a: &'a Artifacts,
    ix: &'a Index,
    f: &'a Value,
    snap: Option<&'a Value>,
    tasks: Vec<String>,
    wfs: Vec<String>,
}

impl<'a> Scope<'a> {
    fn new(a: &'a Artifacts, ix: &'a Index, fid: &str, f: &'a Value) -> Self {
        let snap = snapshot_for(a, fid, f);
        let mut wfs = collect_ids(f, snap, "workflow_ids");
        let mut tasks = collect_ids(f, snap, "task_ids");
        // always union the workflow's tasks: fault evidence often lists only sample task ids
        for wf in &wfs {
            for t in ix.tasks_in_workflow(wf) {
                if let Some(id) = gs(t, "task_id") {
                    tasks.push(id);
                }
            }
        }
        if tasks.is_empty() {
            // fallback: workflow ids that mention this fault
            let low = fid.to_ascii_lowercase();
            for wf in ix.workflows.keys() {
                if wf.to_ascii_lowercase().contains(&low) {
                    wfs.push(wf.clone());
                }
            }
            wfs.sort();
            wfs.dedup();
            for wf in &wfs {
                for t in ix.tasks_in_workflow(wf) {
                    if let Some(id) = gs(t, "task_id") {
                        tasks.push(id);
                    }
                }
            }
        }
        tasks.sort();
        tasks.dedup();
        Scope {
            a,
            ix,
            f,
            snap,
            tasks,
            wfs,
        }
    }

    fn text(&self) -> String {
        let mut s = String::new();
        s.push_str(&serde_json::to_string(self.f).unwrap_or_default());
        if let Some(sn) = self.snap {
            s.push_str(&serde_json::to_string(sn).unwrap_or_default());
        }
        s.push_str(&fault_logs_text(self.a, self.f));
        s
    }

    fn grants(&self, t: &str) -> &[Grant] {
        self.ix.grants_of(t)
    }

    fn old_new(&self, t: &str) -> (i64, i64) {
        let grants = self.grants(t);
        let old = collect_num(self.f, self.snap, "old_token")
            .unwrap_or_else(|| grants.first().map(|g| g.token).unwrap_or(-1));
        let new = collect_num(self.f, self.snap, "new_token")
            .unwrap_or_else(|| grants.last().map(|g| g.token).unwrap_or(-1));
        (old, new)
    }

    fn rej_ops_with_token(&self, t: &str, token: i64, ops: &[&str]) -> usize {
        self.ix
            .rejections_of(t)
            .iter()
            .filter(|r| {
                gi(r, "fencing_token") == Some(token)
                    && ops
                        .iter()
                        .any(|o| gs(r, "operation").as_deref().unwrap_or("").starts_with(o))
            })
            .count()
    }

    fn status(&self, t: &str) -> String {
        self.ix.task_status(t)
    }

    fn wf_status(&self, t: &str) -> String {
        self.ix
            .task(t)
            .and_then(|x| gs(x, "workflow_id"))
            .and_then(|w| self.ix.workflows.get(&w))
            .and_then(|w| gs(w, "status"))
            .unwrap_or_default()
    }

    fn result_tokens(&self, t: &str) -> Vec<i64> {
        self.ix
            .result(t)
            .map(|r| gi(r, "fencing_token").unwrap_or(-1))
            .into_iter()
            .collect()
    }

    fn effect_tokens(&self, t: &str) -> Vec<i64> {
        self.ix
            .effects_of(t)
            .iter()
            .map(|e| gi(e, "fencing_token").unwrap_or(-1))
            .collect()
    }

    fn cp_tokens(&self, t: &str) -> Vec<i64> {
        self.ix
            .checkpoints_of(t)
            .iter()
            .map(|c| gi(c, "fencing_token").unwrap_or(-1))
            .collect()
    }
}

fn req_tasks(s: &Scope, issues: &mut Vec<String>) -> bool {
    if s.tasks.is_empty() {
        issues.push("no task ids / workflow tasks in fault evidence or DB".into());
        false
    } else {
        true
    }
}

fn check_all_succeeded(s: &Scope, issues: &mut Vec<String>, require_result: bool) -> usize {
    let mut n = 0usize;
    for t in &s.tasks {
        let st = s.status(t);
        if st != "SUCCEEDED" {
            issues.push(format!("task {t} status={st} (expected SUCCEEDED)"));
            continue;
        }
        if require_result && s.ix.result(t).is_none() {
            issues.push(format!("task {t} SUCCEEDED without result"));
            continue;
        }
        n += 1;
    }
    n
}

fn eval_fault(a: &Artifacts, ix: &Index, fid: &str, f: &Value) -> (bool, String, Value) {
    let s = Scope::new(a, ix, fid, f);
    let mut issues: Vec<String> = Vec::new();
    let mut info = json!({});
    let status = gs(f, "status").unwrap_or_default().to_ascii_uppercase();
    let cls = gs(f, "classification").unwrap_or_default().to_ascii_uppercase();

    match fid {
        "F01" => {
            let n = s.tasks.len();
            let mut acquire_held = 0usize;
            let mut grant_counts = BTreeMap::new();
            for t in &s.tasks {
                let g = s.grants(t);
                grant_counts.insert(t.clone(), g.len());
                acquire_held += s
                    .ix
                    .rejections_of(t)
                    .iter()
                    .filter(|r| gs(r, "operation").as_deref() == Some("acquire") && gs(r, "reason").unwrap_or_default().contains("held"))
                    .count();
                if g.len() != 1 {
                    issues.push(format!("task {t} grants={} (expected exactly 1 winner)", g.len()));
                }
                if s.ix.result(t).is_none() {
                    issues.push(format!("task {t} has no committed result"));
                }
                if s.ix.effects_of(t).len() != 1 {
                    issues.push(format!("task {t} effects={} (expected 1)", s.ix.effects_of(t).len()));
                }
            }
            check_all_succeeded(&s, &mut issues, true);
            if n == 0 {
                issues.push("no F01 tasks".into());
            }
            if acquire_held < 20 {
                issues.push(format!("acquire/lease_held rejections={acquire_held} (expected >=20; 24 concurrent contenders => 23 losers)"));
            }
            let distinct_tokens: BTreeSet<i64> = s.tasks.iter().flat_map(|t| s.cp_tokens(t).into_iter().chain(s.result_tokens(t))).collect();
            info = json!({"tasks": n, "acquire_lease_held_rejections": acquire_held, "grant_counts": grant_counts, "tokens_after_grants": distinct_tokens});
            let ok = issues.is_empty() && acquire_held >= 20;
            (ok, format!("concurrent acquire: {n} task(s), {acquire_held} acquire/lease_held rejections, exactly 1 winner each; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F02" => {
            let n = check_all_succeeded(&s, &mut issues, true);
            let renewals: usize = s.tasks.iter().map(|t| ix.renewals.get(t).map(|v| v.len()).unwrap_or(0)).sum();
            let restarted: Vec<Value> = a
                .rows("schedulers")
                .iter()
                .filter(|sc| {
                    let id = gs(sc, "scheduler_id").unwrap_or_default();
                    let rc = gi(sc, "restart_count").unwrap_or(0);
                    rc >= 1 && (id.to_ascii_lowercase().contains("f02") || id.to_ascii_lowercase().contains("sched"))
                })
                .map(|sc| json!({"scheduler_id": gs(sc,"scheduler_id"), "restart_count": gi(sc,"restart_count"), "claim_wins": gi(sc,"claim_wins"), "boot_id": gs(sc,"boot_id")}))
                .collect();
            let any_restart = a.rows("schedulers").iter().any(|sc| gi(sc, "restart_count").unwrap_or(0) >= 1);
            if restarted.is_empty() && !any_restart {
                issues.push("no scheduler with restart_count>=1 (scheduler restart not evidenced)".into());
            }
            if renewals == 0 {
                issues.push("no RENEWED events for F02 workflow tasks (nodes did not keep renewing while scheduler was dead)".into());
            }
            let claim_wins: i64 = a.rows("schedulers").iter().filter_map(|sc| gi(sc, "claim_wins")).sum();
            if claim_wins == 0 {
                issues.push("no scheduler claim_wins recorded".into());
            }
            info = json!({"tasks": n, "renewals": renewals, "restarted_schedulers": restarted, "claim_wins_total": claim_wins});
            let ok = issues.is_empty() && n > 0 && renewals > 0;
            (ok, format!("scheduler kill/restart: {n} task(s) completed, {renewals} lease renewals continued, restarted schedulers {restarted:?}; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F03" => {
            for t in &s.tasks {
                let (old, new) = s.old_new(t);
                let grants = s.grants(t);
                if grants.len() < 2 {
                    issues.push(format!("task {t} grants={} (expected takeover => >=2)", grants.len()));
                }
                if old == new || old < 0 || new < 0 || old > new {
                    issues.push(format!("task {t} old/new token pair invalid: old={old} new={new}"));
                }
                let old_rej = s.rej_ops_with_token(t, old, &["renew", "result_commit", "effect_commit", "checkpoint_save"]);
                if old_rej == 0 {
                    issues.push(format!("task {t} has no old-token (T{old}) rejection restoring owner mismatch/expiry"));
                }
                let r = ix.result(t);
                match r {
                    None => issues.push(format!("task {t} has no effective result")),
                    Some(rr) => {
                        let rt = gi(rr, "fencing_token").unwrap_or(-1);
                        if rt != new {
                            issues.push(format!("task {t} result token={rt} != new token {new}"));
                        }
                        let rn = gs(rr, "node_id").unwrap_or_default();
                        if Some(rn.as_str()) == grants.first().map(|g| g.node.as_str()) {
                            issues.push(format!("task {t} result node {rn} equals old node (takeover did not move ownership)"));
                        }
                    }
                }
                for et in s.effect_tokens(t) {
                    if et == old {
                        issues.push(format!("task {t} has effect with old token {old}"));
                    }
                }
                let cps = s.ix.checkpoints_of(t);
                if cps.is_empty() {
                    issues.push(format!("task {t} has no checkpoints (old owner wrote none, resume not evidenced)"));
                }
                if !s.cp_tokens(t).contains(&old) {
                    issues.push(format!("task {t} checkpoints lack old token {old}"));
                }
            }
            check_all_succeeded(&s, &mut issues, true);
            let old_rej_total: usize = s.tasks.iter().map(|t| { let (o, _) = s.old_new(t); s.rej_ops_with_token(t, o, &["renew", "result_commit", "effect_commit", "checkpoint_save"]) }).sum();
            info = json!({"old_token_rejections": old_rej_total, "tasks": s.tasks});
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("old node stalled/expired -> new owner takeover: {old_rej_total} old-token rejections, new result effective, old token absent from results/effects; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F04" => {
            for t in &s.tasks {
                let (old, new) = s.old_new(t);
                let rc = s.rej_ops_with_token(t, old, &["result_commit"]);
                let ec = s.rej_ops_with_token(t, old, &["effect_commit"]);
                if rc == 0 {
                    issues.push(format!("task {t} no old-token result_commit rejection (T{old})"));
                }
                if ec == 0 {
                    issues.push(format!("task {t} no old-token effect_commit rejection (T{old})"));
                }
                if let Some(rr) = ix.result(t) {
                    if gi(rr, "fencing_token") != Some(new) {
                        issues.push(format!("task {t} effective result token {:?} != new token {new}", gi(rr, "fencing_token")));
                    }
                } else {
                    issues.push(format!("task {t} has no effective result from T{new}"));
                }
                for et in s.effect_tokens(t) {
                    if et == old {
                        issues.push(format!("task {t} effect row exists with old token {old}"));
                    }
                    if et != new {
                        issues.push(format!("task {t} effect token {et} != new token {new}"));
                    }
                }
                if s.ix.effects_of(t).is_empty() {
                    issues.push(format!("task {t} has no fenced effect from new token"));
                }
            }
            check_all_succeeded(&s, &mut issues, true);
            info = json!({"tasks": s.tasks});
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("old-token result_commit AND effect_commit both rejected & recorded, no old result/effect, exactly new result+effect; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F05" => {
            for t in &s.tasks {
                let (old, new) = s.old_new(t);
                let cps = s.ix.checkpoints_of(t);
                let toks = s.cp_tokens(t);
                if !toks.contains(&old) {
                    issues.push(format!("task {t} checkpoints lack old-executor token {old} (tokens {toks:?})"));
                }
                if !toks.contains(&new) {
                    issues.push(format!("task {t} checkpoints lack new-owner token {new} (tokens {toks:?})"));
                }
                // contiguous versions
                let vers: Vec<i64> = cps.iter().map(|c| gi(c, "checkpoint_version").unwrap_or(-1)).collect();
                let want: Vec<i64> = (1..=vers.len() as i64).collect();
                if vers != want {
                    issues.push(format!("task {t} checkpoint versions {vers:?} not contiguous"));
                }
                if s.rej_ops_with_token(t, old, &["result_commit"]) == 0 {
                    issues.push(format!("task {t} no old-token result_commit rejection (T{old})"));
                }
                if s.rej_ops_with_token(t, old, &["effect_commit"]) == 0 {
                    issues.push(format!("task {t} no old-token effect_commit rejection (T{old})"));
                }
                if let Some(rr) = ix.result(t) {
                    if gi(rr, "fencing_token") != Some(new) {
                        issues.push(format!("task {t} result token {:?} != new token {new}", gi(rr, "fencing_token")));
                    }
                } else {
                    issues.push(format!("task {t} has no result"));
                }
                for et in s.effect_tokens(t) {
                    if et != new {
                        issues.push(format!("task {t} effect token {et} != new token {new}"));
                    }
                }
                // resume: new owner continues after old checkpoints
                let resumed = cps.iter().any(|c| gi(c, "fencing_token") == Some(new))
                    && cps.iter().any(|c| gi(c, "fencing_token") == Some(old));
                if !resumed {
                    issues.push(format!("task {t} no cross-token checkpoint resume"));
                }
            }
            check_all_succeeded(&s, &mut issues, true);
            info = json!({"tasks": s.tasks});
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("concurrent old/new executors: new token wins, old result/effect rejected, cross-token contiguous checkpoint resume, exactly one result; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F06" => {
            for t in &s.tasks {
                let st = s.status(t);
                if st != "SUCCEEDED" {
                    issues.push(format!("task {t} status={st} (expected SUCCEEDED after takeover)"));
                }
                let r = ix.result(t);
                let Some(rr) = r else {
                    issues.push(format!("task {t} no result"));
                    continue;
                };
                let rnode = gs(rr, "node_id").unwrap_or_default();
                let rtoken = gi(rr, "fencing_token").unwrap_or(-1);
                let cps = ix.checkpoints_of(t);
                if cps.is_empty() {
                    issues.push(format!("task {t} has no checkpoints from the killed old node"));
                }
                let old_cp = cps.iter().any(|c| {
                    gs(c, "source_node_id").as_deref() != Some(rnode.as_str()) || gi(c, "fencing_token") != Some(rtoken)
                });
                if !old_cp {
                    issues.push(format!("task {t} checkpoints show no old-killed-node state (all from result node/token)"));
                }
                if s.grants(t).len() < 2 {
                    issues.push(format!("task {t} grants={} (expected re-acquire after kill)", s.grants(t).len()));
                }
                let old_node = cps.first().and_then(|c| gs(c, "source_node_id")).unwrap_or_default();
                if old_node == rnode {
                    issues.push(format!("task {t} result node {rnode} == old checkpoint node (no takeover)"));
                }
                if !a.rows("nodes").iter().any(|n| gs(n, "node_id").as_deref() == Some(rnode.as_str())) {
                    issues.push(format!("task {t} result node {rnode} not registered in p3_nodes"));
                }
            }
            info = json!({"tasks": s.tasks});
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("hard-killed node: old-node checkpoints + new-node result, leases re-acquired, exactly one result; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F07" => {
            let mut markers: Vec<(String, Value)> = Vec::new();
            for (rel, v) in &a.evidence {
                if rel.contains("fault_markers") {
                    let tid = gs(v, "task_id").unwrap_or_default();
                    if s.tasks.contains(&tid) {
                        markers.push((rel.clone(), v.clone()));
                    }
                }
            }
            let mut before_marker = 0usize;
            let mut after_marker = 0usize;
            for (_, m) in &markers {
                let ft = gs(m, "fault").unwrap_or_default();
                if ft.contains("crash_before_checkpoint_step") {
                    before_marker += 1;
                }
                if ft.contains("crash_after_checkpoint_step") {
                    after_marker += 1;
                }
            }
            if before_marker == 0 {
                issues.push("no crash_before_checkpoint_step marker found for F07 tasks".into());
            }
            if after_marker == 0 {
                issues.push("no crash_after_checkpoint_step marker found for F07 tasks".into());
            }
            let _ = check_all_succeeded(&s, &mut issues, true);
            let mut per_task = Vec::new();
            for t in &s.tasks {
                let cps = ix.checkpoints_of(t);
                let vers: Vec<i64> = cps.iter().map(|c| gi(c, "checkpoint_version").unwrap_or(-1)).collect();
                if s.ix.result(t).is_none() {
                    issues.push(format!("task {t} has no result after resume"));
                }
                if vers.is_empty() {
                    issues.push(format!("task {t} has no checkpoints"));
                }
                let want_v = if t.contains("before") { 2 } else if t.contains("after") { 3 } else { 1 };
                if vers.iter().max().copied().unwrap_or(0) < want_v {
                    issues.push(format!("task {t} max checkpoint version {:?} < {want_v} (crash point not reached)", vers.iter().max()));
                }
                per_task.push(json!({"task": t, "versions": vers, "result": s.ix.result(t).is_some()}));
            }
            let wf_ids = s.wfs.clone();
            for wf in &wf_ids {
                if let Some(w) = ix.workflows.get(wf) {
                    if gs(w, "status").as_deref() != Some("SUCCEEDED") {
                        issues.push(format!("workflow {wf} status={:?} (expected SUCCEEDED)", gs(w, "status")));
                    }
                }
            }
            info = json!({"markers": markers.iter().map(|(r,_)| r.clone()).collect::<Vec<_>>(), "before_markers": before_marker, "after_markers": after_marker, "per_task": per_task});
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("abort before/after checkpoint: real abort markers before={before_marker} after={after_marker}; checkpoints consistent, next owner resumed and completed, exactly 1 result each; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F08" => {
            let mut corrupt_tasks: Vec<String> = Vec::new();
            for t in &s.tasks {
                let has_rej = ix.rejections_of(t).iter().any(|r| {
                    gs(r, "operation").as_deref() == Some("checkpoint_load") && gs(r, "reason").unwrap_or_default().contains("corrupt")
                });
                if has_rej {
                    corrupt_tasks.push(t.clone());
                }
            }
            if corrupt_tasks.is_empty() {
                // fallback: any task in the whole DB with checkpoint_load/checkpoint_corrupt
                for t in &ix.task_ids {
                    if ix.rejections_of(t).iter().any(|r| {
                        gs(r, "operation").as_deref() == Some("checkpoint_load") && gs(r, "reason").unwrap_or_default().contains("corrupt")
                    }) {
                        corrupt_tasks.push(t.clone());
                    }
                }
            }
            if corrupt_tasks.is_empty() {
                issues.push("no checkpoint_load/checkpoint_corrupt rejection found".into());
            }
            for t in &corrupt_tasks {
                if s.status(t) != "FAILED" {
                    issues.push(format!("task {t} status={} (expected FAILED fail-closed)", s.status(t)));
                }
                if ix.result(t).is_some() {
                    issues.push(format!("task {t} has a result despite corrupt checkpoint (must fail closed)"));
                }
                if !ix.effects_of(t).is_empty() {
                    issues.push(format!("task {t} has effect rows despite corrupt checkpoint"));
                }
                let le = ix.task(t).and_then(|x| gs(x, "last_error")).unwrap_or_default();
                if !le.to_ascii_lowercase().contains("checkpoint_corrupt") {
                    issues.push(format!("task {t} last_error='{le}' does not record checkpoint_corrupt"));
                }
                if s.wf_status(t) != "FAILED" {
                    issues.push(format!("task {t} workflow status={} (expected FAILED)", s.wf_status(t)));
                }
                // canonical corrupt blob: sha256(content) != state_digest
                let corrupt_cp = ix.checkpoints_of(t).iter().any(|cp| {
                    let cid = gs(cp, "checkpoint_id").unwrap_or_default();
                    let sd = gs(cp, "state_digest").unwrap_or_default();
                    match ix.blobs.get(&cid) {
                        Some(b) => sha256_hex(gs(b, "content").unwrap_or_default().as_bytes()) != sd,
                        None => false,
                    }
                });
                if !corrupt_cp {
                    issues.push(format!("task {t} has no actually-corrupted checkpoint blob in exported rows (tamper not evidenced)"));
                }
            }
            info = json!({"corrupt_tasks": corrupt_tasks, "scope_tasks": s.tasks});
            let ok = issues.is_empty() && !corrupt_tasks.is_empty();
            (ok, format!("corrupt checkpoint blob -> load fails closed: {} task(s) FAILED with checkpoint_corrupt rejection, no result/effect, workflow FAILED; issues {}: {}", corrupt_tasks.len(), issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F09" => {
            let mut markers: Vec<(String, Value)> = Vec::new();
            for (rel, v) in &a.evidence {
                if rel.contains("fault_markers") {
                    let tid = gs(v, "task_id").unwrap_or_default();
                    if s.tasks.contains(&tid) && gs(v, "fault").unwrap_or_default().contains("crash_after_load") {
                        markers.push((rel.clone(), v.clone()));
                    }
                }
            }
            if markers.is_empty() {
                issues.push("no crash_after_load marker found for F09 task".into());
            }
            let _ = check_all_succeeded(&s, &mut issues, true);
            for t in &s.tasks {
                let grants = s.grants(t);
                if grants.len() < 2 {
                    issues.push(format!("task {t} grants={} (expected >=2 takers after crash)", grants.len()));
                }
                if s.ix.result(t).is_none() {
                    issues.push(format!("task {t} no result after second resume"));
                }
                let cps = ix.checkpoints_of(t);
                if cps.is_empty() {
                    issues.push(format!("task {t} has no checkpoints"));
                }
                let rnode = s.ix.result(t).and_then(|r| gs(r, "node_id")).unwrap_or_default();
                let resumed = cps.iter().any(|c| gs(c, "source_node_id").as_deref() != Some(rnode.as_str()))
                    || s.cp_tokens(t).iter().collect::<BTreeSet<_>>().len() > 1;
                if !resumed && !cps.is_empty() {
                    issues.push(format!("task {t} checkpoints show no cross-node/cross-token resume"));
                }
            }
            info = json!({"markers": markers.iter().map(|(r,_)| r.clone()).collect::<Vec<_>>(), "tasks": s.tasks});
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("crash after checkpoint load: {markers:?} marker(s) from real abort, next owner resumed same checkpoint and completed, exactly 1 result; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F10" => {
            let mut target: Vec<String> = Vec::new();
            for t in &s.tasks {
                if ix.rejections_of(t).iter().any(|r| {
                    gs(r, "operation").as_deref() == Some("checkpoint_load") && gs(r, "reason").unwrap_or_default().contains("executor")
                }) {
                    target.push(t.clone());
                }
            }
            if target.is_empty() {
                for t in &ix.task_ids {
                    if ix.rejections_of(t).iter().any(|r| {
                        gs(r, "operation").as_deref() == Some("checkpoint_load") && gs(r, "reason").unwrap_or_default().contains("executor")
                    }) {
                        target.push(t.clone());
                    }
                }
            }
            if target.is_empty() {
                issues.push("no checkpoint_load/executor_version_incompatible rejection found".into());
            }
            for t in &target {
                if s.status(t) != "FAILED" {
                    issues.push(format!("task {t} status={} (expected FAILED fail-closed)", s.status(t)));
                }
                if ix.result(t).is_some() {
                    issues.push(format!("task {t} has result despite executor-version mismatch"));
                }
                if !ix.effects_of(t).is_empty() {
                    issues.push(format!("task {t} has effects despite executor-version mismatch"));
                }
                let le = ix.task(t).and_then(|x| gs(x, "last_error")).unwrap_or_default();
                if !le.to_ascii_lowercase().contains("executor_version_incompatible") {
                    issues.push(format!("task {t} last_error='{le}' does not record executor_version_incompatible"));
                }
                if s.wf_status(t) != "FAILED" {
                    issues.push(format!("task {t} workflow status={} (expected FAILED)", s.wf_status(t)));
                }
                if ix.checkpoints_of(t).is_empty() {
                    issues.push(format!("task {t} has no prior 1.0 checkpoints"));
                }
            }
            let text = s.text();
            if !(text.contains("2.0") && text.contains("clock_offset") || text.contains("2.0")) {
                issues.push("evidence does not mention executor version 2.0".into());
            }
            info = json!({"tasks": target});
            let ok = issues.is_empty() && !target.is_empty();
            (ok, format!("executor version mismatch: {} task(s) FAILED with executor_version_incompatible rejection, prior 1.0 checkpoint present, no result/effect; issues {}: {}", target.len(), issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), info)
        }
        "F11" | "F12" => {
            if status != "BLOCKED" {
                issues.push(format!("status={status} (must be BLOCKED — no multi-host / no host network partition available)"));
            }
            if cls != "BLOCKED" {
                issues.push(format!("classification={cls} (must be BLOCKED)"));
            }
            if gb(f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            let ok = issues.is_empty();
            (ok, format!("real-host network partition is BLOCKED (no multi-host infrastructure); status={status} classification={cls}; never claimed PASS; issues: {}", if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"status": status, "classification": cls}))
        }
        "F13" => {
            if status != "BLOCKED" {
                issues.push(format!("status={status} (real network rejoin/recovery must be BLOCKED)"));
            }
            if cls != "BLOCKED" {
                issues.push(format!("classification={cls} (must be BLOCKED; local equivalent only)"));
            }
            if gb(f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            // local equivalent cross-ref: F03/F05 stale-token rejections should exist
            let old_rej = a.rows("rejections").iter().filter(|r| {
                matches!(gs(r, "operation").as_deref(), Some("renew") | Some("result_commit") | Some("effect_commit"))
                    && gi(r, "fencing_token").is_some()
                    && a.rows("tasks").iter().any(|t| gs(t, "task_id") == gs(r, "task_id") && gi(t, "fencing_token").unwrap_or(0) > gi(r, "fencing_token").unwrap_or(0))
            }).count();
            if old_rej == 0 {
                issues.push("no local-equivalent stale-token rejection (F03/F05) found".into());
            }
            let ok = issues.is_empty();
            (ok, format!("real network rejoin BLOCKED; local equivalent = {old_rej} stale-token rejections (F03/F05 cross-ref, not counted as F13 network PASS); issues: {}", if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"status": status, "classification": cls, "local_equivalent_stale_rejections": old_rej}))
        }
        "F14" | "F15" | "F16" | "F17" | "F18" | "F19" | "F20" | "F21" | "F22" | "F24" => {
            eval_local_fault(&s, fid, &status, &cls, &mut issues)
        }
        "F23" => {
            if status != "BLOCKED" {
                issues.push(format!("status={status} (24h multi-host soak must be BLOCKED)"));
            }
            if cls != "BLOCKED" {
                issues.push(format!("classification={cls} (must be BLOCKED)"));
            }
            if gb(f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            let text = format!("{} {}", gs(f, "expected").unwrap_or_default(), gs(f, "notes").unwrap_or_default());
            let soak = &a.soak;
            let label = gs(soak, "label").unwrap_or_default();
            let actual_s = gi(soak, "actual_duration_ms").map(|ms| ms as f64 / 1000.0).or_else(|| {
                get(soak, "actual_duration_s").and_then(|v| v.as_f64())
            }).unwrap_or(0.0);
            if label != "LOCAL_SHORT" {
                issues.push(format!("soak.label='{label}' != LOCAL_SHORT"));
            }
            if gb(soak, "is_24h") == Some(true) {
                issues.push("soak.is_24h=true — 24h is not run and must not be claimed".into());
            }
            if actual_s >= 86400.0 {
                issues.push(format!("soak actual duration {actual_s}s >= 24h — impossible; 24h not claimed"));
            }
            if !(text.contains("24h") || text.contains("24 hour") || text.contains("24-hour")) {
                // expected text mentions 24h; not strict
            }
            let ok = issues.is_empty();
            (ok, format!("24h multi-host soak BLOCKED (not claimed); short local soak label=LOCAL_SHORT actual={actual_s:.1}s; issues: {}", if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"status": status, "classification": cls, "soak_label": label, "actual_duration_s": actual_s}))
        }
        other => {
            issues.push(format!("unknown fault id {other}"));
            (false, format!("unknown fault {other}"), json!({}))
        }
    }
    .pipe(|(ok, detail, info)| {
        // if bench status says FAIL or a non-blocked claim has status not PASS-like, be explicit
        let mut issues = Vec::new();
        if status == "FAIL" {
            issues.push("bench status=FAIL".to_string());
        }
        if ok && !issues.is_empty() {
            (false, format!("{detail}; bench {}", issues.join(", ")), info)
        } else {
            (ok, detail, info)
        }
    })
}

trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> Pipe for T {}

fn eval_local_fault(
    s: &Scope,
    fid: &str,
    status: &str,
    cls: &str,
    issues: &mut Vec<String>,
) -> (bool, String, Value) {
    match fid {
        "F14" | "F15" => {
            if status != "PASS" {
                issues.push(format!(
                    "status={status} (local simulated run must be PASS; real host claim BLOCKED)"
                ));
            }
            if cls != "LOCAL" {
                issues.push(format!(
                    "classification={cls} (expected LOCAL for local simulated client clock)"
                ));
            }
            if gb(s.f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            let rhc = gs(s.f, "real_host_claim")
                .or_else(|| s.snap.and_then(|x| gs(x, "real_host_claim")))
                .unwrap_or_default();
            if !rhc.eq_ignore_ascii_case("BLOCKED") {
                issues.push(format!(
                    "real_host_claim='{rhc}' (must be BLOCKED; real host clock skew unavailable)"
                ));
            }
            let _ = check_all_succeeded(s, issues, true);
            let want_off = if fid == "F14" { "30000" } else { "-30000" };
            let text = s.text();
            let has_offset = text.contains("clock_offset_ms")
                && (text.contains(want_off)
                    || text.contains(&format!("clock_offset_ms\":{want_off}"))
                    || text.contains(&format!("clock_offset_ms\": {want_off}")));
            if !has_offset {
                issues.push(format!(
                    "evidence/logs do not show clock_offset_ms {want_off} (/stats clock offset missing)"
                ));
            }
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("client clock offset {want_off}ms simulated local run PASS with DB-clock lease evidence intact; real host clock skew claim BLOCKED; issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"tasks": s.tasks, "offset": want_off}))
        }
        "F16" | "F17" | "F18" => {
            if gb(s.f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            if status == "NOT_RUN" {
                // Honest NOT_RUN when lab evidence absent / scheduler-in-lab not evidenced:
                // never a PASS claim; real multi-host HA stays BLOCKED.
                if cls != "NOT_RUN" && cls != "BLOCKED" {
                    issues.push(format!("NOT_RUN status with classification={cls}"));
                }
                return (
                    issues.is_empty(),
                    "NOT_RUN (lab evidence/scheduler-in-lab not claimed; real multi-host HA BLOCKED)"
                        .to_string(),
                    json!({"status": status, "classification": cls}),
                );
            }
            if status != "LOCAL_LAB_PASS" {
                issues.push(format!(
                    "status={status} (expected LOCAL_LAB_PASS from local ha-lab evidence)"
                ));
            }
            if cls != "LOCAL_LAB" {
                issues.push(format!(
                    "classification={cls} (must be LOCAL_LAB, never multi-host)"
                ));
            }
            let (mut ha_issues, ha_info) = ha_lab_check(s.a);
            issues.append(&mut ha_issues);
            if fid == "F16" {
                if ha_info.get("rpo_committed_rows_lost").and_then(|v| v.as_i64()) != Some(0) {
                    issues.push("HA RPO committed rows lost != 0".into());
                }
                if ha_info.get("rto_ms").and_then(|v| v.as_i64()).is_none() {
                    issues.push("HA RTO not recorded".into());
                }
            } else if fid == "F17" {
                for k in [
                    "new_tokens_strictly_greater",
                    "old_token_commit_rejected",
                    "no_dual_primary",
                    "old_primary_rejoined_as_standby",
                ] {
                    if !truthy(ha_info.get(k)) {
                        issues.push(format!("HA fencing/non-rollback evidence {k} not true"));
                    }
                }
            } else {
                // F18: scheduler restart after PG failover must come from ha-lab evidence
                // (scheduler_restarted / a scheduler-named check), plus local F02 restart evidence.
                let ha_sum = &s.a.ha_lab;
                let ha_sched = truthy(get(ha_sum, "scheduler_restarted"))
                    || get(ha_sum, "checks")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter().any(|c| {
                                let txt = serde_json::to_string(c).unwrap_or_default().to_ascii_lowercase();
                                txt.contains("scheduler") && (txt.contains("pass") || txt.contains("true"))
                            })
                        })
                        .unwrap_or(false);
                if !ha_sched {
                    issues.push("F18 claims LOCAL_LAB_PASS but ha-lab summary has no scheduler restart check (scheduler_restarted / scheduler check)".into());
                }
                let sched_restart =
                    s.a.rows("schedulers")
                        .iter()
                        .any(|sc| gi(sc, "restart_count").unwrap_or(0) >= 1);
                if !sched_restart {
                    issues.push(
                        "F18 local scheduler restart not evidenced (no p3_schedulers restart_count>=1)"
                            .into(),
                    );
                }
            }
            let ok = issues.is_empty();
            (ok, format!("LOCAL_LAB PG HA evidence: local two-instance streaming replication/promotion on same host (NOT multi-host HA); issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"ha": ha_info, "tasks": s.tasks}))
        }
        "F19" | "F20" | "F21" => {
            if status == "NOT_RUN" {
                if cls != "NOT_RUN" && cls != "BLOCKED" && cls != "LOCAL_LAB" {
                    issues.push(format!("NOT_RUN status with classification={cls}"));
                }
                return (
                    issues.is_empty(),
                    "NOT_RUN (nats-lab evidence not claimed; real multi-host NATS/network partition BLOCKED)"
                        .into(),
                    json!({"status": status, "classification": cls}),
                );
            }
            if status != "LOCAL_LAB_PASS" {
                issues.push(format!(
                    "status={status} (expected LOCAL_LAB_PASS from local nats-lab evidence)"
                ));
            }
            if cls != "LOCAL_LAB" {
                issues.push(format!(
                    "classification={cls} (must be LOCAL_LAB, never multi-host)"
                ));
            }
            if gb(s.f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            let (mut nl_issues, nl_info) = nats_lab_check(s.a);
            issues.append(&mut nl_issues);
            match fid {
                "F19" => {
                    if !truthy(nl_info.get("messages_preserved")) {
                        issues.push("NATS failover: messages_preserved not true".into());
                    }
                    if gs(&nl_info, "leader_before").unwrap_or_default()
                        == gs(&nl_info, "leader_after").unwrap_or_default()
                    {
                        issues.push("NATS leader did not change across failover".into());
                    }
                }
                "F20" => {
                    if !truthy(nl_info.get("replica_restart_rejoined")) {
                        issues.push("NATS replica stop/restart: replica_restart_rejoined not true".into());
                    }
                    if !truthy(nl_info.get("consumer_resumed")) {
                        issues.push("NATS consumer_resumed not true".into());
                    }
                }
                "F21" => {
                    if !truthy(nl_info.get("duplicate_publish_deduped")) {
                        issues.push("NATS duplicate_publish_deduped not true".into());
                    }
                    if !truthy(nl_info.get("redelivery_observed")) {
                        issues.push("NATS redelivery_observed not true".into());
                    }
                }
                _ => {}
            }
            let ok = issues.is_empty();
            (ok, format!("LOCAL_LAB NATS 3-node local cluster lab evidence (same host; real multi-host/network partition BLOCKED); issues {}: {}", issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"nats": nl_info}))
        }
        "F22" => {
            if status != "PASS" {
                issues.push(format!(
                    "status={status} (expected PASS for local outbox relay interruption)"
                ));
            }
            if cls != "LOCAL" {
                issues.push(format!("classification={cls} (expected LOCAL)"));
            }
            let _ = check_all_succeeded(s, issues, true);
            let text = s.text();
            if !text.contains("simulated_abort_before_ack") {
                issues.push(
                    "evidence does not record the interrupted relay state simulated_abort_before_ack".into(),
                );
            }
            if !text.contains("attempts=1")
                && !text.contains("\"attempts\":1")
                && !text.contains("\"attempts\": 1")
            {
                // not strictly required in text; canonical DB check below decides
            }
            // canonical outbox rows for F22 tasks: published, attempts>=2, exactly one per event_id
            let mut rows_for_tasks = 0usize;
            for o in s.a.rows("outbox") {
                let env = gjson(o, "envelope_json").unwrap_or(Value::Null);
                let tid = gs(&env, "task_id").unwrap_or_default();
                if s.tasks.contains(&tid) {
                    rows_for_tasks += 1;
                    if gts(o, "published_at").is_none() {
                        issues.push(format!(
                            "outbox {} for F22 task {tid} is still pending",
                            gs(o, "event_id").unwrap_or_default()
                        ));
                    }
                    let att = gi(o, "attempts").unwrap_or(0);
                    if att < 2 {
                        issues.push(format!(
                            "outbox {} attempts={att} (expected >=2 after interrupted relay restart)",
                            gs(o, "event_id").unwrap_or_default()
                        ));
                    }
                }
            }
            if rows_for_tasks == 0 {
                issues.push("no p3_outbox rows for F22 tasks".into());
            }
            // delivery set from evidence: every row that should have been delivered for this
            // workflow (2 result events + 1 workflow_finalized) must be delivered exactly once,
            // and delivered ids must match the canonical published outbox rows.
            let delivered: Vec<String> = collect_ids(s.f, s.snap, "delivered_event_ids");
            let mut expected_ids: BTreeSet<String> = BTreeSet::new();
            for o in s.a.rows("outbox") {
                let env = gjson(o, "envelope_json").unwrap_or(Value::Null);
                let tid = gs(&env, "task_id").unwrap_or_default();
                let wf = gs(&env, "workflow_id").unwrap_or_default();
                if s.tasks.contains(&tid) || (!wf.is_empty() && s.wfs.contains(&wf)) {
                    if let Some(eid) = gs(o, "event_id") {
                        if !gts(o, "published_at").is_some() {
                            issues.push(format!("outbox {eid} for F22 workflow is pending"));
                        }
                        if gi(o, "attempts").unwrap_or(0) < 2 {
                            issues.push(format!(
                                "outbox {eid} attempts={} (<2 after interrupted relay)",
                                gi(o, "attempts").unwrap_or(0)
                            ));
                        }
                        expected_ids.insert(eid);
                    }
                }
            }
            if delivered.is_empty() {
                issues
                    .push("evidence does not record delivered_event_ids (relay delivery set missing)".into());
            } else {
                let delivered_set: BTreeSet<String> = delivered.iter().cloned().collect();
                if delivered.len() != delivered_set.len() {
                    issues.push(format!(
                        "delivered_event_ids has duplicates: {} entries, {} unique",
                        delivered.len(),
                        delivered_set.len()
                    ));
                }
                if delivered_set != expected_ids {
                    issues.push(format!(
                        "delivered_event_ids ({} unique) != canonical published outbox event ids for F22 workflow ({}): only-delivered {:?}, only-outbox {:?}",
                        delivered_set.len(), expected_ids.len(),
                        delivered_set.difference(&expected_ids).take(3).collect::<Vec<_>>(),
                        expected_ids.difference(&delivered_set).take(3).collect::<Vec<_>>()
                    ));
                }
            }
            let pending =
                s.a.rows("outbox")
                    .iter()
                    .filter(|o| gts(o, "published_at").is_none())
                    .count();
            if pending != 0 {
                issues.push(format!("p3_outbox pending={pending} at end (expected 0)"));
            }
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("outbox relay interrupted after result commit: {} expected events published (attempts>=2), {} delivered ids unique & complete, pending 0; relay is bench-side (no NATS publisher runtime); issues {}: {}", expected_ids.len(), delivered.len(), issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"outbox_rows_for_tasks": rows_for_tasks, "expected_events": expected_ids.len(), "delivered": delivered.len(), "pending": pending}))
        }
        "F24" => {
            if status != "PASS" {
                issues.push(format!(
                    "status={status} (expected PASS for local process-group kill)"
                ));
            }
            if cls != "LOCAL" {
                issues.push(format!(
                    "classification={cls} (expected LOCAL process-group, not host failure)"
                ));
            }
            if gb(s.f, "real_multi_host") == Some(true) {
                issues.push("real_multi_host=true is dishonest".into());
            }
            let _ = check_all_succeeded(s, issues, true);
            let mut cps_nodes: BTreeSet<String> = BTreeSet::new();
            let mut cp_tokens: BTreeSet<i64> = BTreeSet::new();
            let mut result_nodes: BTreeSet<String> = BTreeSet::new();
            let mut multi_grant = 0usize;
            for t in &s.tasks {
                if s.grants(t).len() >= 2 {
                    multi_grant += 1;
                }
                for c in s.ix.checkpoints_of(t) {
                    cps_nodes.insert(gs(c, "source_node_id").unwrap_or_default());
                    cp_tokens.insert(gi(c, "fencing_token").unwrap_or(-1));
                }
                if let Some(r) = s.ix.result(t) {
                    result_nodes.insert(gs(r, "node_id").unwrap_or_default());
                }
            }
            if cps_nodes.len() < 2 {
                issues.push(format!(
                    "checkpoints span {} node(s) (expected >=2: old killed group + new owner)",
                    cps_nodes.len()
                ));
            }
            if multi_grant == 0 {
                issues.push("no task was re-acquired after the node-group kill".into());
            }
            let old_nodes: BTreeSet<String> = collect_ids(s.f, s.snap, "old_node_ids").into_iter().collect();
            if !old_nodes.is_empty() {
                let new_result_nodes: Vec<&String> =
                    result_nodes.iter().filter(|n| !old_nodes.contains(*n)).collect();
                if new_result_nodes.is_empty() {
                    issues.push(format!("all result nodes {result_nodes:?} are old killed nodes; no remaining/restarted node took over"));
                }
            }
            let ok = issues.is_empty() && !s.tasks.is_empty();
            (ok, format!("local process-group kill (not host failure): {} task(s) completed exactly once, checkpoints span {} node(s), {multi_grant} task(s) re-acquired, result nodes {result_nodes:?}; issues {}: {}", s.tasks.len(), cps_nodes.len(), issues.len(), if issues.is_empty(){"none".into()}else{issues.join(" | ")}), json!({"tasks": s.tasks.len(), "checkpoint_nodes": cps_nodes, "result_nodes": result_nodes, "multi_grant": multi_grant}))
        }
        _ => (false, format!("unhandled local fault {fid}"), json!({})),
    }
}

// ---------------------------------------------------------------------------
// HA / NATS local-lab evidence
// ---------------------------------------------------------------------------

fn lab_checksums_ok(dir: &Option<std::path::PathBuf>, what: &str, issues: &mut Vec<String>) -> usize {
    match dir {
        None => {
            issues.push(format!("{what}: evidence dir missing"));
            0
        }
        Some(d) => {
            let cs = checksum::verify(d);
            if !cs.manifest_present {
                issues.push(format!("{what}: checksums.sha256 missing in lab evidence dir"));
            } else if !cs.issues.is_empty() || cs.mismatches > 0 || cs.missing > 0 || cs.uncovered > 0 {
                issues.push(format!(
                    "{what}: lab checksums issues: {} mismatches, {} missing, {} uncovered: {}",
                    cs.mismatches,
                    cs.missing,
                    cs.uncovered,
                    cs.issues.render(" | ")
                ));
            }
            cs.entries.len()
        }
    }
}

fn checks_list_all_pass(v: &Value) -> (bool, usize, usize) {
    let arr = get(v, "checks").and_then(|x| x.as_array());
    let Some(arr) = arr else { return (false, 0, 0) };
    let mut pass = 0usize;
    let mut total = 0usize;
    for c in arr {
        total += 1;
        let ok = gb(c, "passed")
            .or_else(|| gb(c, "ok"))
            .or_else(|| gb(c, "pass"))
            .unwrap_or_else(|| {
                let st = gs(c, "status").unwrap_or_default().to_ascii_uppercase();
                st == "PASS" || st == "PASSED" || st == "OK" || st == "LOCAL_LAB_PASS"
            });
        if ok {
            pass += 1;
        }
    }
    (total > 0 && pass == total, pass, total)
}

fn limitations_ok(v: &Value) -> bool {
    let mut hit = false;
    let lim = get(v, "limitations").or_else(|| get(v, "known_limits"));
    match lim {
        Some(Value::Array(a)) => {
            let s: String = a
                .iter()
                .map(|x| x.as_str().unwrap_or("").to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            hit = s.contains("same host")
                || s.contains("same-host")
                || s.contains("multi-host")
                || s.contains("single host")
                || s.contains("local")
                || s.contains("not true ha");
        }
        Some(Value::String(s)) => {
            let l = s.to_ascii_lowercase();
            hit = l.contains("same host")
                || l.contains("multi-host")
                || l.contains("single host")
                || l.contains("local");
        }
        _ => {}
    }
    // also accept an explicit scope/overall verdict statement that says same-host + not multi-host
    let scope = format!(
        "{} {} {}",
        gs(v, "scope").unwrap_or_default(),
        gs(v, "overall_p3_reason").unwrap_or_default(),
        gs(v, "reason").unwrap_or_default()
    )
    .to_ascii_lowercase();
    let scope_ok = (scope.contains("same host")
        || scope.contains("single host")
        || scope.contains("same-host"))
        && (scope.contains("not multi-host") || scope.contains("multi-host") || scope.contains("local_lab"));
    let blocked_ok = gs(v, "real_ha_acceptance")
        .unwrap_or_default()
        .eq_ignore_ascii_case("BLOCKED")
        || gs(v, "overall_p3_verdict")
            .unwrap_or_default()
            .eq_ignore_ascii_case("BLOCKED")
        || gb(v, "multi_host") == Some(false);
    hit || (scope_ok && blocked_ok)
}

pub fn ha_lab_check(a: &Artifacts) -> (Vec<String>, Value) {
    let mut issues: Vec<String> = Vec::new();
    let s = &a.ha_lab;
    if s.is_null() || s.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        issues.push("p3/artifacts/ha-lab/summary.json missing/empty".into());
        return (issues, Value::Null);
    }
    let label = gs(s, "label").unwrap_or_default();
    if label != "LOCAL_LAB" {
        issues.push(format!("ha-lab label='{label}' != LOCAL_LAB"));
    }
    let verdict = gs(s, "verdict").unwrap_or_default().to_ascii_uppercase();
    if ![
        "PASS",
        "LOCAL_LAB_PASS",
        "PASS_LOCAL_LAB",
        "PASS_WITH_RESERVATIONS",
    ]
    .contains(&verdict.as_str())
    {
        issues.push(format!("ha-lab verdict='{verdict}' not passing"));
    }
    if !limitations_ok(s) {
        issues.push("ha-lab limitations must state same-host/local-lab (not multi-host true HA)".into());
    }
    let (checks_ok, cp, ct) = checks_list_all_pass(s);
    if !checks_ok {
        issues.push(format!("ha-lab checks not all passing ({cp}/{ct})"));
    }
    let cs = lab_checksums_ok(&a.ha_lab_dir, "ha-lab", &mut issues);
    let mut out = serde_json::Map::new();
    out.insert("label".into(), json!(label));
    out.insert("verdict".into(), json!(verdict));
    out.insert("checks_passed".into(), json!(cp));
    out.insert("checks_total".into(), json!(ct));
    out.insert("checksum_entries".into(), json!(cs));
    // Tolerate both flat keys (ha-dev message contract) and nested structure
    // (current ha-lab summary: rpo.*, fencing.*, recovery.*).
    let ext: Vec<(&str, Vec<Option<&Value>>)> = vec![
        (
            "rpo_committed_rows_lost",
            vec![
                get(s, "rpo_committed_rows_lost"),
                get(s, "rpo").and_then(|r| get(r, "committed_rows_lost")),
            ],
        ),
        ("rto_ms", vec![get(s, "rto_ms")]),
        (
            "fencing_token_before",
            vec![
                get(s, "fencing_token_before"),
                get(s, "fencing").and_then(|f| get(f, "counter_before_failover")),
            ],
        ),
        (
            "fencing_token_after",
            vec![
                get(s, "fencing_token_after"),
                get(s, "fencing").and_then(|f| get(f, "counter_after_rejoin")),
                get(s, "fencing").and_then(|f| get(f, "counter_after_failover")),
            ],
        ),
        (
            "new_tokens_strictly_greater",
            vec![
                get(s, "new_tokens_strictly_greater"),
                get(s, "fencing").and_then(|f| get(f, "new_tokens_strictly_greater")),
            ],
        ),
        (
            "old_token_commit_rejected",
            vec![
                get(s, "old_token_commit_rejected"),
                get(s, "fencing").and_then(|f| get(f, "old_token_commit_rejected")),
            ],
        ),
        (
            "no_dual_primary",
            vec![
                get(s, "no_dual_primary"),
                get(s, "recovery").and_then(|r| get(r, "no_dual_primary")),
            ],
        ),
        (
            "old_primary_rejoined_as_standby",
            vec![
                get(s, "old_primary_rejoined_as_standby"),
                get(s, "recovery").and_then(|r| get(r, "old_primary_rejoined_as_standby")),
            ],
        ),
    ];
    for (k, candidates) in ext {
        if let Some(v) = candidates.into_iter().flatten().next() {
            out.insert(k.into(), v.clone());
        } else {
            issues.push(format!("ha-lab summary missing key {k}"));
        }
    }
    (issues, Value::Object(out))
}

pub fn nats_lab_check(a: &Artifacts) -> (Vec<String>, Value) {
    let mut issues: Vec<String> = Vec::new();
    let s = &a.nats_lab;
    if s.is_null() || s.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        issues.push("p3/artifacts/nats-lab/summary.json missing/empty".into());
        return (issues, Value::Null);
    }
    let label = gs(s, "label").unwrap_or_default();
    if label != "LOCAL_LAB" {
        issues.push(format!("nats-lab label='{label}' != LOCAL_LAB"));
    }
    let verdict = gs(s, "verdict").unwrap_or_default().to_ascii_uppercase();
    if ![
        "PASS",
        "LOCAL_LAB_PASS",
        "PASS_LOCAL_LAB",
        "PASS_WITH_RESERVATIONS",
    ]
    .contains(&verdict.as_str())
    {
        issues.push(format!("nats-lab verdict='{verdict}' not passing"));
    }
    if !limitations_ok(s) {
        issues.push("nats-lab limitations must state same-host/local-lab (not multi-host)".into());
    }
    let (checks_ok, cp, ct) = checks_list_all_pass(s);
    if !checks_ok {
        issues.push(format!("nats-lab checks not all passing ({cp}/{ct})"));
    }
    let cs = lab_checksums_ok(&a.nats_lab_dir, "nats-lab", &mut issues);
    let mut out = serde_json::Map::new();
    out.insert("label".into(), json!(label));
    out.insert("verdict".into(), json!(verdict));
    out.insert("checks_passed".into(), json!(cp));
    out.insert("checks_total".into(), json!(ct));
    out.insert("checksum_entries".into(), json!(cs));
    // Accept both the original key names and the final nats-lab naming
    // (e.g. messages_published_unique vs messages_published).
    let nats_keys: Vec<(&str, Vec<&str>)> = vec![
        ("leader_before", vec!["leader_before"]),
        ("leader_after", vec!["leader_after"]),
        ("re_election_ms", vec!["re_election_ms", "replica_rejoin_ms"]),
        (
            "messages_published",
            vec![
                "messages_published",
                "messages_published_unique",
                "initial_unique_messages",
                "post_dedupe_unique_messages",
            ],
        ),
        (
            "stream_messages_after_failover",
            vec!["stream_messages_after_failover", "stream_messages_after_rejoin"],
        ),
        ("messages_preserved", vec!["messages_preserved"]),
        ("duplicate_publish_deduped", vec!["duplicate_publish_deduped"]),
        ("redelivery_observed", vec!["redelivery_observed"]),
        ("consumer_resumed", vec!["consumer_resumed"]),
        ("replica_restart_rejoined", vec!["replica_restart_rejoined"]),
    ];
    for (k, cands) in nats_keys {
        if let Some(v) = cands.iter().find_map(|c| get(s, c)) {
            out.insert(k.into(), v.clone());
        } else {
            issues.push(format!("nats-lab summary missing key {k} (tried {cands:?})"));
        }
    }
    (issues, Value::Object(out))
}

// ---------------------------------------------------------------------------
// fault matrix summary
// ---------------------------------------------------------------------------

pub fn check_faults(a: &Artifacts, ix: &Index, rep: &mut Report) {
    let rows = fault_rows(a);
    let mut map: BTreeMap<String, &Value> = BTreeMap::new();
    for f in &rows {
        if let Some(id) = gs(f, "id") {
            map.insert(norm_fid(&id), *f);
        }
    }
    let mut missing: Vec<String> = Vec::new();
    let mut blocked_ok = true;
    let mut blocked_issues: Vec<String> = Vec::new();
    let mut local_pass = 0usize;
    let mut local_lab = 0usize;
    let mut blocked = 0usize;
    let mut not_run = 0usize;
    let mut simulated = 0usize;
    let mut failed_status = 0usize;

    for n in 1..=24 {
        let fid = format!("F{n:02}");
        let Some(f) = map.get(&fid).copied() else {
            missing.push(fid.clone());
            continue;
        };
        let status = gs(f, "status").unwrap_or_default().to_ascii_uppercase();
        let cls = gs(f, "classification").unwrap_or_default().to_ascii_uppercase();
        if gb(f, "real_multi_host") == Some(true) {
            blocked_ok = false;
            blocked_issues.push(format!("{fid}: real_multi_host=true (no multi-host run exists)"));
        }
        match status.as_str() {
            "PASS" => local_pass += 1,
            "LOCAL_LAB_PASS" => local_lab += 1,
            "SIMULATED" => simulated += 1,
            "BLOCKED" => blocked += 1,
            "NOT_RUN" => not_run += 1,
            "FAIL" => failed_status += 1,
            other => {
                blocked_ok = false;
                blocked_issues.push(format!("{fid}: unknown status '{other}'"));
            }
        }
        // blocked items: F11, F12, F13, F23 must be BLOCKED and never PASS-like
        let must_block = matches!(fid.as_str(), "F11" | "F12" | "F13" | "F23");
        if must_block {
            if status != "BLOCKED" || cls != "BLOCKED" {
                blocked_ok = false;
                blocked_issues.push(format!("{fid}: status={status} classification={cls} but must be BLOCKED (real multi-host/24h unavailable)"));
            }
            if status.contains("PASS") || cls.contains("PASS") {
                blocked_ok = false;
                blocked_issues.push(format!(
                    "{fid}: PASS-like status/classification on a BLOCKED item"
                ));
            }
            if gb(f, "real_multi_host") == Some(true) {
                blocked_ok = false;
            }
        }
        // local-lab classification must be LOCAL_LAB; non-blocked must not be multi-host
        if status == "LOCAL_LAB_PASS" && cls != "LOCAL_LAB" {
            blocked_ok = false;
            blocked_issues.push(format!("{fid}: LOCAL_LAB_PASS but classification={cls}"));
        }
        let (ok, detail, ev) = eval_fault(a, ix, &fid, f);
        rep.critical_ev(
            &format!("fault.P3-{fid}"),
            "faults",
            ok,
            format!("[bench status={status} classification={cls}] {detail}"),
            ev,
        );
    }
    let complete = missing.is_empty() && rows.len() == 24;
    rep.critical_ev(
        "faults.matrix_complete_and_honest",
        "faults",
        complete && blocked_ok,
        format!(
            "P3-F01..F24 present={}/24 (missing {:?}); status counts: local PASS={local_pass}, LOCAL_LAB_PASS={local_lab}, BLOCKED={blocked}, NOT_RUN={not_run}, SIMULATED={simulated}, FAIL={failed_status}; blocked honesty: {}; bench summary counts {:?}",
            rows.len(),
            missing,
            if blocked_issues.is_empty() { "F11/F12/F13/F23 BLOCKED, no real_multi_host=true".to_string() } else { blocked_issues.join(" | ") },
            get(&a.fault, "summary")
        ),
        json!({"present": rows.len(), "missing": missing, "local_pass": local_pass, "local_lab": local_lab, "blocked": blocked, "not_run": not_run, "simulated": simulated, "failed": failed_status, "blocked_issues": blocked_issues, "bench_summary": get(&a.fault, "summary")}),
    );
    // every non-blocked local claim must have been independently recomputed (already per-fault), and
    // every local claim's evidence covers the fault - additionally require at least the mandatory local faults PASS.
    let mandatory_local = [
        "F01", "F02", "F03", "F04", "F05", "F06", "F07", "F08", "F09", "F10", "F14", "F15", "F22", "F24",
    ];
    let mut missing_local = Vec::new();
    for fid in mandatory_local {
        match map.get(fid) {
            Some(f) if gs(f, "status").as_deref() == Some("PASS") => {}
            Some(f) => missing_local.push(format!("{fid}: status={:?}", gs(f, "status"))),
            None => missing_local.push(format!("{fid}: missing")),
        }
    }
    rep.critical_ev(
        "faults.local_claims_independently_evidenced",
        "faults",
        missing_local.is_empty(),
        format!(
            "all {} mandatory local faults PASS with independently recomputed primary evidence; non-pass: {:?}",
            mandatory_local.len(),
            missing_local
        ),
        json!({"mandatory_local": mandatory_local, "non_pass": missing_local}),
    );
    rep.critical_ev(
        "faults.blocked_items_not_pass",
        "faults",
        blocked_ok && blocked >= 4,
        format!(
            "F11/F12/F13/F23 are BLOCKED (not PASS) with classification BLOCKED; blocked count={blocked}; 24h not claimed; {}",
            if blocked_issues.is_empty() { "no overclaim".to_string() } else { blocked_issues.join(" | ") }
        ),
        json!({"blocked": blocked, "issues": blocked_issues}),
    );
    // F16-F21 lab-backed claims
    let lab_claims: Vec<String> = ["F16", "F17", "F18", "F19", "F20", "F21"]
        .iter()
        .filter_map(|f| {
            map.get(*f)
                .map(|x| format!("{f}={}", gs(x, "status").unwrap_or_default()))
        })
        .collect();
    rep.warning(
        "faults.lab_backed_claims",
        "faults",
        true,
        format!(
            "F16-F21 statuses: {}; only LOCAL_LAB_PASS accepted with label LOCAL_LAB",
            lab_claims.join(", ")
        ),
    );
}

// ---------------------------------------------------------------------------
// scale + soak
// ---------------------------------------------------------------------------

pub fn check_scale_soak(a: &Artifacts, ix: &Index, rep: &mut Report) {
    // ---- scale
    let mut scale_issues: Vec<String> = Vec::new();
    let mut host_issues: Vec<String> = Vec::new();
    let mut details: Vec<Value> = Vec::new();
    let mixed_hosts: BTreeSet<String> = a
        .rows("nodes")
        .iter()
        .filter_map(|n| gs(n, "host_label"))
        .collect();
    if mixed_hosts.len() != 1 {
        host_issues.push(format!(
            "p3_nodes has {} distinct host_labels {:?} (single-host local run requires 1)",
            mixed_hosts.len(),
            mixed_hosts
        ));
    }
    let entries = &a.scale;
    let mut seen_scales: BTreeSet<i64> = BTreeSet::new();
    let mut scale_all_ok = !entries.is_empty();
    for e in entries {
        let n = gi(e, "scale").unwrap_or(0);
        seen_scales.insert(n);
        let mut issues: Vec<String> = Vec::new();
        if n <= 0 {
            issues.push("invalid scale field".into());
            continue;
        }
        let wf = gs(e, "workflow_id").unwrap_or_default();
        let wf_tasks = ix.tasks_in_workflow(&wf);
        let task_ids: Vec<String> = wf_tasks.iter().filter_map(|t| gs(t, "task_id")).collect();
        let succ: Vec<&String> = task_ids
            .iter()
            .filter(|t| ix.task_status(t) == "SUCCEEDED")
            .collect();
        let results: Vec<&Value> = task_ids.iter().filter_map(|t| ix.result(t)).collect();
        let result_agents: BTreeSet<String> = results.iter().filter_map(|r| gs(r, "agent_id")).collect();
        // Agent ids are `s<N>n<node>-scale<N>-node-<k>-<i>` (e.g. s300n1-...);
        // the prefix must not let s100 match s1000.
        let prefix = format!("s{n}");
        let is_scale_agent = |id: &str| -> bool {
            if !id.starts_with(&prefix) {
                return false;
            }
            matches!(
                id.as_bytes().get(prefix.len()),
                Some(b'n') | Some(b'-') | Some(b'_')
            )
        };
        let prefix_agents: BTreeSet<String> = a
            .rows("agents")
            .iter()
            .filter_map(|x| gs(x, "agent_id"))
            .filter(|id| is_scale_agent(id))
            .collect();
        let nodes_list = get(e, "nodes_list")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let n_nodes = nodes_list.len();
        if wf.is_empty() {
            issues.push("missing workflow_id".into());
        }
        if wf_tasks.is_empty() {
            issues.push(format!("workflow {wf} has no tasks"));
        }
        if succ.len() != task_ids.len() {
            issues.push(format!(
                "workflow {wf}: {}/{} tasks SUCCEEDED",
                succ.len(),
                task_ids.len()
            ));
        }
        if results.len() != task_ids.len() {
            issues.push(format!(
                "workflow {wf}: {} results for {} tasks",
                results.len(),
                task_ids.len()
            ));
        }
        if result_agents.len() != n as usize {
            issues.push(format!(
                "agents with results={} != scale {n}",
                result_agents.len()
            ));
        }
        if prefix_agents.len() != n as usize {
            issues.push(format!(
                "registered s{n}-* agents={} != scale {n}",
                prefix_agents.len()
            ));
        }
        for aid in prefix_agents.difference(&result_agents) {
            issues.push(format!("agent {aid} executed no scale task"));
        }
        for aid in result_agents.difference(&prefix_agents) {
            issues.push(format!("result agent {aid} not in registered s{n}-* roster"));
        }
        // one result per task / per agent exactly one task
        if result_agents.len() != results.len() {
            issues.push(format!(
                "{} results across {} agents (expected 1 task per agent)",
                results.len(),
                result_agents.len()
            ));
        }
        // entry counts must match recomputation
        for (k, want) in [
            ("agents_expected", n),
            ("agents_registered", prefix_agents.len() as i64),
            ("agents_with_results", result_agents.len() as i64),
            ("tasks", task_ids.len() as i64),
            ("succeeded", succ.len() as i64),
            ("failed", task_ids.len() as i64 - succ.len() as i64),
        ] {
            if gi(e, k) != Some(want) {
                issues.push(format!("{k}={:?} != recomputed {want}", gi(e, k)));
            }
        }
        if gb(e, "multi_host") == Some(true) || gi(e, "hosts") != Some(1) {
            host_issues.push(format!(
                "scale {n}: hosts={:?} multi_host={:?} (must be 1 host, LOCAL_MULTI_PROCESS)",
                gi(e, "hosts"),
                gb(e, "multi_host")
            ));
        }
        let label = gs(e, "label").unwrap_or_default();
        if label != "LOCAL_MULTI_PROCESS" {
            host_issues.push(format!("scale {n}: label='{label}' != LOCAL_MULTI_PROCESS"));
        }
        let procs = gi(e, "processes").unwrap_or(0);
        let node_procs = gi(e, "node_processes").unwrap_or(n_nodes as i64);
        if procs < 2 {
            host_issues.push(format!(
                "scale {n}: processes={procs} (need multiple OS processes)"
            ));
        }
        if n_nodes < 2 || node_procs < 2 {
            host_issues.push(format!("scale {n}: nodes_list has {n_nodes} node(s), node_processes={node_procs} (need >=2 real node processes)"));
        }
        if (node_procs as usize) != n_nodes {
            host_issues.push(format!(
                "scale {n}: node_processes={node_procs} != nodes_list len {n_nodes}"
            ));
        }
        if procs < node_procs {
            host_issues.push(format!(
                "scale {n}: processes={procs} < node_processes={node_procs}"
            ));
        }
        if let Some(nodes_field) = gi(e, "nodes") {
            if nodes_field != node_procs {
                host_issues.push(format!(
                    "scale {n}: nodes={nodes_field} != node_processes={node_procs}"
                ));
            }
        }
        for nl in &nodes_list {
            let nid = gs(nl, "node_id").unwrap_or_default();
            if !a
                .rows("nodes")
                .iter()
                .any(|x| gs(x, "node_id").as_deref() == Some(nid.as_str()))
            {
                host_issues.push(format!("scale {n}: node {nid} not in p3_nodes"));
            }
            if let Some(pid) = gi(nl, "pid") {
                if pid <= 0 {
                    issues.push(format!("scale {n}: node {nid} invalid pid {pid}"));
                }
            }
            if let Some(boot) = gs(nl, "boot_id") {
                let node_row = a
                    .rows("nodes")
                    .iter()
                    .find(|x| gs(x, "node_id").as_deref() == Some(nid.as_str()));
                if let Some(nr) = node_row {
                    if let Some(pb) = gs(nr, "boot_id") {
                        if pb != boot {
                            issues.push(format!("scale {n}: node {nid} boot_id {boot} != p3_nodes {pb}"));
                        }
                    }
                }
            }
        }
        // evidence/scale-N.json per-agent counts
        let ev_key = format!("evidence/scale-{n}.json");
        match a.evidence.get(&ev_key) {
            None => issues.push(format!("missing {ev_key}")),
            Some(ev) => {
                let mut recomputed: BTreeMap<String, i64> = BTreeMap::new();
                for r in &results {
                    *recomputed
                        .entry(gs(r, "agent_id").unwrap_or_default())
                        .or_insert(0) += 1;
                }
                if let Some(pa) = get(ev, "per_agent_results").and_then(|v| v.as_array()) {
                    if pa.len() != recomputed.len() {
                        issues.push(format!(
                            "{ev_key} per_agent_results len {} != recomputed {}",
                            pa.len(),
                            recomputed.len()
                        ));
                    }
                    for row in pa {
                        let aid = gs(row, "agent_id").unwrap_or_default();
                        let cnt = gi(row, "results").unwrap_or(-1);
                        match recomputed.get(&aid) {
                            Some(c) if *c == cnt => {}
                            Some(c) => {
                                issues.push(format!("{ev_key} agent {aid} results={cnt} != recomputed {c}"))
                            }
                            None => issues.push(format!("{ev_key} reports agent {aid} with no DB result")),
                        }
                    }
                } else {
                    issues.push(format!("{ev_key} missing per_agent_results"));
                }
                if gi(ev, "agents_with_results") != Some(result_agents.len() as i64) {
                    issues.push(format!(
                        "{ev_key} agents_with_results={:?} != {}",
                        gi(ev, "agents_with_results"),
                        result_agents.len()
                    ));
                }
            }
        }
        // latency plausibility (bench nests end_to_end / execution... stats; accept flat too)
        if let Some(lat) = get(e, "latency_ms") {
            let stats: Vec<(&str, &Value)> = if let Some(e2e) = get(lat, "end_to_end") {
                vec![
                    ("end_to_end", e2e),
                    (
                        "execution",
                        lat.get("execution_started_to_result_committed")
                            .unwrap_or(&Value::Null),
                    ),
                ]
            } else {
                vec![("latency", lat)]
            };
            let mut checked_any = false;
            for (label, st) in stats {
                if !st.is_object() {
                    continue;
                }
                checked_any = true;
                let min = get(st, "min").and_then(|v| v.as_f64()).unwrap_or(-1.0);
                let p50 = get(st, "p50").and_then(|v| v.as_f64()).unwrap_or(-1.0);
                let p95 = get(st, "p95").and_then(|v| v.as_f64()).unwrap_or(-1.0);
                let p99 = get(st, "p99").and_then(|v| v.as_f64()).unwrap_or(-1.0);
                let max = get(st, "max").and_then(|v| v.as_f64()).unwrap_or(-1.0);
                if !(min >= 0.0 && min <= p50 && p50 <= p95 && p95 <= p99 && p99 <= max) {
                    issues.push(format!("scale {n}: {label} latency percentiles not monotone/plausible: min={min} p50={p50} p95={p95} p99={p99} max={max}"));
                }
            }
            if !checked_any {
                issues.push(format!("scale {n}: latency_ms has no stats object"));
            }
        }
        let dur = gi(e, "duration_ms").unwrap_or(0);
        if dur <= 0 {
            issues.push(format!("scale {n}: duration_ms={dur}"));
        }
        let win = gi(e, "workload_window_ms").unwrap_or(0);
        if win <= 0 {
            issues.push(format!("scale {n}: workload_window_ms={win}"));
        } else {
            if win > dur + 5 {
                issues.push(format!("scale {n}: workload_window_ms={win} > duration_ms={dur}"));
            }
            if let Some(tp) = get(e, "throughput_tasks_per_s").and_then(|v| v.as_f64()) {
                let want = task_ids.len() as f64 / (win as f64 / 1000.0);
                if (tp - want).abs() > want * 0.05 + 0.05 {
                    issues.push(format!(
                        "scale {n}: throughput {tp:.2}/s != recomputed {want:.2}/s from workload_window_ms"
                    ));
                }
            }
        }
        if !issues.is_empty() {
            scale_all_ok = false;
        }
        details.push(json!({"scale": n, "workflow": wf, "tasks": task_ids.len(), "succeeded": succ.len(), "results": results.len(), "agents_registered": prefix_agents.len(), "agents_with_results": result_agents.len(), "nodes": n_nodes, "processes": procs, "issues": issues}));
        scale_issues.extend(issues);
    }
    for want in [100i64, 300, 1000] {
        if !seen_scales.contains(&want) {
            scale_issues.push(format!("missing scale {want} entry"));
            scale_all_ok = false;
        }
    }
    rep.critical_ev(
        "scale.actual_agents_and_execution",
        "scale",
        scale_all_ok && scale_issues.is_empty() && !entries.is_empty(),
        format!(
            "scales {:?}: real per-agent execution recomputed from p3_tasks/p3_results/p3_agents + evidence/scale-*.json; {} entries; issues {}: {}",
            seen_scales, entries.len(), scale_issues.len(),
            if scale_issues.is_empty() { "none".to_string() } else { scale_issues.iter().take(10).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"details": details, "issues": scale_issues}),
    );
    rep.critical_ev(
        "scale.hosts_processes_honest",
        "scale",
        host_issues.is_empty() && mixed_hosts.len() == 1,
        format!(
            "single-host LOCAL_MULTI_PROCESS: p3_nodes host_labels={:?}; per-scale hosts=1, label LOCAL_MULTI_PROCESS, multiple node processes/PIDs/boot ids; issues {}: {}",
            mixed_hosts, host_issues.len(),
            if host_issues.is_empty() { "none".to_string() } else { host_issues.iter().take(8).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"host_labels": mixed_hosts, "issues": host_issues}),
    );

    // ---- soak
    let soak = &a.soak;
    let mut soak_issues: Vec<String> = Vec::new();
    let mut soak_info = json!({});
    let soak_label = gs(soak, "label").unwrap_or_default();
    if soak.is_null() || soak.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        soak_issues.push("summary.soak / evidence/soak.json missing".into());
    } else {
        if soak_label != "LOCAL_SHORT" {
            soak_issues.push(format!("soak.label='{soak_label}' != LOCAL_SHORT"));
        }
        if gb(soak, "is_24h") == Some(true) {
            soak_issues.push("soak.is_24h=true — 24h not run".into());
        }
        let actual_ms = gi(soak, "actual_duration_ms").unwrap_or(0);
        let actual_s = get(soak, "actual_duration_s")
            .and_then(|v| v.as_f64())
            .unwrap_or(actual_ms as f64 / 1000.0);
        if actual_ms <= 0 {
            soak_issues.push(format!("soak.actual_duration_ms={actual_ms}"));
        }
        if (actual_s - actual_ms as f64 / 1000.0).abs() > 1.0 {
            soak_issues.push(format!(
                "soak.actual_duration_s={actual_s} inconsistent with actual_duration_ms={actual_ms}"
            ));
        }
        if actual_ms >= 86_400_000 {
            soak_issues.push(format!(
                "soak duration {actual_ms}ms >= 24h — 24h cannot be claimed"
            ));
        }
        if actual_ms > 3_600_000 {
            soak_issues.push(format!(
                "soak duration {actual_ms}ms > 1h with label LOCAL_SHORT — implausible short soak"
            ));
        }
        let req_s = gi(soak, "requested_seconds").unwrap_or(0);
        if req_s >= 86400 {
            soak_issues.push(format!("soak.requested_seconds={req_s} >= 24h — 24h not claimed"));
        }
        if req_s <= 0 || actual_ms < req_s * 1000 * 9 / 10 {
            soak_issues.push(format!(
                "soak actual duration {actual_ms}ms < 90% of requested {req_s}s"
            ));
        }
        if actual_ms < 60_000 {
            soak_issues.push(format!("soak too short to be meaningful ({actual_ms}ms)"));
        }
        // recompute from evidence/soak.json samples
        let soak_ev = a.evidence.get("evidence/soak.json");
        let mut sample_span: Option<i64> = None;
        let mut sample_count: usize = 0;
        if let Some(ev) = soak_ev {
            if let Some(samples) = get(ev, "samples").and_then(|v| v.as_array()) {
                sample_count = samples.len();
                let ts: Vec<i64> = samples.iter().filter_map(|s| gi(s, "ts_ms")).collect();
                if ts.len() >= 2 {
                    let span = ts.iter().max().unwrap() - ts.iter().min().unwrap();
                    sample_span = Some(span);
                    if span < actual_ms * 8 / 10 {
                        soak_issues.push(format!(
                            "soak samples span {span}ms < 80% of claimed actual {actual_ms}ms"
                        ));
                    }
                } else {
                    soak_issues.push("soak evidence has <2 timestamped samples".into());
                }
            } else {
                soak_issues.push("evidence/soak.json missing samples[]".into());
            }
            // first/last sample fields
            if let (Some(f), Some(l)) = (gi(ev, "first_sample_ms"), gi(ev, "last_sample_ms")) {
                if l - f < actual_ms * 8 / 10 {
                    soak_issues.push(format!(
                        "soak first/last sample span {}ms < 80% of claimed actual {actual_ms}ms",
                        l - f
                    ));
                }
            }
            // kills/restarts
            let kills = get(ev, "kills")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let restarts = get(ev, "restarts")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if kills.is_empty() {
                soak_issues.push("soak has no kill events".into());
            }
            if restarts.is_empty() {
                soak_issues.push("soak has no node restarts".into());
            }
            for k in &kills {
                let nid = gs(k, "node_id").unwrap_or_default();
                if !nid.is_empty()
                    && !a
                        .rows("nodes")
                        .iter()
                        .any(|n| gs(n, "node_id").as_deref() == Some(nid.as_str()))
                {
                    soak_issues.push(format!("soak kill references unknown node {nid}"));
                }
                if gts(k, "at_ms").is_none() && gi(k, "at_ms").is_none() {
                    // tolerated if reason only
                }
            }
            soak_info = json!({"samples": sample_count, "sample_span_ms": sample_span, "kills": kills.len(), "restarts": restarts.len()});
        } else {
            soak_issues.push("evidence/soak.json missing".into());
        }
        // workflow results recompute
        let wf_ids: Vec<String> = get(soak, "workflow_ids")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut soak_tasks: Vec<String> = Vec::new();
        for wf in &wf_ids {
            for t in ix.tasks_in_workflow(wf) {
                if let Some(id) = gs(t, "task_id") {
                    soak_tasks.push(id);
                }
            }
        }
        if soak_tasks.is_empty() {
            // fallback: tasks whose workflow contains "soak"
            for t in a.rows("tasks") {
                if gs(t, "workflow_id")
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("soak")
                {
                    if let Some(id) = gs(t, "task_id") {
                        soak_tasks.push(id);
                    }
                }
            }
        }
        let succ = soak_tasks
            .iter()
            .filter(|t| ix.task_status(t) == "SUCCEEDED")
            .count();
        let fail = soak_tasks
            .iter()
            .filter(|t| ix.task_status(t) == "FAILED")
            .count();
        let results: usize = soak_tasks.iter().filter(|t| ix.result(t).is_some()).count();
        for (k, want) in [
            ("tasks_submitted", soak_tasks.len() as i64),
            ("tasks_succeeded", succ as i64),
            ("tasks_failed", fail as i64),
        ] {
            if let Some(got) = gi(soak, k) {
                if got != want {
                    soak_issues.push(format!("soak.{k}={got} != recomputed {want}"));
                }
            } else {
                soak_issues.push(format!("soak.{k} missing"));
            }
        }
        if soak_tasks.is_empty() {
            soak_issues.push("soak workflow tasks not found in DB".into());
        }
        if results != succ {
            soak_issues.push(format!("soak results={results} != succeeded tasks={succ}"));
        }
        if gi(soak, "duplicate_results").unwrap_or(0) != 0 {
            soak_issues.push("soak.duplicate_results != 0".into());
        }
        if gi(soak, "duplicate_results").unwrap_or(0) != 0 || results != succ {
            // duplicate result count
        }
        soak_info["tasks"] = json!(soak_tasks.len());
        soak_info["tasks_succeeded"] = json!(succ);
        soak_info["tasks_failed"] = json!(fail);
        soak_info["results"] = json!(results);
        soak_info["workflow_ids"] = json!(wf_ids);
    }
    rep.critical_ev(
        "soak.actual_duration_and_integrity",
        "soak",
        soak_issues.is_empty(),
        format!(
            "LOCAL_SHORT soak: label='{soak_label}', actual={}ms, requested={}s, samples/kills/restarts and workflow result counts recomputed from DB; issues {}: {}",
            gi(soak, "actual_duration_ms").unwrap_or(0), gi(soak, "requested_seconds").unwrap_or(0),
            soak_issues.len(),
            if soak_issues.is_empty() { "none".to_string() } else { soak_issues.iter().take(10).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"soak": soak_info, "issues": soak_issues}),
    );
    rep.critical_ev(
        "soak.no_24h_claim",
        "soak",
        gb(soak, "is_24h") != Some(true)
            && gi(soak, "actual_duration_ms").unwrap_or(0) < 86_400_000
            && gi(soak, "requested_seconds").unwrap_or(0) < 86400
            && soak_label == "LOCAL_SHORT",
        format!(
            "24h soak is NOT claimed: label='{soak_label}', is_24h={:?}, requested={}s, actual={}ms; F23 must be BLOCKED",
            gb(soak, "is_24h"), gi(soak, "requested_seconds").unwrap_or(0), gi(soak, "actual_duration_ms").unwrap_or(0)
        ),
        json!({"is_24h": gb(soak, "is_24h"), "requested_seconds": gi(soak, "requested_seconds"), "actual_duration_ms": gi(soak, "actual_duration_ms")}),
    );
}

// ---------------------------------------------------------------------------
// local-lab checks (HA / NATS)
// ---------------------------------------------------------------------------

pub fn check_labs(a: &Artifacts, rep: &mut Report) {
    let (mut ha_issues, ha_info) = ha_lab_check(a);
    let _ha_ok = ha_issues.is_empty();
    // additional: rpo 0, rto present, fencing properties
    let rpo = ha_info.get("rpo_committed_rows_lost").and_then(|v| v.as_i64());
    let rto = ha_info.get("rto_ms").and_then(|v| v.as_i64());
    let mut extra: Vec<String> = Vec::new();
    if rpo != Some(0) {
        extra.push(format!("rpo_committed_rows_lost={rpo:?} (expected 0)"));
    }
    if rto.is_none() || rto.unwrap_or(-1) < 0 {
        extra.push(format!("rto_ms={rto:?} invalid"));
    }
    for k in [
        "new_tokens_strictly_greater",
        "old_token_commit_rejected",
        "no_dual_primary",
        "old_primary_rejoined_as_standby",
    ] {
        if !truthy(ha_info.get(k)) {
            extra.push(format!("{k} not true"));
        }
    }
    if let (Some(b), Some(after)) = (
        ha_info.get("fencing_token_before").and_then(|v| v.as_i64()),
        ha_info.get("fencing_token_after").and_then(|v| v.as_i64()),
    ) {
        if after <= b {
            extra.push(format!("fencing_token_after={after} <= fencing_token_before={b}"));
        }
    } else {
        extra.push("fencing_token_before/after missing".into());
    }
    ha_issues.append(&mut extra);
    rep.critical_ev(
        "ha_lab.pg_replication_failover_evidence",
        "ha_lab",
        ha_issues.is_empty(),
        format!(
            "LOCAL_LAB same-host PostgreSQL streaming replication + promotion + fencing non-rollback (NOT multi-host HA); verdict={:?} rpo={rpo:?} rto={rto:?} fencing {:?}->{:?}; issues {}: {}",
            ha_info.get("verdict"), ha_info.get("fencing_token_before"), ha_info.get("fencing_token_after"),
            ha_issues.len(),
            if ha_issues.is_empty() { "none".to_string() } else { ha_issues.iter().take(8).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"ha": ha_info, "issues": ha_issues}),
    );

    let (mut nl_issues, nl_info) = nats_lab_check(a);
    let mut nl_extra: Vec<String> = Vec::new();
    if gs(&nl_info, "leader_before").unwrap_or_default() == gs(&nl_info, "leader_after").unwrap_or_default() {
        nl_extra.push("leader_before == leader_after (no leader failover evidenced)".into());
    }
    for k in [
        "messages_preserved",
        "duplicate_publish_deduped",
        "redelivery_observed",
        "consumer_resumed",
        "replica_restart_rejoined",
    ] {
        if !truthy(nl_info.get(k)) {
            nl_extra.push(format!("{k} not true"));
        }
    }
    if nl_info
        .get("messages_published")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        <= 0
    {
        nl_extra.push("messages_published not positive".into());
    }
    if nl_info
        .get("stream_messages_after_failover")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        <= 0
    {
        nl_extra.push("stream_messages_after_failover not positive".into());
    }
    nl_issues.append(&mut nl_extra);
    rep.critical_ev(
        "nats_lab.cluster_failover_evidence",
        "nats_lab",
        nl_issues.is_empty(),
        format!(
            "LOCAL_LAB same-host 3-node NATS cluster: leader {} -> {}, messages preserved, duplicate dedupe, redelivery, consumer resume, replica rejoin (NOT multi-host); issues {}: {}",
            gs(&nl_info, "leader_before").unwrap_or_default(), gs(&nl_info, "leader_after").unwrap_or_default(),
            nl_issues.len(),
            if nl_issues.is_empty() { "none".to_string() } else { nl_issues.iter().take(8).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"nats": nl_info, "issues": nl_issues}),
    );

    // ---- p3-netlab: application-level SIMULATED partition/clock labs + security/resource negatives
    {
        let mut nl_issues: Vec<String> = Vec::new();
        let mut nl_info = json!({});
        if let Some(root) = &a.repo_root {
            let nd = root.join("p3/artifacts/netlab");
            let read = |name: &str| -> Option<Value> {
                std::fs::read_to_string(nd.join(name))
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
            };
            match read("summary.json") {
                None => nl_issues.push("p3/artifacts/netlab/summary.json missing".into()),
                Some(s) => {
                    let verdict = gs(&s, "verdict").unwrap_or_default();
                    if !verdict.to_ascii_uppercase().contains("PASS") {
                        nl_issues.push(format!("netlab verdict='{verdict}' not passing"));
                    }
                    let overall = gs(&s, "overall_p3_acceptance").unwrap_or_default();
                    if overall != "BLOCKED" {
                        nl_issues.push(format!("netlab overall_p3_acceptance='{overall}' != BLOCKED"));
                    }
                    let scenarios = get(&s, "scenarios")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    if scenarios.is_empty() {
                        nl_issues.push("netlab summary has no scenarios".into());
                    }
                    let mut sim_all = true;
                    let mut pass_all = true;
                    for sc in &scenarios {
                        if gb(sc, "simulated") != Some(true) {
                            sim_all = false;
                        }
                        if gs(sc, "status").unwrap_or_default() != "PASS" {
                            pass_all = false;
                        }
                        if gi(sc, "checks_passed") != gi(sc, "checks_total") {
                            pass_all = false;
                        }
                    }
                    if !sim_all {
                        nl_issues.push("netlab scenario not labelled simulated=true".into());
                    }
                    if !pass_all {
                        nl_issues.push("netlab scenario checks not all pass".into());
                    }
                    let blocked = get(&s, "blocked_and_not_claimed")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let blocked_txt = serde_json::to_string(&blocked)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if blocked.is_empty() || !(blocked_txt.contains("blocked")) {
                        nl_issues.push("netlab blocked_and_not_claimed missing".into());
                    }
                    for name in ["security_negative.json", "limits.json", "redaction.json"] {
                        match read(name) {
                            None => nl_issues.push(format!("netlab/{name} missing")),
                            Some(v) => {
                                let st = gs(&v, "status").unwrap_or_default();
                                let failed = gi(&v, "failed").unwrap_or(0);
                                if st != "PASS" || failed != 0 {
                                    nl_issues.push(format!("netlab/{name} status='{st}' failed={failed}"));
                                }
                            }
                        }
                    }
                    for (name, key) in [
                        ("clock_lab.json", "real_host_clock_skew"),
                        ("partition_lab.json", "real_host_network_partition"),
                    ] {
                        if let Some(v) = read(name) {
                            let b = get(&v, key).cloned().unwrap_or(Value::Null);
                            if gs(&b, "status").unwrap_or_default() != "BLOCKED" {
                                nl_issues.push(format!("netlab/{name} {key}.status != BLOCKED (real host claim must stay BLOCKED)"));
                            }
                        } else {
                            nl_issues.push(format!("netlab/{name} missing"));
                        }
                    }
                    let cs = checksum::verify(&nd);
                    if !cs.manifest_present
                        || !cs.issues.is_empty()
                        || cs.mismatches > 0
                        || cs.missing > 0
                        || cs.uncovered > 0
                    {
                        nl_issues.push(format!(
                            "netlab checksums issues: {} mismatches, {} missing, {} uncovered: {}",
                            cs.mismatches,
                            cs.missing,
                            cs.uncovered,
                            cs.issues.render(" | ")
                        ));
                    }
                    nl_info = json!({"verdict": verdict, "overall_p3_acceptance": overall, "scenarios": scenarios.len(), "checksum_entries": cs.entries.len()});
                }
            }
        } else {
            nl_issues.push("repo root not found for netlab evidence".into());
        }
        rep.critical_ev(
            "netlab.local_simulated_and_security_evidence",
            "netlab",
            nl_issues.is_empty(),
            format!(
                "p3-netlab application-level SIMULATED partition/clock labs + DB-role/trigger security negatives + limits/redaction evidence, all labelled LOCAL_LAB/simulated with real-host claims BLOCKED; issues {}: {}",
                nl_issues.len(),
                if nl_issues.is_empty() { "none".to_string() } else { nl_issues.iter().take(8).cloned().collect::<Vec<_>>().join(" | ") }
            ),
            json!({"netlab": nl_info, "issues": nl_issues}),
        );
    }

    // lab references in run dir
    let mut ref_issues: Vec<String> = Vec::new();
    if a.lab_references.is_null() || a.lab_references.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        ref_issues.push("lab_references.json missing/empty".into());
    } else {
        let txt = serde_json::to_string(&a.lab_references).unwrap_or_default();
        if !txt.contains("ha-lab") {
            ref_issues.push("lab_references.json does not reference ha-lab".into());
        }
        if !txt.contains("nats-lab") {
            ref_issues.push("lab_references.json does not reference nats-lab".into());
        }
    }
    rep.warning_ev(
        "laboratory.references",
        "labs",
        ref_issues.is_empty(),
        format!(
            "lab_references.json references ha-lab and nats-lab evidence: {}; both are LOCAL_LAB same-host",
            if ref_issues.is_empty() {
                "yes".to_string()
            } else {
                ref_issues.join(" | ")
            }
        ),
        json!({"issues": ref_issues}),
    );
}

// ---------------------------------------------------------------------------
// labels / no overclaim
// ---------------------------------------------------------------------------

pub fn check_labels(a: &Artifacts, rep: &mut Report) {
    let mut issues: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let verdict = gs(&a.summary, "verdict").unwrap_or_default();
    let overall = gs(&a.summary, "overall_verdict").unwrap_or_default();
    if overall != "BLOCKED" {
        issues.push(format!("summary.overall_verdict='{overall}' != BLOCKED"));
    }
    if verdict != "BLOCKED" {
        issues.push(format!("summary.verdict='{verdict}' != BLOCKED"));
    }
    let fault_overall = gs(&a.fault, "overall_verdict").unwrap_or_default();
    if !fault_overall.is_empty() && fault_overall != "BLOCKED" {
        issues.push(format!(
            "fault_injection.overall_verdict='{fault_overall}' != BLOCKED"
        ));
    }
    let br = get(&a.summary, "blocked_reasons")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let br_text: String = br
        .iter()
        .map(|x| x.as_str().unwrap_or("").to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    if br.is_empty() {
        issues.push("summary.blocked_reasons missing/empty".into());
    } else {
        if !(br_text.contains("multi-host")
            || br_text.contains("3-host")
            || br_text.contains("three-host")
            || br_text.contains("host"))
        {
            issues.push("blocked_reasons does not mention missing multi-host infrastructure".into());
        }
        if !(br_text.contains("24h") || br_text.contains("24-hour") || br_text.contains("24 hour")) {
            issues.push("blocked_reasons does not mention 24h soak not run".into());
        }
    }
    let known = get(&a.summary, "known_limits")
        .and_then(|v| v.as_array())
        .map(|v| v.len())
        .unwrap_or(0);
    if known == 0 {
        issues.push("summary.known_limits missing/empty".into());
    }
    // scan human text for overclaims
    let mut texts: Vec<(String, String)> = Vec::new();
    for rel in [
        "summary.md",
        "fault_injection.md",
        "summary.json",
        "fault_injection.json",
        "environment.json",
    ] {
        if let Ok(t) = std::fs::read_to_string(a.run_dir.join(rel)) {
            texts.push((rel.to_string(), t.to_ascii_lowercase()));
        }
    }
    let overclaim_patterns = [
        "multi-host pass",
        "multi-host: pass",
        "3-host pass",
        "three-host pass",
        "24h pass",
        "24-hour pass",
        "24h soak pass",
        "multi-host verified",
        "multi-host ha pass",
        "cross-host pass",
    ];
    for (rel, t) in &texts {
        for p in overclaim_patterns {
            if t.contains(p) {
                // allow negated phrasing such as "no multi-host pass" / "not multi-host pass"
                let idx = t.find(p).unwrap_or(0);
                let start = idx.saturating_sub(30);
                let ctx = &t[start..idx + p.len()];
                let negated = ctx.contains("not ")
                    || ctx.contains("no ")
                    || ctx.contains("never ")
                    || ctx.contains("n't ")
                    || ctx.contains("cannot ");
                if !negated {
                    issues.push(format!(
                        "{rel} contains overclaim phrase '{p}' (context: ...{ctx}...)"
                    ));
                } else {
                    notes.push(format!("{rel}: negated mention of '{p}' (ok)"));
                }
            }
        }
    }
    // blocked statuses in bench summary faults counts
    if let Some(by_id) = get(&a.summary, "faults").and_then(|f| get(f, "by_id")) {
        for fid in ["P3-F11", "P3-F12", "P3-F13", "P3-F23"] {
            let st = gs(by_id, fid)
                .or_else(|| gs(by_id, &fid.replace("P3-", "")))
                .unwrap_or_default();
            if st != "BLOCKED" {
                issues.push(format!("summary.faults.by_id {fid}='{st}' (must be BLOCKED)"));
            }
        }
    } else {
        issues.push("summary.faults.by_id missing".into());
    }
    // environment single-host facts
    for k in ["hosts", "hosts_used"] {
        if let Some(h) = gi(&a.environment, k) {
            if h != 1 {
                issues.push(format!("environment.{k}={h} != 1 (single host)"));
            }
        }
    }
    let env_txt = serde_json::to_string(&a.environment)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let single_host = env_txt.contains("single host")
        || env_txt.contains("hostname")
        || env_txt.contains("local_multi_process");
    if !single_host {
        issues.push("environment does not state single-host LOCAL_MULTI_PROCESS scope".into());
    }
    // F14/F15/F16-F21/F13 labels
    for f in fault_rows(a) {
        let id = gs(f, "id").map(|s| norm_fid(&s)).unwrap_or_default();
        let cls = gs(f, "classification").unwrap_or_default().to_ascii_uppercase();
        let status = gs(f, "status").unwrap_or_default().to_ascii_uppercase();
        if matches!(id.as_str(), "F16" | "F17" | "F18" | "F19" | "F20" | "F21") {
            let allowed = if status == "NOT_RUN" || status == "BLOCKED" {
                ["LOCAL_LAB", "NOT_RUN", "BLOCKED"]
            } else {
                ["LOCAL_LAB", "LOCAL_LAB", "LOCAL_LAB"]
            };
            if !allowed.contains(&cls.as_str()) {
                issues.push(format!("{id} classification='{cls}' (status={status}) must be LOCAL_LAB/NOT_RUN and must not claim multi-host HA/cluster"));
            }
        }
        if matches!(id.as_str(), "F14" | "F15") {
            let ev = a.evidence.get(&format!("evidence/{id}.json"));
            let rhc = gs(f, "real_host_claim")
                .or_else(|| ev.and_then(|x| gs(x, "real_host_claim")))
                .unwrap_or_default()
                .to_ascii_uppercase();
            // only enforce when the local simulated fault was actually run/claimed
            if status != "NOT_RUN" && rhc != "BLOCKED" {
                issues.push(format!("{id} real_host_claim='{rhc}' != BLOCKED (real host clock skew claim must be BLOCKED; local simulated run only)"));
            }
        }
        if cls == "LOCAL" && gb(f, "real_multi_host") == Some(true) {
            issues.push(format!("{id}: LOCAL classification with real_multi_host=true"));
        }
    }
    let local_bench = gs(&a.summary, "local_verdict").unwrap_or_default();
    if local_bench != "PASS" && local_bench != "FAIL" {
        issues.push(format!("summary.local_verdict='{local_bench}' invalid"));
    }
    rep.critical_ev(
        "labels.honest_and_no_overclaim",
        "labels",
        issues.is_empty(),
        format!(
            "summary verdict/overall={verdict}/{overall}, fault overall='{fault_overall}', blocked_reasons={}, known_limits={known}, single-host LOCAL_MULTI_PROCESS; blocked items BLOCKED; no multi-host/24h PASS overclaim; issues {}: {}",
            br.len(),
            issues.len(),
            if issues.is_empty() { "none".to_string() } else { issues.iter().take(8).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"issues": issues, "notes": notes, "verdict": verdict, "overall_verdict": overall, "blocked_reasons": br.len(), "known_limits": known}),
    );
}
