//! `validate --workflow <wf>`: independent, read-only consistency check of a
//! finished workflow against the raw rows in PostgreSQL.
//!
//! It does NOT trust any bench/worker PASS flag. For every SUCCEEDED task the
//! output is recomputed from the task payload with `p3_core::execute_pure`;
//! checkpoint blobs are re-hashed and re-validated; lease/fencing authority is
//! reconstructed from `p3_leases`, `p3_events` and `p3_rejections`; workflow
//! status, aggregate digest and outbox rows are checked against the formula in
//! `p3-store` README.

use std::collections::{BTreeMap, BTreeSet};

use p3_core::TaskStatus;
use p3_store::workflow::compute_workflow_aggregate;
use p3_store::{CheckpointInfo, EventRecord, PgStore, RejectionRecord, TaskRecord};
use serde_json::{json, Value};

use crate::util::{all_pass, checks_json, push_check, Check, ToolError, ToolResult};
use crate::ValidateArgs;

const MAX_LISTED: usize = 12;

fn clip(s: &str) -> String {
    if s.chars().count() <= 1800 {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(1800).collect();
        out.push_str(" ...(truncated)");
        out
    }
}

fn summarize_issues(prefix: &str, issues: &[String]) -> String {
    if issues.is_empty() {
        prefix.to_string()
    } else {
        let shown: Vec<&str> = issues.iter().take(MAX_LISTED).map(String::as_str).collect();
        format!(
            "{} ({} issue(s)): {}{}",
            prefix,
            issues.len(),
            shown.join("; "),
            if issues.len() > MAX_LISTED { "; ..." } else { "" }
        )
    }
}

fn task_counts_json(tasks: &[TaskRecord]) -> Value {
    let mut c = p3_store::TaskCounts::default();
    c.total = tasks.len() as i64;
    for t in tasks {
        match t.status {
            TaskStatus::Pending => c.pending += 1,
            TaskStatus::Leased => c.leased += 1,
            TaskStatus::Running => c.running += 1,
            TaskStatus::Succeeded => c.succeeded += 1,
            TaskStatus::Failed => c.failed += 1,
            TaskStatus::Cancelled => c.cancelled += 1,
        }
    }
    serde_json::to_value(c).unwrap_or(Value::Null)
}

fn ev_type(e: &EventRecord, ty: &str) -> bool {
    e.event_type == ty
}

#[allow(clippy::too_many_lines)]
pub async fn cmd_validate(store: &PgStore, args: &ValidateArgs) -> ToolResult {
    let wf_id = args.workflow.clone();
    let mut checks: Vec<Check> = Vec::new();

    let Some(wf) = store.get_workflow(&wf_id).await? else {
        push_check(
            &mut checks,
            "workflow_exists",
            false,
            format!("workflow {wf_id} not found"),
        );
        return Ok(json!({
            "ok": false,
            "command": "validate",
            "workflow_id": wf_id,
            "error": format!("workflow {wf_id} not found"),
            "checks": checks_json(&checks),
            "counts": null,
            "stats": null,
        }));
    };
    push_check(
        &mut checks,
        "workflow_exists",
        true,
        format!(
            "workflow {} found (status={}, state_version={})",
            wf.workflow_id, wf.status, wf.state_version
        ),
    );

    let tasks = store.list_tasks_for_workflow(&wf_id).await?;
    let results = store.list_results_for_workflow(&wf_id).await?;
    let all_effects = store.list_effects().await?;
    let all_checkpoints = store.list_checkpoints().await?;
    let all_blobs = store.list_checkpoint_blobs().await?;
    let events = store.list_events_for_workflow(&wf_id).await?;
    let all_rejections = store.list_rejections().await?;
    let all_outbox = store.list_outbox().await?;
    let wf_result = store.get_workflow_result(&wf_id).await?;

    let task_ids: BTreeSet<String> = tasks.iter().map(|t| t.task_id.clone()).collect();
    let task_by_id: BTreeMap<&str, &TaskRecord> = tasks.iter().map(|t| (t.task_id.as_str(), t)).collect();
    let result_by_task: BTreeMap<&str, &p3_store::ResultRecord> =
        results.iter().map(|r| (r.task_id.as_str(), r)).collect();
    let effects: Vec<&p3_store::EffectRecord> = all_effects
        .iter()
        .filter(|e| task_ids.contains(&e.task_id))
        .collect();
    let checkpoints: Vec<&CheckpointInfo> = all_checkpoints
        .iter()
        .filter(|c| task_ids.contains(&c.task_id))
        .collect();
    let blobs_by_cp: BTreeMap<String, &p3_store::CheckpointBlob> = all_blobs
        .iter()
        .map(|b| (b.checkpoint_id.to_string(), b))
        .collect();
    let rejections: Vec<&RejectionRecord> = all_rejections
        .iter()
        .filter(|r| {
            r.task_id
                .as_deref()
                .map(|t| task_ids.contains(t))
                .unwrap_or(false)
        })
        .collect();
    let outbox: Vec<&p3_store::OutboxRecord> = all_outbox
        .iter()
        .filter(|o| o.envelope.get("workflow_id").and_then(Value::as_str) == Some(wf_id.as_str()))
        .collect();

    let mut events_by_task: BTreeMap<&str, Vec<&EventRecord>> = BTreeMap::new();
    let mut wf_events: Vec<&EventRecord> = Vec::new();
    for e in &events {
        match e.task_id.as_deref() {
            Some(tid) => events_by_task.entry(tid).or_default().push(e),
            None => wf_events.push(e),
        }
    }
    for v in events_by_task.values_mut() {
        v.sort_by_key(|e| e.seq);
    }
    wf_events.sort_by_key(|e| e.seq);

    let mut checkpoints_by_task: BTreeMap<&str, Vec<&CheckpointInfo>> = BTreeMap::new();
    for c in &checkpoints {
        checkpoints_by_task
            .entry(c.task_id.as_str())
            .or_default()
            .push(*c);
    }
    for v in checkpoints_by_task.values_mut() {
        v.sort_by_key(|c| c.checkpoint_version);
    }
    let mut effects_by_task: BTreeMap<&str, Vec<&p3_store::EffectRecord>> = BTreeMap::new();
    for e in &effects {
        effects_by_task.entry(e.task_id.as_str()).or_default().push(*e);
    }
    for v in effects_by_task.values_mut() {
        v.sort_by(|a, b| a.idempotency_key.cmp(&b.idempotency_key));
    }
    let mut rejections_by_task: BTreeMap<&str, Vec<&RejectionRecord>> = BTreeMap::new();
    for r in &rejections {
        if let Some(t) = r.task_id.as_deref() {
            rejections_by_task.entry(t).or_default().push(*r);
        }
    }
    for v in rejections_by_task.values_mut() {
        v.sort_by_key(|r| r.seq);
    }

    let succeeded: Vec<&TaskRecord> = tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Succeeded)
        .collect();
    let failed: Vec<&TaskRecord> = tasks.iter().filter(|t| t.status == TaskStatus::Failed).collect();
    let cancelled: Vec<&TaskRecord> = tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Cancelled)
        .collect();
    let all_terminal = !tasks.is_empty() && tasks.iter().all(|t| t.status.is_terminal());

    // ---- 1. workflow / task terminal status & counts -----------------------
    let expected_wf_status = if !tasks.is_empty() && all_terminal {
        if !failed.is_empty() {
            "FAILED"
        } else if !cancelled.is_empty() {
            "CANCELLED"
        } else {
            "SUCCEEDED"
        }
    } else {
        "RUNNING"
    };
    push_check(
        &mut checks,
        "all_tasks_terminal",
        all_terminal,
        if all_terminal {
            format!("{} task(s) terminal", tasks.len())
        } else {
            let open: Vec<String> = tasks
                .iter()
                .filter(|t| !t.status.is_terminal())
                .map(|t| format!("{}={}", t.task_id, t.status))
                .collect();
            format!("non-terminal task(s): {}", open.join(", "))
        },
    );
    push_check(
        &mut checks,
        "workflow_status_matches_tasks",
        wf.status == expected_wf_status,
        format!(
            "workflow.status={} expected={} (succeeded={}, failed={}, cancelled={})",
            wf.status,
            expected_wf_status,
            succeeded.len(),
            failed.len(),
            cancelled.len()
        ),
    );
    let terminal_ok = all_terminal
        && matches!(wf.status.as_str(), "SUCCEEDED" | "FAILED" | "CANCELLED")
        && wf.finished_at_ms.is_some()
        && wf.state_version >= 2;
    push_check(
        &mut checks,
        "workflow_terminal_fields",
        terminal_ok,
        format!(
            "status={} state_version={} finished_at_ms={:?}",
            wf.status, wf.state_version, wf.finished_at_ms
        ),
    );

    // ---- 2. task payload / digest / idempotency / terminal fields -----------
    {
        let mut issues = Vec::new();
        let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
        let mut dup_keys = 0usize;
        for t in &tasks {
            let expected_digest = p3_core::input_digest(&t.payload);
            if t.input_digest != expected_digest {
                issues.push(format!(
                    "{}: input_digest={} != recomputed {}",
                    t.task_id, t.input_digest, expected_digest
                ));
            }
            let steps = p3_core::task_steps(&t.payload);
            if t.steps as u64 != steps {
                issues.push(format!(
                    "{}: tasks.steps={} != payload.steps {}",
                    t.task_id, t.steps, steps
                ));
            }
            if t.idempotency_key.trim().is_empty() {
                issues.push(format!("{}: empty idempotency_key", t.task_id));
            } else if !t.idempotency_key.starts_with(&format!("{}:", t.task_id)) {
                issues.push(format!(
                    "{}: idempotency_key '{}' is not task-scoped (expected '{}:...')",
                    t.task_id, t.idempotency_key, t.task_id
                ));
            }
            if !seen_keys.insert(t.idempotency_key.as_str()) {
                dup_keys += 1;
                issues.push(format!(
                    "{}: duplicate idempotency_key {}",
                    t.task_id, t.idempotency_key
                ));
            }
            if t.task_type.trim().is_empty() {
                issues.push(format!("{}: empty task_type", t.task_id));
            }
            if t.workflow_id != wf_id {
                issues.push(format!(
                    "{}: workflow_id {} != {}",
                    t.task_id, t.workflow_id, wf_id
                ));
            }
        }
        push_check(
            &mut checks,
            "task_inputs_and_keys",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} task(s): input_digest==sha256(payload), steps mirror, task-scoped unique idempotency_key (dup_keys={})",
                    tasks.len(),
                    dup_keys
                ),
                &issues,
            ),
        );
    }

    {
        let mut issues = Vec::new();
        for t in &tasks {
            if !t.status.is_terminal() {
                continue;
            }
            if t.completed_at_ms.is_none() {
                issues.push(format!("{}: terminal but completed_at is NULL", t.task_id));
            }
            if t.state_version < 2 {
                issues.push(format!(
                    "{}: terminal but state_version={} (<2)",
                    t.task_id, t.state_version
                ));
            }
            match t.status {
                TaskStatus::Succeeded => {
                    if t.result_ref.as_deref() != Some(t.task_id.as_str()) {
                        issues.push(format!(
                            "{}: SUCCEEDED result_ref={:?} != Some(task_id)",
                            t.task_id, t.result_ref
                        ));
                    }
                    if t.last_error.is_some() {
                        issues.push(format!(
                            "{}: SUCCEEDED with last_error={:?}",
                            t.task_id, t.last_error
                        ));
                    }
                }
                TaskStatus::Failed => {
                    if t.result_ref.is_some() {
                        issues.push(format!(
                            "{}: FAILED with result_ref={:?}",
                            t.task_id, t.result_ref
                        ));
                    }
                    if t.last_error.as_deref().unwrap_or("").is_empty() {
                        issues.push(format!("{}: FAILED without last_error", t.task_id));
                    }
                }
                TaskStatus::Cancelled => {
                    if t.result_ref.is_some() {
                        issues.push(format!(
                            "{}: CANCELLED with result_ref={:?}",
                            t.task_id, t.result_ref
                        ));
                    }
                }
                _ => {}
            }
        }
        push_check(
            &mut checks,
            "task_terminal_fields",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} terminal task(s): completed_at/state_version/result_ref/last_error consistent",
                    tasks.len() - tasks.iter().filter(|t| !t.status.is_terminal()).count()
                ),
                &issues,
            ),
        );
    }

    // ---- 3. independent output recomputation --------------------------------
    {
        let mut issues = Vec::new();
        let mut recomputed = 0usize;
        for t in &succeeded {
            let Some(r) = result_by_task.get(t.task_id.as_str()) else {
                issues.push(format!("{}: SUCCEEDED but no p3_results row", t.task_id));
                continue;
            };
            let expected = p3_core::execute_pure(&t.task_id, &t.payload);
            let expected_digest = p3_core::output_digest(&expected);
            let actual_digest = p3_core::output_digest(&r.output);
            recomputed += 1;
            if r.output != expected {
                issues.push(format!(
                    "{}: output != execute_pure(task_id,payload) (expected value={:?}, got value={:?})",
                    t.task_id,
                    expected.get("value"),
                    r.output.get("value")
                ));
            }
            if r.output_digest != expected_digest {
                issues.push(format!(
                    "{}: stored output_digest={} != recomputed {}",
                    t.task_id, r.output_digest, expected_digest
                ));
            }
            if r.output_digest != actual_digest {
                issues.push(format!(
                    "{}: stored output_digest={} != sha256(stored output) {}",
                    t.task_id, r.output_digest, actual_digest
                ));
            }
            if r.input_digest != t.input_digest {
                issues.push(format!("{}: result.input_digest != task.input_digest", t.task_id));
            }
            if r.workflow_id != t.workflow_id {
                issues.push(format!("{}: result.workflow_id != task.workflow_id", t.task_id));
            }
            if r.idempotency_key != t.idempotency_key {
                issues.push(format!(
                    "{}: result.idempotency_key '{}' != task.idempotency_key '{}'",
                    t.task_id, r.idempotency_key, t.idempotency_key
                ));
            }
        }
        push_check(
            &mut checks,
            "outputs_recomputed",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} succeeded task(s): result.output == p3_core::execute_pure and output_digest recomputed ({} checked)",
                    succeeded.len(),
                    recomputed
                ),
                &issues,
            ),
        );
    }

    // ---- 4. one result / one final effect per succeeded task ----------------
    {
        let mut issues = Vec::new();
        let mut final_effects = 0usize;
        for t in &tasks {
            let n_result = if result_by_task.contains_key(t.task_id.as_str()) {
                1
            } else {
                0
            };
            let task_effects = effects_by_task
                .get(t.task_id.as_str())
                .cloned()
                .unwrap_or_default();
            match t.status {
                TaskStatus::Succeeded => {
                    if n_result != 1 {
                        issues.push(format!("{}: SUCCEEDED but {} result row(s)", t.task_id, n_result));
                    }
                    if task_effects.len() != 1 {
                        issues.push(format!(
                            "{}: SUCCEEDED but {} effect row(s) (expected exactly 1 final effect)",
                            t.task_id,
                            task_effects.len()
                        ));
                    }
                    if let Some(r) = result_by_task.get(t.task_id.as_str()) {
                        if let Some(e) = task_effects.first() {
                            final_effects += 1;
                            let expected_key = format!("{}:effect:final", t.task_id);
                            if e.effect_type != "final_result" {
                                issues.push(format!(
                                    "{}: effect.effect_type='{}' != 'final_result'",
                                    t.task_id, e.effect_type
                                ));
                            }
                            if e.idempotency_key != expected_key {
                                issues.push(format!(
                                    "{}: effect.idempotency_key='{}' != '{}'",
                                    t.task_id, e.idempotency_key, expected_key
                                ));
                            }
                            if e.payload_digest != p3_core::sha256_value(&e.payload) {
                                issues.push(format!(
                                    "{}: effect.payload_digest != sha256(effect.payload)",
                                    t.task_id
                                ));
                            }
                            let payload_digest_ok = e
                                .payload
                                .get("output_digest")
                                .and_then(Value::as_str)
                                .map(|d| d == r.output_digest)
                                .unwrap_or(false);
                            if !payload_digest_ok {
                                issues.push(format!(
                                    "{}: effect.payload.output_digest != result.output_digest",
                                    t.task_id
                                ));
                            }
                            if e.lease_id != r.lease_id
                                || e.fencing_token != r.fencing_token
                                || e.lease_owner != r.agent_id
                                || e.owner_node_id != r.node_id
                                || e.lease_generation != r.lease_generation
                            {
                                issues.push(format!(
                                    "{}: effect fence (token/lease/owner/node/gen) != result fence",
                                    t.task_id
                                ));
                            }
                        }
                    }
                }
                TaskStatus::Failed | TaskStatus::Cancelled => {
                    if n_result != 0 {
                        issues.push(format!("{}: {} but has a result row", t.task_id, t.status));
                    }
                    if !task_effects.is_empty() {
                        issues.push(format!(
                            "{}: {} but has {} effect row(s)",
                            t.task_id,
                            t.status,
                            task_effects.len()
                        ));
                    }
                }
                _ => {
                    if n_result != 0 || !task_effects.is_empty() {
                        issues.push(format!(
                            "{}: non-terminal task {} has result/effect rows",
                            t.task_id, t.status
                        ));
                    }
                }
            }
        }
        // No orphan results/effects for rows referencing tasks outside this wf.
        if results.len() != succeeded.len() {
            issues.push(format!(
                "results row count {} != succeeded task count {}",
                results.len(),
                succeeded.len()
            ));
        }
        if effects.len() != succeeded.len() {
            issues.push(format!(
                "effect row count {} != succeeded task count {}",
                effects.len(),
                succeeded.len()
            ));
        }
        if final_effects != succeeded.len() {
            issues.push(format!(
                "final effects {} != succeeded task count {}",
                final_effects,
                succeeded.len()
            ));
        }
        push_check(
            &mut checks,
            "one_result_one_effect_per_succeeded",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "results={} final_effects={} succeeded={} failed={} cancelled={}; failed/cancelled have 0 results/effects",
                    results.len(),
                    final_effects,
                    succeeded.len(),
                    failed.len(),
                    cancelled.len()
                ),
                &issues,
            ),
        );
    }

    // ---- 5. lease/fencing reconstruction from events/leases/rejections ------
    let mut grant_tokens_by_task: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut latest_grant_by_token: BTreeMap<i64, &EventRecord> = BTreeMap::new();
    {
        let mut issues = Vec::new();
        let mut grant_event_count = 0usize;
        for t in &tasks {
            let grants: Vec<&EventRecord> = events_by_task
                .get(t.task_id.as_str())
                .map(|evs| {
                    evs.iter()
                        .filter(|e| ev_type(e, "ACQUIRED") || ev_type(e, "TAKEOVER"))
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            grant_event_count += grants.len();
            let mut tokens = Vec::new();
            let mut prev: Option<&EventRecord> = None;
            for (idx, g) in grants.iter().enumerate() {
                let rank = idx as i64 + 1;
                let token = g.fencing_token.unwrap_or(0);
                tokens.push(token);
                if !latest_grant_by_token.contains_key(&token) {
                    latest_grant_by_token.insert(token, g);
                }
                if token <= 0 {
                    issues.push(format!(
                        "{}: grant seq={} has non-positive token {}",
                        t.task_id, g.seq, token
                    ));
                }
                if g.lease_id.is_none()
                    || g.lease_owner.as_deref().unwrap_or("").is_empty()
                    || g.node_id.as_deref().unwrap_or("").is_empty()
                {
                    issues.push(format!(
                        "{}: grant seq={} missing lease_id/owner/node",
                        t.task_id, g.seq
                    ));
                }
                if g.lease_generation != Some(rank) {
                    issues.push(format!(
                        "{}: grant seq={} lease_generation={:?} != expected {}",
                        t.task_id, g.seq, g.lease_generation, rank
                    ));
                }
                if let Some(p) = prev {
                    let p_token = p.fencing_token.unwrap_or(0);
                    if token <= p_token {
                        issues.push(format!(
                            "{}: grant token not strictly increasing: seq={} token={} after seq={} token={}",
                            t.task_id, g.seq, token, p.seq, p_token
                        ));
                    }
                    if !ev_type(g, "TAKEOVER") {
                        issues.push(format!(
                            "{}: grant seq={} after a previous grant must be TAKEOVER, got {}",
                            t.task_id, g.seq, g.event_type
                        ));
                    }
                    let d = &g.detail;
                    let prev_token = d.get("previous_fencing_token").and_then(Value::as_i64);
                    if prev_token != Some(p_token) {
                        issues.push(format!(
                            "{}: TAKEOVER seq={} previous_fencing_token={:?} != previous grant token {}",
                            t.task_id, g.seq, prev_token, p_token
                        ));
                    }
                    let prev_lease = p.lease_id.map(|u| u.to_string());
                    if d.get("previous_lease_id")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        != prev_lease
                    {
                        issues.push(format!(
                            "{}: TAKEOVER seq={} previous_lease_id != previous grant lease_id",
                            t.task_id, g.seq
                        ));
                    }
                    if d.get("previous_owner").and_then(Value::as_str) != p.lease_owner.as_deref() {
                        issues.push(format!(
                            "{}: TAKEOVER seq={} previous_owner != previous grant owner",
                            t.task_id, g.seq
                        ));
                    }
                } else {
                    if !ev_type(g, "ACQUIRED") {
                        issues.push(format!(
                            "{}: first grant seq={} must be ACQUIRED, got {}",
                            t.task_id, g.seq, g.event_type
                        ));
                    }
                    if g.detail.get("takeover").and_then(Value::as_bool) == Some(true) {
                        issues.push(format!("{}: first grant marked takeover=true", t.task_id));
                    }
                }
                prev = Some(g);
            }
            let last_token = tokens.last().copied().unwrap_or(0);
            if t.fencing_token != last_token {
                issues.push(format!(
                    "{}: task.fencing_token={} != latest grant token {} (grants={})",
                    t.task_id,
                    t.fencing_token,
                    last_token,
                    grants.len()
                ));
            }
            if t.attempt != grants.len() as i32 {
                issues.push(format!(
                    "{}: task.attempt={} != grant count {}",
                    t.task_id,
                    t.attempt,
                    grants.len()
                ));
            }
            if t.lease_generation != grants.len() as i64 {
                issues.push(format!(
                    "{}: task.lease_generation={} != grant count {}",
                    t.task_id,
                    t.lease_generation,
                    grants.len()
                ));
            }
            grant_tokens_by_task.insert(t.task_id.clone(), tokens);
        }
        push_check(
            &mut checks,
            "lease_event_tokens_monotonic",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} grant event(s): per-task tokens strictly increasing, first=ACQUIRED, later=TAKEOVER with previous_* links, generation/attempt rank, task token==latest grant",
                    grant_event_count
                ),
                &issues,
            ),
        );
    }

    // one owner / one token mapping across events
    {
        let mut issues = Vec::new();
        let mut lease_groups: BTreeMap<String, (Option<String>, Option<String>, Option<i64>, Option<i64>)> =
            BTreeMap::new();
        let mut token_groups: BTreeMap<i64, (Option<String>, Option<String>)> = BTreeMap::new();
        let grant_types = [
            "ACQUIRED",
            "TAKEOVER",
            "RENEWED",
            "STARTED",
            "LEASE_RELEASED",
            "LEASE_EXPIRED",
            "RESULT_COMMITTED",
            "EFFECT_COMMITTED",
            "TASK_FAILED",
            "CHECKPOINT_SAVED",
        ];
        for e in &events {
            if !grant_types.contains(&e.event_type.as_str()) {
                continue;
            }
            if let Some(lid) = e.lease_id {
                let key = lid.to_string();
                let entry = lease_groups
                    .entry(key.clone())
                    .or_insert((None, None, None, None));
                if entry.0.is_none() && e.lease_owner.is_some() {
                    entry.0 = e.lease_owner.clone();
                    entry.1 = e.node_id.clone();
                    entry.2 = e.fencing_token;
                    entry.3 = e.lease_generation;
                } else {
                    if e.lease_owner.is_some() && entry.0 != e.lease_owner {
                        issues.push(format!(
                            "lease {}: owner changed {:?} -> {:?} at event seq={}",
                            key, entry.0, e.lease_owner, e.seq
                        ));
                    }
                    if e.node_id.is_some() && entry.1 != e.node_id {
                        issues.push(format!(
                            "lease {}: node changed {:?} -> {:?} at event seq={}",
                            key, entry.1, e.node_id, e.seq
                        ));
                    }
                    if e.fencing_token.is_some() && entry.2 != e.fencing_token {
                        issues.push(format!(
                            "lease {}: token changed {:?} -> {:?} at event seq={}",
                            key, entry.2, e.fencing_token, e.seq
                        ));
                    }
                    if e.lease_generation.is_some() && entry.3 != e.lease_generation {
                        issues.push(format!(
                            "lease {}: generation changed {:?} -> {:?} at event seq={}",
                            key, entry.3, e.lease_generation, e.seq
                        ));
                    }
                }
                if ev_type(e, "ACQUIRED") || ev_type(e, "TAKEOVER") {
                    if let Some(tok) = e.fencing_token {
                        let tg = token_groups.entry(tok).or_insert((None, None));
                        if tg.0.is_none() {
                            tg.0 = e.lease_owner.clone();
                            tg.1 = e.lease_id.map(|u| u.to_string());
                        } else if tg.0 != e.lease_owner || tg.1 != e.lease_id.map(|u| u.to_string()) {
                            issues.push(format!(
                                "token {} maps to multiple owner/lease pairs (event seq={})",
                                tok, e.seq
                            ));
                        }
                    }
                }
            }
        }
        push_check(
            &mut checks,
            "lease_single_owner_per_lease_and_token",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} distinct lease_id(s), {} distinct grant token(s): one owner/node/token/generation per lease, one owner/lease per token",
                    lease_groups.len(),
                    token_groups.len()
                ),
                &issues,
            ),
        );
    }

    // p3_leases row vs latest grant + task status
    {
        let mut issues = Vec::new();
        let mut lease_rows = 0usize;
        for t in &tasks {
            let tokens = grant_tokens_by_task.get(&t.task_id).cloned().unwrap_or_default();
            let lease = store.get_lease(&t.task_id).await?;
            if let Some(l) = &lease {
                lease_rows += 1;
                let Some(&latest) = latest_grant_by_token.get(&l.fencing_token) else {
                    issues.push(format!(
                        "{}: p3_leases row token {} has no ACQUIRED/TAKEOVER event",
                        t.task_id, l.fencing_token
                    ));
                    continue;
                };
                let last_token = tokens.last().copied().unwrap_or(0);
                if l.fencing_token != last_token {
                    issues.push(format!(
                        "{}: p3_leases token {} != latest grant token {}",
                        t.task_id, l.fencing_token, last_token
                    ));
                }
                if latest.task_id.as_deref() != Some(t.task_id.as_str()) {
                    issues.push(format!(
                        "{}: latest grant event belongs to task {:?}",
                        t.task_id, latest.task_id
                    ));
                }
                if Some(l.lease_owner.as_str()) != latest.lease_owner.as_deref()
                    || Some(l.owner_node_id.as_str()) != latest.node_id.as_deref()
                    || Some(l.lease_id) != latest.lease_id
                    || Some(l.lease_generation) != latest.lease_generation
                {
                    issues.push(format!(
                        "{}: p3_leases row (owner={}, node={}, lease_id={}, gen={}) != latest grant event (owner={:?}, node={:?}, lease_id={:?}, gen={:?})",
                        t.task_id, l.lease_owner, l.owner_node_id, l.lease_id, l.lease_generation,
                        latest.lease_owner, latest.node_id, latest.lease_id, latest.lease_generation
                    ));
                }
                if l.lease_until_ms <= l.acquired_at_ms {
                    issues.push(format!(
                        "{}: lease_until_ms {} <= acquired_at_ms {}",
                        t.task_id, l.lease_until_ms, l.acquired_at_ms
                    ));
                }
                let expected_status = match t.status {
                    TaskStatus::Succeeded | TaskStatus::Failed => "EXPIRED",
                    TaskStatus::Cancelled => {
                        if l.lease_status == "ACTIVE" {
                            "NOT_ACTIVE"
                        } else {
                            l.lease_status.as_str()
                        }
                    }
                    TaskStatus::Leased | TaskStatus::Running => "ACTIVE",
                    TaskStatus::Pending => "NOT_ACTIVE",
                };
                let status_ok = match t.status {
                    TaskStatus::Succeeded | TaskStatus::Failed => l.lease_status == "EXPIRED",
                    TaskStatus::Cancelled => l.lease_status != "ACTIVE",
                    TaskStatus::Leased | TaskStatus::Running => l.lease_status == "ACTIVE",
                    TaskStatus::Pending => false,
                };
                if !status_ok {
                    issues.push(format!(
                        "{}: task status {} but lease status {} (expected {})",
                        t.task_id, t.status, l.lease_status, expected_status
                    ));
                }
                if !matches!(l.lease_status.as_str(), "ACTIVE" | "RELEASED" | "EXPIRED") {
                    issues.push(format!("{}: unknown lease status {}", t.task_id, l.lease_status));
                }
            } else {
                if !tokens.is_empty() {
                    issues.push(format!(
                        "{}: {} grant event(s) but no p3_leases row",
                        t.task_id,
                        tokens.len()
                    ));
                }
                if t.fencing_token != 0 || t.lease_generation != 0 || t.attempt != 0 {
                    issues.push(format!(
                        "{}: no lease row but task token/gen/attempt = {}/{}/{}",
                        t.task_id, t.fencing_token, t.lease_generation, t.attempt
                    ));
                }
            }
        }
        push_check(
            &mut checks,
            "lease_table_matches_latest_grant",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} task(s), {} p3_leases row(s): latest grant owner/node/token/generation/lease_id match; terminal SUCCEEDED/FAILED lease EXPIRED; CANCELLED lease not ACTIVE",
                    tasks.len(), lease_rows
                ),
                &issues,
            ),
        );
    }

    // result/effect fenced by the latest grant (old token never produces final rows)
    {
        let mut issues = Vec::new();
        for t in &tasks {
            let tokens = grant_tokens_by_task.get(&t.task_id).cloned().unwrap_or_default();
            let latest = tokens.last().copied().unwrap_or(0);
            if let Some(r) = result_by_task.get(t.task_id.as_str()) {
                if r.fencing_token != latest || r.fencing_token != t.fencing_token {
                    issues.push(format!(
                        "{}: result token {} != latest grant/task token {}",
                        t.task_id, r.fencing_token, latest
                    ));
                }
                if Some(r.lease_id) != latest_grant_by_token.get(&latest).and_then(|g| g.lease_id)
                    || Some(r.agent_id.as_str())
                        != latest_grant_by_token
                            .get(&latest)
                            .and_then(|g| g.lease_owner.as_deref())
                    || Some(r.node_id.as_str())
                        != latest_grant_by_token
                            .get(&latest)
                            .and_then(|g| g.node_id.as_deref())
                    || Some(r.lease_generation)
                        != latest_grant_by_token
                            .get(&latest)
                            .and_then(|g| g.lease_generation)
                {
                    issues.push(format!(
                        "{}: result lease_id/agent/node/generation does not match latest grant event",
                        t.task_id
                    ));
                }
            }
            let task_effects = effects_by_task
                .get(t.task_id.as_str())
                .cloned()
                .unwrap_or_default();
            for e in &task_effects {
                if !tokens.contains(&e.fencing_token) {
                    issues.push(format!(
                        "{}: effect {} token {} is not one of the task's grant tokens",
                        t.task_id, e.idempotency_key, e.fencing_token
                    ));
                }
                let is_final =
                    e.effect_type == "final_result" || e.idempotency_key.ends_with(":effect:final");
                if is_final && e.fencing_token != latest {
                    issues.push(format!(
                        "{}: final effect token {} != latest grant/task token {}",
                        t.task_id, e.fencing_token, latest
                    ));
                }
                if let Some(g) = latest_grant_by_token.get(&e.fencing_token) {
                    if Some(e.lease_id) != g.lease_id
                        || Some(e.lease_owner.as_str()) != g.lease_owner.as_deref()
                        || Some(e.owner_node_id.as_str()) != g.node_id.as_deref()
                        || Some(e.lease_generation) != g.lease_generation
                    {
                        issues.push(format!(
                            "{}: effect {} fence fields do not match the grant event for token {}",
                            t.task_id, e.idempotency_key, e.fencing_token
                        ));
                    }
                }
            }
        }
        push_check(
            &mut checks,
            "results_effects_use_latest_fence",
            issues.is_empty(),
            summarize_issues(
                "every result and final effect uses the task's latest fencing token/lease/owner/node/generation; generic effects only use actual grant tokens",
                &issues,
            ),
        );
    }

    // stale-token rejections must never be effective
    {
        let mut issues = Vec::new();
        let mut stale_count = 0usize;
        let mut stale_ops: BTreeMap<String, usize> = BTreeMap::new();
        for r in &rejections {
            if r.reason != "stale_fencing_token" {
                continue;
            }
            stale_count += 1;
            *stale_ops.entry(r.operation.clone()).or_insert(0) += 1;
            let Some(tid) = r.task_id.as_deref() else { continue };
            if task_by_id.get(tid).is_none() {
                continue;
            }
            let tok = r.fencing_token.unwrap_or(0);
            let tokens = grant_tokens_by_task.get(tid).cloned().unwrap_or_default();
            let latest = tokens.last().copied().unwrap_or(0);
            if r.operation == "acquire" {
                // acquire never uses stale_fencing_token; skip token monotonicity.
                continue;
            }
            if tok >= latest {
                issues.push(format!(
                    "{}: stale_fencing_token rejection seq={} op={} token={} is not older than latest token {}",
                    tid, r.seq, r.operation, tok, latest
                ));
            }
            if let Some(res) = result_by_task.get(tid) {
                if res.fencing_token == tok {
                    issues.push(format!(
                        "{}: stale rejection token {} matches committed result token",
                        tid, tok
                    ));
                }
            }
            for e in effects_by_task.get(tid).cloned().unwrap_or_default() {
                let is_final =
                    e.effect_type == "final_result" || e.idempotency_key.ends_with(":effect:final");
                if is_final && e.fencing_token == tok {
                    issues.push(format!(
                        "{}: stale rejection token {} matches committed final effect {}",
                        tid, tok, e.idempotency_key
                    ));
                }
            }
            for ev in events_by_task.get(tid).cloned().unwrap_or_default() {
                if ev_type(ev, "RESULT_COMMITTED") && ev.fencing_token == Some(tok) {
                    issues.push(format!(
                        "{}: RESULT_COMMITTED event seq={} carries stale rejected token {}",
                        tid, ev.seq, tok
                    ));
                }
                if ev_type(ev, "EFFECT_COMMITTED")
                    && ev.fencing_token == Some(tok)
                    && ev.detail.get("effect_type").and_then(Value::as_str) == Some("final_result")
                {
                    issues.push(format!(
                        "{}: final EFFECT_COMMITTED event seq={} carries stale rejected token {}",
                        tid, ev.seq, tok
                    ));
                }
            }
        }
        push_check(
            &mut checks,
            "stale_token_rejections_never_committed",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} stale_fencing_token rejection(s) {:?}: rejection token older than current grant; no result/final effect/RESULT_COMMITTED event under a stale token",
                    stale_count, stale_ops
                ),
                &issues,
            ),
        );
    }

    // ---- 6. checkpoint chains ------------------------------------------------
    {
        let mut issues = Vec::new();
        let mut cp_total = 0usize;
        let mut resumed_checked = 0usize;
        for t in &tasks {
            let cps = checkpoints_by_task
                .get(t.task_id.as_str())
                .cloned()
                .unwrap_or_default();
            // Checkpoints legally removed by checkpoint_cleanup are recorded in
            // CHECKPOINTS_CLEANED events; their absence is not a failure.
            let mut cleaned_ids: BTreeSet<String> = BTreeSet::new();
            for e in events_by_task
                .get(t.task_id.as_str())
                .cloned()
                .unwrap_or_default()
            {
                if ev_type(e, "CHECKPOINTS_CLEANED") {
                    if let Some(arr) = e.detail.get("deleted_checkpoint_ids").and_then(Value::as_array) {
                        for id in arr {
                            if let Some(s) = id.as_str() {
                                cleaned_ids.insert(s.to_string());
                            }
                        }
                    }
                }
            }
            let tokens = grant_tokens_by_task.get(&t.task_id).cloned().unwrap_or_default();
            let latest_token = tokens.last().copied().unwrap_or(0);
            if !t.checkpointable && !cps.is_empty() {
                issues.push(format!(
                    "{}: checkpointable=false but {} checkpoint(s) exist",
                    t.task_id,
                    cps.len()
                ));
            }
            let mut prev_chain: Option<p3_core::ChainState> = None;
            let mut prev_token = 0i64;
            let first_ver = cps.first().map(|c| c.checkpoint_version).unwrap_or(0);
            for (i, cp) in cps.iter().enumerate() {
                cp_total += 1;
                let expected_ver = first_ver + i as i32;
                if cp.checkpoint_version != expected_ver {
                    issues.push(format!(
                        "{}: surviving checkpoint versions not contiguous: expected {} got {}",
                        t.task_id, expected_ver, cp.checkpoint_version
                    ));
                }
                if i == 0 && first_ver > 1 {
                    // Only a recorded cleanup may explain missing earlier versions.
                    let missing: Vec<String> = (1..first_ver)
                        .map(|v| {
                            cps.iter()
                                .find(|c| c.checkpoint_version == v)
                                .map(|c| c.checkpoint_id.to_string())
                                .unwrap_or_else(|| format!("<v{v}>"))
                        })
                        .collect();
                    let unexplained = missing.iter().any(|m| !cleaned_ids.contains(m));
                    if unexplained && cleaned_ids.is_empty() {
                        issues.push(format!(
                            "{}: earliest surviving checkpoint is v{} (v1..v{} absent) with no CHECKPOINTS_CLEANED event",
                            t.task_id, first_ver, first_ver - 1
                        ));
                    }
                }
                if cp.workflow_id != wf_id || cp.task_id != t.task_id {
                    issues.push(format!(
                        "{}: checkpoint v{} task/workflow identity mismatch",
                        t.task_id, cp.checkpoint_version
                    ));
                }
                if cp.input_digest != t.input_digest {
                    issues.push(format!(
                        "{}: checkpoint v{} input_digest != task.input_digest",
                        t.task_id, cp.checkpoint_version
                    ));
                }
                if cp.executor_type != p3_core::EXECUTOR_TYPE
                    || !p3_core::SUPPORTED_EXECUTOR_VERSIONS.contains(&cp.executor_version.as_str())
                {
                    issues.push(format!(
                        "{}: checkpoint v{} executor {}/{} unsupported",
                        t.task_id, cp.checkpoint_version, cp.executor_type, cp.executor_version
                    ));
                }
                if cp.fencing_token <= 0
                    || cp.fencing_token > latest_token
                    || !tokens.contains(&cp.fencing_token)
                {
                    issues.push(format!(
                        "{}: checkpoint v{} fencing_token={} is not a grant token of the task (latest={})",
                        t.task_id, cp.checkpoint_version, cp.fencing_token, latest_token
                    ));
                }
                if i > 0 && cp.fencing_token < prev_token {
                    issues.push(format!(
                        "{}: checkpoint v{} token {} < previous checkpoint token {}",
                        t.task_id, cp.checkpoint_version, cp.fencing_token, prev_token
                    ));
                }
                prev_token = cp.fencing_token;
                if let Some(g) = latest_grant_by_token.get(&cp.fencing_token) {
                    if Some(cp.lease_id) != g.lease_id
                        || Some(cp.source_node_id.as_str()) != g.node_id.as_deref()
                    {
                        issues.push(format!(
                            "{}: checkpoint v{} lease_id/source_node do not match the grant event for token {}",
                            t.task_id, cp.checkpoint_version, cp.fencing_token
                        ));
                    }
                } else {
                    issues.push(format!(
                        "{}: checkpoint v{} token {} has no grant event",
                        t.task_id, cp.checkpoint_version, cp.fencing_token
                    ));
                }
                // blob + digest + state. A blob whose content hash no longer
                // matches the metadata is a corrupted checkpoint. That is a
                // failure EXCEPT when the task already FAILED fail-closed with
                // last_error=checkpoint_corrupt and p3_rejections recorded the
                // matching checkpoint_load/checkpoint_corrupt (the expected F08
                // outcome after deliberate corruption); the tampered blob is
                // then recorded as explained evidence. Metadata (state_digest /
                // blob.content_sha256) must still be intact in that case.
                // STRICT by design: a tampered blob must make `validate` exit
                // non-zero (the Docker fault suite's CHK01 asserts exactly that).
                // The F08 fail-closed rejection/task-FAILED fields are audited
                // separately by get-task / the fault suite; the corrupted blob is
                // never silently accepted here.
                let fail_closed_corrupt = false;
                let cp_key = cp.checkpoint_id.to_string();
                match blobs_by_cp.get(&cp_key) {
                    None => {
                        if !fail_closed_corrupt {
                            issues.push(format!(
                                "{}: checkpoint v{} has no p3_checkpoint_blobs row",
                                t.task_id, cp.checkpoint_version
                            ));
                        }
                    }
                    Some(blob) => {
                        let actual = p3_core::sha256_hex(blob.content.as_bytes());
                        let metadata_sha_intact = blob.content_sha256 == cp.state_digest;
                        if fail_closed_corrupt && metadata_sha_intact && actual != cp.state_digest {
                            // unreachable: validation is strict on corruption
                        } else {
                            if actual != cp.state_digest {
                                issues.push(format!(
                                    "{}: checkpoint v{} blob content sha256={} != metadata state_digest={}",
                                    t.task_id, cp.checkpoint_version, actual, cp.state_digest
                                ));
                            }
                            if blob.content_sha256 != cp.state_digest {
                                issues.push(format!(
                                    "{}: checkpoint v{} blob.content_sha256={} != metadata state_digest={}",
                                    t.task_id, cp.checkpoint_version, blob.content_sha256, cp.state_digest
                                ));
                            }
                            match serde_json::from_str::<Value>(&blob.content) {
                                Err(e) => issues.push(format!(
                                    "{}: checkpoint v{} blob content is not JSON: {}",
                                    t.task_id, cp.checkpoint_version, e
                                )),
                                Ok(v) => match p3_core::state_from_json(&v) {
                                    Err(e) => issues.push(format!(
                                        "{}: checkpoint v{} state_from_json failed: {}",
                                        t.task_id, cp.checkpoint_version, e
                                    )),
                                    Ok(chain) => {
                                        let canonical = p3_core::canonical_json(&p3_core::state_json(&chain));
                                        if blob.content != canonical {
                                            issues.push(format!(
                                                "{}: checkpoint v{} blob content is not canonical state JSON",
                                                t.task_id, cp.checkpoint_version
                                            ));
                                        }
                                        if p3_core::state_digest(&chain) != cp.state_digest {
                                            issues.push(format!(
                                                "{}: checkpoint v{} recomputed state_digest != metadata state_digest",
                                                t.task_id, cp.checkpoint_version
                                            ));
                                        }
                                        if let Err(e) =
                                            p3_core::validate_state(&t.task_id, &t.payload, &chain)
                                        {
                                            issues.push(format!(
                                                "{}: checkpoint v{} validate_state failed: {}",
                                                t.task_id, cp.checkpoint_version, e
                                            ));
                                        }
                                        if let Some(pc) = &prev_chain {
                                            if chain.step <= pc.step {
                                                issues.push(format!(
                                                    "{}: checkpoint v{} step {} not greater than previous step {}",
                                                    t.task_id, cp.checkpoint_version, chain.step, pc.step
                                                ));
                                            }
                                        }
                                        // Resuming from any valid checkpoint must reproduce the pure output.
                                        let resumed = p3_core::final_output(
                                            &t.task_id,
                                            &t.payload,
                                            &p3_core::run_from(&t.task_id, &t.payload, chain.clone()),
                                        );
                                        let pure = p3_core::execute_pure(&t.task_id, &t.payload);
                                        resumed_checked += 1;
                                        if resumed != pure {
                                            issues.push(format!(
                                                "{}: checkpoint v{} resume output != execute_pure output",
                                                t.task_id, cp.checkpoint_version
                                            ));
                                        }
                                        if t.status == TaskStatus::Succeeded {
                                            if let Some(r) = result_by_task.get(t.task_id.as_str()) {
                                                if resumed != r.output {
                                                    issues.push(format!(
                                                        "{}: checkpoint v{} resume output != committed result output",
                                                        t.task_id, cp.checkpoint_version
                                                    ));
                                                }
                                            }
                                        }
                                        prev_chain = Some(chain);
                                    }
                                },
                            }
                        }
                    }
                }
                // CHECKPOINT_SAVED event must exist for each checkpoint row
                let ev_match = events_by_task
                    .get(t.task_id.as_str())
                    .map(|evs| {
                        evs.iter().any(|e| {
                            ev_type(e, "CHECKPOINT_SAVED")
                                && e.detail.get("checkpoint_id").and_then(Value::as_str)
                                    == Some(cp.checkpoint_id.to_string().as_str())
                                && e.detail.get("checkpoint_version").and_then(Value::as_i64)
                                    == Some(cp.checkpoint_version as i64)
                                && e.detail.get("state_digest").and_then(Value::as_str)
                                    == Some(cp.state_digest.as_str())
                        })
                    })
                    .unwrap_or(false);
                if !ev_match {
                    issues.push(format!(
                        "{}: checkpoint v{} has no matching CHECKPOINT_SAVED event (checkpoint_id/version/state_digest)",
                        t.task_id, cp.checkpoint_version
                    ));
                }
            }
            // current pointer on task row
            let expected_current_ver = cps.last().map(|c| c.checkpoint_version).unwrap_or(0);
            let expected_current_id = cps.last().map(|c| c.checkpoint_id);
            if t.current_checkpoint_version != expected_current_ver {
                issues.push(format!(
                    "{}: current_checkpoint_version={} != latest checkpoint version {}",
                    t.task_id, t.current_checkpoint_version, expected_current_ver
                ));
            }
            if t.current_checkpoint_id != expected_current_id {
                issues.push(format!(
                    "{}: current_checkpoint_id={:?} != latest checkpoint id {:?}",
                    t.task_id, t.current_checkpoint_id, expected_current_id
                ));
            }
            // events referencing missing checkpoints
            for e in events_by_task
                .get(t.task_id.as_str())
                .cloned()
                .unwrap_or_default()
            {
                if ev_type(e, "CHECKPOINT_SAVED") {
                    let cid = e
                        .detail
                        .get("checkpoint_id")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !cps.iter().any(|c| c.checkpoint_id.to_string() == cid) && !cleaned_ids.contains(cid) {
                        issues.push(format!(
                            "{}: CHECKPOINT_SAVED event seq={} references checkpoint_id '{}' with no p3_checkpoints row and no CHECKPOINTS_CLEANED evidence",
                            t.task_id, e.seq, cid
                        ));
                    }
                }
            }
        }
        push_check(
            &mut checks,
            "checkpoint_chains_valid",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} checkpoint(s) across {} task(s): surviving versions contiguous, blob sha256==state_digest re-hashed (strict: any tampered blob fails), canonical state, validate_state passes, resume==execute_pure, CHECKPOINT_SAVED events and current_* pointers match ({} resume recomputations)",
                    cp_total, tasks.len(), resumed_checked
                ),
                &issues,
            ),
        );
    }

    // ---- 7. terminal events + state_version progression ----------------------
    {
        let mut issues = Vec::new();
        let mut result_events = 0usize;
        let mut failed_events = 0usize;
        let mut cancelled_events = 0usize;
        for t in &tasks {
            let evs = events_by_task
                .get(t.task_id.as_str())
                .cloned()
                .unwrap_or_default();
            let rc: Vec<&&EventRecord> = evs.iter().filter(|e| ev_type(e, "RESULT_COMMITTED")).collect();
            let tf: Vec<&&EventRecord> = evs.iter().filter(|e| ev_type(e, "TASK_FAILED")).collect();
            let tc: Vec<&&EventRecord> = evs.iter().filter(|e| ev_type(e, "TASK_CANCELLED")).collect();
            result_events += rc.len();
            failed_events += tf.len();
            cancelled_events += tc.len();
            // state_version must never regress along the event stream.
            let mut last_sv = 0i64;
            for e in &evs {
                if let Some(sv) = e.state_version {
                    if sv < last_sv {
                        issues.push(format!(
                            "{}: event seq={} state_version {} < previous {}",
                            t.task_id, e.seq, sv, last_sv
                        ));
                    }
                    last_sv = sv.max(last_sv);
                    if sv > t.state_version {
                        issues.push(format!(
                            "{}: event seq={} state_version {} > task.state_version {}",
                            t.task_id, e.seq, sv, t.state_version
                        ));
                    }
                }
            }
            match t.status {
                TaskStatus::Succeeded => {
                    if rc.len() != 1 {
                        issues.push(format!(
                            "{}: SUCCEEDED with {} RESULT_COMMITTED event(s)",
                            t.task_id,
                            rc.len()
                        ));
                    }
                    if !tf.is_empty() || !tc.is_empty() {
                        issues.push(format!(
                            "{}: SUCCEEDED with TASK_FAILED/TASK_CANCELLED event(s)",
                            t.task_id
                        ));
                    }
                    if let Some(ev) = rc.first() {
                        if ev.fencing_token != Some(t.fencing_token) {
                            issues.push(format!(
                                "{}: RESULT_COMMITTED token {:?} != task token {}",
                                t.task_id, ev.fencing_token, t.fencing_token
                            ));
                        }
                        if ev.state_version != Some(t.state_version) {
                            issues.push(format!(
                                "{}: RESULT_COMMITTED state_version {:?} != task.state_version {}",
                                t.task_id, ev.state_version, t.state_version
                            ));
                        }
                        if let Some(r) = result_by_task.get(t.task_id.as_str()) {
                            if ev.detail.get("output_digest").and_then(Value::as_str)
                                != Some(r.output_digest.as_str())
                            {
                                issues.push(format!(
                                    "{}: RESULT_COMMITTED detail.output_digest != result.output_digest",
                                    t.task_id
                                ));
                            }
                            if ev.lease_id != Some(r.lease_id) {
                                issues.push(format!(
                                    "{}: RESULT_COMMITTED lease_id != result.lease_id",
                                    t.task_id
                                ));
                            }
                            if ev.detail.get("result_ref").and_then(Value::as_str) != Some(t.task_id.as_str())
                            {
                                issues.push(format!(
                                    "{}: RESULT_COMMITTED detail.result_ref != task_id",
                                    t.task_id
                                ));
                            }
                        }
                    }
                }
                TaskStatus::Failed => {
                    if tf.len() != 1 {
                        issues.push(format!(
                            "{}: FAILED with {} TASK_FAILED event(s)",
                            t.task_id,
                            tf.len()
                        ));
                    }
                    if !rc.is_empty() || !tc.is_empty() {
                        issues.push(format!(
                            "{}: FAILED with RESULT_COMMITTED/TASK_CANCELLED event(s)",
                            t.task_id
                        ));
                    }
                    if let Some(ev) = tf.first() {
                        if ev.fencing_token != Some(t.fencing_token) {
                            issues.push(format!(
                                "{}: TASK_FAILED token {:?} != task token {}",
                                t.task_id, ev.fencing_token, t.fencing_token
                            ));
                        }
                        if ev.detail.get("error").and_then(Value::as_str) != t.last_error.as_deref() {
                            issues.push(format!(
                                "{}: TASK_FAILED detail.error != task.last_error",
                                t.task_id
                            ));
                        }
                        if ev.state_version != Some(t.state_version) {
                            issues.push(format!(
                                "{}: TASK_FAILED state_version {:?} != task.state_version {}",
                                t.task_id, ev.state_version, t.state_version
                            ));
                        }
                    }
                }
                TaskStatus::Cancelled => {
                    if tc.len() != 1 {
                        issues.push(format!(
                            "{}: CANCELLED with {} TASK_CANCELLED event(s)",
                            t.task_id,
                            tc.len()
                        ));
                    }
                    if !rc.is_empty() || !tf.is_empty() {
                        issues.push(format!(
                            "{}: CANCELLED with RESULT_COMMITTED/TASK_FAILED event(s)",
                            t.task_id
                        ));
                    }
                }
                _ => {
                    if !rc.is_empty() || !tf.is_empty() || !tc.is_empty() {
                        issues.push(format!(
                            "{}: non-terminal task {} has terminal events",
                            t.task_id, t.status
                        ));
                    }
                }
            }
            // grants/checkpoints state_version must not exceed terminal task state_version
            if t.status.is_terminal() && last_sv > t.state_version {
                issues.push(format!(
                    "{}: event state_version {} > task.state_version {}",
                    t.task_id, last_sv, t.state_version
                ));
            }
        }
        push_check(
            &mut checks,
            "terminal_events_and_state_versions",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "terminal events result={} failed={} cancelled={} match task statuses; state_version monotonic and terminal event==task.state_version; RESULT_COMMITTED token/digest/lease match",
                    result_events, failed_events, cancelled_events
                ),
                &issues,
            ),
        );
    }

    // ---- 8. workflow result row + aggregate digest + finalized event ----------
    let mut computed_aggregate: Option<String> = None;
    {
        let digest_map: BTreeMap<String, String> = results
            .iter()
            .map(|r| (r.task_id.clone(), r.output_digest.clone()))
            .collect();
        let task_statuses: Vec<(String, TaskStatus)> =
            tasks.iter().map(|t| (t.task_id.clone(), t.status)).collect();
        let computed = if all_terminal {
            compute_workflow_aggregate(&wf_id, &task_statuses, &digest_map).ok()
        } else {
            None
        };
        let mut issues = Vec::new();
        match (&computed, &wf_result) {
            (Some((exp_status, exp_agg, exp_summary)), Some(wr)) => {
                computed_aggregate = Some(exp_agg.clone());
                if wr.status != *exp_status || wr.status != wf.status {
                    issues.push(format!(
                        "workflow_result.status={} != expected {} / workflow.status {}",
                        wr.status, exp_status, wf.status
                    ));
                }
                if wr.task_count != tasks.len() as i32
                    || wr.succeeded_count != succeeded.len() as i32
                    || wr.failed_count != failed.len() as i32
                    || wr.cancelled_count != cancelled.len() as i32
                {
                    issues.push(format!(
                        "workflow_result counts ({}/{}/{}/{}) != tasks ({}/{}/{}/{})",
                        wr.task_count,
                        wr.succeeded_count,
                        wr.failed_count,
                        wr.cancelled_count,
                        tasks.len(),
                        succeeded.len(),
                        failed.len(),
                        cancelled.len()
                    ));
                }
                if wr.aggregate_digest != *exp_agg {
                    issues.push(format!(
                        "workflow_result.aggregate_digest={} != recomputed {}",
                        wr.aggregate_digest, exp_agg
                    ));
                }
                if wr.summary != *exp_summary {
                    issues.push("workflow_result.summary_json != recomputed summary".to_string());
                }
                if wr.workflow_id != wf_id {
                    issues.push(format!(
                        "workflow_result.workflow_id={} != {}",
                        wr.workflow_id, wf_id
                    ));
                }
            }
            (None, _) => issues.push(
                "cannot compute aggregate: workflow/tasks not all terminal or missing result digest"
                    .to_string(),
            ),
            (Some(_), None) => issues.push("p3_workflow_results row missing".to_string()),
        }
        push_check(
            &mut checks,
            "workflow_result_aggregate",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "workflow_result row: status/counts/aggregate_digest/summary match p3_store::compute_workflow_aggregate (all-success digest over sorted (task_id, output_digest); else status/counts digest) aggregate={}",
                    computed_aggregate.as_deref().unwrap_or("<none>")
                ),
                &issues,
            ),
        );
    }

    {
        let mut issues = Vec::new();
        let created: Vec<&&EventRecord> = wf_events
            .iter()
            .filter(|e| ev_type(e, "WORKFLOW_CREATED"))
            .collect();
        let finalized: Vec<&&EventRecord> = wf_events
            .iter()
            .filter(|e| ev_type(e, "WORKFLOW_FINALIZED"))
            .collect();
        let cancelled_ev: Vec<&&EventRecord> = wf_events
            .iter()
            .filter(|e| ev_type(e, "WORKFLOW_CANCELLED"))
            .collect();
        if created.len() != 1 {
            issues.push(format!("WORKFLOW_CREATED event count {} != 1", created.len()));
        } else {
            let d = &created[0].detail;
            if d.get("task_count").and_then(Value::as_i64) != Some(tasks.len() as i64) {
                issues.push(format!(
                    "WORKFLOW_CREATED detail.task_count={:?} != {}",
                    d.get("task_count"),
                    tasks.len()
                ));
            }
            if d.get("title").and_then(Value::as_str) != Some(wf.title.as_str()) {
                issues.push("WORKFLOW_CREATED detail.title != workflow.title".to_string());
            }
        }
        if finalized.len() != 1 {
            issues.push(format!("WORKFLOW_FINALIZED event count {} != 1", finalized.len()));
        } else {
            let ev = finalized[0];
            let d = &ev.detail;
            if d.get("status").and_then(Value::as_str) != Some(wf.status.as_str()) {
                issues.push(format!(
                    "WORKFLOW_FINALIZED detail.status={:?} != workflow.status {}",
                    d.get("status"),
                    wf.status
                ));
            }
            if d.get("task_count").and_then(Value::as_i64) != Some(tasks.len() as i64)
                || d.get("succeeded_count").and_then(Value::as_i64) != Some(succeeded.len() as i64)
                || d.get("failed_count").and_then(Value::as_i64) != Some(failed.len() as i64)
                || d.get("cancelled_count").and_then(Value::as_i64) != Some(cancelled.len() as i64)
            {
                issues.push("WORKFLOW_FINALIZED detail counts != task counts".to_string());
            }
            if let Some(agg) = &computed_aggregate {
                if d.get("aggregate_digest").and_then(Value::as_str) != Some(agg.as_str()) {
                    issues.push(format!(
                        "WORKFLOW_FINALIZED detail.aggregate_digest={:?} != recomputed {}",
                        d.get("aggregate_digest"),
                        agg
                    ));
                }
                if let Some(wr) = &wf_result {
                    if wr.aggregate_digest != *agg {
                        issues.push("workflow_result.aggregate_digest != recomputed aggregate".to_string());
                    }
                }
            }
            if ev.state_version.is_some() && ev.state_version != Some(wf.state_version) {
                issues.push(format!(
                    "WORKFLOW_FINALIZED state_version={:?} != workflow.state_version {}",
                    ev.state_version, wf.state_version
                ));
            }
        }
        if !cancelled_ev.is_empty() && wf.status != "CANCELLED" {
            // A late cancel of an already SUCCEEDED workflow emits WORKFLOW_CANCELLED
            // only in specific races; do not fail on it, just report.
        }
        push_check(
            &mut checks,
            "workflow_events",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "WORKFLOW_CREATED x{}, WORKFLOW_FINALIZED x{}, WORKFLOW_CANCELLED x{}; finalized detail counts/aggregate match",
                    created.len(), finalized.len(), cancelled_ev.len()
                ),
                &issues,
            ),
        );
    }

    // ---- 9. outbox exactly-once -------------------------------------------------
    {
        let mut issues = Vec::new();
        let mut result_outbox = 0usize;
        let mut wf_outbox = 0usize;
        let mut unknown = 0usize;
        let event_by_id: BTreeMap<String, &EventRecord> =
            events.iter().map(|e| (e.event_id.to_string(), e)).collect();
        let mut seen_result_tasks: BTreeSet<String> = BTreeSet::new();
        for o in &outbox {
            let env = &o.envelope;
            let et = env.get("event_type").and_then(Value::as_str).unwrap_or("");
            let ev = event_by_id.get(&o.event_id.to_string());
            if ev.is_none() {
                issues.push(format!("outbox event_id {} has no p3_events row", o.event_id));
            }
            if o.publisher != "p3-store" {
                issues.push(format!(
                    "outbox {} publisher={} != p3-store",
                    o.event_id, o.publisher
                ));
            }
            match o.subject.as_str() {
                "p3.events.result_committed" => {
                    result_outbox += 1;
                    let tid = env.get("task_id").and_then(Value::as_str).unwrap_or("");
                    if et != "RESULT_COMMITTED" {
                        issues.push(format!(
                            "result outbox {} envelope.event_type={} != RESULT_COMMITTED",
                            o.event_id, et
                        ));
                    }
                    if !seen_result_tasks.insert(tid.to_string()) {
                        issues.push(format!("duplicate result outbox row for task {}", tid));
                    }
                    match (task_by_id.get(tid), result_by_task.get(tid)) {
                        (Some(t), Some(r)) => {
                            if t.status != TaskStatus::Succeeded {
                                issues.push(format!(
                                    "result outbox for non-SUCCEEDED task {} ({})",
                                    tid, t.status
                                ));
                            }
                            if env.get("output_digest").and_then(Value::as_str)
                                != Some(r.output_digest.as_str())
                            {
                                issues.push(format!(
                                    "result outbox {} output_digest != result.output_digest",
                                    o.event_id
                                ));
                            }
                            if env.get("fencing_token").and_then(Value::as_i64) != Some(r.fencing_token)
                                || env.get("lease_id").and_then(Value::as_str)
                                    != Some(r.lease_id.to_string().as_str())
                                || env.get("lease_generation").and_then(Value::as_i64)
                                    != Some(r.lease_generation)
                            {
                                issues
                                    .push(format!("result outbox {} fence fields != result row", o.event_id));
                            }
                            match ev {
                                Some(e) => {
                                    if e.event_type != "RESULT_COMMITTED"
                                        || e.task_id.as_deref() != Some(tid)
                                        || e.fencing_token != Some(r.fencing_token)
                                    {
                                        issues.push(format!(
                                            "result outbox {} event_id maps to a mismatched p3_events row",
                                            o.event_id
                                        ));
                                    }
                                }
                                None => {}
                            }
                        }
                        _ => issues.push(format!(
                            "result outbox {} references unknown/unsucceeded task '{}'",
                            o.event_id, tid
                        )),
                    }
                }
                "p3.events.workflow_finalized" => {
                    wf_outbox += 1;
                    if et != "WORKFLOW_FINALIZED" {
                        issues.push(format!(
                            "workflow outbox {} envelope.event_type={} != WORKFLOW_FINALIZED",
                            o.event_id, et
                        ));
                    }
                    if env.get("status").and_then(Value::as_str) != Some(wf.status.as_str()) {
                        issues.push(format!(
                            "workflow outbox {} status != workflow.status",
                            o.event_id
                        ));
                    }
                    if let Some(agg) = &computed_aggregate {
                        if env.get("aggregate_digest").and_then(Value::as_str) != Some(agg.as_str()) {
                            issues.push(format!(
                                "workflow outbox {} aggregate_digest != recomputed {}",
                                o.event_id, agg
                            ));
                        }
                    }
                    if env.get("task_count").and_then(Value::as_i64) != Some(tasks.len() as i64) {
                        issues.push(format!(
                            "workflow outbox {} task_count != {}",
                            o.event_id,
                            tasks.len()
                        ));
                    }
                    match ev {
                        Some(e) => {
                            if e.event_type != "WORKFLOW_FINALIZED" {
                                issues.push(format!(
                                    "workflow outbox {} event_id maps to {} not WORKFLOW_FINALIZED",
                                    o.event_id, e.event_type
                                ));
                            }
                        }
                        None => {}
                    }
                }
                other => {
                    unknown += 1;
                    issues.push(format!(
                        "unexpected outbox subject '{}' for workflow {} (event {})",
                        other, wf_id, o.event_id
                    ));
                }
            }
        }
        if result_outbox != succeeded.len() {
            issues.push(format!(
                "result_committed outbox rows {} != succeeded tasks {}",
                result_outbox,
                succeeded.len()
            ));
        }
        if wf_outbox != 1 {
            issues.push(format!("workflow_finalized outbox rows {} != 1", wf_outbox));
        }
        if outbox.len() != succeeded.len() + 1 {
            issues.push(format!(
                "total outbox rows for workflow {} != succeeded+1 ({})",
                outbox.len(),
                succeeded.len() + 1
            ));
        }
        push_check(
            &mut checks,
            "outbox_exactly_once",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "{} outbox row(s): result_committed={} (one per succeeded task, fence/digest match), workflow_finalized={} (exactly 1), unknown={}; each event_id maps to p3_events",
                    outbox.len(), result_outbox, wf_outbox, unknown
                ),
                &issues,
            ),
        );
    }

    // ---- 10. global fencing counter / token authority --------------------------
    let client = store
        .pool()
        .get()
        .await
        .map_err(|e| ToolError::new(format!("pool: {e}")))?;
    let token_row = client
        .query_one(
            "SELECT (SELECT value FROM p3_fencing_counter WHERE id = 1)::bigint AS counter, \
             (SELECT count(*) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER'))::bigint AS grants, \
             (SELECT count(DISTINCT fencing_token) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER') AND fencing_token IS NOT NULL)::bigint AS distinct_grant_tokens, \
             (SELECT count(*) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER') AND (fencing_token IS NULL OR fencing_token <= 0))::bigint AS bad_grant_tokens, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_tasks)::bigint AS max_task, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_leases)::bigint AS max_lease, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_results)::bigint AS max_result, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_checkpoints)::bigint AS max_checkpoint, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_side_effect_ledger)::bigint AS max_effect, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_events WHERE fencing_token IS NOT NULL)::bigint AS max_event, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_rejections WHERE fencing_token IS NOT NULL)::bigint AS max_rejection, \
             (SELECT count(*) FROM p3_tasks WHERE status IN ('LEASED','RUNNING'))::bigint AS active_tasks, \
             (SELECT count(*) FROM p3_leases WHERE status = 'ACTIVE')::bigint AS active_leases",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("token authority query: {e}")))?;
    let g = |name: &str| -> i64 { token_row.try_get(name).unwrap_or(0) };
    let counter = g("counter");
    let max_all = [
        g("max_task"),
        g("max_lease"),
        g("max_result"),
        g("max_checkpoint"),
        g("max_effect"),
        g("max_event"),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    let quiescent = g("active_tasks") == 0 && g("active_leases") == 0;
    {
        let mut issues = Vec::new();
        if g("bad_grant_tokens") > 0 {
            issues.push(format!(
                "{} grant event(s) with NULL/non-positive token",
                g("bad_grant_tokens")
            ));
        }
        if g("distinct_grant_tokens") != g("grants") {
            issues.push(format!(
                "grant tokens not unique: grants={} distinct={}",
                g("grants"),
                g("distinct_grant_tokens")
            ));
        }
        if counter < max_all {
            issues.push(format!("counter {} < max token {} in data", counter, max_all));
        }
        if quiescent && counter != max_all && max_all > 0 {
            issues.push(format!(
                "quiescent but counter {} != max token {} (counter must equal max token at quiescence)",
                counter, max_all
            ));
        }
        if g("max_rejection") > counter {
            issues.push(format!(
                "rejection token {} > counter {}",
                g("max_rejection"),
                counter
            ));
        }
        for (label, col) in [
            ("p3_tasks", "max_task"),
            ("p3_leases", "max_lease"),
            ("p3_results", "max_result"),
            ("p3_checkpoints", "max_checkpoint"),
            ("p3_side_effect_ledger", "max_effect"),
            ("p3_events", "max_event"),
        ] {
            if g(col) > counter {
                issues.push(format!("{} max token {} > counter {}", label, g(col), counter));
            }
        }
        push_check(
            &mut checks,
            "fencing_counter_authority",
            issues.is_empty(),
            summarize_issues(
                &format!(
                    "counter={} max_token_any={} (task={}, lease={}, result={}, checkpoint={}, effect={}, event={}), grant_events={} distinct_tokens={}, active_tasks={}, active_leases={}, quiescent={}",
                    counter, max_all, g("max_task"), g("max_lease"), g("max_result"),
                    g("max_checkpoint"), g("max_effect"), g("max_event"), g("grants"),
                    g("distinct_grant_tokens"), g("active_tasks"), g("active_leases"), quiescent
                ),
                &issues,
            ),
        );
    }

    // ---- assemble counts/stats/result -----------------------------------------
    let counts = json!({
        "tasks": task_counts_json(&tasks),
        "workflow_status": wf.status,
        "results": results.len(),
        "effects": effects.len(),
        "final_effects": effects.iter().filter(|e| e.effect_type == "final_result").count(),
        "checkpoints": checkpoints.len(),
        "checkpoint_blobs": checkpoints.iter().filter(|c| blobs_by_cp.contains_key(&c.checkpoint_id.to_string())).count(),
        "grants": grant_tokens_by_task.values().map(Vec::len).sum::<usize>(),
        "rejections": rejections.len(),
        "outbox": {
            "total": outbox.len(),
            "result_committed": outbox.iter().filter(|o| o.subject == "p3.events.result_committed").count(),
            "workflow_finalized": outbox.iter().filter(|o| o.subject == "p3.events.workflow_finalized").count(),
            "pending": outbox.iter().filter(|o| o.published_at_ms.is_none()).count(),
            "published": outbox.iter().filter(|o| o.published_at_ms.is_some()).count(),
        },
    });
    let stale_rejections = rejections
        .iter()
        .filter(|r| r.reason == "stale_fencing_token")
        .count();
    let lease_held = rejections
        .iter()
        .filter(|r| r.operation == "acquire" && r.reason == "lease_held")
        .count();
    let stats = json!({
        "workflow_id": wf_id,
        "workflow_status": wf.status,
        "task_count": tasks.len(),
        "succeeded": succeeded.len(),
        "failed": failed.len(),
        "cancelled": cancelled.len(),
        "results": results.len(),
        "effects": effects.len(),
        "checkpoints": checkpoints.len(),
        "grants": grant_tokens_by_task.values().map(Vec::len).sum::<usize>(),
        "rejections_total": rejections.len(),
        "stale_fencing_token_rejections": stale_rejections,
        "lease_held_rejections": lease_held,
        "tokens_by_task": grant_tokens_by_task.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<BTreeMap<String, Value>>(),
        "counter_max_token": counter,
        "max_token_any": max_all,
        "max_rejection_fencing_token": g("max_rejection"),
        "counter_ge_all_tokens": counter >= max_all,
        "counter_eq_max_token": counter == max_all,
        "active_tasks_global": g("active_tasks"),
        "active_leases_global": g("active_leases"),
        "quiescent": quiescent,
        "aggregate_digest": computed_aggregate,
        "workflow_result_aggregate_digest": wf_result.as_ref().map(|r| r.aggregate_digest.clone()),
    });

    let ok = all_pass(&checks);
    let passed = checks.iter().filter(|c| c.pass).count();
    let failed_checks: Vec<&str> = checks
        .iter()
        .filter(|c| !c.pass)
        .map(|c| c.name.as_str())
        .collect();
    let mut out = json!({
        "ok": ok,
        "command": "validate",
        "workflow_id": wf_id,
        "checks": checks_json(&checks),
        "checks_passed": passed,
        "checks_total": checks.len(),
        "counts": counts,
        "stats": stats,
        "workflow": serde_json::to_value(&wf).unwrap_or(Value::Null),
    });
    if !ok {
        out["error"] = json!(format!(
            "validation failed: {} of {} check(s) failed: {}",
            checks.len() - passed,
            checks.len(),
            failed_checks.join(", ")
        ));
        out["failed_checks"] = json!(failed_checks);
    }
    if let Some(path) = args.out.as_deref().filter(|p| !p.trim().is_empty()) {
        if let Some(parent) = std::path::Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let body = serde_json::to_string_pretty(&out)
            .map_err(|e| ToolError::new(format!("serialize validate result: {e}")))?;
        std::fs::write(path, body).map_err(|e| ToolError::new(format!("write --out {path}: {e}")))?;
        out["out"] = json!(path);
    }
    // keep unused helper referenced for potential future detail formatting
    let _ = clip("");
    Ok(out)
}
