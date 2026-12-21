//! Real-DB lease / fencing / checkpoint fault probes.
//!
//! Every probe deliberately drives the store through a real race, DB-clock
//! expiry + takeover and stale-token attempts; nothing here fakes a result. The
//! tool never resets the database: callers pick a fresh `--task-id` per run.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use p3_core::TaskStatus;
use p3_store::workflow::compute_workflow_aggregate;
use p3_store::{CommitOutcome, EffectOutcome, LeaseGrant, PgStore, StoreError, TaskSpec};
use serde_json::{json, Value};
use tokio::task::JoinSet;

use crate::util::{
    all_pass, checks_json, failure_summary, push_check, token_authority, Check, ToolError, ToolResult,
};
use crate::{CorruptArgs, FaultRaceArgs, FaultStaleArgs, FaultTakeoverArgs};

const FAULT_STEPS: u32 = 3;
const FAULT_DELAY_MS: u64 = 50;
const EXECUTOR_TYPE: &str = p3_core::EXECUTOR_TYPE;
const EXECUTOR_VERSION: &str = p3_core::EXECUTOR_VERSION;

struct FaultTask {
    workflow_id: String,
    task: p3_store::TaskRecord,
    created_task: bool,
    payload: Value,
}

/// Create a fresh single-task workflow/task, or reuse an existing *PENDING*
/// task with no lease/results/checkpoints. Never resets anything.
async fn ensure_fault_task(
    store: &PgStore,
    kind: &str,
    task_id: &str,
    workflow: Option<&str>,
    default_workflow: &str,
) -> Result<FaultTask, ToolError> {
    if task_id.trim().is_empty() {
        return Err(ToolError::new("--task-id must be non-empty"));
    }
    if let Some(existing) = store.get_task(task_id).await? {
        if let Some(wf) = workflow {
            if wf != existing.workflow_id {
                return Err(ToolError::new(format!(
                    "task {task_id} already exists in workflow {} (not {wf}); use a fresh --task-id or matching --workflow",
                    existing.workflow_id
                )));
            }
        }
        let lease = store.get_lease(task_id).await?;
        let result = store.get_result(task_id).await?;
        let cps = store.list_checkpoints_for_task(task_id).await?;
        let effects = store.list_effects_for_task(task_id).await?;
        if existing.status != TaskStatus::Pending
            || lease.is_some()
            || result.is_some()
            || !cps.is_empty()
            || !effects.is_empty()
        {
            return Err(ToolError::new(format!(
                "task {task_id} exists but is not a fresh PENDING task (status={}, lease={}, result={}, checkpoints={}, effects={}); fault probes need a fresh --task-id",
                existing.status, lease.is_some(), result.is_some(), cps.len(), effects.len()
            )));
        }
        let payload = existing.payload.clone();
        return Ok(FaultTask {
            workflow_id: existing.workflow_id.clone(),
            task: existing,
            created_task: false,
            payload,
        });
    }

    let wf_id = workflow
        .filter(|w| !w.trim().is_empty())
        .unwrap_or(default_workflow)
        .to_string();
    if store.get_workflow(&wf_id).await?.is_some() {
        return Err(ToolError::new(format!(
            "workflow {wf_id} already exists but task {task_id} does not; use a fresh --workflow or omit --workflow"
        )));
    }
    let payload = json!({"steps": FAULT_STEPS, "step_delay_ms": FAULT_DELAY_MS});
    let mut spec = TaskSpec::new(task_id.to_string(), payload.clone());
    spec.checkpointable = true;
    spec.max_attempts = 3;
    spec.steps = FAULT_STEPS;
    spec.idempotency_key = Some(format!("{task_id}:idem"));
    let title = format!("P3 docker fault {kind} {task_id}");
    match store.create_workflow(&wf_id, &title, &[spec]).await {
        Ok(_) => {
            let task = store
                .get_task(task_id)
                .await?
                .ok_or_else(|| ToolError::new(format!("task {task_id} missing right after create")))?;
            Ok(FaultTask {
                workflow_id: wf_id,
                task,
                created_task: true,
                payload,
            })
        }
        Err(StoreError::AlreadyExists(msg)) => Err(ToolError::new(format!(
            "could not create fresh workflow/task {wf_id}/{task_id}: {msg}; use a fresh --task-id/--workflow"
        ))),
        Err(e) => Err(ToolError::from(e)),
    }
}

/// Block until the DB clock is strictly past `until_ms + margin_ms`.
async fn wait_db_past(store: &PgStore, until_ms: i64, margin_ms: i64) -> Result<i64, ToolError> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut now = store.db_now_ms().await?;
    while now <= until_ms + margin_ms {
        if Instant::now() > deadline {
            return Err(ToolError::new(format!(
                "timed out waiting for DB clock to pass {until_ms} (now={now})"
            )));
        }
        let remaining = (until_ms + margin_ms + 1 - now).max(10) as u64;
        tokio::time::sleep(Duration::from_millis(remaining.min(250))).await;
        now = store.db_now_ms().await?;
    }
    Ok(now)
}

fn token_from_events(events: &[p3_store::EventRecord]) -> Vec<i64> {
    events
        .iter()
        .filter(|e| e.event_type == "ACQUIRED" || e.event_type == "TAKEOVER")
        .filter_map(|e| e.fencing_token)
        .collect()
}

async fn counter_check(store: &PgStore, checks: &mut Vec<Check>) {
    match token_authority(store).await {
        Ok(a) => {
            let counter = a["counter"].as_i64().unwrap_or(0);
            let max_all = a["max_token_any"].as_i64().unwrap_or(0);
            let quiescent = a["quiescent"].as_bool().unwrap_or(false);
            let ge = a["counter_ge_all"].as_bool().unwrap_or(false);
            let distinct = a["distinct_grant_tokens"].as_i64().unwrap_or(0);
            let grants = a["grant_events"].as_i64().unwrap_or(0);
            let distinct_ok = distinct == grants;
            let eq_ok = !quiescent || counter == max_all;
            push_check(
                checks,
                "fencing_counter_authority",
                ge && distinct_ok && eq_ok,
                format!(
                    "counter={counter} >= max_token_any={max_all}; distinct_grant_tokens={distinct} == grant_events={grants}; quiescent={quiescent} counter_eq_max={}",
                    counter == max_all
                ),
            );
        }
        Err(e) => push_check(checks, "fencing_counter_authority", false, e.message),
    }
}

fn attempt_json(err: &StoreError) -> Value {
    let kind = if err.is_fencing_rejected() {
        "fencing_rejected"
    } else if err.is_lease_expired() {
        "lease_expired"
    } else if err.is_task_terminal() {
        "task_terminal"
    } else if err.is_lease_lost() {
        "lease_lost"
    } else if err.is_checkpoint_failure() {
        "checkpoint_failure"
    } else {
        "error"
    };
    json!({
        "outcome": "rejected",
        "rejected": true,
        "fencing_rejected": err.is_fencing_rejected(),
        "lease_lost": err.is_lease_lost(),
        "error_kind": kind,
        "reason": err.reason(),
        "message": err.to_string(),
    })
}

fn accepted_json(outcome: &str) -> Value {
    json!({"outcome": outcome, "rejected": false, "fencing_rejected": false, "lease_lost": false})
}

// ---------------------------------------------------------------------------
// fault-race
// ---------------------------------------------------------------------------

enum RaceOutcome {
    Grant {
        agent: String,
        node: String,
        grant: LeaseGrant,
    },
    Held {
        agent: String,
        node: String,
        owner: Option<String>,
        lease_until_ms: Option<i64>,
    },
    Error {
        agent: String,
        node: String,
        kind: String,
        reason: Option<String>,
        message: String,
    },
}

#[allow(clippy::too_many_lines)]
pub async fn cmd_fault_race(store: &PgStore, args: &FaultRaceArgs) -> ToolResult {
    let contenders = args.contenders;
    if contenders == 0 || contenders > 256 {
        return Err(ToolError::new("--contenders must be in 1..=256"));
    }
    if args.ttl_ms < 1 || args.ttl_ms > 3_600_000 {
        return Err(ToolError::new("--ttl-ms must be in 1..=3600000"));
    }
    let default_wf = format!("fault-race-{}", args.task_id);
    let ft = ensure_fault_task(
        store,
        "race",
        &args.task_id,
        args.workflow.as_deref(),
        &default_wf,
    )
    .await?;
    let task_id = args.task_id.clone();
    let mut checks: Vec<Check> = Vec::new();
    push_check(
        &mut checks,
        "fresh_task_ready",
        ft.task.status == TaskStatus::Pending,
        format!(
            "task {task_id} status=PENDING (created_task={}, workflow={})",
            ft.created_task, ft.workflow_id
        ),
    );

    let started = Instant::now();
    let mut set: JoinSet<RaceOutcome> = JoinSet::new();
    for i in 0..contenders {
        let store = store.clone();
        let tid = task_id.clone();
        let agent = format!("race-agent-{i:02}");
        let node = format!("race-node-{i:02}");
        let ttl = args.ttl_ms;
        set.spawn(async move {
            match store.acquire_lease(&tid, &agent, &node, ttl).await {
                Ok(grant) => RaceOutcome::Grant { agent, node, grant },
                Err(e) if e.is_lease_held() => {
                    let (owner, lease_until_ms) = match &e {
                        StoreError::LeaseHeld {
                            owner,
                            lease_until_ms,
                            ..
                        } => (owner.clone(), *lease_until_ms),
                        _ => (None, None),
                    };
                    RaceOutcome::Held {
                        agent,
                        node,
                        owner,
                        lease_until_ms,
                    }
                }
                Err(e) => RaceOutcome::Error {
                    agent,
                    node,
                    kind: if e.is_fencing_rejected() {
                        "fencing_rejected".into()
                    } else if e.is_transient() {
                        "transient".into()
                    } else {
                        "error".into()
                    },
                    reason: e.reason().map(str::to_string),
                    message: e.to_string(),
                },
            }
        });
    }
    let mut grants: Vec<(String, String, LeaseGrant)> = Vec::new();
    let mut held: Vec<(String, String, Option<String>, Option<i64>)> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(RaceOutcome::Grant { agent, node, grant }) => grants.push((agent, node, grant)),
            Ok(RaceOutcome::Held {
                agent,
                node,
                owner,
                lease_until_ms,
            }) => held.push((agent, node, owner, lease_until_ms)),
            Ok(RaceOutcome::Error {
                agent,
                node,
                kind,
                reason,
                message,
            }) => errors.push(
                json!({"agent": agent, "node": node, "kind": kind, "reason": reason, "message": message}),
            ),
            Err(e) => errors.push(json!({"kind": "join_error", "message": e.to_string()})),
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as i64;
    grants.sort_by(|a, b| b.2.fencing_token.cmp(&a.2.fencing_token));
    held.sort_by(|a, b| a.0.cmp(&b.0));
    errors.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
    let tokens: Vec<i64> = grants.iter().map(|g| g.2.fencing_token).collect();
    let owners: BTreeSet<String> = grants.iter().map(|g| g.0.clone()).collect();
    let lease_ids: BTreeSet<String> = grants.iter().map(|g| g.2.lease_id.to_string()).collect();

    let mut winner_json: Value = Value::Null;
    let mut winner: Option<(String, String, LeaseGrant)> = None;
    let mut mark_running_ok = false;
    let mut commit_outcome: Option<Value> = None;
    let mut commit_error: Option<String> = None;
    let mut committed = false;

    if grants.len() == 1 {
        let (agent, node, grant) = grants.remove(0);
        winner_json = json!({
            "agent": agent,
            "node": node,
            "lease_id": grant.lease_id,
            "fencing_token": grant.fencing_token,
            "lease_generation": grant.lease_generation,
            "attempt": grant.attempt,
            "lease_until_ms": grant.lease_until_ms,
            "acquired_at_ms": grant.acquired_at_ms,
            "ttl_ms": grant.ttl_ms,
        });
        if !args.no_commit {
            let tid = task_id.clone();
            let mr = store
                .mark_running(&tid, grant.lease_id, &agent, &node, grant.fencing_token)
                .await;
            match &mr {
                Ok(g) => {
                    mark_running_ok =
                        g.status == TaskStatus::Running && g.fencing_token == grant.fencing_token;
                }
                Err(e) => {
                    commit_error = Some(format!("mark_running failed: {e}"));
                }
            }
            if mark_running_ok {
                let output = p3_core::execute_pure(&task_id, &ft.payload);
                match store
                    .commit_result_fenced(
                        &tid,
                        grant.lease_id,
                        &agent,
                        &node,
                        grant.fencing_token,
                        &output,
                        None,
                    )
                    .await
                {
                    Ok(CommitOutcome::Committed(r)) => {
                        committed = true;
                        commit_outcome = Some(json!({
                            "outcome": "committed",
                            "fencing_token": r.fencing_token,
                            "lease_id": r.lease_id,
                            "agent_id": r.lease_owner.clone(),
                        }));
                    }
                    Ok(CommitOutcome::Duplicate(r)) => {
                        commit_outcome = Some(json!({
                            "outcome": "duplicate",
                            "fencing_token": r.fencing_token,
                        }));
                    }
                    Err(e) => {
                        commit_error = Some(format!("commit_result_fenced failed: {e}"));
                        commit_outcome = Some(attempt_json(&e));
                    }
                }
            }
        }
        winner = Some((agent, node, grant));
    }

    // ---- after-state ---------------------------------------------------------
    let task_after = store.get_task(&task_id).await?;
    let lease_after = store.get_lease(&task_id).await?;
    let result = store.get_result(&task_id).await?;
    let effects = store.list_effects_for_task(&task_id).await?;
    let events = store.list_events_for_task(&task_id).await?;
    let rejections = store.list_rejections_for(&task_id, "acquire").await?;
    let held_rejections = rejections.iter().filter(|r| r.reason == "lease_held").count();
    let grant_tokens_ev = token_from_events(&events);
    let token_monotonic = grant_tokens_ev.windows(2).all(|w| w[1] > w[0])
        && grant_tokens_ev.first().map(|t| *t > 0).unwrap_or(false);
    let first_is_acquired = events
        .iter()
        .find(|e| e.event_type == "ACQUIRED" || e.event_type == "TAKEOVER")
        .map(|e| e.event_type == "ACQUIRED")
        .unwrap_or(false);

    push_check(
        &mut checks,
        "exactly_one_winner",
        grants.is_empty() && owners.len() == 1 && lease_ids.len() == 1 && tokens.len() == 1,
        format!(
            "grants=1 (got {}), unique_owner={}, unique_lease={}, tokens={:?}, elapsed_ms={}",
            tokens.len(),
            owners.len(),
            lease_ids.len(),
            tokens,
            elapsed_ms
        ),
    );
    let expected_losers = contenders - 1;
    push_check(
        &mut checks,
        "all_losers_lease_held",
        errors.is_empty() && held.len() == expected_losers,
        format!(
            "contenders={} held={} errors={} (expected held={expected_losers}, errors=0)",
            contenders,
            held.len(),
            errors.len()
        ),
    );
    let held_owner_match = held
        .iter()
        .filter(|h| h.2.as_deref() == winner.as_ref().map(|w| w.0.as_str()))
        .count();
    push_check(
        &mut checks,
        "held_errors_report_winner_owner",
        grants.is_empty() && held_owner_match == held.len(),
        format!(
            "{}/{} LeaseHeld errors reported the winner as lease owner",
            held_owner_match,
            held.len()
        ),
    );
    push_check(
        &mut checks,
        "lease_held_rejections_recorded",
        held_rejections == held.len() && held.len() == expected_losers,
        format!(
            "p3_rejections acquire/lease_held rows={} == held errors={} (expected {})",
            held_rejections,
            held.len(),
            expected_losers
        ),
    );
    let events_ok = token_monotonic
        && first_is_acquired
        && grant_tokens_ev.len() == 1
        && winner
            .as_ref()
            .map(|w| grant_tokens_ev == vec![w.2.fencing_token])
            .unwrap_or(false);
    push_check(
        &mut checks,
        "acquisition_event_matches_winner",
        events_ok,
        format!(
            "grant events tokens={:?} (first_is_ACQUIRED={}, monotonic={})",
            grant_tokens_ev, first_is_acquired, token_monotonic
        ),
    );
    let lease_ok = match (&winner, &lease_after) {
        (Some((agent, node, g)), Some(l)) => {
            l.fencing_token == g.fencing_token
                && l.lease_id == g.lease_id
                && l.lease_owner == *agent
                && l.owner_node_id == *node
                && l.lease_generation == g.lease_generation
                && l.attempt == g.attempt
                && task_after
                    .as_ref()
                    .map(|t| t.fencing_token == g.fencing_token)
                    .unwrap_or(false)
        }
        _ => false,
    };
    push_check(
        &mut checks,
        "lease_row_matches_winner",
        lease_ok,
        match (&winner, &lease_after) {
            (Some((_, _, g)), Some(l)) => format!(
                "p3_leases: token={} owner={} node={} lease_id={} gen={} status={}; winner token={}",
                l.fencing_token,
                l.lease_owner,
                l.owner_node_id,
                l.lease_id,
                l.lease_generation,
                l.lease_status,
                g.fencing_token
            ),
            _ => "no single winner/lease row to compare".to_string(),
        },
    );
    if args.no_commit {
        push_check(
            &mut checks,
            "winner_mark_running_and_commit",
            true,
            "--no-commit set: skipped mark_running/commit; task remains LEASED with only the winner holding the lease",
        );
        push_check(
            &mut checks,
            "one_result_one_effect",
            result.is_none() && effects.is_empty(),
            "--no-commit: no result/effect rows expected",
        );
    } else {
        let result_ok = committed
            && result
                .as_ref()
                .map(|r| r.fencing_token == winner.as_ref().map(|w| w.2.fencing_token).unwrap_or(-1))
                .unwrap_or(false);
        let effects_ok = effects.len() == 1
            && effects[0].fencing_token == winner.as_ref().map(|w| w.2.fencing_token).unwrap_or(-1)
            && effects[0].effect_type == "final_result";
        push_check(
            &mut checks,
            "winner_mark_running_and_commit",
            committed && mark_running_ok && result_ok && effects_ok,
            format!(
                "mark_running_ok={} committed={} result_row={} result_token={:?} effect_rows={} commit={} error={:?}",
                mark_running_ok,
                committed,
                result.is_some(),
                result.as_ref().map(|r| r.fencing_token),
                effects.len(),
                commit_outcome.clone().unwrap_or(Value::Null),
                commit_error
            ),
        );
        let output_ok = result
            .as_ref()
            .map(|r| {
                r.output == p3_core::execute_pure(&task_id, &ft.payload)
                    && r.output_digest == p3_core::output_digest(&r.output)
            })
            .unwrap_or(false);
        push_check(
            &mut checks,
            "committed_output_recomputed",
            output_ok,
            "committed result.output == p3_core::execute_pure(task_id, payload) and output_digest == sha256(output)",
        );
    }
    counter_check(store, &mut checks).await;

    let ok = all_pass(&checks);
    let mut out = json!({
        "ok": ok,
        "command": "fault-race",
        "task_id": task_id,
        "workflow_id": ft.workflow_id,
        "created_task": ft.created_task,
        "contenders": contenders,
        "ttl_ms": args.ttl_ms,
        "elapsed_ms": elapsed_ms,
        "grants": tokens.len(),
        "held": held.len(),
        "errors": errors,
        "tokens": tokens,
        "unique_owner": owners.len(),
        "unique_lease": lease_ids.len(),
        "token_monotonic": token_monotonic,
        "winner": winner_json,
        "winner_mark_running_ok": mark_running_ok,
        "winner_committed": committed,
        "commit": commit_outcome,
        "commit_error": commit_error,
        "task_status": task_after.as_ref().map(|t| t.status.as_str()),
        "result_row_count": if result.is_some() { 1 } else { 0 },
        "result_fencing_token": result.as_ref().map(|r| r.fencing_token),
        "effect_row_count": effects.len(),
        "effect_fencing_tokens": effects.iter().map(|e| e.fencing_token).collect::<Vec<_>>(),
        "rejections": {
            "acquire_total": rejections.len(),
            "lease_held": held_rejections,
            "owners": held.iter().filter_map(|h| h.2.clone()).collect::<BTreeSet<_>>(),
        },
        "held_agents": held.iter().map(|h| h.0.clone()).collect::<Vec<_>>(),
        "grant_events": grant_tokens_ev,
        "checks": checks_json(&checks),
    });
    if !ok {
        out["error"] = json!(failure_summary(&checks));
        out["failed_checks"] = json!(checks
            .iter()
            .filter(|c| !c.pass)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// fault-stale
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub async fn cmd_fault_stale(store: &PgStore, args: &FaultStaleArgs) -> ToolResult {
    if args.ttl_ms < 1 || args.ttl_ms > 3_600_000 {
        return Err(ToolError::new("--ttl-ms must be in 1..=3600000"));
    }
    let task_id = args.task_id.clone();
    let default_wf = format!("fault-stale-{task_id}");
    let ft = ensure_fault_task(store, "stale", &task_id, args.workflow.as_deref(), &default_wf).await?;
    let payload = ft.payload.clone();
    let agent_a = args.agent_a.clone();
    let node_a = args.node_a.clone();
    let agent_b = args.agent_b.clone();
    let node_b = args.node_b.clone();
    let mut checks: Vec<Check> = Vec::new();
    push_check(
        &mut checks,
        "fresh_task_ready",
        ft.task.status == TaskStatus::Pending,
        format!(
            "task {task_id} PENDING before probe (created_task={}, workflow={})",
            ft.created_task, ft.workflow_id
        ),
    );

    // ---- A: acquire + mark_running, then let the DB clock expire the lease ---
    let a = store
        .acquire_lease(&task_id, &agent_a, &node_a, args.ttl_ms)
        .await?;
    let a_run = store
        .mark_running(&task_id, a.lease_id, &agent_a, &node_a, a.fencing_token)
        .await?;
    let a_lease_until = a_run.lease_until_ms;
    push_check(
        &mut checks,
        "a_acquired_and_running",
        a_run.status == TaskStatus::Running && a_run.fencing_token == a.fencing_token && a.fencing_token > 0,
        format!(
            "A agent={} node={} token={} lease_id={} lease_until_ms={} ttl_ms={}",
            agent_a, node_a, a.fencing_token, a.lease_id, a_lease_until, a_run.ttl_ms
        ),
    );
    let now_after_wait = wait_db_past(store, a_lease_until, 30).await?;
    push_check(
        &mut checks,
        "a_lease_expired_by_db_clock",
        now_after_wait > a_lease_until,
        format!("DB now_ms={now_after_wait} > A lease_until_ms={a_lease_until} (DB clock, not client clock)"),
    );

    // ---- B: takeover after expiry -------------------------------------------
    let b = match store
        .acquire_lease(&task_id, &agent_b, &node_b, args.ttl_ms)
        .await
    {
        Ok(g) => g,
        Err(e) => {
            return Err(ToolError::new(format!(
                "B takeover acquire failed after waiting for A lease expiry (A until {a_lease_until}, DB now {now_after_wait}): {e}"
            )));
        }
    };
    let b_run = store
        .mark_running(&task_id, b.lease_id, &agent_b, &node_b, b.fencing_token)
        .await?;
    push_check(
        &mut checks,
        "b_takeover_higher_token",
        b_run.status == TaskStatus::Running
            && b.fencing_token > a.fencing_token
            && b.lease_id != a.lease_id
            && b.lease_generation == a.lease_generation + 1
            && b.acquired_at_ms >= a_lease_until,
        format!(
            "old token={} -> new token={} (lease_generation {} -> {}), B acquired_at_ms={} >= A lease_until_ms={}, B status={}",
            a.fencing_token, b.fencing_token, a.lease_generation, b.lease_generation, b.acquired_at_ms, a_lease_until, b_run.status
        ),
    );

    // ---- A old-token effect attempt BEFORE B commits --------------------------
    // At this point B holds a live lease (task RUNNING, token = B). The old token
    // is simply stale: the store must reject with FencingRejected/stale_fencing_token
    // and write no ledger row. (A second attempt is made after B's commit.)
    let output = p3_core::execute_pure(&task_id, &payload);
    let pre_old_effect_key = format!("{task_id}:effect:old-token-precommit");
    let pre_old_effect_payload = json!({"stale": true, "phase": "pre_commit", "task_id": task_id, "old_fencing_token": a.fencing_token});
    let a_pre_effect_attempt = match store
        .commit_effect_fenced(
            &task_id,
            a.lease_id,
            &agent_a,
            &node_a,
            a.fencing_token,
            &pre_old_effect_key,
            "stale_effect",
            &pre_old_effect_payload,
        )
        .await
    {
        Ok(EffectOutcome::Committed(r)) => {
            let mut v = accepted_json("committed");
            v["effect_id"] = json!(r.effect_id);
            v
        }
        Ok(EffectOutcome::Duplicate(r)) => {
            let mut v = accepted_json("duplicate");
            v["effect_id"] = json!(r.effect_id);
            v
        }
        Err(e) => attempt_json(&e),
    };

    // ---- B: mark_running + commit -------------------------------------------
    let b_commit = match store
        .commit_result_fenced(
            &task_id,
            b.lease_id,
            &agent_b,
            &node_b,
            b.fencing_token,
            &output,
            None,
        )
        .await
    {
        Ok(CommitOutcome::Committed(r)) => {
            push_check(
                &mut checks,
                "b_commit_committed",
                r.fencing_token == b.fencing_token && r.lease_id == b.lease_id && r.output == output,
                format!(
                    "B committed result: token={} lease_id={} output_digest={}",
                    r.fencing_token, r.lease_id, r.output_digest
                ),
            );
            json!({"outcome": "committed", "fencing_token": r.fencing_token, "lease_id": r.lease_id, "output_digest": r.output_digest, "workflow_status": r.workflow_status})
        }
        Ok(CommitOutcome::Duplicate(r)) => {
            push_check(
                &mut checks,
                "b_commit_committed",
                false,
                format!(
                    "B commit unexpectedly returned duplicate (token={})",
                    r.fencing_token
                ),
            );
            json!({"outcome": "duplicate", "fencing_token": r.fencing_token})
        }
        Err(e) => {
            push_check(
                &mut checks,
                "b_commit_committed",
                false,
                format!("B commit failed: {}", e.to_string()),
            );
            attempt_json(&e)
        }
    };

    // ---- A old-token attempts AFTER B took over/committed --------------------
    let a_result_attempt = match store
        .commit_result_fenced(
            &task_id,
            a.lease_id,
            &agent_a,
            &node_a,
            a.fencing_token,
            &output,
            None,
        )
        .await
    {
        Ok(CommitOutcome::Committed(r)) => accepted_json(&format!("committed(token={})", r.fencing_token)),
        Ok(CommitOutcome::Duplicate(r)) => accepted_json(&format!("duplicate(token={})", r.fencing_token)),
        Err(e) => attempt_json(&e),
    };
    let old_effect_key = format!("{task_id}:effect:old-token-attempt");
    let old_effect_payload = json!({"stale": true, "task_id": task_id, "old_fencing_token": a.fencing_token});
    let a_effect_attempt = match store
        .commit_effect_fenced(
            &task_id,
            a.lease_id,
            &agent_a,
            &node_a,
            a.fencing_token,
            &old_effect_key,
            "stale_effect",
            &old_effect_payload,
        )
        .await
    {
        Ok(EffectOutcome::Committed(r)) => {
            let mut v = accepted_json("committed");
            v["effect_id"] = json!(r.effect_id);
            v
        }
        Ok(EffectOutcome::Duplicate(r)) => {
            let mut v = accepted_json("duplicate");
            v["effect_id"] = json!(r.effect_id);
            v
        }
        Err(e) => attempt_json(&e),
    };

    // ---- post-attempt DB truth ----------------------------------------------
    let task_after = store.get_task(&task_id).await?;
    let lease_after = store.get_lease(&task_id).await?;
    let result = store.get_result(&task_id).await?;
    let all_effects = store.list_effects_for_task(&task_id).await?;
    let events = store.list_events_for_task(&task_id).await?;
    let rejections = store.list_rejections_for_task(&task_id).await?;
    let old_token_results = result
        .iter()
        .filter(|r| r.fencing_token == a.fencing_token)
        .count();
    let old_token_effects = all_effects
        .iter()
        .filter(|e| e.fencing_token == a.fencing_token)
        .count();
    let old_key_effects = all_effects
        .iter()
        .filter(|e| e.idempotency_key == old_effect_key || e.idempotency_key == pre_old_effect_key)
        .count();
    let final_effects: Vec<&p3_store::EffectRecord> = all_effects
        .iter()
        .filter(|e| e.effect_type == "final_result")
        .collect();
    let result_commit_stale: Vec<Value> = rejections
        .iter()
        .filter(|r| r.operation == "result_commit" && r.fencing_token == Some(a.fencing_token) && r.reason == "stale_fencing_token")
        .map(|r| json!({"seq": r.seq, "operation": r.operation, "reason": r.reason, "fencing_token": r.fencing_token, "lease_id": r.lease_id, "lease_owner": r.lease_owner, "occurred_at_ms": r.occurred_at_ms}))
        .collect();
    let effect_commit_rejections: Vec<Value> = rejections
        .iter()
        .filter(|r| {
            r.operation == "effect_commit"
                && r.fencing_token == Some(a.fencing_token)
                && matches!(r.reason.as_str(), "stale_fencing_token" | "task_terminal" | "lease_expired" | "lease_not_active")
        })
        .map(|r| json!({"seq": r.seq, "operation": r.operation, "reason": r.reason, "fencing_token": r.fencing_token, "lease_id": r.lease_id, "lease_owner": r.lease_owner, "occurred_at_ms": r.occurred_at_ms}))
        .collect();
    let result_events: Vec<&p3_store::EventRecord> = events
        .iter()
        .filter(|e| e.event_type == "RESULT_COMMITTED")
        .collect();
    let effect_events_old: Vec<&p3_store::EventRecord> = events
        .iter()
        .filter(|e| e.event_type == "EFFECT_COMMITTED" && e.fencing_token == Some(a.fencing_token))
        .collect();
    let token_seq = token_from_events(&events);
    let token_monotonic =
        token_seq == vec![a.fencing_token, b.fencing_token] && b.fencing_token > a.fencing_token;

    let result_rejected_ok = a_result_attempt["rejected"].as_bool().unwrap_or(false)
        && a_result_attempt["error_kind"].as_str() == Some("fencing_rejected")
        && a_result_attempt["reason"].as_str() == Some("stale_fencing_token");
    // After B's commit the old owner is rejected either as a stale fence or as
    // lease_lost/task_terminal; either way nothing is written and a rejection is
    // recorded. Before B's commit the rejection must be FencingRejected/stale_fencing_token.
    let effect_rejected_ok = a_effect_attempt["rejected"].as_bool().unwrap_or(false)
        && (a_effect_attempt["fencing_rejected"].as_bool().unwrap_or(false)
            || a_effect_attempt["lease_lost"].as_bool().unwrap_or(false))
        && matches!(
            a_effect_attempt["reason"].as_str(),
            Some("stale_fencing_token" | "task_terminal" | "lease_expired" | "lease_not_active")
        );
    let pre_effect_rejected_ok = a_pre_effect_attempt["rejected"].as_bool().unwrap_or(false)
        && a_pre_effect_attempt["fencing_rejected"]
            .as_bool()
            .unwrap_or(false)
        && a_pre_effect_attempt["reason"].as_str() == Some("stale_fencing_token");
    let effect_commit_stale = effect_commit_rejections
        .iter()
        .filter(|r| r.get("reason").and_then(Value::as_str) == Some("stale_fencing_token"))
        .count();
    let old_effective_zero = old_token_results == 0
        && old_token_effects == 0
        && old_key_effects == 0
        && result_events
            .iter()
            .all(|e| e.fencing_token == Some(b.fencing_token))
        && effect_events_old.is_empty();
    let rejection_evidence =
        !result_commit_stale.is_empty() && effect_commit_stale >= 1 && effect_commit_rejections.len() >= 2;
    let single_new_result = result
        .as_ref()
        .map(|r| r.fencing_token == b.fencing_token && r.output == output)
        .unwrap_or(false)
        && final_effects.len() == 1
        && final_effects[0].fencing_token == b.fencing_token;
    let task_ok = task_after
        .as_ref()
        .map(|t| {
            t.status == TaskStatus::Succeeded
                && t.result_ref.as_deref() == Some(task_id.as_str())
                && t.fencing_token == b.fencing_token
        })
        .unwrap_or(false);
    let wf = store.get_workflow(&ft.workflow_id).await?;
    let wf_result = store.get_workflow_result(&ft.workflow_id).await?;
    let agg_ok = match (task_after.as_ref(), wf_result.as_ref(), result.as_ref()) {
        (Some(t), Some(wr), Some(r)) => {
            let mut digests = BTreeMap::new();
            digests.insert(task_id.clone(), r.output_digest.clone());
            let (exp_status, exp_agg, _) =
                compute_workflow_aggregate(&ft.workflow_id, &[(task_id.clone(), t.status)], &digests)
                    .unwrap_or_default();
            wr.status == exp_status && wr.aggregate_digest == exp_agg && wr.status == "SUCCEEDED"
        }
        _ => false,
    };

    push_check(
        &mut checks,
        "old_token_result_commit_rejected",
        result_rejected_ok,
        format!(
            "A old token={} commit_result_fenced after B takeover => {}",
            a.fencing_token, a_result_attempt
        ),
    );
    push_check(
        &mut checks,
        "old_token_effect_precommit_rejected",
        pre_effect_rejected_ok,
        format!(
            "A old token={} commit_effect_fenced while B holds the live lease (before B commit) => {}",
            a.fencing_token, a_pre_effect_attempt
        ),
    );
    push_check(
        &mut checks,
        "old_token_effect_commit_rejected",
        effect_rejected_ok,
        format!(
            "A old token={} commit_effect_fenced after B commit => {}",
            a.fencing_token, a_effect_attempt
        ),
    );
    push_check(
        &mut checks,
        "old_token_effective_rows_zero",
        old_effective_zero,
        format!(
            "old-token result rows={} (p3_results), old-token effect rows={} (p3_side_effect_ledger), old-key rows (pre+post)={}, RESULT_COMMITTED old-token events={}, EFFECT_COMMITTED old-token events={}",
            old_token_results,
            old_token_effects,
            old_key_effects,
            result_events.iter().filter(|e| e.fencing_token == Some(a.fencing_token)).count(),
            effect_events_old.len()
        ),
    );
    push_check(
        &mut checks,
        "stale_rejection_evidence",
        rejection_evidence,
        format!(
            "result_commit/stale_fencing_token rows for old token={}; effect_commit rejection rows for old token={} (stale_fencing_token={})",
            result_commit_stale.len(),
            effect_commit_rejections.len(),
            effect_commit_stale
        ),
    );
    push_check(
        &mut checks,
        "only_new_owner_result_and_final_effect",
        single_new_result,
        format!(
            "result token={:?} (B token={}), result rows={}, final effect tokens={:?}, total effects={}",
            result.as_ref().map(|r| r.fencing_token),
            b.fencing_token,
            if result.is_some() { 1 } else { 0 },
            final_effects.iter().map(|e| e.fencing_token).collect::<Vec<_>>(),
            all_effects.len()
        ),
    );
    push_check(
        &mut checks,
        "lease_and_grant_sequence",
        token_monotonic
            && lease_after.as_ref().map(|l| l.fencing_token == b.fencing_token && l.lease_status == "EXPIRED" && l.lease_owner == agent_b).unwrap_or(false),
        format!(
            "grant token sequence={:?} (expected [{}, {}]); final p3_leases token={:?} owner={:?} status={:?}",
            token_seq,
            a.fencing_token,
            b.fencing_token,
            lease_after.as_ref().map(|l| l.fencing_token),
            lease_after.as_ref().map(|l| l.lease_owner.clone()),
            lease_after.as_ref().map(|l| l.lease_status.clone())
        ),
    );
    push_check(
        &mut checks,
        "task_succeeded_under_new_token",
        task_ok,
        format!(
            "task status={:?} token={:?} result_ref={:?} (expected SUCCEEDED/token {}/result_ref Some(task_id))",
            task_after.as_ref().map(|t| t.status),
            task_after.as_ref().map(|t| t.fencing_token),
            task_after.as_ref().map(|t| t.result_ref.clone()),
            b.fencing_token
        ),
    );
    push_check(
        &mut checks,
        "workflow_succeeded_aggregate",
        wf.as_ref().map(|w| w.status == "SUCCEEDED").unwrap_or(false) && agg_ok,
        format!(
            "workflow status={:?}; workflow_result aggregate verified against compute_workflow_aggregate: {}",
            wf.as_ref().map(|w| w.status.clone()),
            agg_ok
        ),
    );
    counter_check(store, &mut checks).await;

    let ok = all_pass(&checks);
    let mut out = json!({
        "ok": ok,
        "command": "fault-stale",
        "task_id": task_id,
        "workflow_id": ft.workflow_id,
        "created_task": ft.created_task,
        "ttl_ms": args.ttl_ms,
        "db_now_after_expiry_ms": now_after_wait,
        "old": {
            "agent": agent_a,
            "node": node_a,
            "lease_id": a.lease_id,
            "fencing_token": a.fencing_token,
            "lease_generation": a.lease_generation,
            "acquired_at_ms": a.acquired_at_ms,
            "lease_until_ms": a_lease_until,
        },
        "new": {
            "agent": agent_b,
            "node": node_b,
            "lease_id": b.lease_id,
            "fencing_token": b.fencing_token,
            "lease_generation": b.lease_generation,
            "acquired_at_ms": b.acquired_at_ms,
            "lease_until_ms": b.lease_until_ms,
        },
        "old_token": {
            "fencing_token": a.fencing_token,
            "result_attempt": a_result_attempt,
            "effect_precommit_attempt": a_pre_effect_attempt,
            "effect_attempt": a_effect_attempt,
            "result_effective_rows": old_token_results,
            "effect_effective_rows": old_token_effects,
            "old_key_effective_rows": old_key_effects,
            "effective_rows": old_token_results + old_token_effects,
        },
        "b_commit": b_commit,
        "rejections": {
            "result_commit_stale": result_commit_stale,
            "effect_commit": effect_commit_rejections,
            "effect_commit_stale_count": effect_commit_stale,
            "all_for_task": rejections.len(),
        },
        "grant_token_sequence": token_seq,
        "task_status": task_after.as_ref().map(|t| t.status.as_str()),
        "workflow_status": wf.as_ref().map(|w| w.status.clone()),
        "checks": checks_json(&checks),
    });
    if !ok {
        out["error"] = json!(failure_summary(&checks));
        out["failed_checks"] = json!(checks
            .iter()
            .filter(|c| !c.pass)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// fault-takeover (alias: fault-checkpoint)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub async fn cmd_fault_takeover(store: &PgStore, args: &FaultTakeoverArgs) -> ToolResult {
    if args.ttl_ms < 1 || args.ttl_ms > 3_600_000 {
        return Err(ToolError::new("--ttl-ms must be in 1..=3600000"));
    }
    let task_id = args.task_id.clone();
    let default_wf = format!("fault-takeover-{task_id}");
    let ft = ensure_fault_task(store, "takeover", &task_id, args.workflow.as_deref(), &default_wf).await?;
    let payload = ft.payload.clone();
    let steps = p3_core::task_steps(&payload);
    if steps < 2 {
        return Err(ToolError::new(format!(
            "task {task_id} payload.steps={steps}; fault-takeover needs at least 2 steps (one checkpointed, then resume)"
        )));
    }
    let agent_a = args.agent_a.clone();
    let node_a = args.node_a.clone();
    let agent_b = args.agent_b.clone();
    let node_b = args.node_b.clone();
    let mut checks: Vec<Check> = Vec::new();
    push_check(
        &mut checks,
        "fresh_task_ready",
        ft.task.status == TaskStatus::Pending,
        format!(
            "task {task_id} PENDING before probe (created_task={}, workflow={}, steps={})",
            ft.created_task, ft.workflow_id, steps
        ),
    );

    // ---- A: acquire, mark_running, checkpoint v1 (state after 1 step) --------
    let a = store
        .acquire_lease(&task_id, &agent_a, &node_a, args.ttl_ms)
        .await?;
    let a_run = store
        .mark_running(&task_id, a.lease_id, &agent_a, &node_a, a.fencing_token)
        .await?;
    let a_lease_until = a_run.lease_until_ms;
    let state1 = p3_core::advance(&task_id, &payload, &p3_core::initial_state(&task_id, &payload));
    let state1_json = p3_core::state_json(&state1);
    let cp1 = match store
        .save_checkpoint(
            &task_id,
            a.lease_id,
            &agent_a,
            &node_a,
            a.fencing_token,
            0,
            &state1_json,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
    {
        Ok(cp) => cp,
        Err(e) => {
            return Err(ToolError::new(format!(
                "A failed to save checkpoint v1 (token={}, state step={}): {e}",
                a.fencing_token, state1.step
            )));
        }
    };
    let cp1_digest = p3_core::state_digest(&state1);
    push_check(
        &mut checks,
        "a_checkpoint_v1_saved",
        cp1.checkpoint_version == 1
            && cp1.fencing_token == a.fencing_token
            && cp1.lease_id == a.lease_id
            && cp1.state_digest == cp1_digest
            && cp1.source_node_id == node_a,
        format!(
            "A checkpoint v{} id={} token={} state step={} value={} state_digest={} (after 1 step)",
            cp1.checkpoint_version,
            cp1.checkpoint_id,
            cp1.fencing_token,
            state1.step,
            state1.value,
            cp1.state_digest
        ),
    );
    let now_after_wait = wait_db_past(store, a_lease_until, 30).await?;
    push_check(
        &mut checks,
        "a_lease_expired_by_db_clock",
        now_after_wait > a_lease_until,
        format!("DB now_ms={now_after_wait} > A lease_until_ms={a_lease_until}"),
    );

    // ---- B: takeover + mark_running ------------------------------------------
    let b = match store
        .acquire_lease(&task_id, &agent_b, &node_b, args.ttl_ms)
        .await
    {
        Ok(g) => g,
        Err(e) => {
            return Err(ToolError::new(format!(
                "B takeover acquire failed after waiting for A lease expiry (A until {a_lease_until}, DB now {now_after_wait}): {e}"
            )));
        }
    };
    let b_run = store
        .mark_running(&task_id, b.lease_id, &agent_b, &node_b, b.fencing_token)
        .await?;
    push_check(
        &mut checks,
        "b_takeover_higher_token",
        b_run.status == TaskStatus::Running
            && b.fencing_token > a.fencing_token
            && b.lease_id != a.lease_id
            && b.lease_generation == a.lease_generation + 1
            && b.acquired_at_ms >= a_lease_until,
        format!(
            "old token={} -> new token={} (lease_generation {} -> {}), B acquired_at_ms={} >= A lease_until_ms={}, B status={}",
            a.fencing_token, b.fencing_token, a.lease_generation, b.lease_generation, b.acquired_at_ms, a_lease_until, b_run.status
        ),
    );

    // ---- A old-token checkpoint save (must be rejected, no v2 row) -----------
    let state2 = p3_core::advance(&task_id, &payload, &state1);
    let state2_json = p3_core::state_json(&state2);
    let old_cp_attempt = match store
        .save_checkpoint(
            &task_id,
            a.lease_id,
            &agent_a,
            &node_a,
            a.fencing_token,
            1,
            &state2_json,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
    {
        Ok(cp) => {
            let mut v = accepted_json("saved");
            v["checkpoint_id"] = json!(cp.checkpoint_id);
            v["checkpoint_version"] = json!(cp.checkpoint_version);
            v
        }
        Err(e) => attempt_json(&e),
    };

    // ---- B: load checkpoint, resume, commit ----------------------------------
    let loaded = match store
        .load_checkpoint(
            &task_id,
            b.lease_id,
            &agent_b,
            &node_b,
            b.fencing_token,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            let mut checks_err = checks.clone();
            push_check(
                &mut checks_err,
                "b_checkpoint_loaded",
                false,
                format!(
                    "B load_checkpoint failed under new token {}: {} ({})",
                    b.fencing_token,
                    e,
                    attempt_json(&e)
                ),
            );
            let ok = false;
            return Ok(json!({
                "ok": ok,
                "command": "fault-takeover",
                "task_id": task_id,
                "workflow_id": ft.workflow_id,
                "old": {"agent": agent_a, "node": node_a, "lease_id": a.lease_id, "fencing_token": a.fencing_token},
                "new": {"agent": agent_b, "node": node_b, "lease_id": b.lease_id, "fencing_token": b.fencing_token},
                "old_token_checkpoint_save": old_cp_attempt,
                "error": format!("B load_checkpoint failed: {e}"),
                "checks": checks_json(&checks_err),
            }));
        }
    };
    let loaded_ok = loaded
        .as_ref()
        .map(|l| {
            l.checkpoint_id == cp1.checkpoint_id
                && l.checkpoint_version == 1
                && l.chain_state == state1
                && l.state == state1_json
                && l.state_digest == cp1.state_digest
                && l.payload == payload
                && l.fencing_token == a.fencing_token
        })
        .unwrap_or(false);
    let loaded_present = loaded.is_some();
    push_check(
        &mut checks,
        "b_checkpoint_loaded",
        loaded_ok,
        match &loaded {
            Some(l) => format!(
                "B loaded checkpoint v{} id={} step={} value={} state_digest={} (written under old token {}); payload/steps available for resume",
                l.checkpoint_version, l.checkpoint_id, l.chain_state.step, l.chain_state.value, l.state_digest, l.fencing_token
            ),
            None => "load_checkpoint returned None (no checkpoint to resume from)".to_string(),
        },
    );

    // ---- B: resume from loaded v1 and save checkpoint v2 under the new token ---
    let state2_loaded = loaded
        .as_ref()
        .map(|l| p3_core::advance(&task_id, &payload, &l.chain_state));
    let state2_loaded_json = state2_loaded.as_ref().map(p3_core::state_json);
    let mut cp2: Option<p3_store::CheckpointInfo> = None;
    let mut cp2_error: Option<String> = None;
    if let (Some(s2), Some(s2_json)) = (&state2_loaded, &state2_loaded_json) {
        // expected_version=1 is the loaded v1; the store writes v2 owned by B's token.
        match store
            .save_checkpoint(
                &task_id,
                b.lease_id,
                &agent_b,
                &node_b,
                b.fencing_token,
                1,
                s2_json,
                EXECUTOR_TYPE,
                EXECUTOR_VERSION,
            )
            .await
        {
            Ok(cp) => cp2 = Some(cp),
            Err(e) => cp2_error = Some(e.to_string()),
        }
        let _ = s2;
    }
    let cp2_ok = cp2
        .as_ref()
        .map(|c| {
            c.checkpoint_version == 2
                && c.fencing_token == b.fencing_token
                && c.lease_id == b.lease_id
                && c.source_node_id == node_b
                && state2_loaded
                    .as_ref()
                    .map(|s| c.state_digest == p3_core::state_digest(s))
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    push_check(
        &mut checks,
        "b_resumed_checkpoint_v2_saved",
        cp2_ok,
        match &cp2 {
            Some(c) => format!(
                "B saved checkpoint v{} id={} token={} state step={} value={} state_digest={} (resumed from A's v1)",
                c.checkpoint_version, c.checkpoint_id, c.fencing_token,
                state2_loaded.as_ref().map(|s| s.step).unwrap_or(0),
                state2_loaded.as_ref().map(|s| s.value).unwrap_or(0),
                c.state_digest
            ),
            None => format!("B could not save checkpoint v2: {:?}", cp2_error),
        },
    );

    let pure = p3_core::execute_pure(&task_id, &payload);
    let resumed = state2_loaded.as_ref().map(|s2| {
        p3_core::final_output(
            &task_id,
            &payload,
            &p3_core::run_from(&task_id, &payload, s2.clone()),
        )
    });
    let resume_ok = resumed.as_ref().map(|r| *r == pure).unwrap_or(false);
    push_check(
        &mut checks,
        "b_resume_matches_pure",
        resume_ok,
        format!(
            "code resumed from v2 checkpoint at step {} => value {:?}; execute_pure => value {:?}; equal={} (v1 loaded at step {})",
            state2_loaded.as_ref().map(|s| s.step).unwrap_or(0),
            resumed.as_ref().and_then(|v| v.get("value")).cloned(),
            pure.get("value").cloned(),
            resume_ok,
            loaded.as_ref().map(|l| l.chain_state.step).unwrap_or(0)
        ),
    );

    let b_commit = match &resumed {
        Some(out) => match store
            .commit_result_fenced(
                &task_id,
                b.lease_id,
                &agent_b,
                &node_b,
                b.fencing_token,
                out,
                None,
            )
            .await
        {
            Ok(CommitOutcome::Committed(r)) => {
                push_check(
                    &mut checks,
                    "b_commit_committed",
                    r.fencing_token == b.fencing_token && r.lease_id == b.lease_id && r.output == pure,
                    format!(
                        "B committed resumed result: token={} lease_id={} output matches pure={} output_digest={}",
                        r.fencing_token, r.lease_id, r.output == pure, r.output_digest
                    ),
                );
                json!({"outcome": "committed", "fencing_token": r.fencing_token, "lease_id": r.lease_id, "output_digest": r.output_digest})
            }
            Ok(CommitOutcome::Duplicate(r)) => {
                push_check(
                    &mut checks,
                    "b_commit_committed",
                    false,
                    format!("B commit returned duplicate token={}", r.fencing_token),
                );
                json!({"outcome": "duplicate", "fencing_token": r.fencing_token})
            }
            Err(e) => {
                let aj = attempt_json(&e);
                push_check(
                    &mut checks,
                    "b_commit_committed",
                    false,
                    format!("B commit failed: {e}"),
                );
                aj
            }
        },
        None => {
            push_check(
                &mut checks,
                "b_commit_committed",
                false,
                "no resumed output to commit (load_checkpoint returned None)",
            );
            Value::Null
        }
    };

    // ---- post-state -----------------------------------------------------------
    let task_after = store.get_task(&task_id).await?;
    let lease_after = store.get_lease(&task_id).await?;
    let result = store.get_result(&task_id).await?;
    let cps_after = store.list_checkpoints_for_task(&task_id).await?;
    let blobs = store.list_checkpoint_blobs().await?;
    let cp1_blob = blobs.iter().find(|b| b.checkpoint_id == cp1.checkpoint_id);
    let cp2_blob = cp2
        .as_ref()
        .and_then(|c| blobs.iter().find(|b| b.checkpoint_id == c.checkpoint_id));
    let events = store.list_events_for_task(&task_id).await?;
    let rejections = store.list_rejections_for_task(&task_id).await?;
    let stale_cp_rejections: Vec<Value> = rejections
        .iter()
        .filter(|r| r.operation == "checkpoint_save" && r.fencing_token == Some(a.fencing_token) && r.reason == "stale_fencing_token")
        .map(|r| json!({"seq": r.seq, "operation": r.operation, "reason": r.reason, "fencing_token": r.fencing_token, "lease_id": r.lease_id, "lease_owner": r.lease_owner, "occurred_at_ms": r.occurred_at_ms}))
        .collect();
    let cp_events: Vec<&p3_store::EventRecord> = events
        .iter()
        .filter(|e| e.event_type == "CHECKPOINT_SAVED")
        .collect();
    let token_seq = token_from_events(&events);
    let old_cp_rejected_ok = old_cp_attempt["rejected"].as_bool().unwrap_or(false)
        && old_cp_attempt["error_kind"].as_str() == Some("fencing_rejected")
        && old_cp_attempt["reason"].as_str() == Some("stale_fencing_token");
    // Chain v1 (written by A, old token) -> v2 (written by B after resume).
    // No v3 / old-token checkpoint row may exist.
    let chain_v1_v2_ok = cps_after.len() == 2
        && cps_after[0].checkpoint_version == 1
        && cps_after[0].checkpoint_id == cp1.checkpoint_id
        && cps_after[0].state_digest == cp1_digest
        && cps_after[0].fencing_token == a.fencing_token
        && cps_after[1].checkpoint_version == 2
        && cp2
            .as_ref()
            .map(|c| {
                cps_after[1].checkpoint_id == c.checkpoint_id
                    && cps_after[1].state_digest == c.state_digest
                    && cps_after[1].fencing_token == b.fencing_token
            })
            .unwrap_or(false)
        && cp_events.len() == 2
        && cp1_blob
            .map(|b| {
                p3_core::sha256_hex(b.content.as_bytes()) == cp1_digest && b.content_sha256 == cp1_digest
            })
            .unwrap_or(false)
        && cp2_blob
            .map(|b| {
                cp2.as_ref()
                    .map(|c| {
                        p3_core::sha256_hex(b.content.as_bytes()) == c.state_digest
                            && b.content_sha256 == c.state_digest
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(false);
    let task_ok = task_after
        .as_ref()
        .map(|t| {
            t.status == TaskStatus::Succeeded
                && t.fencing_token == b.fencing_token
                && t.result_ref.as_deref() == Some(task_id.as_str())
                && t.current_checkpoint_version == 2
                && cp2
                    .as_ref()
                    .map(|c| t.current_checkpoint_id == Some(c.checkpoint_id))
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    let result_ok = result
        .as_ref()
        .map(|r| {
            r.fencing_token == b.fencing_token
                && r.output == pure
                && r.output_digest == p3_core::output_digest(&pure)
        })
        .unwrap_or(false);
    let wf = store.get_workflow(&ft.workflow_id).await?;
    let wf_result = store.get_workflow_result(&ft.workflow_id).await?;
    let agg_ok = match (task_after.as_ref(), wf_result.as_ref(), result.as_ref()) {
        (Some(t), Some(wr), Some(r)) => {
            let mut digests = BTreeMap::new();
            digests.insert(task_id.clone(), r.output_digest.clone());
            let (exp_status, exp_agg, _) =
                compute_workflow_aggregate(&ft.workflow_id, &[(task_id.clone(), t.status)], &digests)
                    .unwrap_or_default();
            wr.status == exp_status && wr.aggregate_digest == exp_agg && wr.status == "SUCCEEDED"
        }
        _ => false,
    };

    push_check(
        &mut checks,
        "old_token_checkpoint_save_rejected",
        old_cp_rejected_ok,
        format!(
            "A old token={} save_checkpoint(expected_version=1, state step={}) after B takeover => {}",
            a.fencing_token, state2.step, old_cp_attempt
        ),
    );
    push_check(
        &mut checks,
        "checkpoint_chain_v1_v2_old_token_not_saved",
        chain_v1_v2_ok,
        format!(
            "p3_checkpoints for task={} (versions {:?}, writers {:?}); CHECKPOINT_SAVED events={}; v1 blob sha256==state_digest {}; v2 blob sha256==state_digest {}; old-token save created no row (rows==2: {})",
            cps_after.len(),
            cps_after.iter().map(|c| c.checkpoint_version).collect::<Vec<_>>(),
            cps_after.iter().map(|c| c.fencing_token).collect::<Vec<_>>(),
            cp_events.len(),
            cp1_blob.map(|b| p3_core::sha256_hex(b.content.as_bytes()) == cp1_digest).unwrap_or(false),
            cp2_blob
                .map(|b| cp2.as_ref().map(|c| p3_core::sha256_hex(b.content.as_bytes()) == c.state_digest).unwrap_or(false))
                .unwrap_or(false),
            cps_after.len() == 2
        ),
    );
    push_check(
        &mut checks,
        "old_token_checkpoint_rejection_evidence",
        !stale_cp_rejections.is_empty() && loaded_present,
        format!(
            "checkpoint_save/stale_fencing_token rejection rows for old token={} (checkpoint_load succeeded under new token={})",
            stale_cp_rejections.len(),
            b.fencing_token
        ),
    );
    push_check(
        &mut checks,
        "task_succeeded_under_new_token",
        task_ok && result_ok,
        format!(
            "task status={:?} token={:?} result_ref={:?} current_checkpoint_version={:?} current_checkpoint_id={:?}; result token={:?} output==pure={}",
            task_after.as_ref().map(|t| t.status),
            task_after.as_ref().map(|t| t.fencing_token),
            task_after.as_ref().map(|t| t.result_ref.clone()),
            task_after.as_ref().map(|t| t.current_checkpoint_version),
            task_after.as_ref().map(|t| t.current_checkpoint_id),
            result.as_ref().map(|r| r.fencing_token),
            result.as_ref().map(|r| r.output == pure).unwrap_or(false)
        ),
    );
    push_check(
        &mut checks,
        "workflow_succeeded_aggregate",
        wf.as_ref().map(|w| w.status == "SUCCEEDED").unwrap_or(false) && agg_ok,
        format!(
            "workflow status={:?}; workflow_result aggregate verified against compute_workflow_aggregate: {}",
            wf.as_ref().map(|w| w.status.clone()),
            agg_ok
        ),
    );
    push_check(
        &mut checks,
        "grant_sequence_monotonic",
        token_seq == vec![a.fencing_token, b.fencing_token]
            && b.fencing_token > a.fencing_token
            && lease_after
                .as_ref()
                .map(|l| l.fencing_token == b.fencing_token && l.lease_status == "EXPIRED")
                .unwrap_or(false),
        format!(
            "grant token sequence={:?}; final lease token={:?} status={:?}",
            token_seq,
            lease_after.as_ref().map(|l| l.fencing_token),
            lease_after.as_ref().map(|l| l.lease_status.clone())
        ),
    );
    counter_check(store, &mut checks).await;

    let ok = all_pass(&checks);
    let mut out = json!({
        "ok": ok,
        "command": "fault-takeover",
        "task_id": task_id,
        "workflow_id": ft.workflow_id,
        "created_task": ft.created_task,
        "ttl_ms": args.ttl_ms,
        "db_now_after_expiry_ms": now_after_wait,
        "old": {
            "agent": agent_a,
            "node": node_a,
            "lease_id": a.lease_id,
            "fencing_token": a.fencing_token,
            "lease_generation": a.lease_generation,
            "acquired_at_ms": a.acquired_at_ms,
            "lease_until_ms": a_lease_until,
        },
        "new": {
            "agent": agent_b,
            "node": node_b,
            "lease_id": b.lease_id,
            "fencing_token": b.fencing_token,
            "lease_generation": b.lease_generation,
            "acquired_at_ms": b.acquired_at_ms,
            "lease_until_ms": b.lease_until_ms,
        },
        "checkpoint": {
            // Latest checkpoint in the chain (v2, written by B from the resumed state).
            "version": cp2.as_ref().map(|c| c.checkpoint_version),
            "checkpoint_id": cp2.as_ref().map(|c| c.checkpoint_id),
            "checkpoint_version": cp2.as_ref().map(|c| c.checkpoint_version),
            "fencing_token_writer": cp2.as_ref().map(|c| c.fencing_token),
            "state": state2_loaded_json,
            "step": state2_loaded.as_ref().map(|s| s.step),
            "value": state2_loaded.as_ref().map(|s| s.value),
            "state_digest": cp2.as_ref().map(|c| c.state_digest.clone()),
            "v1": {
                "checkpoint_id": cp1.checkpoint_id,
                "checkpoint_version": cp1.checkpoint_version,
                "fencing_token_writer": cp1.fencing_token,
                "state": state1_json,
                "step": state1.step,
                "value": state1.value,
                "state_digest": cp1.state_digest,
                "written_by_old_token": cp1.fencing_token == a.fencing_token,
            },
            "loaded_by_new_owner": loaded_present,
            "loaded_checkpoint_version": loaded.as_ref().map(|l| l.checkpoint_version),
            "loaded_v1_step": loaded.as_ref().map(|l| l.chain_state.step),
            "resumed": resume_ok,
            "output_matches_pure": resume_ok,
            "resumed_output_digest": resumed.as_ref().map(p3_core::output_digest),
            "pure_output_digest": p3_core::output_digest(&pure),
            "v2_saved": cp2_ok,
            "v2_error": cp2_error,
            "checkpoints_after": cps_after.iter().map(|c| json!({"checkpoint_id": c.checkpoint_id, "checkpoint_version": c.checkpoint_version, "fencing_token": c.fencing_token, "state_digest": c.state_digest})).collect::<Vec<_>>(),
        },
        "old_token_checkpoint_save": old_cp_attempt,
        "old_token_checkpoint_attempted_state": state2_json,
        "b_commit": b_commit,
        "rejections": {
            "checkpoint_save_stale": stale_cp_rejections,
            "all_for_task": rejections.len(),
        },
        "grant_token_sequence": token_seq,
        "task_status": task_after.as_ref().map(|t| t.status.as_str()),
        "workflow_status": wf.as_ref().map(|w| w.status.clone()),
        "checks": checks_json(&checks),
    });
    if !ok {
        out["error"] = json!(failure_summary(&checks));
        out["failed_checks"] = json!(checks
            .iter()
            .filter(|c| !c.pass)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// corrupt-checkpoint
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub async fn cmd_corrupt_checkpoint(store: &PgStore, args: &CorruptArgs) -> ToolResult {
    let task_id = args.task_id.clone();
    let mut checks: Vec<Check> = Vec::new();
    let Some(task) = store.get_task(&task_id).await? else {
        return Ok(json!({
            "ok": false,
            "command": "corrupt-checkpoint",
            "task_id": task_id,
            "error": format!("task {task_id} not found"),
            "checks": checks_json(&checks),
        }));
    };
    let mut cps = store.list_checkpoints_for_task(&task_id).await?;
    cps.sort_by_key(|c| c.checkpoint_version);
    if cps.is_empty() {
        return Ok(json!({
            "ok": false,
            "command": "corrupt-checkpoint",
            "task_id": task_id,
            "error": format!("task {task_id} has no checkpoints to corrupt"),
            "checks": checks_json(&checks),
        }));
    }
    let target = if let Some(v) = args.checkpoint_version {
        cps.iter().find(|c| c.checkpoint_version == v).cloned()
    } else if let Some(cid) = task.current_checkpoint_id {
        cps.iter()
            .find(|c| c.checkpoint_id == cid)
            .cloned()
            .or_else(|| cps.last().cloned())
    } else {
        cps.last().cloned()
    };
    let Some(cp) = target else {
        return Ok(json!({
            "ok": false,
            "command": "corrupt-checkpoint",
            "task_id": task_id,
            "error": format!("checkpoint version {:?} not found for task {task_id} (available: {:?})", args.checkpoint_version, cps.iter().map(|c| c.checkpoint_version).collect::<Vec<_>>()),
            "checks": checks_json(&checks),
        }));
    };
    push_check(
        &mut checks,
        "checkpoint_found",
        true,
        format!(
            "task {task_id}: selected checkpoint v{} id={} (current_checkpoint_version={}, available versions={:?})",
            cp.checkpoint_version,
            cp.checkpoint_id,
            task.current_checkpoint_version,
            cps.iter().map(|c| c.checkpoint_version).collect::<Vec<_>>()
        ),
    );
    let Some(blob_before) = store.get_checkpoint_blob(cp.checkpoint_id).await? else {
        return Ok(json!({
            "ok": false,
            "command": "corrupt-checkpoint",
            "task_id": task_id,
            "checkpoint_id": cp.checkpoint_id,
            "checkpoint_version": cp.checkpoint_version,
            "error": format!("checkpoint {} has no blob row to corrupt", cp.checkpoint_id),
            "checks": checks_json(&checks),
        }));
    };
    let old_content = blob_before.content.clone();
    let old_actual = p3_core::sha256_hex(old_content.as_bytes());
    // Prepend a non-JSON marker; the metadata (`state_digest`, `content_sha256`,
    // `resume_metadata`, version, fence, ...) is left untouched. The blob INSERT
    // guard does not fire on UPDATE (by schema design), so only the content is
    // tampered with — exactly the F08 corruption scenario.
    let new_content = format!("<<CORRUPTED_BY_P3_DOCKER_TOOLS>>{old_content}");
    let new_actual = p3_core::sha256_hex(new_content.as_bytes());
    let client = store
        .pool()
        .get()
        .await
        .map_err(|e| ToolError::new(format!("pool: {e}")))?;
    let updated = client
        .execute(
            "UPDATE p3_checkpoint_blobs SET content = $1 WHERE checkpoint_id = $2",
            &[&new_content, &cp.checkpoint_id],
        )
        .await
        .map_err(|e| ToolError::new(format!("tamper UPDATE p3_checkpoint_blobs failed: {e}")))?;
    push_check(
        &mut checks,
        "blob_content_updated",
        updated == 1,
        format!(
            "UPDATE p3_checkpoint_blobs content: {updated} row(s) affected (checkpoint_id={})",
            cp.checkpoint_id
        ),
    );

    // Read back and confirm metadata is unchanged.
    let cp_after = store.get_checkpoint(cp.checkpoint_id).await?;
    let task_after = store.get_task(&task_id).await?;
    let blob_after = store.get_checkpoint_blob(cp.checkpoint_id).await?;
    let metadata_unchanged = match (&cp_after, &task_after, &blob_after) {
        (Some(a), Some(t), Some(b)) => {
            a.state_digest == cp.state_digest
                && a.checkpoint_version == cp.checkpoint_version
                && a.fencing_token == cp.fencing_token
                && a.lease_id == cp.lease_id
                && a.input_digest == cp.input_digest
                && a.resume_metadata == cp.resume_metadata
                && a.state_digest == blob_before.content_sha256
                && b.content_sha256 == blob_before.content_sha256
                && t.current_checkpoint_id == Some(cp.checkpoint_id)
                && t.current_checkpoint_version == cp.checkpoint_version
        }
        _ => false,
    };
    let readback = blob_after
        .as_ref()
        .map(|b| b.content == new_content)
        .unwrap_or(false);
    let metadata_digest_matches_content = blob_after
        .as_ref()
        .map(|b| p3_core::sha256_hex(b.content.as_bytes()) == cp.state_digest)
        .unwrap_or(true);
    let old_metadata_sha_still_matches = blob_after
        .as_ref()
        .map(|b| p3_core::sha256_hex(b.content.as_bytes()) == b.content_sha256)
        .unwrap_or(true);
    push_check(
        &mut checks,
        "readback_content_tampered",
        readback && new_actual != old_actual,
        format!(
            "content sha256 changed {} -> {} (len {} -> {}); readback==tampered_content {}",
            old_actual,
            new_actual,
            old_content.len(),
            new_content.len(),
            readback
        ),
    );
    push_check(
        &mut checks,
        "metadata_unchanged",
        metadata_unchanged,
        format!(
            "checkpoint metadata (state_digest={}, version={}, token={}, lease_id={}, resume_metadata) and blob.content_sha256={} unchanged; task current checkpoint pointer unchanged",
            cp.state_digest, cp.checkpoint_version, cp.fencing_token, cp.lease_id, blob_before.content_sha256
        ),
    );
    push_check(
        &mut checks,
        "blob_digest_now_mismatches_metadata",
        !metadata_digest_matches_content && !old_metadata_sha_still_matches,
        format!(
            "sha256(content)={} != metadata state_digest={}; sha256(content)==blob.content_sha256 {} => load_checkpoint must fail closed with checkpoint_corrupt",
            new_actual, cp.state_digest, old_metadata_sha_still_matches
        ),
    );
    counter_check(store, &mut checks).await;

    let ok = all_pass(&checks);
    let mut out = json!({
        "ok": ok,
        "command": "corrupt-checkpoint",
        "task_id": task_id,
        "workflow_id": task.workflow_id,
        "checkpoint_id": cp.checkpoint_id,
        "checkpoint_version": cp.checkpoint_version,
        "old_sha256": old_actual,
        "new_sha256": new_actual,
        "metadata_state_digest": cp.state_digest,
        "metadata_content_sha256": blob_before.content_sha256,
        "metadata_unchanged": metadata_unchanged,
        "digest_matches_metadata": metadata_digest_matches_content,
        "content_len": new_content.len(),
        "readback_matches": readback,
        "expected_load_error": "checkpoint_corrupt",
        "checks": checks_json(&checks),
    });
    if !ok {
        out["error"] = json!(failure_summary(&checks));
    }
    Ok(out)
}
