//! Store-level result/workflow/evidence tests against real PostgreSQL:
//! partial node/task states, SUCCEEDED / FAILED / CANCELLED workflow
//! aggregation recomputed independently, one result per task, event chains,
//! outbox, rejection evidence and query/export helpers.

mod common;

use common::*;
use p3_core::{advance, execute_pure, initial_state, output_digest, sha256_value, state_json, TaskStatus};
use p3_store::{LeaseGrant, PgStore, RejectionRecord, StoreError, TaskRecord, TaskSpec, WorkflowResult};
use serde_json::{json, Value};
use tokio_postgres::Client;

async fn count(c: &Client, sql: &str, params: &[&(dyn tokio_postgres::types::ToSql + Sync)]) -> i64 {
    c.query_one(sql, params).await.expect("count query").get(0)
}

struct WfFixture {
    wf: String,
    tasks: Vec<(String, Value)>,
}

async fn make_workflow(store: &PgStore, n: usize, steps: u64) -> WfFixture {
    let wf = uniq("wf");
    let mut tasks = Vec::with_capacity(n);
    let mut specs = Vec::with_capacity(n);
    for i in 0..n {
        let id = uniq("task");
        let payload = chain_payload(steps, 50 + i as i64);
        specs.push(TaskSpec::new(id.clone(), payload.clone()));
        tasks.push((id, payload));
    }
    store
        .create_workflow(&wf, "p3 workflow aggregation test", &specs)
        .await
        .expect("create_workflow");
    WfFixture { wf, tasks }
}

/// Acquire + mark_running + commit the pure output; returns the running grant and output.
async fn complete_task(store: &PgStore, task_id: &str, payload: &Value) -> (LeaseGrant, Value) {
    let owner = uniq("agent-wf");
    let node = uniq("node-wf");
    let g = store
        .acquire_lease(task_id, &owner, &node, 30_000)
        .await
        .unwrap_or_else(|e| panic!("acquire {task_id}: {e}"));
    let g = store
        .mark_running(task_id, g.lease_id, &owner, &node, g.fencing_token)
        .await
        .unwrap_or_else(|e| panic!("mark_running {task_id}: {e}"));
    let output = execute_pure(task_id, payload);
    let committed = store
        .commit_result_fenced(task_id, g.lease_id, &owner, &node, g.fencing_token, &output, None)
        .await
        .unwrap_or_else(|e| panic!("commit {task_id}: {e}"));
    assert!(committed.is_committed(), "expected Committed for {task_id}");
    (g, output)
}

async fn fail_running_task(store: &PgStore, task_id: &str, error: &str) -> (LeaseGrant, TaskRecord) {
    let owner = uniq("agent-fail");
    let node = uniq("node-fail");
    let g = store
        .acquire_lease(task_id, &owner, &node, 30_000)
        .await
        .unwrap_or_else(|e| panic!("acquire {task_id}: {e}"));
    let g = store
        .mark_running(task_id, g.lease_id, &owner, &node, g.fencing_token)
        .await
        .unwrap_or_else(|e| panic!("mark_running {task_id}: {e}"));
    let failed = store
        .fail_task_fenced(task_id, g.lease_id, &owner, &node, g.fencing_token, error)
        .await
        .unwrap_or_else(|e| panic!("fail {task_id}: {e}"));
    (g, failed)
}

fn expected_failed_aggregate(
    wf: &str,
    task_count: i64,
    succeeded: i64,
    failed: i64,
    cancelled: i64,
) -> String {
    let status = if failed > 0 { "FAILED" } else { "CANCELLED" };
    sha256_value(&json!({
        "workflow_id": wf,
        "status": status,
        "task_count": task_count,
        "succeeded_count": succeeded,
        "failed_count": failed,
        "cancelled_count": cancelled,
    }))
}

fn expected_succeeded_aggregate(pairs: &[(String, String)]) -> String {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let list: Vec<Value> = sorted
        .iter()
        .map(|(id, d)| json!({"task_id": id, "output_digest": d}))
        .collect();
    sha256_value(&Value::Array(list))
}

// ---------------------------------------------------------------------------
// W1: partial task states, then SUCCEEDED aggregation + events + outbox +
// idempotent finalize + duplicate same-token result.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_states_then_succeeded_workflow_aggregate_events_outbox() {
    let (store, c) = store_fixture().await;
    let fx = make_workflow(&store, 3, 2).await;
    let (t0, t1, t2) = (
        fx.tasks[0].0.clone(),
        fx.tasks[1].0.clone(),
        fx.tasks[2].0.clone(),
    );

    // ---- initial state: workflow RUNNING, 3 PENDING tasks, not finalizable ----
    let wf_rec = store.get_workflow(&fx.wf).await.unwrap().expect("workflow row");
    assert_eq!(wf_rec.status, "RUNNING");
    let tasks0 = store.list_tasks_for_workflow(&fx.wf).await.unwrap();
    assert_eq!(tasks0.len(), 3);
    assert!(tasks0.iter().all(|t| t.status == TaskStatus::Pending));
    assert!(
        store
            .finalize_workflow_if_complete(&fx.wf)
            .await
            .unwrap()
            .is_none(),
        "workflow with pending tasks must not finalize"
    );
    assert!(store.get_workflow_result(&fx.wf).await.unwrap().is_none());
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&fx.wf]
        )
        .await,
        0
    );
    assert!(store
        .list_tasks_by_status(TaskStatus::Pending)
        .await
        .unwrap()
        .iter()
        .any(|t| t.task_id == t0));

    // ---- complete task 0: partial state, workflow still RUNNING ----
    let (g0, out0) = complete_task(&store, &t0, &fx.tasks[0].1).await;
    let partial = store.finalize_workflow_if_complete(&fx.wf).await.unwrap();
    assert!(partial.is_none(), "2 pending tasks remain -> not finalizable");
    assert_eq!(
        store.get_workflow(&fx.wf).await.unwrap().unwrap().status,
        "RUNNING"
    );
    let tasks1 = store.list_tasks_for_workflow(&fx.wf).await.unwrap();
    let status_of = |tasks: &[TaskRecord], id: &str| -> String {
        tasks
            .iter()
            .find(|t| t.task_id == id)
            .map(|t| t.status.as_str().to_owned())
            .unwrap_or_default()
    };
    assert_eq!(status_of(&tasks1, &t0), "SUCCEEDED");
    assert_eq!(status_of(&tasks1, &t1), "PENDING");
    assert_eq!(status_of(&tasks1, &t2), "PENDING");
    assert!(store
        .list_tasks_by_status(TaskStatus::Succeeded)
        .await
        .unwrap()
        .iter()
        .any(|t| t.task_id == t0));

    // ---- acquire+run task 1 (RUNNING) while task 2 PENDING: still partial ----
    let owner1 = uniq("agent-partial");
    let node1 = uniq("node-partial");
    let g1 = store.acquire_lease(&t1, &owner1, &node1, 30_000).await.unwrap();
    let g1 = store
        .mark_running(&t1, g1.lease_id, &owner1, &node1, g1.fencing_token)
        .await
        .unwrap();
    assert!(store
        .finalize_workflow_if_complete(&fx.wf)
        .await
        .unwrap()
        .is_none());
    let tasks_mid = store.list_tasks_for_workflow(&fx.wf).await.unwrap();
    assert_eq!(status_of(&tasks_mid, &t0), "SUCCEEDED");
    assert_eq!(status_of(&tasks_mid, &t1), "RUNNING");
    assert_eq!(status_of(&tasks_mid, &t2), "PENDING");
    assert!(store
        .list_tasks_by_status(TaskStatus::Running)
        .await
        .unwrap()
        .iter()
        .any(|t| t.task_id == t1));
    let counts_mid = store.task_counts().await.unwrap();
    assert!(counts_mid.running >= 1 && counts_mid.succeeded >= 1 && counts_mid.pending >= 1);

    // Commit task 1; task 2 pending keeps workflow RUNNING.
    let out1 = execute_pure(&t1, &fx.tasks[1].1);
    let c1 = store
        .commit_result_fenced(&t1, g1.lease_id, &owner1, &node1, g1.fencing_token, &out1, None)
        .await
        .expect("commit task 1");
    assert!(c1.is_committed());
    assert!(
        !c1.receipt().workflow_finalized,
        "workflow still has a pending task"
    );
    assert_eq!(c1.receipt().workflow_status.as_deref(), Some("RUNNING"));
    assert!(store
        .finalize_workflow_if_complete(&fx.wf)
        .await
        .unwrap()
        .is_none());
    let tasks_pre = store.list_tasks_for_workflow(&fx.wf).await.unwrap();
    assert_eq!(status_of(&tasks_pre, &t2), "PENDING");
    assert_eq!(
        store.get_workflow(&fx.wf).await.unwrap().unwrap().status,
        "RUNNING"
    );

    // ---- complete task 2: commit finalizes the workflow atomically ----
    let (g2, out2) = complete_task(&store, &t2, &fx.tasks[2].1).await;
    let _ = (g0, g2);
    let wf_rec = store.get_workflow(&fx.wf).await.unwrap().unwrap();
    assert_eq!(wf_rec.status, "SUCCEEDED");
    assert!(wf_rec.finished_at_ms.is_some());
    let wres: WorkflowResult = store
        .get_workflow_result(&fx.wf)
        .await
        .unwrap()
        .expect("workflow result row");
    assert_eq!(wres.status, "SUCCEEDED");
    assert_eq!(
        (
            wres.task_count,
            wres.succeeded_count,
            wres.failed_count,
            wres.cancelled_count
        ),
        (3, 3, 0, 0)
    );

    // Independently recompute every output/digest and the aggregate formula.
    let results = store.list_results_for_workflow(&fx.wf).await.unwrap();
    assert_eq!(results.len(), 3, "one result per succeeded task");
    assert!(
        results.windows(2).all(|w| w[0].task_id < w[1].task_id),
        "results ordered by task_id"
    );
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (idx, (task_id, payload)) in fx.tasks.iter().enumerate() {
        let stored = store.get_result(task_id).await.unwrap().expect("per-task result");
        let pure = execute_pure(task_id, payload);
        assert_eq!(
            stored.output, pure,
            "task {idx} stored output must equal execute_pure"
        );
        assert_eq!(stored.output_digest, output_digest(&pure));
        assert_eq!(
            output_digest(&stored.output),
            stored.output_digest,
            "stored output digest must recompute"
        );
        assert_eq!(stored.input_digest, p3_core::input_digest(payload));
        assert_eq!(stored.workflow_id, fx.wf);
        let listed = results
            .iter()
            .find(|r| r.task_id == *task_id)
            .unwrap_or_else(|| panic!("task {task_id} missing from list_results_for_workflow"));
        assert_eq!(listed.output_digest, stored.output_digest);
        assert_eq!(listed.output, stored.output);
        assert_eq!(
            count(
                &c,
                "SELECT count(*) FROM p3_results WHERE task_id = $1",
                &[task_id]
            )
            .await,
            1,
            "one result row per task"
        );
        pairs.push((task_id.clone(), stored.output_digest.clone()));
    }
    assert_eq!(out0, execute_pure(&t0, &fx.tasks[0].1));
    assert_eq!(out1, execute_pure(&t1, &fx.tasks[1].1));
    assert_eq!(out2, execute_pure(&t2, &fx.tasks[2].1));

    let expected_agg = expected_succeeded_aggregate(&pairs);
    assert_eq!(
        wres.aggregate_digest, expected_agg,
        "SUCCEEDED aggregate digest must recompute from results"
    );
    let summary = &wres.summary;
    assert_eq!(summary["workflow_id"], json!(fx.wf));
    assert_eq!(summary["status"], json!("SUCCEEDED"));
    assert_eq!(summary["task_count"], json!(3));
    assert_eq!(summary["succeeded_count"], json!(3));
    assert_eq!(summary["failed_count"], json!(0));
    assert_eq!(summary["cancelled_count"], json!(0));
    assert_eq!(summary["aggregate_digest"], json!(expected_agg));
    let summary_tasks = summary["tasks"].as_array().expect("summary tasks array");
    assert_eq!(summary_tasks.len(), 3);
    for (i, (task_id, _)) in fx.tasks.iter().enumerate() {
        let entry = summary_tasks
            .iter()
            .find(|v| v["task_id"] == json!(task_id))
            .unwrap_or_else(|| panic!("summary missing {task_id}"));
        assert_eq!(entry["status"], json!("SUCCEEDED"));
        assert_eq!(entry["output_digest"], json!(pairs[i].1));
    }

    // ---- idempotent finalize: same result, no extra rows/events/outbox ----
    let wf_events_before = count(
        &c,
        "SELECT count(*) FROM p3_events WHERE workflow_id = $1 AND event_type = 'WORKFLOW_FINALIZED'",
        &[&fx.wf],
    )
    .await;
    let wf_outbox_before = count(&c, "SELECT count(*) FROM p3_outbox WHERE subject = 'p3.events.workflow_finalized' AND envelope_json::text LIKE $1", &[&format!("%{}%", fx.wf)]).await;
    let again = store
        .finalize_workflow_if_complete(&fx.wf)
        .await
        .unwrap()
        .expect("finalize is idempotent");
    assert_eq!(again.aggregate_digest, expected_agg);
    assert_eq!(again.status, "SUCCEEDED");
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&fx.wf]
        )
        .await,
        1,
        "exactly one workflow result row"
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_events WHERE workflow_id = $1 AND event_type = 'WORKFLOW_FINALIZED'",
            &[&fx.wf]
        )
        .await,
        wf_events_before,
        "idempotent finalize must not emit another WORKFLOW_FINALIZED"
    );
    assert_eq!(wf_events_before, 1);
    assert_eq!(
        count(&c, "SELECT count(*) FROM p3_outbox WHERE subject = 'p3.events.workflow_finalized' AND envelope_json::text LIKE $1", &[&format!("%{}%", fx.wf)]).await,
        wf_outbox_before,
    );
    assert_eq!(wf_outbox_before, 1);

    // ---- event chain ordered by seq, causally coherent ----
    let events = store.list_events_for_workflow(&fx.wf).await.unwrap();
    let ev_types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert!(
        events.windows(2).all(|w| w[0].seq < w[1].seq),
        "events must be ordered by strictly increasing seq"
    );
    assert_eq!(
        ev_types.first(),
        Some(&"WORKFLOW_CREATED"),
        "first workflow event must be WORKFLOW_CREATED: {ev_types:?}"
    );
    assert_eq!(
        ev_types.last(),
        Some(&"WORKFLOW_FINALIZED"),
        "last workflow event must be WORKFLOW_FINALIZED: {ev_types:?}"
    );
    for expected in ["RESULT_COMMITTED", "ACQUIRED", "STARTED"] {
        let n = ev_types.iter().filter(|t| **t == expected).count();
        assert_eq!(
            n, 3,
            "expected 3 {expected} events in workflow chain: {ev_types:?}"
        );
    }
    assert_eq!(ev_types.iter().filter(|t| **t == "WORKFLOW_CREATED").count(), 1);
    assert_eq!(ev_types.iter().filter(|t| **t == "WORKFLOW_FINALIZED").count(), 1);

    for (task_id, _) in &fx.tasks {
        let tev = store.list_events_for_task(task_id).await.unwrap();
        let types: Vec<&str> = tev.iter().map(|e| e.event_type.as_str()).collect();
        assert_eq!(
            types,
            vec!["ACQUIRED", "STARTED", "RESULT_COMMITTED"],
            "task event chain for {task_id}"
        );
        assert!(tev.windows(2).all(|w| w[0].seq < w[1].seq));
        assert_eq!(
            tev[0].fencing_token,
            Some(tev[2].fencing_token.unwrap()),
            "ACQUIRED/RESULT_COMMITTED share the fence token"
        );
        assert_eq!(tev[2].fencing_token, Some(tev[0].fencing_token.unwrap()));
        assert!(tev[0].lease_owner.is_some());
        assert!(tev[0].node_id.is_some());
        assert!(
            tev[2].occurred_at_ms >= tev[0].occurred_at_ms,
            "event timestamps must be non-decreasing"
        );
    }

    // ---- outbox: 3 result rows + 1 workflow row; pending/published accounting ----
    let outbox = store.list_outbox().await.unwrap();
    let result_rows: Vec<_> = outbox
        .iter()
        .filter(|o| {
            o.subject == "p3.events.result_committed"
                && fx.tasks.iter().any(|(id, _)| o.envelope.to_string().contains(id))
        })
        .collect();
    assert_eq!(result_rows.len(), 3, "one result outbox row per committed result");
    let workflows: Vec<_> = outbox
        .iter()
        .filter(|o| o.subject == "p3.events.workflow_finalized" && o.envelope.to_string().contains(&fx.wf))
        .collect();
    assert_eq!(workflows.len(), 1, "one workflow-finalized outbox row");
    let counts = store.outbox_counts().await.unwrap();
    assert!(counts.total >= 4);
    assert!(counts.pending >= 4);
    assert_eq!(counts.total, counts.pending + counts.published);
    let target = result_rows[0].event_id;
    assert!(
        store.mark_outbox_published(target).await.unwrap(),
        "first publish mark must apply"
    );
    assert!(
        !store.mark_outbox_published(target).await.unwrap(),
        "second publish mark must be a no-op"
    );
    let counts2 = store.outbox_counts().await.unwrap();
    // Other tests running in parallel may add pending result outbox rows between
    // the two snapshots, so only assert the publish-side monotonic effect and
    // the global accounting invariant (the targeted checks below are exact).
    assert_eq!(counts2.total, counts2.pending + counts2.published);
    assert!(
        counts2.published > counts.published,
        "publishing one row must increase published count: {} -> {}",
        counts.published,
        counts2.published
    );
    assert!(
        counts2.pending >= counts.pending - 1,
        "pending count may only drop by the one row published (or grow from parallel tests)"
    );
    assert!(store
        .list_pending_outbox(10_000)
        .await
        .unwrap()
        .iter()
        .all(|o| o.event_id != target));
    assert!(store
        .list_pending_outbox(10_000)
        .await
        .unwrap()
        .iter()
        .any(|o| o.event_id == workflows[0].event_id));

    // No rejections were recorded for this clean workflow.
    for (task_id, _) in &fx.tasks {
        assert!(
            store.list_rejections_for_task(task_id).await.unwrap().is_empty(),
            "no rejections expected for {task_id}"
        );
    }

    // Duplicate same-token commit after finalize -> Duplicate, no extra rows.
    let g0 = store.get_lease(&t0).await.unwrap().unwrap();
    let dup = store
        .commit_result_fenced(
            &t0,
            g0.lease_id,
            &g0.lease_owner,
            &g0.owner_node_id,
            g0.fencing_token,
            &out0,
            None,
        )
        .await
        .expect("duplicate same-token commit after finalize must return Duplicate");
    assert!(dup.is_duplicate(), "expected Duplicate, got {dup:?}");
    assert_eq!(dup.receipt().output_digest, output_digest(&out0));
    assert!(dup.receipt().workflow_finalized);
    assert_eq!(dup.receipt().workflow_status.as_deref(), Some("SUCCEEDED"));
    assert_eq!(
        store.list_results_for_workflow(&fx.wf).await.unwrap().len(),
        3,
        "duplicate must not add a result"
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&fx.wf]
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_events WHERE workflow_id = $1 AND event_type = 'WORKFLOW_FINALIZED'",
            &[&fx.wf]
        )
        .await,
        1
    );
}

// ---------------------------------------------------------------------------
// W2: FAILED workflow aggregation, fenced failure (old token cannot fail a
// task), no result for failed tasks, repeated fail rejected.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_workflow_aggregation_and_old_token_cannot_fail_task() {
    let (store, c) = store_fixture().await;
    let fx = make_workflow(&store, 3, 2).await;
    let (t0, t1, t2) = (
        fx.tasks[0].0.clone(),
        fx.tasks[1].0.clone(),
        fx.tasks[2].0.clone(),
    );

    // task 0 succeeds.
    let (_g0, out0) = complete_task(&store, &t0, &fx.tasks[0].1).await;

    // task 1: old owner stalls; new owner takes over and fails it.
    let old_owner = uniq("agent-old-fail");
    let old_node = uniq("node-old-fail");
    let g_old = store
        .acquire_lease(&t1, &old_owner, &old_node, 300)
        .await
        .unwrap();
    let g_old = store
        .mark_running(&t1, g_old.lease_id, &old_owner, &old_node, g_old.fencing_token)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(450)).await;
    let new_owner = uniq("agent-new-fail");
    let new_node = uniq("node-new-fail");
    let g_new = store
        .acquire_lease(&t1, &new_owner, &new_node, 30_000)
        .await
        .unwrap();
    let g_new = store
        .mark_running(&t1, g_new.lease_id, &new_owner, &new_node, g_new.fencing_token)
        .await
        .unwrap();
    assert!(g_new.fencing_token > g_old.fencing_token);

    // Old token cannot fail the task; rejection recorded, task untouched.
    let err = store
        .fail_task_fenced(
            &t1,
            g_old.lease_id,
            &old_owner,
            &old_node,
            g_old.fencing_token,
            "old owner says failed",
        )
        .await
        .expect_err("old token fail_task_fenced must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired(),
        "unexpected error: {err:?} ({err})"
    );
    let rej = store.list_rejections_for(&t1, "fail_task").await.unwrap();
    assert_eq!(
        rej.len(),
        1,
        "old-token fail rejection must be recorded once: {rej:?}"
    );
    assert_eq!(rej[0].task_id.as_deref(), Some(t1.as_str()));
    assert_eq!(rej[0].lease_owner.as_deref(), Some(old_owner.as_str()));
    assert!(
        rej[0].fencing_token == Some(g_old.fencing_token)
            || rej[0].fencing_token == Some(g_new.fencing_token)
    );
    assert!(!rej[0].reason.is_empty());
    let t1_row = store.get_task(&t1).await.unwrap().unwrap();
    assert_eq!(
        t1_row.status.as_str(),
        "RUNNING",
        "rejected fail must not mutate the task"
    );
    assert_eq!(t1_row.fencing_token, g_new.fencing_token);

    // New owner fails task 1 with a recorded error.
    let failed = store
        .fail_task_fenced(
            &t1,
            g_new.lease_id,
            &new_owner,
            &new_node,
            g_new.fencing_token,
            "boom: test failure",
        )
        .await
        .expect("new owner fail_task_fenced");
    assert_eq!(failed.status.as_str(), "FAILED");
    assert_eq!(failed.fencing_token, g_new.fencing_token);
    assert_eq!(failed.last_error.as_deref(), Some("boom: test failure"));
    assert!(failed.completed_at_ms.is_some());
    assert_eq!(failed.result_ref, None);
    let lease1 = store.get_lease(&t1).await.unwrap().unwrap();
    assert_eq!(lease1.lease_status, "EXPIRED", "fail must expire the lease");
    assert_eq!(
        count(&c, "SELECT count(*) FROM p3_results WHERE task_id = $1", &[&t1]).await,
        0,
        "failed task has no result"
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = $1",
            &[&t1]
        )
        .await,
        0,
        "failed task has no effect"
    );
    let t1_events = store.list_events_for_task(&t1).await.unwrap();
    let types1: Vec<&str> = t1_events.iter().map(|e| e.event_type.as_str()).collect();
    assert!(types1.contains(&"TASK_FAILED"));
    assert_eq!(types1.iter().filter(|t| **t == "TASK_FAILED").count(), 1);
    assert_eq!(types1.iter().filter(|t| **t == "RESULT_COMMITTED").count(), 0);
    let failed_ev = t1_events.iter().find(|e| e.event_type == "TASK_FAILED").unwrap();
    assert_eq!(failed_ev.detail["error"], json!("boom: test failure"));
    assert_eq!(failed_ev.fencing_token, Some(g_new.fencing_token));

    // Repeating failure (same or any token) is rejected as terminal; no new TASK_FAILED.
    for (label, lease_id, owner, node, token) in [
        (
            "same owner",
            g_new.lease_id,
            new_owner.as_str(),
            new_node.as_str(),
            g_new.fencing_token,
        ),
        (
            "old owner",
            g_old.lease_id,
            old_owner.as_str(),
            old_node.as_str(),
            g_old.fencing_token,
        ),
    ] {
        let err = store
            .fail_task_fenced(&t1, lease_id, owner, node, token, "again")
            .await
            .expect_err("fail on terminal task must be rejected");
        assert!(
            err.is_task_terminal() || err.is_fencing_rejected() || err.is_lease_lost(),
            "{label}: unexpected error: {err:?} ({err})"
        );
    }
    assert_eq!(
        store.get_task(&t1).await.unwrap().unwrap().last_error.as_deref(),
        Some("boom: test failure")
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_events WHERE task_id = $1 AND event_type = 'TASK_FAILED'",
            &[&t1]
        )
        .await,
        1
    );
    // Workflow not final yet: task 2 pending.
    assert!(store
        .finalize_workflow_if_complete(&fx.wf)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        store.get_workflow(&fx.wf).await.unwrap().unwrap().status,
        "RUNNING"
    );

    // task 2 fails too -> workflow auto-finalizes FAILED.
    let (_g2, _) = fail_running_task(&store, &t2, "second failure").await;

    let wf_rec = store.get_workflow(&fx.wf).await.unwrap().unwrap();
    assert_eq!(wf_rec.status, "FAILED");
    assert!(wf_rec.finished_at_ms.is_some());
    let wres = store
        .get_workflow_result(&fx.wf)
        .await
        .unwrap()
        .expect("workflow result row");
    assert_eq!(wres.status, "FAILED");
    assert_eq!(
        (
            wres.task_count,
            wres.succeeded_count,
            wres.failed_count,
            wres.cancelled_count
        ),
        (3, 1, 2, 0)
    );
    let expected_agg = expected_failed_aggregate(&fx.wf, 3, 1, 2, 0);
    assert_eq!(
        wres.aggregate_digest, expected_agg,
        "FAILED aggregate digest must recompute"
    );
    assert_eq!(wres.summary["aggregate_digest"], json!(expected_agg));
    assert_eq!(wres.summary["failed_count"], json!(2));

    // Only task 0 has a result; failed tasks never produce results/effects.
    let results = store.list_results_for_workflow(&fx.wf).await.unwrap();
    assert_eq!(results.len(), 1, "only the succeeded task has a result");
    assert_eq!(results[0].task_id, t0);
    assert_eq!(results[0].output, out0);
    assert_eq!(
        results[0].output_digest,
        output_digest(&execute_pure(&t0, &fx.tasks[0].1))
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_results WHERE workflow_id = $1",
            &[&fx.wf]
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = ANY($1)",
            &[&vec![t1.clone(), t2.clone()]]
        )
        .await,
        0
    );
    let tasks = store.list_tasks_for_workflow(&fx.wf).await.unwrap();
    let st: Vec<(String, String)> = tasks
        .iter()
        .map(|t| (t.task_id.clone(), t.status.as_str().to_owned()))
        .collect();
    let mut expected_st = vec![
        (t0.clone(), "SUCCEEDED".to_owned()),
        (t1.clone(), "FAILED".to_owned()),
        (t2.clone(), "FAILED".to_owned()),
    ];
    expected_st.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        st, expected_st,
        "tasks must be ordered by task_id with terminal statuses"
    );

    // Workflow events: 1 WORKFLOW_FINALIZED, 2 TASK_FAILED, 1 RESULT_COMMITTED.
    let events = store.list_events_for_workflow(&fx.wf).await.unwrap();
    let ev_types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(ev_types.iter().filter(|t| **t == "WORKFLOW_FINALIZED").count(), 1);
    assert_eq!(ev_types.iter().filter(|t| **t == "TASK_FAILED").count(), 2);
    assert_eq!(ev_types.iter().filter(|t| **t == "RESULT_COMMITTED").count(), 1);
    assert_eq!(ev_types.last(), Some(&"WORKFLOW_FINALIZED"));
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(
        count(&c, "SELECT count(*) FROM p3_outbox WHERE subject = 'p3.events.result_committed' AND envelope_json::text LIKE $1", &[&format!("%{}%", t0)]).await,
        1
    );
    assert_eq!(
        count(&c, "SELECT count(*) FROM p3_outbox WHERE subject = 'p3.events.workflow_finalized' AND envelope_json::text LIKE $1", &[&format!("%{}%", fx.wf)]).await,
        1
    );
    // Rejection evidence for task 1 includes the rejected old-token fail + terminal retries.
    let fail_rejections: Vec<RejectionRecord> = store.list_rejections_for(&t1, "fail_task").await.unwrap();
    assert!(
        fail_rejections.len() >= 3,
        "old-token fail + repeated fail must be recorded: {fail_rejections:?}"
    );
    assert!(
        fail_rejections.iter().any(|r| r.reason.contains("stale")
            || r.reason.contains("owner")
            || r.reason.contains("lease")
            || r.reason.contains("expired")),
        "old-token rejection reason: {fail_rejections:?}"
    );
    assert!(
        fail_rejections.iter().any(|r| r.reason == "task_terminal"),
        "terminal fail rejection must be recorded: {fail_rejections:?}"
    );
}

// ---------------------------------------------------------------------------
// W3: CANCELLED workflow finalization; non-terminal tasks cancelled; terminal
// succeeded task preserved; idempotent cancel; FAILED dominates CANCELLED.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_workflow_finalizes_cancelled_tasks_and_is_idempotent() {
    let (store, c) = store_fixture().await;
    let fx = make_workflow(&store, 3, 2).await;
    let (t0, t1, t2) = (
        fx.tasks[0].0.clone(),
        fx.tasks[1].0.clone(),
        fx.tasks[2].0.clone(),
    );

    // task 0 succeeds; task 1 is RUNNING under a live lease; task 2 PENDING.
    let (g0, out0) = complete_task(&store, &t0, &fx.tasks[0].1).await;
    let _ = g0;
    let owner1 = uniq("agent-cancel");
    let node1 = uniq("node-cancel");
    let g1 = store.acquire_lease(&t1, &owner1, &node1, 30_000).await.unwrap();
    let g1 = store
        .mark_running(&t1, g1.lease_id, &owner1, &node1, g1.fencing_token)
        .await
        .unwrap();

    // Cancel: running + pending tasks become CANCELLED, succeeded stays SUCCEEDED.
    let res = store
        .cancel_workflow(&fx.wf, "operator abort")
        .await
        .expect("cancel_workflow");
    assert_eq!(res.status, "CANCELLED");
    assert_eq!(
        (
            res.task_count,
            res.succeeded_count,
            res.failed_count,
            res.cancelled_count
        ),
        (3, 1, 0, 2)
    );
    let expected_agg = expected_failed_aggregate(&fx.wf, 3, 1, 0, 2);
    assert_eq!(
        res.aggregate_digest, expected_agg,
        "CANCELLED aggregate digest must recompute"
    );
    assert_eq!(res.summary["status"], json!("CANCELLED"));
    assert_eq!(res.summary["aggregate_digest"], json!(expected_agg));
    assert_eq!(res.summary["cancelled_count"], json!(2));

    let wf_rec = store.get_workflow(&fx.wf).await.unwrap().unwrap();
    assert_eq!(wf_rec.status, "CANCELLED");
    assert_eq!(wf_rec.metadata["cancel_reason"], json!("operator abort"));
    assert!(wf_rec.finished_at_ms.is_some());

    let tasks = store.list_tasks_for_workflow(&fx.wf).await.unwrap();
    let st: Vec<(String, String)> = tasks
        .iter()
        .map(|t| (t.task_id.clone(), t.status.as_str().to_owned()))
        .collect();
    let mut expected_st = vec![
        (t0.clone(), "SUCCEEDED".to_owned()),
        (t1.clone(), "CANCELLED".to_owned()),
        (t2.clone(), "CANCELLED".to_owned()),
    ];
    expected_st.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        st, expected_st,
        "tasks ordered by task_id: succeeded kept, running+pending cancelled"
    );
    let task1 = store.get_task(&t1).await.unwrap().unwrap();
    assert_eq!(task1.last_error.as_deref(), Some("operator abort"));
    assert_eq!(task1.result_ref, None);
    assert!(task1.completed_at_ms.is_some());
    let task2 = store.get_task(&t2).await.unwrap().unwrap();
    assert_eq!(task2.last_error.as_deref(), Some("operator abort"));
    let lease1 = store.get_lease(&t1).await.unwrap().unwrap();
    assert_eq!(
        lease1.lease_status, "EXPIRED",
        "cancel must expire the active lease"
    );
    assert!(!lease1.is_active);

    // Only the succeeded task has a result.
    let results = store.list_results_for_workflow(&fx.wf).await.unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].task_id, t0);
    assert_eq!(results[0].output, out0);
    assert_eq!(
        results[0].output_digest,
        output_digest(&execute_pure(&t0, &fx.tasks[0].1))
    );

    // Events: WORKFLOW_CREATED, ..., 2 TASK_CANCELLED, WORKFLOW_FINALIZED, WORKFLOW_CANCELLED.
    let events = store.list_events_for_workflow(&fx.wf).await.unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(types.iter().filter(|t| **t == "WORKFLOW_CREATED").count(), 1);
    assert_eq!(types.iter().filter(|t| **t == "WORKFLOW_FINALIZED").count(), 1);
    assert_eq!(types.iter().filter(|t| **t == "WORKFLOW_CANCELLED").count(), 1);
    assert_eq!(types.iter().filter(|t| **t == "TASK_CANCELLED").count(), 2);
    assert_eq!(types.iter().filter(|t| **t == "RESULT_COMMITTED").count(), 1);
    assert_eq!(
        types.last(),
        Some(&"WORKFLOW_CANCELLED"),
        "WORKFLOW_CANCELLED should be the final event: {types:?}"
    );
    let canc_ev = events
        .iter()
        .find(|e| e.event_type == "WORKFLOW_CANCELLED")
        .unwrap();
    assert_eq!(canc_ev.detail["reason"], json!("operator abort"));
    let cancelled_task_events: Vec<_> = events
        .iter()
        .filter(|e| e.event_type == "TASK_CANCELLED")
        .collect();
    let cancelled_ids: Vec<&str> = cancelled_task_events
        .iter()
        .filter_map(|e| e.task_id.as_deref())
        .collect();
    assert!(
        cancelled_ids.contains(&t1.as_str()) && cancelled_ids.contains(&t2.as_str()),
        "cancelled task events: {cancelled_ids:?}"
    );
    assert!(
        !cancelled_ids.contains(&t0.as_str()),
        "succeeded task must not emit TASK_CANCELLED"
    );

    // Outbox: 1 result + 1 workflow finalize for this workflow.
    assert_eq!(
        count(&c, "SELECT count(*) FROM p3_outbox WHERE subject = 'p3.events.result_committed' AND envelope_json::text LIKE $1", &[&format!("%{}%", t0)]).await,
        1
    );
    assert_eq!(
        count(&c, "SELECT count(*) FROM p3_outbox WHERE subject = 'p3.events.workflow_finalized' AND envelope_json::text LIKE $1", &[&format!("%{}%", fx.wf)]).await,
        1
    );

    // Cancelled task owner can no longer commit, fail or save; cancellation stays.
    let out1 = execute_pure(&t1, &fx.tasks[1].1);
    let err = store
        .commit_result_fenced(&t1, g1.lease_id, &owner1, &node1, g1.fencing_token, &out1, None)
        .await
        .expect_err("commit on cancelled task must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_task_cancelled() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    let err = store
        .fail_task_fenced(&t1, g1.lease_id, &owner1, &node1, g1.fencing_token, "too late")
        .await
        .expect_err("fail on cancelled task must be rejected");
    assert!(
        err.is_task_terminal() || err.is_fencing_rejected() || err.is_lease_lost(),
        "unexpected error: {err:?} ({err})"
    );
    let st1 = state_json(&advance(&t1, &fx.tasks[1].1, &initial_state(&t1, &fx.tasks[1].1)));
    let err = store
        .save_checkpoint(
            &t1,
            g1.lease_id,
            &owner1,
            &node1,
            g1.fencing_token,
            0,
            &st1,
            p3_core::EXECUTOR_TYPE,
            p3_core::EXECUTOR_VERSION,
        )
        .await
        .expect_err("checkpoint save on cancelled task must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_task_cancelled() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(
        store.get_task(&t1).await.unwrap().unwrap().status.as_str(),
        "CANCELLED"
    );
    assert_eq!(
        store.get_task(&t2).await.unwrap().unwrap().status.as_str(),
        "CANCELLED"
    );
    assert_eq!(store.list_results_for_workflow(&fx.wf).await.unwrap().len(), 1);

    // ---- idempotent cancel: returns same result, no new events/tasks mutation ----
    let ev_count_before = count(
        &c,
        "SELECT count(*) FROM p3_events WHERE workflow_id = $1",
        &[&fx.wf],
    )
    .await;
    let res2 = store
        .cancel_workflow(&fx.wf, "second cancel must be idempotent")
        .await
        .expect("idempotent cancel");
    assert_eq!(res2.status, "CANCELLED");
    assert_eq!(res2.aggregate_digest, expected_agg);
    assert_eq!(
        (
            res2.task_count,
            res2.succeeded_count,
            res2.failed_count,
            res2.cancelled_count
        ),
        (3, 1, 0, 2)
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_events WHERE workflow_id = $1",
            &[&fx.wf]
        )
        .await,
        ev_count_before,
        "idempotent cancel must not emit events"
    );
    assert_eq!(
        store.get_workflow(&fx.wf).await.unwrap().unwrap().metadata["cancel_reason"],
        json!("operator abort"),
        "idempotent cancel must not overwrite the original reason"
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&fx.wf]
        )
        .await,
        1
    );
    assert_eq!(
        store.get_task(&t1).await.unwrap().unwrap().last_error.as_deref(),
        Some("operator abort")
    );
    // Unknown workflow -> NotFound.
    let err = store
        .cancel_workflow("no-such-workflow-cancel", "x")
        .await
        .expect_err("cancel unknown workflow");
    assert!(err.is_not_found(), "expected NotFound, got {err:?} ({err})");

    // ---- FAILED dominates CANCELLED: any failed task -> final status FAILED ----
    let fx2 = make_workflow(&store, 2, 2).await;
    let (a, b) = (fx2.tasks[0].0.clone(), fx2.tasks[1].0.clone());
    let (_ga, failed_a) = fail_running_task(&store, &a, "fatal failure").await;
    assert_eq!(failed_a.status.as_str(), "FAILED");
    assert!(
        store
            .finalize_workflow_if_complete(&fx2.wf)
            .await
            .unwrap()
            .is_none(),
        "task b still pending"
    );
    let res2 = store
        .cancel_workflow(&fx2.wf, "cancel after failure")
        .await
        .expect("cancel after failure");
    assert_eq!(
        res2.status, "FAILED",
        "any failed task must make the final status FAILED"
    );
    assert_eq!(
        (
            res2.task_count,
            res2.succeeded_count,
            res2.failed_count,
            res2.cancelled_count
        ),
        (2, 0, 1, 1)
    );
    let expected2 = expected_failed_aggregate(&fx2.wf, 2, 0, 1, 1);
    assert_eq!(res2.aggregate_digest, expected2);
    assert_eq!(res2.summary["status"], json!("FAILED"));
    let ta = store.get_task(&a).await.unwrap().unwrap();
    let tb = store.get_task(&b).await.unwrap().unwrap();
    assert_eq!(ta.status.as_str(), "FAILED");
    assert_eq!(tb.status.as_str(), "CANCELLED");
    assert_eq!(tb.last_error.as_deref(), Some("cancel after failure"));
    assert_eq!(
        store.get_workflow(&fx2.wf).await.unwrap().unwrap().status,
        "FAILED"
    );
    let ev2 = store.list_events_for_workflow(&fx2.wf).await.unwrap();
    let types2: Vec<&str> = ev2.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(
        types2.iter().filter(|t| **t == "TASK_CANCELLED").count(),
        1,
        "only pending task b is cancelled: {types2:?}"
    );
    assert_eq!(types2.iter().filter(|t| **t == "TASK_FAILED").count(), 1);
    assert_eq!(types2.iter().filter(|t| **t == "WORKFLOW_CANCELLED").count(), 1);
    assert_eq!(
        types2.iter().filter(|t| **t == "WORKFLOW_FINALIZED").count(),
        1,
        "task a failed while task b was still pending (not finalized); cancel finalizes once: {types2:?}"
    );
    assert_eq!(store.list_results_for_workflow(&fx2.wf).await.unwrap().len(), 0);
}

// ---------------------------------------------------------------------------
// W4: rejection evidence, event ordering/fence fields, query/export helpers.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejection_evidence_and_export_queries_are_consistent() {
    let (store, c) = store_fixture().await;
    let wf = uniq("wf-evidence");
    let task_id = uniq("task-evidence");
    let payload = chain_payload(5, 77);
    store
        .create_workflow(
            &wf,
            "evidence workflow",
            &[TaskSpec::new(task_id.clone(), payload.clone())],
        )
        .await
        .expect("create workflow");

    let owner = uniq("agent-owner");
    let node = uniq("node-owner");
    let intruder = uniq("agent-intruder");
    let intruder_node = uniq("node-intruder");
    let g = store
        .acquire_lease(&task_id, &owner, &node, 30_000)
        .await
        .expect("acquire");
    let g = store
        .mark_running(&task_id, g.lease_id, &owner, &node, g.fencing_token)
        .await
        .expect("mark_running");

    // ---- 1. acquire while held -> LeaseHeld + op=acquire reason=lease_held ----
    let err = store
        .acquire_lease(&task_id, &intruder, &intruder_node, 1_000)
        .await
        .expect_err("acquire while held");
    assert!(err.is_lease_held(), "unexpected: {err:?} ({err})");
    // ---- 2. wrong-owner renew -> recorded op=renew ----
    let err = store
        .renew_lease(&task_id, g.lease_id, &intruder, &node, g.fencing_token, 1_000)
        .await
        .expect_err("wrong-owner renew");
    assert!(
        err.is_lease_lost() || err.is_fencing_rejected(),
        "unexpected: {err:?} ({err})"
    );
    // ---- 3. wrong-owner mark_running -> recorded op=mark_running ----
    let err = store
        .mark_running(&task_id, g.lease_id, &intruder, &node, g.fencing_token)
        .await
        .expect_err("wrong-owner mark_running");
    assert!(
        err.is_lease_lost() || err.is_fencing_rejected(),
        "unexpected: {err:?} ({err})"
    );
    // ---- 4. wrong-owner result commit -> recorded op=result_commit ----
    let output = execute_pure(&task_id, &payload);
    let err = store
        .commit_result_fenced(
            &task_id,
            g.lease_id,
            &intruder,
            &node,
            g.fencing_token,
            &output,
            None,
        )
        .await
        .expect_err("wrong-owner commit");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost(),
        "unexpected: {err:?} ({err})"
    );
    // ---- 5. wrong-owner effect commit -> recorded op=effect_commit ----
    let err = store
        .commit_effect_fenced(
            &task_id,
            g.lease_id,
            &intruder,
            &node,
            g.fencing_token,
            &uniq("evidence-effect"),
            "notify",
            &json!({"x": 1}),
        )
        .await
        .expect_err("wrong-owner effect");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost(),
        "unexpected: {err:?} ({err})"
    );
    // ---- 6. wrong-owner fail -> recorded op=fail_task ----
    let err = store
        .fail_task_fenced(
            &task_id,
            g.lease_id,
            &intruder,
            &node,
            g.fencing_token,
            "intruder fail",
        )
        .await
        .expect_err("wrong-owner fail");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost(),
        "unexpected: {err:?} ({err})"
    );
    // ---- 7. invalid checkpoint state -> recorded op=checkpoint_save ----
    let bad_state = json!({"step": 2, "value": 0});
    let err = store
        .save_checkpoint(
            &task_id,
            g.lease_id,
            &owner,
            &node,
            g.fencing_token,
            0,
            &bad_state,
            p3_core::EXECUTOR_TYPE,
            p3_core::EXECUTOR_VERSION,
        )
        .await
        .expect_err("tampered state save");
    assert_eq!(err.checkpoint_failure_reason(), Some("checkpoint_state_invalid"));
    // ---- 8. checkpoint load with wrong executor version -> recorded op=checkpoint_load ----
    let good_state = state_json(&advance(&task_id, &payload, &initial_state(&task_id, &payload)));
    let cp = store
        .save_checkpoint(
            &task_id,
            g.lease_id,
            &owner,
            &node,
            g.fencing_token,
            0,
            &good_state,
            p3_core::EXECUTOR_TYPE,
            p3_core::EXECUTOR_VERSION,
        )
        .await
        .expect("valid checkpoint save");
    let err = store
        .load_checkpoint(
            &task_id,
            g.lease_id,
            &owner,
            &node,
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "2.0",
        )
        .await
        .expect_err("executor mismatch load");
    assert_eq!(
        err.checkpoint_failure_reason(),
        Some("executor_version_incompatible")
    );

    // No result/effect rows were created by any rejected attempt.
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_results WHERE task_id = $1",
            &[&task_id]
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = $1",
            &[&task_id]
        )
        .await,
        0
    );
    assert_eq!(
        store.get_task(&task_id).await.unwrap().unwrap().status.as_str(),
        "RUNNING"
    );

    // ---- rejection records: operations, caller evidence, ordering ----
    let rej = store.list_rejections_for_task(&task_id).await.unwrap();
    assert!(
        rej.windows(2).all(|w| w[0].seq < w[1].seq),
        "rejections ordered by seq"
    );
    let ops: Vec<&str> = rej.iter().map(|r| r.operation.as_str()).collect();
    for expected in [
        "acquire",
        "renew",
        "mark_running",
        "result_commit",
        "effect_commit",
        "fail_task",
        "checkpoint_save",
        "checkpoint_load",
    ] {
        assert!(
            ops.contains(&expected),
            "missing rejection op {expected}: {ops:?}"
        );
    }
    let acc = store.list_rejections_for(&task_id, "acquire").await.unwrap();
    assert_eq!(acc.len(), 1);
    assert_eq!(acc[0].reason, "lease_held");
    assert_eq!(acc[0].lease_owner.as_deref(), Some(intruder.as_str()));
    assert_eq!(acc[0].owner_node_id.as_deref(), Some(intruder_node.as_str()));
    assert_eq!(acc[0].task_id.as_deref(), Some(task_id.as_str()));
    assert!(acc[0].occurred_at_ms > 0);
    assert!(!acc[0].detail.is_null());
    let rj = store
        .list_rejections_for(&task_id, "result_commit")
        .await
        .unwrap();
    assert_eq!(rj.len(), 1);
    assert_eq!(rj[0].lease_owner.as_deref(), Some(intruder.as_str()));
    assert_eq!(rj[0].lease_id, Some(g.lease_id));
    assert_eq!(rj[0].fencing_token, Some(g.fencing_token));
    assert_eq!(
        rj[0].reason, "owner_mismatch",
        "wrong owner on live fence -> owner_mismatch"
    );
    let eff_rj = store
        .list_rejections_for(&task_id, "effect_commit")
        .await
        .unwrap();
    assert_eq!(eff_rj.len(), 1);
    assert_eq!(eff_rj[0].reason, "owner_mismatch");
    let fail_rj = store.list_rejections_for(&task_id, "fail_task").await.unwrap();
    assert_eq!(fail_rj.len(), 1);
    assert_eq!(fail_rj[0].lease_owner.as_deref(), Some(intruder.as_str()));
    let cp_save_rj = store
        .list_rejections_for(&task_id, "checkpoint_save")
        .await
        .unwrap();
    assert!(
        cp_save_rj.iter().any(|r| r.reason == "checkpoint_state_invalid"),
        "{cp_save_rj:?}"
    );
    let cp_load_rj = store
        .list_rejections_for(&task_id, "checkpoint_load")
        .await
        .unwrap();
    assert_eq!(cp_load_rj.len(), 1);
    assert_eq!(cp_load_rj[0].reason, "executor_version_incompatible");
    assert_eq!(cp_load_rj[0].lease_owner.as_deref(), Some(owner.as_str()));
    // Global list includes the same rows.
    let all_rj = store.list_rejections().await.unwrap();
    assert!(all_rj
        .iter()
        .any(|r| r.task_id.as_deref() == Some(task_id.as_str()) && r.operation == "acquire"));

    // ---- now perform the clean path: second checkpoint, effect, result ----
    let state2 = state_json(&advance(&task_id, &payload, &state_at(&task_id, &payload, 1)));
    let _cp2 = store
        .save_checkpoint(
            &task_id,
            g.lease_id,
            &owner,
            &node,
            g.fencing_token,
            1,
            &state2,
            p3_core::EXECUTOR_TYPE,
            p3_core::EXECUTOR_VERSION,
        )
        .await
        .expect("checkpoint v2");
    let effect_key = format!("{task_id}:effect:custom-1");
    let effect_payload = json!({"op": "audit", "task": task_id});
    let eff = store
        .commit_effect_fenced(
            &task_id,
            g.lease_id,
            &owner,
            &node,
            g.fencing_token,
            &effect_key,
            "audit",
            &effect_payload,
        )
        .await
        .expect("valid effect");
    assert!(eff.is_committed());
    let committed = store
        .commit_result_fenced(
            &task_id,
            g.lease_id,
            &owner,
            &node,
            g.fencing_token,
            &output,
            Some(&json!({"final": true})),
        )
        .await
        .expect("valid result commit");
    assert!(committed.is_committed());

    // ---- event chain: exact order + fence metadata ----
    let events = store.list_events_for_task(&task_id).await.unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(
        types,
        vec![
            "ACQUIRED",
            "STARTED",
            "CHECKPOINT_SAVED",
            "CHECKPOINT_SAVED",
            "EFFECT_COMMITTED",
            "RESULT_COMMITTED"
        ],
        "unexpected event chain"
    );
    assert!(
        events.windows(2).all(|w| w[0].seq < w[1].seq),
        "seq strictly increasing"
    );
    assert!(
        events
            .windows(2)
            .all(|w| w[0].occurred_at_ms <= w[1].occurred_at_ms),
        "occurred_at non-decreasing"
    );
    for e in &events {
        assert_eq!(e.task_id.as_deref(), Some(task_id.as_str()));
        assert_eq!(e.workflow_id.as_deref(), Some(wf.as_str()));
        assert_eq!(
            e.lease_owner.as_deref(),
            Some(owner.as_str()),
            "all events carry the real owner"
        );
        assert_eq!(
            e.fencing_token,
            Some(g.fencing_token),
            "all events carry the grant's fence token"
        );
        assert_eq!(e.lease_id, Some(g.lease_id));
        assert_eq!(e.node_id.as_deref(), Some(node.as_str()));
    }
    for e in events.iter().filter(|e| e.event_type == "CHECKPOINT_SAVED") {
        assert!(e.detail["checkpoint_version"].as_i64().unwrap_or(0) >= 1);
    }

    // ---- export/query helpers agree with raw DB evidence ----
    let cp_list = store.list_checkpoints_for_task(&task_id).await.unwrap();
    assert_eq!(cp_list.len(), 2, "one saved valid checkpoint? (v1 accepted + v2)");
    assert_eq!(cp_list[0].checkpoint_id, cp.checkpoint_id);
    assert_eq!(cp_list[0].checkpoint_version, 1);
    assert_eq!(cp_list[1].checkpoint_version, 2);
    let effects = store.list_effects_for_task(&task_id).await.unwrap();
    assert_eq!(effects.len(), 2, "custom effect + final effect");
    let final_eff = store
        .get_effect_by_key(&format!("{task_id}:effect:final"))
        .await
        .unwrap()
        .expect("final effect by key");
    assert_eq!(final_eff.fencing_token, g.fencing_token);
    assert_eq!(final_eff.lease_id, g.lease_id);
    assert_eq!(final_eff.lease_owner, owner);
    assert_eq!(final_eff.owner_node_id, node);
    let custom_eff = store
        .get_effect_by_key(&effect_key)
        .await
        .unwrap()
        .expect("custom effect by key");
    assert_eq!(custom_eff.payload_digest, p3_core::sha256_value(&effect_payload));
    assert_eq!(custom_eff.effect_type, "audit");
    assert_eq!(custom_eff.payload, effect_payload);

    let results = store.list_results().await.unwrap();
    let rec = results
        .iter()
        .find(|r| r.task_id == task_id)
        .expect("result in list_results");
    assert_eq!(rec.output, output);
    assert_eq!(rec.output_digest, output_digest(&output));
    assert_eq!(rec.fencing_token, g.fencing_token);
    assert_eq!(rec.agent_id, owner);
    assert_eq!(rec.node_id, node);
    assert_eq!(rec.workflow_id, wf);
    assert_eq!(store.list_results_for_workflow(&wf).await.unwrap().len(), 1);

    let leases = store.list_leases().await.unwrap();
    let lease = leases
        .iter()
        .find(|l| l.task_id == task_id)
        .expect("lease in list_leases");
    assert_eq!(lease.lease_id, g.lease_id);
    assert_eq!(lease.lease_status, "EXPIRED", "commit expires the lease");
    assert_eq!(lease.fencing_token, g.fencing_token);
    assert_eq!(lease.lease_state_version, lease.lease_state_version.max(1));
    assert_eq!(
        store
            .active_lease_counts()
            .await
            .unwrap()
            .iter()
            .filter(|c| c.agent_id == owner)
            .count(),
        0,
        "no active leases for owner after commit"
    );

    let succeeded = store.list_tasks_by_status(TaskStatus::Succeeded).await.unwrap();
    assert!(succeeded.iter().any(|t| t.task_id == task_id));
    assert!(store
        .list_tasks_by_status(TaskStatus::Running)
        .await
        .unwrap()
        .iter()
        .all(|t| t.task_id != task_id));
    let tc = store.task_counts().await.unwrap();
    assert!(tc.succeeded >= 1);
    let wc = store.workflow_counts().await.unwrap();
    assert!(wc.succeeded >= 1);
    let wf_rec = store.get_workflow(&wf).await.unwrap().unwrap();
    assert_eq!(wf_rec.status, "SUCCEEDED");
    let wf_res = store.get_workflow_result(&wf).await.unwrap().unwrap();
    assert_eq!(wf_res.status, "SUCCEEDED");
    assert_eq!(
        wf_res.aggregate_digest,
        sha256_value(&json!([{"task_id": task_id, "output_digest": output_digest(&output)}]))
    );

    // Raw DB row counts match the store queries (one result/one final effect).
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_results WHERE task_id = $1",
            &[&task_id]
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = $1",
            &[&task_id]
        )
        .await,
        2
    );
    assert_eq!(
        count(
            &c,
            "SELECT count(*) FROM p3_checkpoints WHERE task_id = $1",
            &[&task_id]
        )
        .await,
        2
    );
    assert_eq!(count(&c, "SELECT count(*) FROM p3_checkpoint_blobs b JOIN p3_checkpoints cp USING (checkpoint_id) WHERE cp.task_id = $1", &[&task_id]).await, 2);
}

fn state_at(task_id: &str, payload: &Value, step: u64) -> p3_core::ChainState {
    let mut s = initial_state(task_id, payload);
    for _ in 0..step {
        s = advance(task_id, payload, &s);
    }
    s
}

#[allow(dead_code)]
fn _type_checks(_: Option<StoreError>, _: Option<LeaseGrant>) {}
