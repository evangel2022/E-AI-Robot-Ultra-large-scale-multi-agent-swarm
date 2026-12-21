//! Store-level checkpoint adversarial tests against real PostgreSQL.
//!
//! Covers: save version sequence; load + resume chain matches `execute_pure`;
//! blob tamper / removed blob / stale task pointer fail closed; executor
//! version & input/workflow mismatch fail closed; cancelled/terminal tasks;
//! concurrent save race on the same version (one wins, one VersionConflict);
//! cleanup guards; old-owner save after takeover rejected; new owner resumes
//! from a checkpoint written under the previous fencing token.

mod common;

use common::*;
use p3_core::{
    advance, canonical_json, execute_pure, final_output, initial_state, output_digest, run_from, sha256_hex,
    state_digest, state_json, ChainState, EXECUTOR_TYPE, EXECUTOR_VERSION,
};
use p3_store::{CheckpointErrorCode, CheckpointInfo, LeaseGrant, PgStore, StoreError, TaskRecord};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Barrier;
use tokio_postgres::Client;

struct CpTask {
    wf: String,
    task_id: String,
    payload: Value,
    grant: LeaseGrant,
    owner: String,
    node: String,
}

fn state_at(task_id: &str, payload: &Value, step: u64) -> ChainState {
    let mut s = initial_state(task_id, payload);
    for _ in 0..step {
        s = advance(task_id, payload, &s);
    }
    s
}

fn state_value_at(task_id: &str, payload: &Value, step: u64) -> Value {
    state_json(&state_at(task_id, payload, step))
}

async fn start_task(store: &PgStore, steps: u64, ttl_ms: i64) -> CpTask {
    let (wf, ids, payloads) = create_chain_workflow(store, 1, steps).await;
    let task_id = ids[0].clone();
    let payload = payloads[0].clone();
    let owner = uniq("agent-cp");
    let node = uniq("node-cp");
    let g = store
        .acquire_lease(&task_id, &owner, &node, ttl_ms)
        .await
        .expect("checkpoint test acquire");
    let g = store
        .mark_running(&task_id, g.lease_id, &owner, &node, g.fencing_token)
        .await
        .expect("checkpoint test mark_running");
    CpTask {
        wf,
        task_id,
        payload,
        grant: g,
        owner,
        node,
    }
}

async fn save_step(
    store: &PgStore,
    t: &CpTask,
    expected_version: i32,
    step: u64,
    executor_version: &str,
) -> CheckpointInfo {
    let state = state_value_at(&t.task_id, &t.payload, step);
    store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            expected_version,
            &state,
            EXECUTOR_TYPE,
            executor_version,
        )
        .await
        .unwrap_or_else(|e| {
            panic!(
                "save_checkpoint v{} step {step} failed: {e}",
                expected_version + 1
            )
        })
}

async fn load(
    store: &PgStore,
    task_id: &str,
    grant: &LeaseGrant,
    owner: &str,
    node: &str,
    expected_version: &str,
) -> Result<Option<p3_store::CheckpointState>, StoreError> {
    store
        .load_checkpoint(
            task_id,
            grant.lease_id,
            owner,
            node,
            grant.fencing_token,
            EXECUTOR_TYPE,
            expected_version,
        )
        .await
}

async fn count(c: &Client, sql: &str, params: &[&(dyn tokio_postgres::types::ToSql + Sync)]) -> i64 {
    c.query_one(sql, params).await.expect("count query").get(0)
}

async fn cp_count(c: &Client, task_id: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_checkpoints WHERE task_id = $1",
        &[&task_id],
    )
    .await
}

async fn blob_count(c: &Client, task_id: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_checkpoint_blobs b JOIN p3_checkpoints cp ON cp.checkpoint_id = b.checkpoint_id WHERE cp.task_id = $1",
        &[&task_id],
    )
    .await
}

async fn results_count(c: &Client, task_id: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_results WHERE task_id = $1",
        &[&task_id],
    )
    .await
}

async fn rejections(c: &Client, task_id: &str, operation: &str) -> Vec<(String, String)> {
    c.query(
        "SELECT reason, COALESCE(detail::text, '') FROM p3_rejections WHERE task_id = $1 AND operation = $2 ORDER BY seq",
        &[&task_id, &operation],
    )
    .await
    .expect("rejections")
    .iter()
    .map(|r| (r.get(0), r.get(1)))
    .collect()
}

fn assert_failure_reason(err: &StoreError, expected: &str, ctx: &str) {
    assert_eq!(
        err.checkpoint_failure_reason(),
        Some(expected),
        "{ctx}: expected fail-closed reason {expected}, got {err:?} ({err})"
    );
}

/// Fail the task after a fail-closed checkpoint error and verify the terminal
/// workflow state: FAILED, no result, no effect, correct aggregate digest.
async fn fail_after_checkpoint_error(store: &PgStore, c: &Client, t: &CpTask, reason: &str) -> TaskRecord {
    let failed = store
        .fail_task_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            reason,
        )
        .await
        .unwrap_or_else(|e| panic!("fail_task_fenced after {reason} failed: {e}"));
    assert_eq!(failed.status.as_str(), "FAILED", "task must fail closed");
    assert_eq!(failed.fencing_token, t.grant.fencing_token);
    assert!(
        failed.last_error.as_deref().unwrap_or("").contains(reason),
        "last_error must record {reason}, got {:?}",
        failed.last_error
    );
    assert!(failed.completed_at_ms.is_some());
    assert_eq!(
        results_count(c, &t.task_id).await,
        0,
        "failed task must have no result"
    );
    assert_eq!(
        count(
            c,
            "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = $1",
            &[&t.task_id]
        )
        .await,
        0,
        "failed task must have no effect"
    );
    // DB trigger + store must leave the lease non-active.
    let lease = store.get_lease(&t.task_id).await.unwrap().unwrap();
    assert_eq!(lease.lease_status, "EXPIRED");
    assert!(!lease.is_active);
    // Workflow finalizes FAILED (single-task workflow).
    let wf = store.get_workflow(&t.wf).await.unwrap().unwrap();
    assert_eq!(wf.status, "FAILED");
    let wres = store
        .get_workflow_result(&t.wf)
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
        (1, 0, 1, 0)
    );
    let expected_agg = p3_core::sha256_value(&json!({
        "workflow_id": t.wf,
        "status": "FAILED",
        "task_count": 1,
        "succeeded_count": 0,
        "failed_count": 1,
        "cancelled_count": 0,
    }));
    assert_eq!(
        wres.aggregate_digest, expected_agg,
        "FAILED aggregate digest formula"
    );
    failed
}

// ---------------------------------------------------------------------------
// C1: save version sequence, load state, resume chain == execute_pure, commit.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_version_sequence_load_and_resume_matches_execute_pure() {
    let (store, c) = store_fixture().await;
    let steps = 7u64;
    let t = start_task(&store, steps, 30_000).await;

    // Fresh running task: no checkpoint yet -> Ok(None).
    let none = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect("load with no checkpoint");
    assert!(none.is_none(), "no checkpoint yet must yield Ok(None)");
    assert_eq!(blob_count(&c, &t.task_id).await, 0);

    // Save an increasing sequence of versions: steps 2, 4, 6, 7.
    let mut infos: Vec<CheckpointInfo> = Vec::new();
    let mut prev_id = None;
    for (i, step) in [2u64, 4, 6, 7].into_iter().enumerate() {
        let expected = i as i32;
        let info = save_step(&store, &t, expected, step, EXECUTOR_VERSION).await;
        let info_id = info.checkpoint_id;
        assert_eq!(
            info.checkpoint_version,
            expected + 1,
            "versions must be sequential"
        );
        assert_eq!(info.task_id, t.task_id);
        assert_eq!(info.workflow_id, t.wf);
        assert_eq!(info.executor_type, EXECUTOR_TYPE);
        assert_eq!(info.executor_version, EXECUTOR_VERSION);
        assert_eq!(info.fencing_token, t.grant.fencing_token);
        assert_eq!(info.lease_id, t.grant.lease_id);
        assert_eq!(info.source_node_id, t.node);
        assert_eq!(info.input_digest, p3_core::input_digest(&t.payload));
        let expected_state = state_at(&t.task_id, &t.payload, step);
        assert_eq!(
            info.state_digest,
            state_digest(&expected_state),
            "checkpoint state digest must match"
        );
        assert_ne!(
            Some(info.checkpoint_id),
            prev_id,
            "every save must mint a new checkpoint id"
        );
        prev_id = Some(info.checkpoint_id);
        infos.push(info);

        // Task pointer advances atomically with each save.
        let task = store.get_task(&t.task_id).await.unwrap().unwrap();
        assert_eq!(task.current_checkpoint_version, expected + 1);
        assert_eq!(task.current_checkpoint_id, Some(info_id));
        assert_eq!(task.status.as_str(), "RUNNING");
    }
    assert_eq!(cp_count(&c, &t.task_id).await, 4);
    assert_eq!(blob_count(&c, &t.task_id).await, 4);

    // Blob content is the canonical state JSON with matching sha.
    let last = infos.last().unwrap();
    let blob = store
        .get_checkpoint_blob(last.checkpoint_id)
        .await
        .expect("get_checkpoint_blob")
        .expect("blob row");
    assert_eq!(
        blob.content,
        canonical_json(&state_json(&state_at(&t.task_id, &t.payload, 7)))
    );
    assert_eq!(blob.content_sha256, last.state_digest);
    assert_eq!(sha256_hex(blob.content.as_bytes()), last.state_digest);

    // Load the latest checkpoint under the same valid owner.
    let loaded = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect("load latest checkpoint")
        .expect("checkpoint must exist");
    let expected_state = state_at(&t.task_id, &t.payload, 7);
    assert_eq!(loaded.task_id, t.task_id);
    assert_eq!(loaded.workflow_id, t.wf);
    assert_eq!(loaded.checkpoint_id, last.checkpoint_id);
    assert_eq!(loaded.checkpoint_version, 4);
    assert_eq!(
        loaded.chain_state, expected_state,
        "loaded chain state must equal state at step 7"
    );
    assert_eq!(loaded.state, state_json(&expected_state));
    assert_eq!(loaded.payload, t.payload, "load must return the task payload");
    assert_eq!(loaded.steps, 7);
    assert_eq!(loaded.state_digest, last.state_digest);
    assert_eq!(loaded.input_digest, last.input_digest);
    assert_eq!(loaded.executor_type, EXECUTOR_TYPE);
    assert_eq!(loaded.executor_version, EXECUTOR_VERSION);
    // The checkpoint's original writer identity is preserved (may be an older token after takeover).
    assert_eq!(loaded.fencing_token, t.grant.fencing_token);
    assert_eq!(loaded.lease_id, t.grant.lease_id);
    assert_eq!(loaded.source_node_id, t.node);

    // Resume chain must reproduce execute_pure exactly (steps 7 done -> no-op).
    let full = execute_pure(&t.task_id, &t.payload);
    let resumed_state = run_from(&t.task_id, &t.payload, loaded.chain_state.clone());
    assert_eq!(resumed_state, expected_state);
    let resumed_output = final_output(&t.task_id, &t.payload, &resumed_state);
    assert_eq!(resumed_output, full, "resume output must equal execute_pure");
    assert_eq!(output_digest(&resumed_output), output_digest(&full));

    // Save with a stale expected version after v4 must be rejected without a row.
    let stale_state = state_value_at(&t.task_id, &t.payload, 7);
    let err = store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            3,
            &stale_state,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("save with stale expected_version must be rejected");
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                expected: 3,
                current: 4,
                ..
            }
        ),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(
        cp_count(&c, &t.task_id).await,
        4,
        "rejected save must not add a checkpoint"
    );
    let rej = rejections(&c, &t.task_id, "checkpoint_save").await;
    assert!(
        rej.iter()
            .any(|(reason, _)| reason == "checkpoint_version_mismatch"),
        "stale expected_version rejection must be recorded: {rej:?}"
    );

    // Commit the resumed output; it must equal the pure execution digest.
    let committed = store
        .commit_result_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            &resumed_output,
            None,
        )
        .await
        .expect("commit resumed output");
    assert!(committed.is_committed());
    assert_eq!(committed.receipt().output_digest, output_digest(&full));
    let stored = store.get_result(&t.task_id).await.unwrap().expect("result row");
    assert_eq!(stored.output, full);
    assert_eq!(stored.output_digest, output_digest(&stored.output));
    assert_eq!(
        output_digest(&stored.output),
        output_digest(&execute_pure(&t.task_id, &t.payload))
    );
    assert_eq!(
        store.get_task(&t.task_id).await.unwrap().unwrap().status.as_str(),
        "SUCCEEDED"
    );
    assert_eq!(
        store.get_workflow(&t.wf).await.unwrap().unwrap().status,
        "SUCCEEDED"
    );

    // CHECKPOINT_SAVED events: one per accepted save (4), none for the rejected one.
    let saved_events = count(
        &c,
        "SELECT count(*) FROM p3_events WHERE task_id = $1 AND event_type = 'CHECKPOINT_SAVED'",
        &[&t.task_id],
    )
    .await;
    assert_eq!(saved_events, 4);
}

// ---------------------------------------------------------------------------
// C2: checkpoint blob tamper (metadata unchanged) and removed blob fail closed;
// the task then fails with no result; aggregate is FAILED.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_tamper_and_missing_blob_fail_closed_then_task_fails() {
    let (store, c) = store_fixture().await;
    let steps = 5u64;

    // ---- (a) tamper blob content only (state_digest / content_sha256 intact) ----
    let t = start_task(&store, steps, 30_000).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let good_state = state_at(&t.task_id, &t.payload, 2);
    let tampered = ChainState {
        step: good_state.step,
        value: good_state.value.wrapping_add(1),
    };
    let tampered_content = canonical_json(&state_json(&tampered));
    let n = c
        .execute(
            "UPDATE p3_checkpoint_blobs SET content = $1 WHERE checkpoint_id = $2::text::uuid",
            &[&tampered_content, &cp1.checkpoint_id.to_string()],
        )
        .await
        .expect("tamper blob content");
    assert_eq!(n, 1);
    // Metadata is unchanged (state_digest still the original).
    let (meta_sha, blob_sha, content): (String, String, String) = {
        let r = c
            .query_one(
                "SELECT c.state_digest, b.content_sha256, b.content FROM p3_checkpoints c JOIN p3_checkpoint_blobs b USING (checkpoint_id) WHERE c.checkpoint_id = $1::text::uuid",
                &[&cp1.checkpoint_id.to_string()],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(
        meta_sha, cp1.state_digest,
        "metadata state_digest must be unchanged by tamper"
    );
    assert_eq!(
        blob_sha, cp1.state_digest,
        "blob content_sha256 metadata must be unchanged"
    );
    assert_eq!(content, tampered_content);

    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("tampered checkpoint blob must fail closed");
    assert_failure_reason(&err, "checkpoint_corrupt", "blob content tamper");
    let trow = store.get_task(&t.task_id).await.unwrap().unwrap();
    assert_eq!(
        trow.status.as_str(),
        "RUNNING",
        "load failure must not mutate the task"
    );
    assert_eq!(results_count(&c, &t.task_id).await, 0);
    let rej = rejections(&c, &t.task_id, "checkpoint_load").await;
    assert!(
        rej.iter().any(|(reason, _)| reason == "checkpoint_corrupt"),
        "corrupt checkpoint load rejection must be recorded: {rej:?}"
    );
    fail_after_checkpoint_error(&store, &c, &t, "checkpoint_corrupt").await;

    // Metadata rows themselves cannot be rewritten to match the tamper.
    let err = c
        .execute(
            "UPDATE p3_checkpoints SET state_digest = $1 WHERE checkpoint_id = $2::text::uuid",
            &[
                &sha256_hex(tampered_content.as_bytes()),
                &cp1.checkpoint_id.to_string(),
            ],
        )
        .await
        .expect_err("checkpoint metadata must be immutable");
    assert!(
        db_err(&err).contains("immutable"),
        "unexpected error: {}",
        db_err(&err)
    );

    // ---- (b) attacker rewrites content AND content_sha256 to match, metadata state_digest still old ----
    let t = start_task(&store, steps, 30_000).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let good_state = state_at(&t.task_id, &t.payload, 2);
    let tampered = ChainState {
        step: good_state.step,
        value: good_state.value.wrapping_add(7),
    };
    let tampered_content = canonical_json(&state_json(&tampered));
    let tampered_sha = sha256_hex(tampered_content.as_bytes());
    c.execute(
        "UPDATE p3_checkpoint_blobs SET content = $1, content_sha256 = $2 WHERE checkpoint_id = $3::text::uuid",
        &[&tampered_content, &tampered_sha, &cp1.checkpoint_id.to_string()],
    )
    .await
    .expect("tamper content + blob sha");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("forged blob sha vs metadata state_digest must fail closed");
    assert_failure_reason(&err, "checkpoint_corrupt", "blob content+sha tamper");
    fail_after_checkpoint_error(&store, &c, &t, "checkpoint_corrupt").await;

    // ---- (c) remove blob entirely (metadata row stays) ----
    let t = start_task(&store, steps, 30_000).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let n = c
        .execute(
            "DELETE FROM p3_checkpoint_blobs WHERE checkpoint_id = $1::text::uuid",
            &[&cp1.checkpoint_id.to_string()],
        )
        .await
        .expect("remove checkpoint blob");
    assert_eq!(n, 1);
    assert_eq!(
        cp_count(&c, &t.task_id).await,
        1,
        "metadata row remains after blob removal"
    );
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("missing blob must fail closed");
    assert_failure_reason(&err, "checkpoint_corrupt", "missing blob");
    let rej = rejections(&c, &t.task_id, "checkpoint_load").await;
    assert!(
        rej.iter().any(|(reason, _)| reason == "checkpoint_corrupt"),
        "{rej:?}"
    );
    fail_after_checkpoint_error(&store, &c, &t, "checkpoint_corrupt").await;

    // ---- (d) task current version does not match current checkpoint row ----
    let t = start_task(&store, steps, 30_000).await;
    let _cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    c.execute(
        "UPDATE p3_tasks SET current_checkpoint_version = 2 WHERE task_id = $1",
        &[&t.task_id],
    )
    .await
    .expect("simulate task pointer/version mismatch");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("task/checkpoint version mismatch must fail closed");
    assert_failure_reason(
        &err,
        "checkpoint_version_mismatch",
        "task pointers vs cp row version",
    );
    fail_after_checkpoint_error(&store, &c, &t, "checkpoint_version_mismatch").await;
}

// ---------------------------------------------------------------------------
// C3: executor version/type mismatch and input/workflow digest mismatch.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn executor_version_and_input_workflow_mismatch_fail_closed() {
    let (store, c) = store_fixture().await;

    // ---- (a) checkpoint saved with 1.0, loaded by a node expecting 2.0 ----
    let t = start_task(&store, 4, 30_000).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, "2.0")
        .await
        .expect_err("loading a 1.0 checkpoint with expected version 2.0 must fail closed");
    assert_failure_reason(&err, "executor_version_incompatible", "expected 2.0 vs saved 1.0");
    let rej = rejections(&c, &t.task_id, "checkpoint_load").await;
    assert!(
        rej.iter()
            .any(|(reason, _)| reason == "executor_version_incompatible"),
        "{rej:?}"
    );
    // The valid loader (1.0) can still read the untouched checkpoint.
    let ok = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect("valid loader must still work after a failed mismatched load")
        .expect("checkpoint exists");
    assert_eq!(ok.checkpoint_id, cp1.checkpoint_id);
    fail_after_checkpoint_error(&store, &c, &t, "executor_version_incompatible").await;

    // ---- (b) checkpoint saved with executor_version 2.0 (F10) -> no loader can accept it ----
    let t = start_task(&store, 4, 30_000).await;
    let _cp = save_step(&store, &t, 0, 2, "2.0").await;
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, "2.0")
        .await
        .expect_err("unsupported executor version 2.0 must fail closed even for a 2.0 loader");
    assert_failure_reason(&err, "executor_version_incompatible", "saved unsupported 2.0");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("1.0 loader must reject a 2.0 checkpoint");
    assert_failure_reason(&err, "executor_version_incompatible", "saved 2.0 vs expected 1.0");
    fail_after_checkpoint_error(&store, &c, &t, "executor_version_incompatible").await;

    // ---- (c) wrong executor_type ----
    let t = start_task(&store, 4, 30_000).await;
    let state = state_value_at(&t.task_id, &t.payload, 1);
    store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            0,
            &state,
            "some_other_executor",
            EXECUTOR_VERSION,
        )
        .await
        .expect("store accepts a nonempty executor_type at save time (load is fail-closed)");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("executor type mismatch must fail closed");
    assert_failure_reason(&err, "executor_version_incompatible", "executor type mismatch");
    fail_after_checkpoint_error(&store, &c, &t, "executor_version_incompatible").await;

    // ---- (d) input digest mismatch (task input tampered behind the store) ----
    let t = start_task(&store, 4, 30_000).await;
    let _cp = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let other_digest = p3_core::input_digest(&json!({"steps": 4, "base": 999_999}));
    c.execute(
        "UPDATE p3_tasks SET input_digest = $1 WHERE task_id = $2",
        &[&other_digest, &t.task_id],
    )
    .await
    .expect("simulate input digest change");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("input digest mismatch must fail closed");
    assert_failure_reason(&err, "input_mismatch", "task input digest mismatch");
    let rej = rejections(&c, &t.task_id, "checkpoint_load").await;
    assert!(
        rej.iter().any(|(reason, _)| reason == "input_mismatch"),
        "{rej:?}"
    );
    fail_after_checkpoint_error(&store, &c, &t, "input_mismatch").await;

    // ---- (e) workflow mismatch (task moved to another workflow behind the store) ----
    let t = start_task(&store, 4, 30_000).await;
    let _cp = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let other_wf = uniq("wf-other");
    insert_workflow_row(&c, &other_wf, "RUNNING").await;
    c.execute(
        "UPDATE p3_tasks SET workflow_id = $1 WHERE task_id = $2",
        &[&other_wf, &t.task_id],
    )
    .await
    .expect("simulate workflow change");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("workflow mismatch must fail closed");
    assert_failure_reason(&err, "input_mismatch", "task workflow mismatch");
    // fail_task_fenced finalizes the *current* workflow pointer (other_wf) as FAILED.
    let failed = store
        .fail_task_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            "input_mismatch",
        )
        .await
        .expect("fail_task_fenced on workflow-mismatch task");
    assert_eq!(failed.status.as_str(), "FAILED");
    assert_eq!(results_count(&c, &t.task_id).await, 0);
    assert_eq!(
        store.get_workflow(&other_wf).await.unwrap().unwrap().status,
        "FAILED"
    );
}

// ---------------------------------------------------------------------------
// C4: old/task-row version pointer after a newer checkpoint exists must fail
// closed (DB "latest" inconsistency).
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_pointing_at_old_checkpoint_after_newer_exists_fails_closed() {
    let (store, c) = store_fixture().await;
    let t = start_task(&store, 6, 30_000).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let cp2 = save_step(&store, &t, 1, 4, EXECUTOR_VERSION).await;
    assert_eq!(cp1.checkpoint_version, 1);
    assert_eq!(cp2.checkpoint_version, 2);
    assert_eq!(
        store
            .get_task(&t.task_id)
            .await
            .unwrap()
            .unwrap()
            .current_checkpoint_version,
        2
    );

    // Simulate the task row pointing back at the older checkpoint while the
    // immutable newer checkpoint v2 still exists.
    c.execute(
        "UPDATE p3_tasks SET current_checkpoint_id = $1::text::uuid, current_checkpoint_version = 1 WHERE task_id = $2",
        &[&cp1.checkpoint_id.to_string(), &t.task_id],
    )
    .await
    .expect("simulate stale task checkpoint pointer");

    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err(
            "a task pointer at an old checkpoint must not silently load while a newer checkpoint exists",
        );
    assert_failure_reason(
        &err,
        "checkpoint_version_mismatch",
        "old task pointer after newer exists",
    );
    let rej = rejections(&c, &t.task_id, "checkpoint_load").await;
    assert!(
        rej.iter()
            .any(|(reason, _)| reason == "checkpoint_version_mismatch"),
        "stale-version load rejection must be recorded: {rej:?}"
    );
    fail_after_checkpoint_error(&store, &c, &t, "checkpoint_version_mismatch").await;
}

// ---------------------------------------------------------------------------
// C5: two writers race to save the same expected version: exactly one wins;
// the loser gets VersionConflict; the winner's state is the loadable one.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_save_same_version_one_wins_other_version_conflict() {
    let (store, c) = store_fixture().await;
    let t = start_task(&store, 6, 30_000).await;
    let _v1 = save_step(&store, &t, 0, 1, EXECUTOR_VERSION).await;

    // Two different valid states (step 2 and step 4) racing for expected_version=1.
    let state_a = state_value_at(&t.task_id, &t.payload, 2);
    let state_b = state_value_at(&t.task_id, &t.payload, 4);
    let barrier = Arc::new(Barrier::new(2));

    let mut handles = Vec::new();
    for (label, state) in [("A", state_a), ("B", state_b)] {
        let store = store.clone();
        let barrier = barrier.clone();
        let task_id = t.task_id.clone();
        let lease_id = t.grant.lease_id;
        let owner = t.owner.clone();
        let node = t.node.clone();
        let token = t.grant.fencing_token;
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let res = store
                .save_checkpoint(
                    &task_id,
                    lease_id,
                    &owner,
                    &node,
                    token,
                    1,
                    &state,
                    EXECUTOR_TYPE,
                    EXECUTOR_VERSION,
                )
                .await;
            (label, res)
        }));
    }

    let mut ok: Vec<(&str, CheckpointInfo)> = Vec::new();
    let mut conflicts: Vec<(&str, StoreError)> = Vec::new();
    for h in handles {
        let (label, res) = h.await.expect("save task panicked");
        match res {
            Ok(info) => ok.push((label, info)),
            Err(e) => conflicts.push((label, e)),
        }
    }
    assert_eq!(ok.len(), 1, "exactly one concurrent save at the same expected_version must win: ok={ok:?}, conflicts={conflicts:?}");
    assert_eq!(conflicts.len(), 1, "the other writer must get VersionConflict");
    let (win_label, win_info) = &ok[0];
    let (lose_label, lose_err) = &conflicts[0];
    assert!(
        matches!(
            lose_err,
            StoreError::VersionConflict {
                expected: 1,
                current: 2,
                ..
            }
        ),
        "loser {lose_label} expected VersionConflict(expected=1,current=2), got {lose_err:?} ({lose_err})"
    );
    assert_eq!(win_info.checkpoint_version, 2);
    assert_eq!(cp_count(&c, &t.task_id).await, 2, "v1 + exactly one v2 row");
    assert_eq!(
        blob_count(&c, &t.task_id).await,
        2,
        "both saved checkpoints have blobs"
    );

    // Task current pointer, row and blob all belong to the winner.
    let task = store.get_task(&t.task_id).await.unwrap().unwrap();
    assert_eq!(task.current_checkpoint_version, 2);
    assert_eq!(task.current_checkpoint_id, Some(win_info.checkpoint_id));
    assert_eq!(task.status.as_str(), "RUNNING");
    let loaded = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect("load winner checkpoint")
        .expect("checkpoint exists");
    let expected_winner_state = if *win_label == "A" {
        state_at(&t.task_id, &t.payload, 2)
    } else {
        state_at(&t.task_id, &t.payload, 4)
    };
    assert_eq!(loaded.checkpoint_id, win_info.checkpoint_id);
    assert_eq!(
        loaded.chain_state, expected_winner_state,
        "loaded state must be the winner's state"
    );
    assert_eq!(loaded.state_digest, win_info.state_digest);
    let blob = store
        .get_checkpoint_blob(win_info.checkpoint_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blob.content, canonical_json(&state_json(&expected_winner_state)));

    // Loser rejection recorded; only one CHECKPOINT_SAVED event for version 2.
    let rej = rejections(&c, &t.task_id, "checkpoint_save").await;
    assert!(
        rej.iter()
            .any(|(reason, _)| reason == "checkpoint_version_mismatch"),
        "loser must be recorded: {rej:?}"
    );
    let saved_events = count(
        &c,
        "SELECT count(*) FROM p3_events WHERE task_id = $1 AND event_type = 'CHECKPOINT_SAVED'",
        &[&t.task_id],
    )
    .await;
    assert_eq!(saved_events, 2, "v1 + winning v2 only");
}

// ---------------------------------------------------------------------------
// C6: old owner cannot save after takeover; new owner resumes from the
// previous owner's checkpoint and completes the chain; output == execute_pure.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_owner_save_after_takeover_rejected_and_new_owner_resumes() {
    let (store, c) = store_fixture().await;
    let steps = 6u64;
    let t1 = start_task(&store, steps, 350).await;
    let _v1 = save_step(&store, &t1, 0, 2, EXECUTOR_VERSION).await;
    let _v2 = save_step(&store, &t1, 1, 4, EXECUTOR_VERSION).await;
    assert_eq!(cp_count(&c, &t1.task_id).await, 2);

    // Wait for DB-clock expiry, then take over as a new owner/node.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let new_owner = uniq("agent-cp-new");
    let new_node = uniq("node-cp-new");
    let g2 = store
        .acquire_lease(&t1.task_id, &new_owner, &new_node, 30_000)
        .await
        .expect("takeover acquire");
    let g2 = store
        .mark_running(&t1.task_id, g2.lease_id, &new_owner, &new_node, g2.fencing_token)
        .await
        .expect("takeover mark_running");
    assert!(g2.fencing_token > t1.grant.fencing_token);

    // Old owner save (expected 2, next step 5) is rejected under the old fence.
    let old_state = state_value_at(&t1.task_id, &t1.payload, 5);
    let err = store
        .save_checkpoint(
            &t1.task_id,
            t1.grant.lease_id,
            &t1.owner,
            &t1.node,
            t1.grant.fencing_token,
            2,
            &old_state,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("old owner save after takeover must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(
        cp_count(&c, &t1.task_id).await,
        2,
        "old owner must not add a checkpoint"
    );
    assert_eq!(
        store
            .get_task(&t1.task_id)
            .await
            .unwrap()
            .unwrap()
            .current_checkpoint_version,
        2
    );
    assert!(
        rejections(&c, &t1.task_id, "checkpoint_save")
            .await
            .iter()
            .any(|(_, detail)| detail.contains("checkpoint") || !detail.is_empty()),
        "old-owner save rejection must be recorded"
    );
    // Old owner load is rejected too.
    let err = load(
        &store,
        &t1.task_id,
        &t1.grant,
        &t1.owner,
        &t1.node,
        EXECUTOR_VERSION,
    )
    .await
    .expect_err("old owner load after takeover must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired(),
        "unexpected error: {err:?} ({err})"
    );

    // New owner loads the checkpoint written under the OLD token (cross-owner resume).
    let loaded = load(&store, &t1.task_id, &g2, &new_owner, &new_node, EXECUTOR_VERSION)
        .await
        .expect("new owner load checkpoint written by old owner")
        .expect("checkpoint v2 exists");
    assert_eq!(loaded.checkpoint_version, 2);
    assert_eq!(loaded.chain_state, state_at(&t1.task_id, &t1.payload, 4));
    assert_eq!(
        loaded.fencing_token, t1.grant.fencing_token,
        "checkpoint writer token preserved"
    );
    assert_eq!(loaded.lease_id, t1.grant.lease_id);
    assert_eq!(loaded.source_node_id, t1.node);

    // New owner continues from the resumed state: save v3 (step5), v4 (step6).
    let v3 = save_step(
        &store,
        &CpTask {
            wf: t1.wf.clone(),
            task_id: t1.task_id.clone(),
            payload: t1.payload.clone(),
            grant: g2.clone(),
            owner: new_owner.clone(),
            node: new_node.clone(),
        },
        2,
        5,
        EXECUTOR_VERSION,
    )
    .await;
    assert_eq!(v3.checkpoint_version, 3);
    assert_eq!(
        v3.fencing_token, g2.fencing_token,
        "new checkpoint carries new token"
    );
    let v4 = save_step(
        &store,
        &CpTask {
            wf: t1.wf.clone(),
            task_id: t1.task_id.clone(),
            payload: t1.payload.clone(),
            grant: g2.clone(),
            owner: new_owner.clone(),
            node: new_node.clone(),
        },
        3,
        6,
        EXECUTOR_VERSION,
    )
    .await;
    assert_eq!(v4.checkpoint_version, 4);
    assert_eq!(cp_count(&c, &t1.task_id).await, 4);

    // Resume: final state == execute_pure; commit under the new token.
    let loaded = load(&store, &t1.task_id, &g2, &new_owner, &new_node, EXECUTOR_VERSION)
        .await
        .expect("load latest")
        .expect("checkpoint v4 exists");
    let final_state = run_from(&t1.task_id, &t1.payload, loaded.chain_state.clone());
    assert_eq!(final_state.step, steps);
    let output = final_output(&t1.task_id, &t1.payload, &final_state);
    let pure = execute_pure(&t1.task_id, &t1.payload);
    assert_eq!(output, pure);
    assert_eq!(output_digest(&output), output_digest(&pure));

    let committed = store
        .commit_result_fenced(
            &t1.task_id,
            g2.lease_id,
            &new_owner,
            &new_node,
            g2.fencing_token,
            &output,
            None,
        )
        .await
        .expect("new owner commits resumed result");
    assert!(committed.is_committed());
    assert_eq!(committed.receipt().output_digest, output_digest(&pure));
    let stored = store.get_result(&t1.task_id).await.unwrap().expect("result row");
    assert_eq!(stored.output, pure);
    assert_eq!(stored.fencing_token, g2.fencing_token);
    assert_eq!(results_count(&c, &t1.task_id).await, 1);
    assert_eq!(
        store
            .get_task(&t1.task_id)
            .await
            .unwrap()
            .unwrap()
            .status
            .as_str(),
        "SUCCEEDED"
    );

    // Old token retry after new owner committed is still rejected; one result.
    let err = store
        .commit_result_fenced(
            &t1.task_id,
            t1.grant.lease_id,
            &t1.owner,
            &t1.node,
            t1.grant.fencing_token,
            &output,
            None,
        )
        .await
        .expect_err("old token commit after successor success must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(results_count(&c, &t1.task_id).await, 1);
}

// ---------------------------------------------------------------------------
// C7: cancelled and terminal tasks fail closed on checkpoint load/save/commit.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_and_terminal_tasks_reject_checkpoint_operations() {
    let (store, c) = store_fixture().await;

    // ---- (a) cancelled workflow while a checkpoint exists ----
    let t = start_task(&store, 5, 30_000).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let wres = store
        .cancel_workflow(&t.wf, "operator cancelled for test")
        .await
        .expect("cancel_workflow");
    assert_eq!(wres.status, "CANCELLED");
    assert_eq!(wres.cancelled_count, 1);
    let expected_agg = p3_core::sha256_value(&json!({
        "workflow_id": t.wf,
        "status": "CANCELLED",
        "task_count": 1,
        "succeeded_count": 0,
        "failed_count": 0,
        "cancelled_count": 1,
    }));
    assert_eq!(
        wres.aggregate_digest, expected_agg,
        "CANCELLED aggregate digest formula"
    );
    let task = store.get_task(&t.task_id).await.unwrap().unwrap();
    assert_eq!(task.status.as_str(), "CANCELLED");
    assert_eq!(task.last_error.as_deref(), Some("operator cancelled for test"));
    let lease = store.get_lease(&t.task_id).await.unwrap().unwrap();
    assert_eq!(lease.lease_status, "EXPIRED");

    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("cancelled task must refuse checkpoint load");
    assert_failure_reason(&err, "task_cancelled", "cancelled task load");
    assert!(
        rejections(&c, &t.task_id, "checkpoint_load")
            .await
            .iter()
            .any(|(reason, _)| reason == "task_cancelled"),
        "cancelled load rejection must be recorded"
    );

    // Save and commit against the cancelled task are rejected; no new rows.
    let state = state_value_at(&t.task_id, &t.payload, 3);
    let err = store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            1,
            &state,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("save on cancelled task must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_task_cancelled() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    let output = execute_pure(&t.task_id, &t.payload);
    let err = store
        .commit_result_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            &output,
            None,
        )
        .await
        .expect_err("result commit on cancelled task must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_task_cancelled() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(
        cp_count(&c, &t.task_id).await,
        1,
        "no checkpoint added for cancelled task"
    );
    assert_eq!(
        results_count(&c, &t.task_id).await,
        0,
        "no result for cancelled task"
    );
    assert_eq!(
        store.get_task(&t.task_id).await.unwrap().unwrap().status.as_str(),
        "CANCELLED"
    );
    // Blob of existing checkpoint still present (cancellation does not delete history).
    assert!(store
        .get_checkpoint_blob(cp1.checkpoint_id)
        .await
        .unwrap()
        .is_some());

    // ---- (b) FAILED terminal task: load is rejected, no result ----
    let t = start_task(&store, 4, 30_000).await;
    let _cp = save_step(&store, &t, 0, 1, EXECUTOR_VERSION).await;
    let failed = store
        .fail_task_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            "executor failed for test",
        )
        .await
        .expect("fail_task_fenced");
    assert_eq!(failed.status.as_str(), "FAILED");
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("FAILED task must refuse checkpoint load");
    assert!(
        err.is_lease_lost()
            || err.is_fencing_rejected()
            || err.is_task_terminal()
            || err.checkpoint_failure_reason().is_some(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(results_count(&c, &t.task_id).await, 0);

    // ---- (c) SUCCEEDED terminal task: load is rejected; result row remains the only one ----
    let t = start_task(&store, 3, 30_000).await;
    let cp = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let _cp = cp;
    let out = execute_pure(&t.task_id, &t.payload);
    let committed = store
        .commit_result_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            &out,
            None,
        )
        .await
        .expect("commit");
    assert!(committed.is_committed());
    let err = load(&store, &t.task_id, &t.grant, &t.owner, &t.node, EXECUTOR_VERSION)
        .await
        .expect_err("SUCCEEDED task must refuse checkpoint load");
    assert!(
        err.is_lease_lost()
            || err.is_fencing_rejected()
            || err.is_task_terminal()
            || err.checkpoint_failure_reason().is_some(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(results_count(&c, &t.task_id).await, 1);
    assert_eq!(
        store.get_task(&t.task_id).await.unwrap().unwrap().status.as_str(),
        "SUCCEEDED"
    );
}

// ---------------------------------------------------------------------------
// C8: checkpoint cleanup guards and keep_latest semantics.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_cleanup_blocks_while_active_and_preserves_current_or_latest() {
    let (store, c) = store_fixture().await;

    // ---- (a) active lease: cleanup blocked, nothing deleted ----
    let t = start_task(&store, 8, 400).await;
    let cp1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let cp2 = save_step(&store, &t, 1, 4, EXECUTOR_VERSION).await;
    let cp3 = save_step(&store, &t, 2, 6, EXECUTOR_VERSION).await;
    assert_eq!(cp_count(&c, &t.task_id).await, 3);

    let err = store
        .checkpoint_cleanup(&t.task_id, true)
        .await
        .expect_err("cleanup with an active lease must be blocked");
    assert!(
        matches!(err, StoreError::CleanupBlocked(_)),
        "expected CleanupBlocked, got {err:?} ({err})"
    );
    assert_eq!(
        cp_count(&c, &t.task_id).await,
        3,
        "blocked cleanup must not delete anything"
    );
    assert_eq!(blob_count(&c, &t.task_id).await, 3);

    // Wait for DB-clock expiry so the lease is no longer active.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let _ = store.expire_leases().await.expect("expire_leases");

    // Point the task at v2 while v3 (newer, latest) still exists: cleanup(true)
    // must keep both current v2 and latest v3, deleting only v1.
    c.execute(
        "UPDATE p3_tasks SET current_checkpoint_id = $1::text::uuid, current_checkpoint_version = 2 WHERE task_id = $2",
        &[&cp2.checkpoint_id.to_string(), &t.task_id],
    )
    .await
    .expect("simulate current=v2 with latest=v3");
    let deleted = store
        .checkpoint_cleanup(&t.task_id, true)
        .await
        .expect("cleanup keep_latest=true");
    assert_eq!(deleted, 1, "only unreferenced v1 should be deleted");
    assert_eq!(
        cp_count(&c, &t.task_id).await,
        2,
        "current v2 and latest v3 remain"
    );
    assert_eq!(blob_count(&c, &t.task_id).await, 2);
    assert!(
        store.get_checkpoint(cp1.checkpoint_id).await.unwrap().is_none(),
        "v1 metadata gone"
    );
    assert!(
        store.get_checkpoint(cp2.checkpoint_id).await.unwrap().is_some(),
        "current v2 kept"
    );
    assert!(
        store.get_checkpoint(cp3.checkpoint_id).await.unwrap().is_some(),
        "latest v3 kept"
    );
    let cleaned_events = count(
        &c,
        "SELECT count(*) FROM p3_events WHERE task_id = $1 AND event_type = 'CHECKPOINTS_CLEANED'",
        &[&t.task_id],
    )
    .await;
    assert_eq!(cleaned_events, 1, "CHECKPOINTS_CLEANED event must be emitted");

    // cleanup(false) deletes all non-current checkpoints (v3), keeping current v2.
    let deleted = store
        .checkpoint_cleanup(&t.task_id, false)
        .await
        .expect("cleanup keep_latest=false");
    assert_eq!(deleted, 1, "v3 is non-current and should be deleted");
    assert_eq!(cp_count(&c, &t.task_id).await, 1, "only current v2 remains");
    assert_eq!(blob_count(&c, &t.task_id).await, 1);
    assert!(store.get_checkpoint(cp2.checkpoint_id).await.unwrap().is_some());
    assert!(store.get_checkpoint(cp3.checkpoint_id).await.unwrap().is_none());

    // Idempotent when only the current checkpoint remains.
    assert_eq!(store.checkpoint_cleanup(&t.task_id, true).await.unwrap(), 0);
    assert_eq!(store.checkpoint_cleanup(&t.task_id, false).await.unwrap(), 0);

    // A new owner can still take over and resume from the preserved current v2.
    let owner2 = uniq("agent-clean");
    let node2 = uniq("node-clean");
    let g2 = store
        .acquire_lease(&t.task_id, &owner2, &node2, 30_000)
        .await
        .expect("acquire after cleanup");
    let g2 = store
        .mark_running(&t.task_id, g2.lease_id, &owner2, &node2, g2.fencing_token)
        .await
        .expect("mark_running after cleanup");
    let loaded = load(&store, &t.task_id, &g2, &owner2, &node2, EXECUTOR_VERSION)
        .await
        .expect("load after cleanup")
        .expect("preserved current checkpoint");
    assert_eq!(loaded.checkpoint_id, cp2.checkpoint_id);
    assert_eq!(loaded.checkpoint_version, 2);
    assert_eq!(loaded.chain_state, state_at(&t.task_id, &t.payload, 4));
    let final_state = run_from(&t.task_id, &t.payload, loaded.chain_state);
    assert_eq!(
        final_output(&t.task_id, &t.payload, &final_state),
        execute_pure(&t.task_id, &t.payload)
    );

    // Cleanup of an unknown task is NotFound.
    let err = store
        .checkpoint_cleanup("no-such-task-cleanup", true)
        .await
        .expect_err("cleanup unknown task");
    assert!(err.is_not_found(), "expected NotFound, got {err:?} ({err})");

    // ---- (b) after successful completion, cleanup works and keeps current ----
    let t = start_task(&store, 8, 30_000).await;
    let _v1 = save_step(&store, &t, 0, 2, EXECUTOR_VERSION).await;
    let v2 = save_step(&store, &t, 1, 4, EXECUTOR_VERSION).await;
    let _v3 = save_step(&store, &t, 2, 6, EXECUTOR_VERSION).await;
    let out = execute_pure(&t.task_id, &t.payload);
    store
        .commit_result_fenced(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            &out,
            None,
        )
        .await
        .expect("commit before cleanup");
    // commit expires the lease -> cleanup allowed; current v3 + latest v3 kept; v1,v2 deleted.
    let deleted = store
        .checkpoint_cleanup(&t.task_id, true)
        .await
        .expect("cleanup after commit");
    assert_eq!(deleted, 2, "v1 and v2 should be cleaned, v3 kept");
    assert_eq!(cp_count(&c, &t.task_id).await, 1);
    assert!(store.get_checkpoint(v2.checkpoint_id).await.unwrap().is_none());
    assert_eq!(
        results_count(&c, &t.task_id).await,
        1,
        "cleanup must not touch the result"
    );
}

// ---------------------------------------------------------------------------
// C9: invalid state and wrong expected_version are rejected at save time.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_state_and_wrong_expected_version_save_rejected() {
    let (store, c) = store_fixture().await;
    let t = start_task(&store, 5, 30_000).await;

    // Tampered chain value at a valid step.
    let good = state_at(&t.task_id, &t.payload, 2);
    let bad_value = state_json(&ChainState {
        step: good.step,
        value: good.value.wrapping_add(1),
    });
    let err = store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            0,
            &bad_value,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("tampered state value must be rejected at save");
    assert_failure_reason(&err, "checkpoint_state_invalid", "bad state value");
    assert_eq!(cp_count(&c, &t.task_id).await, 0);

    // Step beyond task length.
    let too_far = state_json(&ChainState { step: 99, value: 1 });
    let err = store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            0,
            &too_far,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("state step beyond task length must be rejected");
    assert_failure_reason(&err, "checkpoint_state_invalid", "step beyond length");
    assert_eq!(cp_count(&c, &t.task_id).await, 0);

    // Malformed state JSON.
    let err = store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            0,
            &json!({"step": 1}),
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("malformed state must be rejected");
    assert_failure_reason(&err, "checkpoint_state_invalid", "missing value field");
    assert_eq!(cp_count(&c, &t.task_id).await, 0);

    // Wrong expected_version with an otherwise valid state -> VersionConflict.
    let valid_state = state_value_at(&t.task_id, &t.payload, 2);
    let err = store
        .save_checkpoint(
            &t.task_id,
            t.grant.lease_id,
            &t.owner,
            &t.node,
            t.grant.fencing_token,
            5,
            &valid_state,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("wrong expected_version must be rejected");
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                expected: 5,
                current: 0,
                ..
            }
        ),
        "unexpected: {err:?} ({err})"
    );
    assert_eq!(cp_count(&c, &t.task_id).await, 0);

    // Rejections recorded for the failed saves.
    let rej = rejections(&c, &t.task_id, "checkpoint_save").await;
    assert!(
        rej.iter()
            .filter(|(reason, _)| reason == "checkpoint_state_invalid")
            .count()
            >= 3,
        "state-invalid rejections must be recorded: {rej:?}"
    );
    assert!(
        rej.iter()
            .any(|(reason, _)| reason == "checkpoint_version_mismatch"),
        "version conflict rejection must be recorded: {rej:?}"
    );

    // Saving on a LEASED (not yet RUNNING) task is rejected as task_not_running.
    let (wf2, ids2, payloads2) = create_chain_workflow(&store, 1, 3).await;
    let _ = wf2;
    let task2 = ids2[0].clone();
    let g = store
        .acquire_lease(&task2, "agent-leased", "node-leased", 30_000)
        .await
        .expect("acquire LEASED task");
    let st = state_value_at(&task2, &payloads2[0], 1);
    let err = store
        .save_checkpoint(
            &task2,
            g.lease_id,
            "agent-leased",
            "node-leased",
            g.fencing_token,
            0,
            &st,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await
        .expect_err("save on LEASED task must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost(),
        "expected FencingRejected/LeaseLost, got {err:?} ({err})"
    );
    assert_eq!(cp_count(&c, &task2).await, 0);

    // Nothing was ever saved for the first task.
    assert_eq!(cp_count(&c, &t.task_id).await, 0);
    assert_eq!(blob_count(&c, &t.task_id).await, 0);
    assert_eq!(
        store
            .get_task(&t.task_id)
            .await
            .unwrap()
            .unwrap()
            .current_checkpoint_version,
        0
    );
}

// Keep imports used across feature combinators.
#[allow(dead_code)]
fn _type_checks(_: Option<CheckpointErrorCode>, _: Option<CheckpointInfo>) {}
