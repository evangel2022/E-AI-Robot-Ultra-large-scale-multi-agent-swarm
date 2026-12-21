//! Store-level fenced result / side-effect boundary adversarial tests.
//!
//! Real PostgreSQL (`p3test_tests` default). Proves:
//! * old fencing token result commit is rejected and leaves **no** `p3_results`
//!   or `p3_side_effect_ledger` row (rejection recorded);
//! * old token `commit_effect_fenced` is rejected and leaves no effect row;
//! * the new owner commits exactly one effective result (digest recomputed via
//!   `p3_core::execute_pure`), duplicate same-token commit returns Duplicate
//!   with no extra rows, conflicting output is rejected;
//! * effect idempotency duplicate/conflict semantics;
//! * fencing tokens strictly increase across takeovers and the counter never
//!   regresses/resets across store operations (`migrate`, `expire_leases`, ...).

mod common;

use common::*;
use p3_core::{execute_pure, output_digest, sha256_value};
use p3_store::{CommitOutcome, EffectOutcome, PgStore, StoreError};
use serde_json::{json, Value};
use tokio_postgres::Client;
use uuid::Uuid;

async fn count(c: &Client, sql: &str, params: &[&(dyn tokio_postgres::types::ToSql + Sync)]) -> i64 {
    c.query_one(sql, params).await.expect("count query").get(0)
}

async fn results_for(c: &Client, task_id: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_results WHERE task_id = $1",
        &[&task_id],
    )
    .await
}

async fn effects_for(c: &Client, task_id: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_side_effect_ledger WHERE task_id = $1",
        &[&task_id],
    )
    .await
}

async fn rejections_for(c: &Client, task_id: &str, operation: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_rejections WHERE task_id = $1 AND operation = $2",
        &[&task_id, &operation],
    )
    .await
}

async fn events_for(c: &Client, task_id: &str, event_type: &str) -> i64 {
    count(
        c,
        "SELECT count(*) FROM p3_events WHERE task_id = $1 AND event_type = $2",
        &[&task_id, &event_type],
    )
    .await
}

/// Acquire + mark_running for a given owner with a short TTL.
async fn acquire_running_short(
    store: &PgStore,
    task_id: &str,
    owner: &str,
    node: &str,
    ttl_ms: i64,
) -> p3_store::LeaseGrant {
    let g = store
        .acquire_lease(task_id, owner, node, ttl_ms)
        .await
        .unwrap_or_else(|e| panic!("acquire {owner}: {e}"));
    store
        .mark_running(task_id, g.lease_id, owner, node, g.fencing_token)
        .await
        .unwrap_or_else(|e| panic!("mark_running {owner}: {e}"))
}

// ---------------------------------------------------------------------------
// F1: old token rejected at result AND effect boundary; new owner commits once.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_token_result_and_effect_rejected_new_owner_commits_exactly_once() {
    let (store, c) = store_fixture().await;
    let (wf, task_ids, payloads) = create_chain_workflow(&store, 1, 4).await;
    let task_id = task_ids[0].clone();
    let payload = payloads[0].clone();
    let output = execute_pure(&task_id, &payload);
    let od = output_digest(&output);
    assert_eq!(od, sha256_value(&output));

    // --- old owner acquires, runs, then stalls past its TTL ---
    let old = acquire_running_short(&store, &task_id, "agent-old", "node-old", 300).await;
    tokio::time::sleep(std::time::Duration::from_millis(450)).await;

    // --- new owner takes over ---
    let new = acquire_running_short(&store, &task_id, "agent-new", "node-new", 5_000).await;
    assert!(new.fencing_token > old.fencing_token);
    assert_ne!(new.lease_id, old.lease_id);
    assert_eq!(new.lease_generation, old.lease_generation + 1);

    // (1) old-token result commit: rejected, NO result/effect row, rejection recorded.
    let err = store
        .commit_result_fenced(
            &task_id,
            old.lease_id,
            "agent-old",
            "node-old",
            old.fencing_token,
            &output,
            None,
        )
        .await
        .expect_err("old-token result commit must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired(),
        "unexpected error variant: {err:?} ({err})"
    );
    assert_eq!(
        results_for(&c, &task_id).await,
        0,
        "old token must not create p3_results row"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        0,
        "old token must not create p3_side_effect_ledger row"
    );
    assert!(
        rejections_for(&c, &task_id, "result_commit").await >= 1,
        "old-token result rejection must be recorded"
    );

    // (2) old-token effect commit: rejected, NO effect row, rejection recorded.
    let old_eff_key = uniq("effect-old");
    let old_eff_payload = json!({"op": "notify", "target": "old-owner"});
    let err = store
        .commit_effect_fenced(
            &task_id,
            old.lease_id,
            "agent-old",
            "node-old",
            old.fencing_token,
            &old_eff_key,
            "notify",
            &old_eff_payload,
        )
        .await
        .expect_err("old-token effect commit must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired(),
        "unexpected error variant: {err:?} ({err})"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        0,
        "old token must not create an effect row"
    );
    assert!(
        rejections_for(&c, &task_id, "effect_commit").await >= 1,
        "old-token effect rejection must be recorded"
    );

    // (3) mixed old token + new lease identity / old lease + new token are rejected too.
    for (label, lease_id, token) in [
        ("old token + new lease", new.lease_id, old.fencing_token),
        ("new token + old lease", old.lease_id, new.fencing_token),
    ] {
        let err = store
            .commit_effect_fenced(
                &task_id,
                lease_id,
                "agent-new",
                "node-new",
                token,
                &uniq("effect-mix"),
                "notify",
                &old_eff_payload,
            )
            .await
            .expect_err("mixed-fence effect must be rejected");
        assert!(
            err.is_fencing_rejected() || err.is_lease_lost(),
            "{label}: unexpected error: {err:?} ({err})"
        );
    }
    assert_eq!(
        effects_for(&c, &task_id).await,
        0,
        "mixed-fence attempts must not create effect rows"
    );
    // Task is untouched by all rejected attempts.
    let t = store.get_task(&task_id).await.unwrap().unwrap();
    assert_eq!(t.status.as_str(), "RUNNING");
    assert_eq!(t.fencing_token, new.fencing_token);
    assert_eq!(t.result_ref, None);

    // (4) new owner generic effect: commit once, idempotent duplicate, conflict.
    let key1 = uniq("effect-1");
    let eff_payload = json!({"op": "notify", "target": "ops", "seq": 1});
    let eff1 = store
        .commit_effect_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &key1,
            "notify",
            &eff_payload,
        )
        .await
        .expect("new-owner effect commit");
    assert!(
        eff1.is_committed(),
        "first effect must be Committed, got {eff1:?}"
    );
    let rec1 = eff1.record().clone();
    assert_eq!(rec1.idempotency_key, key1);
    assert_eq!(rec1.fencing_token, new.fencing_token);
    assert_eq!(rec1.lease_id, new.lease_id);
    assert_eq!(rec1.lease_owner, "agent-new");
    assert_eq!(rec1.payload_digest, sha256_value(&eff_payload));
    assert_eq!(effects_for(&c, &task_id).await, 1);
    assert_eq!(events_for(&c, &task_id, "EFFECT_COMMITTED").await, 1);

    // duplicate same key + same payload + same type + same fence -> Duplicate, no new row.
    let eff_dup = store
        .commit_effect_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &key1,
            "notify",
            &eff_payload,
        )
        .await
        .expect("duplicate effect should return Duplicate outcome, not error");
    assert!(
        eff_dup.is_duplicate(),
        "expected Duplicate outcome, got {eff_dup:?}"
    );
    assert_eq!(
        eff_dup.record().effect_id,
        rec1.effect_id,
        "duplicate must return same effect row"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        1,
        "duplicate effect must not insert a row"
    );
    assert_eq!(
        events_for(&c, &task_id, "EFFECT_COMMITTED").await,
        1,
        "duplicate effect must not emit another event"
    );

    // same key + different payload -> conflict, no new row.
    let conflicts_before = rejections_for(&c, &task_id, "effect_commit").await;
    let other_payload = json!({"op": "notify", "target": "attacker", "seq": 2});
    let err = store
        .commit_effect_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &key1,
            "notify",
            &other_payload,
        )
        .await
        .expect_err("same key with different payload must conflict");
    assert!(
        matches!(
            err,
            StoreError::EffectConflict { .. } | StoreError::FencingRejected { .. }
        ),
        "expected EffectConflict/FencingRejected, got {err:?} ({err})"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        1,
        "conflicting effect must not add a row"
    );
    assert!(
        rejections_for(&c, &task_id, "effect_commit").await > conflicts_before,
        "effect conflict should be recorded as a rejection"
    );
    // same key + same payload + different effect_type -> conflict.
    let err = store
        .commit_effect_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &key1,
            "other-type",
            &eff_payload,
        )
        .await
        .expect_err("same key with different effect_type must conflict");
    assert!(
        matches!(
            err,
            StoreError::EffectConflict { .. } | StoreError::FencingRejected { .. }
        ),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(effects_for(&c, &task_id).await, 1);

    // same payload/type under a new key -> a second distinct effect commits.
    let key2 = uniq("effect-2");
    let eff2 = store
        .commit_effect_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &key2,
            "notify",
            &eff_payload,
        )
        .await
        .expect("distinct effect key must commit");
    assert!(eff2.is_committed());
    assert_ne!(eff2.record().effect_id, rec1.effect_id);
    assert_eq!(effects_for(&c, &task_id).await, 2);

    // (5) new owner commits the one effective result with an explicit effect payload.
    let final_effect_payload = json!({"op": "side_effect", "task": task_id, "digest": od});
    let committed = store
        .commit_result_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &output,
            Some(&final_effect_payload),
        )
        .await
        .expect("new-owner result commit must succeed");
    assert!(committed.is_committed(), "expected Committed, got {committed:?}");
    let receipt = committed.receipt();
    assert_eq!(receipt.task_id, task_id);
    assert_eq!(receipt.workflow_id, wf);
    assert_eq!(receipt.lease_id, new.lease_id);
    assert_eq!(receipt.lease_owner, "agent-new");
    assert_eq!(receipt.owner_node_id, "node-new");
    assert_eq!(receipt.lease_generation, new.lease_generation);
    assert_eq!(receipt.fencing_token, new.fencing_token);
    assert_eq!(receipt.output_digest, od);
    assert_eq!(receipt.output, output);
    assert_eq!(receipt.effect_idempotency_key, format!("{task_id}:effect:final"));
    assert!(
        receipt.workflow_finalized,
        "single-task workflow must be finalized in the commit transaction"
    );
    assert_eq!(receipt.workflow_status.as_deref(), Some("SUCCEEDED"));
    assert!(receipt.completed_at_ms > 0);

    // Exactly one result row, carrying the new token and recomputable digest.
    assert_eq!(results_for(&c, &task_id).await, 1, "exactly one effective result");
    let (r_token, r_digest, r_output, r_lease, r_owner): (i64, String, String, String, String) = {
        let r = c
            .query_one(
                "SELECT fencing_token, output_digest, output_json::text, lease_id::text, agent_id FROM p3_results WHERE task_id = $1",
                &[&task_id],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4))
    };
    assert_eq!(r_token, new.fencing_token);
    assert_eq!(r_digest, od);
    assert_eq!(r_owner, "agent-new");
    assert_eq!(r_lease, new.lease_id.to_string());
    let stored_output: Value = serde_json::from_str(&r_output).expect("stored output JSON");
    assert_eq!(stored_output, output);
    assert_eq!(
        output_digest(&stored_output),
        od,
        "recomputed digest of stored output must match"
    );

    // Final effect row exists under `{task}:effect:final`, fenced by new token.
    let final_effect: (i64, String, String, String) = {
        let r = c
            .query_one(
                "SELECT fencing_token, lease_owner, owner_node_id, payload_digest FROM p3_side_effect_ledger WHERE task_id = $1 AND idempotency_key = $2",
                &[&task_id, &format!("{task_id}:effect:final")],
            )
            .await
            .expect("final effect row must exist");
        (r.get(0), r.get(1), r.get(2), r.get(3))
    };
    assert_eq!(final_effect.0, new.fencing_token);
    assert_eq!(final_effect.1, "agent-new");
    assert_eq!(final_effect.2, "node-new");
    assert_eq!(
        final_effect.3,
        sha256_value(&final_effect_payload),
        "effect payload digest should cover the supplied effect payload"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        3,
        "2 generic effects + 1 final effect"
    );

    // Task + workflow terminal state.
    let t = store.get_task(&task_id).await.unwrap().unwrap();
    assert_eq!(t.status.as_str(), "SUCCEEDED");
    assert_eq!(t.fencing_token, new.fencing_token);
    assert_eq!(t.result_ref.as_deref(), Some(task_id.as_str()));
    assert!(t.completed_at_ms.is_some());
    assert_eq!(t.last_error, None);
    let wf_rec = store.get_workflow(&wf).await.unwrap().unwrap();
    assert_eq!(wf_rec.status, "SUCCEEDED");
    assert!(wf_rec.finished_at_ms.is_some());
    let wf_res = store
        .get_workflow_result(&wf)
        .await
        .unwrap()
        .expect("workflow aggregate row");
    assert_eq!(wf_res.status, "SUCCEEDED");
    assert_eq!(
        (
            wf_res.task_count,
            wf_res.succeeded_count,
            wf_res.failed_count,
            wf_res.cancelled_count
        ),
        (1, 1, 0, 0)
    );
    let expected_agg = sha256_value(&json!([{"task_id": task_id, "output_digest": od}]));
    assert_eq!(
        wf_res.aggregate_digest, expected_agg,
        "workflow aggregate digest must be recomputable"
    );

    // Event chain + outbox written atomically with the result.
    let ev_types: Vec<String> = c
        .query(
            "SELECT event_type FROM p3_events WHERE task_id = $1 ORDER BY seq",
            &[&task_id],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    for expected in ["ACQUIRED", "STARTED", "EFFECT_COMMITTED", "RESULT_COMMITTED"] {
        assert!(
            ev_types.iter().any(|e| e == expected),
            "event chain missing {expected}: {ev_types:?}"
        );
    }
    assert_eq!(
        events_for(&c, &task_id, "RESULT_COMMITTED").await,
        1,
        "exactly one RESULT_COMMITTED event"
    );
    let wf_finished_events = count(
        &c,
        "SELECT count(*) FROM p3_events WHERE workflow_id = $1 AND event_type = 'WORKFLOW_FINALIZED'",
        &[&wf],
    )
    .await;
    assert_eq!(
        wf_finished_events, 1,
        "exactly one WORKFLOW_FINALIZED event must be recorded"
    );
    let outbox_before: i64 = count(&c, "SELECT count(*) FROM p3_outbox WHERE envelope_json::text::jsonb ->> 'task_id' = $1 OR envelope_json::text LIKE $2", &[&task_id, &format!("%{wf}%")]).await;
    assert!(
        outbox_before >= 2,
        "result + workflow finalize outbox rows expected, got {outbox_before}"
    );
    let outbox_records = store.list_outbox().await.expect("list_outbox");
    assert!(
        outbox_records
            .iter()
            .any(|o| o.subject.contains("result") && o.envelope.to_string().contains(&task_id)),
        "outbox must include the result event"
    );
    assert!(
        outbox_records
            .iter()
            .any(|o| o.subject.contains("workflow") && o.envelope.to_string().contains(&wf)),
        "outbox must include the workflow-finalized event"
    );

    // (6) duplicate same-token commit -> Duplicate, no additional rows/events/outbox.
    let counts_before = (
        results_for(&c, &task_id).await,
        effects_for(&c, &task_id).await,
        // Scoped to this task/workflow: a global outbox count is racy against
        // parallel tests committing results.
        count(
            &c,
            "SELECT count(*) FROM p3_outbox WHERE envelope_json::text LIKE $1 OR envelope_json::text LIKE $2",
            &[&format!("%{task_id}%"), &format!("%{wf}%")],
        )
        .await,
        count(
            &c,
            "SELECT count(*) FROM p3_events WHERE task_id = $1",
            &[&task_id],
        )
        .await,
        count(
            &c,
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&wf],
        )
        .await,
    );
    let dup = store
        .commit_result_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &output,
            Some(&final_effect_payload),
        )
        .await
        .expect("duplicate same-token result commit should return Duplicate");
    assert!(dup.is_duplicate(), "expected Duplicate, got {dup:?}");
    assert_eq!(dup.receipt().fencing_token, new.fencing_token);
    assert_eq!(dup.receipt().output_digest, od);
    assert_eq!(dup.receipt().effect_id, receipt.effect_id);
    let counts_after = (
        results_for(&c, &task_id).await,
        effects_for(&c, &task_id).await,
        // Scoped to this task/workflow: a global outbox count is racy against
        // parallel tests committing results.
        count(
            &c,
            "SELECT count(*) FROM p3_outbox WHERE envelope_json::text LIKE $1 OR envelope_json::text LIKE $2",
            &[&format!("%{task_id}%"), &format!("%{wf}%")],
        )
        .await,
        count(
            &c,
            "SELECT count(*) FROM p3_events WHERE task_id = $1",
            &[&task_id],
        )
        .await,
        count(
            &c,
            "SELECT count(*) FROM p3_workflow_results WHERE workflow_id = $1",
            &[&wf],
        )
        .await,
    );
    assert_eq!(
        counts_before, counts_after,
        "duplicate commit must not add any rows/events/outbox rows"
    );

    // (7) same token, different output -> conflict/rejection, no extra rows.
    let mut tampered = output.clone();
    tampered["value"] = json!(output["value"].as_u64().unwrap().wrapping_add(1));
    let rj_before = rejections_for(&c, &task_id, "result_commit").await;
    let err = store
        .commit_result_fenced(
            &task_id,
            new.lease_id,
            "agent-new",
            "node-new",
            new.fencing_token,
            &tampered,
            None,
        )
        .await
        .expect_err("same token with different output must be rejected");
    assert!(
        matches!(
            err,
            StoreError::ResultConflict { .. } | StoreError::FencingRejected { .. }
        ),
        "expected ResultConflict/FencingRejected, got {err:?} ({err})"
    );
    assert_eq!(
        results_for(&c, &task_id).await,
        1,
        "conflicting result must not create another row"
    );
    assert!(
        rejections_for(&c, &task_id, "result_commit").await > rj_before,
        "conflicting result commit must be recorded"
    );
    let obj = c
        .query_one(
            "SELECT output_digest FROM p3_results WHERE task_id = $1",
            &[&task_id],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(
        obj, od,
        "the new owner's original result must remain the effective one"
    );

    // (8) old token retry after the new owner committed -> still rejected, one result.
    let err = store
        .commit_result_fenced(
            &task_id,
            old.lease_id,
            "agent-old",
            "node-old",
            old.fencing_token,
            &output,
            None,
        )
        .await
        .expect_err("old-token retry after commit must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(results_for(&c, &task_id).await, 1);
    assert_eq!(effects_for(&c, &task_id).await, 3);
    // Task terminal state unchanged.
    let t = store.get_task(&task_id).await.unwrap().unwrap();
    assert_eq!(t.status.as_str(), "SUCCEEDED");
    assert_eq!(t.fencing_token, new.fencing_token);
}

// ---------------------------------------------------------------------------
// F2: fencing tokens strictly increase across takeover chains and the counter
// never resets/regresses across migrate/health/expire/other task grants.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_strictly_increase_across_takeovers_and_counter_never_resets() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 1, 2).await;
    let task_id = task_ids[0].clone();
    let counter_before = counter_value(&c).await;

    let mut tokens: Vec<i64> = Vec::new();
    let mut prev: Option<p3_store::LeaseGrant> = None;
    for i in 0..4 {
        let owner = format!("agent-chain-{i}");
        let node = format!("node-chain-{i}");
        if prev.is_some() {
            // Wait for DB clock expiry of the previous short-TTL lease.
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        }
        let g = acquire_running_short(&store, &task_id, &owner, &node, 250).await;
        assert!(g.fencing_token > 0);
        if let Some(p) = &prev {
            assert!(
                g.fencing_token > p.fencing_token,
                "token must strictly increase: {} -> {}",
                p.fencing_token,
                g.fencing_token
            );
            assert_ne!(g.lease_id, p.lease_id, "each acquisition gets a new lease_id");
            assert_eq!(g.lease_generation, p.lease_generation + 1);
            assert_eq!(g.attempt, p.attempt + 1);
        }
        tokens.push(g.fencing_token);
        prev = Some(g);
    }
    assert!(
        tokens.windows(2).all(|w| w[0] < w[1]),
        "tokens must be strictly increasing: {tokens:?}"
    );
    let last = prev.clone().unwrap();
    let counter_after_chain = counter_value(&c).await;
    assert!(counter_after_chain >= last.fencing_token);
    assert!(
        counter_after_chain >= counter_before + 4,
        "counter must have advanced at least once per grant"
    );

    // Re-running migrate()/health() must never reset or regress the counter.
    // (Other tests may legitimately increment the shared counter in parallel,
    // so assert monotonic lower bounds and that the counter never drops below
    // any token issued in this test's takeover chain.)
    store.migrate().await.expect("idempotent migrate");
    store.health().await.expect("health");
    let counter_after_migrate = counter_value(&c).await;
    assert!(
        counter_after_migrate >= counter_after_chain && counter_after_migrate >= last.fencing_token,
        "migrate/health must not reset the fencing counter: before={counter_after_chain} after={counter_after_migrate} last_token={}",
        last.fencing_token
    );

    // expire_leases() must not reset the counter.
    let _ = store.expire_leases().await.expect("expire_leases");
    let counter_after_expire = counter_value(&c).await;
    assert!(
        counter_after_expire >= counter_after_migrate && counter_after_expire >= last.fencing_token,
        "expire_leases must not regress the counter: {counter_after_migrate} -> {counter_after_expire}"
    );

    // A fresh grant on the same task after expiry and on a brand-new task both
    // continue strictly above every token ever issued.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let next = store
        .acquire_lease(&task_id, "agent-after-migrate", "node-after-migrate", 3_000)
        .await
        .expect("acquire after expire/migrate");
    assert!(
        next.fencing_token > last.fencing_token,
        "token must keep increasing after migrate/expire"
    );
    let (wf2, ids2, _) = create_chain_workflow(&store, 1, 1).await;
    let _ = wf2;
    let other = store
        .acquire_lease(&ids2[0], "agent-other-task", "node-other-task", 3_000)
        .await
        .expect("acquire on new task");
    assert!(
        other.fencing_token > next.fencing_token,
        "tokens must be globally increasing across tasks"
    );
    let counter_final = counter_value(&c).await;
    assert!(counter_final >= other.fencing_token);
    let rows: i64 = count(&c, "SELECT count(*) FROM p3_fencing_counter", &[]).await;
    assert_eq!(rows, 1, "there must be exactly one fencing counter row");
}

// ---------------------------------------------------------------------------
// F3: commit_effect_fenced enforces owner/token/lease/DB-clock expiry, and
// effects are rejected once the task is terminal.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_gateway_enforces_fence_owner_expiry_and_terminal_state() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, payloads) = create_chain_workflow(&store, 1, 3).await;
    let task_id = task_ids[0].clone();
    let payload = payloads[0].clone();
    let output = execute_pure(&task_id, &payload);

    let g = acquire_running_short(&store, &task_id, "agent-fx", "node-fx", 400).await;
    let eff_payload = json!({"op": "charge", "amount": 42});

    // Wrong owner / token / lease / node are all rejected without inserting rows.
    let bad_cases: Vec<(&str, Uuid, &str, &str, i64)> = vec![
        (
            "wrong owner",
            g.lease_id,
            "agent-intruder",
            "node-fx",
            g.fencing_token,
        ),
        (
            "wrong node",
            g.lease_id,
            "agent-fx",
            "node-intruder",
            g.fencing_token,
        ),
        (
            "wrong lease",
            Uuid::new_v4(),
            "agent-fx",
            "node-fx",
            g.fencing_token,
        ),
        (
            "wrong token",
            g.lease_id,
            "agent-fx",
            "node-fx",
            g.fencing_token - 1,
        ),
    ];
    for (label, lease_id, owner, node, token) in &bad_cases {
        let err = store
            .commit_effect_fenced(
                &task_id,
                *lease_id,
                owner,
                node,
                *token,
                &uniq("fx-bad"),
                "charge",
                &eff_payload,
            )
            .await
            .expect_err(&format!("effect with {label} must be rejected"));
        assert!(
            err.is_fencing_rejected() || err.is_lease_lost(),
            "{label}: unexpected error: {err:?} ({err})"
        );
    }
    assert_eq!(
        effects_for(&c, &task_id).await,
        0,
        "rejected effects must not create rows"
    );
    assert!(
        rejections_for(&c, &task_id, "effect_commit").await >= bad_cases.len() as i64,
        "each rejected effect attempt must be recorded"
    );

    // Valid effect while the lease is live.
    let good_key = uniq("fx-good");
    let good = store
        .commit_effect_fenced(
            &task_id,
            g.lease_id,
            "agent-fx",
            "node-fx",
            g.fencing_token,
            &good_key,
            "charge",
            &eff_payload,
        )
        .await
        .expect("valid effect commit");
    assert!(good.is_committed());
    assert_eq!(effects_for(&c, &task_id).await, 1);

    // Let the short lease expire; same token's new effect must be rejected.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let db_now = store.db_now_ms().await.unwrap();
    assert!(db_now >= g.lease_until_ms);
    let err = store
        .commit_effect_fenced(
            &task_id,
            g.lease_id,
            "agent-fx",
            "node-fx",
            g.fencing_token,
            &uniq("fx-late"),
            "charge",
            &eff_payload,
        )
        .await
        .expect_err("effect after DB-clock expiry must be rejected");
    assert!(
        err.is_lease_expired() || err.is_lease_lost() || err.is_fencing_rejected(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        1,
        "expired-lease effect must not add a row"
    );

    // Takeover and commit result; then effects are rejected as terminal.
    let new = acquire_running_short(&store, &task_id, "agent-fx-new", "node-fx-new", 5_000).await;
    let committed = store
        .commit_result_fenced(
            &task_id,
            new.lease_id,
            "agent-fx-new",
            "node-fx-new",
            new.fencing_token,
            &output,
            None,
        )
        .await
        .expect("new owner commits result");
    assert!(committed.is_committed());
    let effects_after_commit = effects_for(&c, &task_id).await;
    let err = store
        .commit_effect_fenced(
            &task_id,
            new.lease_id,
            "agent-fx-new",
            "node-fx-new",
            new.fencing_token,
            &uniq("fx-terminal"),
            "charge",
            &eff_payload,
        )
        .await
        .expect_err("effect on terminal task must be rejected");
    assert!(
        err.is_task_terminal() || err.is_fencing_rejected() || err.is_lease_lost(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(
        effects_for(&c, &task_id).await,
        effects_after_commit,
        "terminal effect must not add a row"
    );
    // And the old token is still rejected after commit.
    let err = store
        .commit_effect_fenced(
            &task_id,
            g.lease_id,
            "agent-fx",
            "node-fx",
            g.fencing_token,
            &uniq("fx-old-late"),
            "charge",
            &eff_payload,
        )
        .await
        .expect_err("old-token effect after commit must be rejected");
    assert!(
        err.is_fencing_rejected() || err.is_lease_lost() || err.is_lease_expired() || err.is_task_terminal(),
        "unexpected error: {err:?} ({err})"
    );
    assert_eq!(effects_for(&c, &task_id).await, effects_after_commit);
}

// Silence unused-import warnings when helper tails change.
#[allow(dead_code)]
fn _uses(_: Option<CommitOutcome>, _: Option<EffectOutcome>, _: Option<StoreError>) {}
