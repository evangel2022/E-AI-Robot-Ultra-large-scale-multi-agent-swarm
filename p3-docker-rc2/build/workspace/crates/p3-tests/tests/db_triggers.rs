//! Adversarial DB-boundary tests: the PostgreSQL triggers are the *final*
//! fencing/immutability boundary, so these tests bypass the store entirely and
//! issue raw SQL against a real `p3test*` database. They prove that even a
//! caller that skips `PgStore` cannot:
//!   * regress a fencing token / lease generation,
//!   * insert a result or side effect with a stale/mismatched token (or after
//!     DB-clock lease expiry),
//!   * register a checkpoint with a wrong fence/version/input/workflow,
//!   * overwrite or delete a referenced checkpoint,
//!   * mutate append-only result/effect/event rows,
//!   * regress or reset the fencing counter.
//!
//! All tests are real-PostgreSQL integration tests (default DB
//! `p3test_tests`, guarded to `p3test*`). Run with:
//! `cargo test -p p3-tests --test db_triggers -- --test-threads=1`.

mod common;

use common::*;
use p3_core::{
    advance, canonical_json, execute_pure, initial_state, output_digest, state_digest, state_json,
};
use serde_json::json;
use tokio_postgres::Row;

fn expect_rejected<T: std::fmt::Debug>(res: Result<T, tokio_postgres::Error>, label: &str) -> String {
    match res {
        Ok(v) => panic!("{label}: expected rejection but succeeded with {v:?}"),
        Err(e) => db_err(&e),
    }
}

// ---------------------------------------------------------------------------
// 1. Task/lease guards: token & generation monotonicity, legal transitions.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_and_lease_guards_reject_token_regression_and_illegal_transitions() {
    let c = raw_client_with_schema().await;
    let payload = chain_payload(4, 3);
    let counter_before = counter_value(&c).await;

    // --- PENDING task: illegal transition and missing state_version bump ---
    let wf = uniq("wf");
    let pending = uniq("task");
    insert_workflow_row(&c, &wf, "RUNNING").await;
    insert_pending_task_row(&c, &wf, &pending, &payload).await;

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET status='RUNNING', state_version=state_version+1 WHERE task_id=$1",
            &[&pending],
        )
        .await,
        "PENDING -> RUNNING",
    );
    assert!(err.contains("illegal task transition"), "unexpected error: {err}");

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET status='CANCELLED' WHERE task_id=$1",
            &[&pending],
        )
        .await,
        "status change without state_version bump",
    );
    assert!(
        err.contains("requires state_version increase"),
        "unexpected error: {err}"
    );
    assert_eq!(read_task_row(&c, &pending).await.status, "PENDING");

    // --- RUNNING task with an ACTIVE lease ---
    let t1 = create_running_task(&c, &payload).await;

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET fencing_token = fencing_token - 1 WHERE task_id=$1",
            &[&t1.task_id],
        )
        .await,
        "fencing_token regression",
    );
    assert!(
        err.contains("fencing token regression"),
        "unexpected error: {err}"
    );

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET lease_generation = lease_generation - 1 WHERE task_id=$1",
            &[&t1.task_id],
        )
        .await,
        "lease_generation regression",
    );
    assert!(
        err.contains("lease_generation regression"),
        "unexpected error: {err}"
    );

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET status='PENDING', state_version=state_version+1 WHERE task_id=$1",
            &[&t1.task_id],
        )
        .await,
        "RUNNING -> PENDING",
    );
    assert!(err.contains("illegal task transition"), "unexpected error: {err}");

    // --- Lease guard: fence mismatch with task and non-positive TTL ---
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_leases SET fencing_token = fencing_token - 1 WHERE task_id=$1",
            &[&t1.task_id],
        )
        .await,
        "lease fencing_token mismatch",
    );
    assert!(err.contains("fence mismatch"), "unexpected error: {err}");

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_leases SET lease_generation = lease_generation - 1 WHERE task_id=$1",
            &[&t1.task_id],
        )
        .await,
        "lease generation mismatch",
    );
    assert!(err.contains("fence mismatch"), "unexpected error: {err}");

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_leases SET lease_until = acquired_at, updated_at = clock_timestamp() WHERE task_id=$1",
            &[&t1.task_id],
        )
        .await,
        "non-positive lease ttl",
    );
    assert!(err.contains("non-positive ttl"), "unexpected error: {err}");

    let err = expect_rejected(
        c.execute(
            "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, lease_generation,
                    fencing_token, state_version, heartbeat_at, attempt, status, acquired_at, updated_at)
             VALUES ($1, $2::text::uuid, 'ghost', 'ghost-node', clock_timestamp() + interval '5 seconds', 1, 1, 1,
                    clock_timestamp(), 1, 'ACTIVE', clock_timestamp(), clock_timestamp())",
            &[&uniq("no-such-task"), &uuid_str()],
        )
        .await,
        "lease for missing task",
    );
    assert!(
        err.contains("missing task") || err.contains("foreign key"),
        "unexpected error: {err}"
    );

    // Task fencing_token must be unchanged after all rejected updates.
    assert_eq!(
        read_task_row(&c, &t1.task_id).await.fencing_token,
        t1.fencing_token
    );

    // --- Takeover: strictly increasing token; old token cannot be written back ---
    let t2 = takeover_raw(&c, &t1, 30_000).await;
    assert!(
        t2.fencing_token > t1.fencing_token,
        "takeover token must strictly increase"
    );
    assert_eq!(t2.lease_generation, t1.lease_generation + 1);
    assert_eq!(t2.attempt, t1.attempt + 1);

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET fencing_token = $1 WHERE task_id=$2",
            &[&t1.fencing_token, &t2.task_id],
        )
        .await,
        "direct token regression to old token",
    );
    assert!(
        err.contains("fencing token regression"),
        "unexpected error: {err}"
    );
    let row = read_task_row(&c, &t2.task_id).await;
    assert_eq!(row.fencing_token, t2.fencing_token);
    assert_eq!(row.lease_generation, t2.lease_generation);

    // Old lease row is gone (takeover replaced it); re-inserting an old-token
    // lease must be rejected by the lease guard.
    let err = expect_rejected(
        c.execute(
            "INSERT INTO p3_leases (task_id, lease_id, lease_owner, owner_node_id, lease_until, lease_generation,
                    fencing_token, state_version, heartbeat_at, attempt, status, acquired_at, updated_at)
             VALUES ($1, $2::text::uuid, $3, $4, clock_timestamp() + interval '5 seconds', $5, $6, 1,
                    clock_timestamp(), $7, 'ACTIVE', clock_timestamp(), clock_timestamp())",
            &[
                &t1.task_id,
                &t1.lease_id,
                &t1.lease_owner,
                &t1.owner_node_id,
                &t1.lease_generation,
                &t1.fencing_token,
                &t1.attempt,
            ],
        )
        .await,
        "old-token lease re-insert",
    );
    assert!(err.contains("fence mismatch"), "unexpected error: {err}");

    // --- Terminal task is final ---
    c.execute(
        "UPDATE p3_tasks SET status='SUCCEEDED', state_version=state_version+1 WHERE task_id=$1",
        &[&t2.task_id],
    )
    .await
    .expect("RUNNING -> SUCCEEDED allowed");
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_tasks SET status='RUNNING', state_version=state_version+1 WHERE task_id=$1",
            &[&t2.task_id],
        )
        .await,
        "terminal task transition",
    );
    assert!(
        err.contains("terminal task") && err.contains("cannot transition"),
        "unexpected error: {err}"
    );

    // Counter never went backwards and is at least every token observed.
    let counter_after = counter_value(&c).await;
    assert!(
        counter_after >= t2.fencing_token,
        "counter {counter_after} < token {}",
        t2.fencing_token
    );
    assert!(
        counter_after >= counter_before,
        "counter regressed: {counter_before} -> {counter_after}"
    );
}

// ---------------------------------------------------------------------------
// 2. Fenced result boundary: stale/mismatched direct inserts rejected with no
//    row; DB-clock expiry enforced; valid new-token insert works exactly once.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn result_trigger_rejects_stale_token_mismatch_without_rows() {
    let c = raw_client_with_schema().await;
    let payload = chain_payload(5, 11);

    let t1 = create_running_task(&c, &payload).await;
    let t2 = takeover_raw(&c, &t1, 30_000).await;
    let out = execute_pure(&t2.task_id, &payload);

    // Sanity: request's stale owner description matches new task identity.
    assert_eq!(t2.task_id, t1.task_id);
    assert_ne!(t2.lease_id, t1.lease_id);
    assert_ne!(t2.fencing_token, t1.fencing_token);

    // (a) old token + old lease + old owner (the classic stale writer).
    let mut r = ResultRow::for_task(&t1, &out);
    let err = expect_rejected(insert_result_row(&c, &r).await, "stale old-token result");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");
    assert_eq!(
        count_for_task(&c, "p3_results", &t2.task_id).await,
        0,
        "stale result created a row"
    );
    assert_eq!(
        count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await,
        0,
        "stale result created an effect row"
    );

    // (b) old token with the *new* lease identity.
    r = ResultRow::for_task(&t2, &out);
    r.fencing_token = t1.fencing_token;
    let err = expect_rejected(insert_result_row(&c, &r).await, "old token with new lease");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_results", &t2.task_id).await, 0);

    // (c) current token but old lease_id.
    r = ResultRow::for_task(&t2, &out);
    r.lease_id = t1.lease_id.clone();
    let err = expect_rejected(insert_result_row(&c, &r).await, "current token, old lease_id");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");

    // (d) wrong owner agent.
    r = ResultRow::for_task(&t2, &out);
    r.agent_id = uniq("intruder-agent");
    let err = expect_rejected(insert_result_row(&c, &r).await, "wrong agent");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");

    // (e) wrong node.
    r = ResultRow::for_task(&t2, &out);
    r.node_id = uniq("intruder-node");
    let err = expect_rejected(insert_result_row(&c, &r).await, "wrong node");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");

    // (f) current token but wrong lease generation.
    r = ResultRow::for_task(&t2, &out);
    r.lease_generation = t1.lease_generation;
    let err = expect_rejected(insert_result_row(&c, &r).await, "wrong lease_generation");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");

    // (g) identity/input/workflow mismatches with an otherwise valid fence.
    r = ResultRow::for_task(&t2, &out);
    r.idempotency_key = uniq("wrong-key");
    let err = expect_rejected(insert_result_row(&c, &r).await, "idempotency key mismatch");
    assert!(
        err.contains("identity/input/workflow mismatch"),
        "unexpected error: {err}"
    );

    r = ResultRow::for_task(&t2, &out);
    r.input_digest = "0".repeat(64);
    let err = expect_rejected(insert_result_row(&c, &r).await, "input digest mismatch");
    assert!(
        err.contains("identity/input/workflow mismatch"),
        "unexpected error: {err}"
    );

    r = ResultRow::for_task(&t2, &out);
    r.workflow_id = uniq("wrong-wf");
    let err = expect_rejected(insert_result_row(&c, &r).await, "workflow mismatch");
    assert!(
        err.contains("identity/input/workflow mismatch"),
        "unexpected error: {err}"
    );

    // No rejected attempt left any row behind.
    assert_eq!(count_for_task(&c, "p3_results", &t2.task_id).await, 0);
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await, 0);

    // (h) result for a LEASED (not RUNNING) task is rejected.
    let l = create_running_task(&c, &payload).await;
    c.execute(
        "UPDATE p3_tasks SET status='LEASED', state_version=state_version+1 WHERE task_id=$1",
        &[&l.task_id],
    )
    .await
    .expect("RAW RUNNING -> LEASED");
    let l_out = execute_pure(&l.task_id, &payload);
    let err = expect_rejected(
        insert_result_row(&c, &ResultRow::for_task(&l, &l_out)).await,
        "result for LEASED task",
    );
    assert!(err.contains("non-RUNNING"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_results", &l.task_id).await, 0);

    // (i) the new owner's valid result commits and is effective.
    let row = insert_result_row(&c, &ResultRow::for_task(&t2, &out))
        .await
        .expect("valid new-token result must be accepted by the DB fence");
    assert_eq!(row.get::<_, i64>(0), t2.fencing_token);
    assert_eq!(count_for_task(&c, "p3_results", &t2.task_id).await, 1);

    // (j) duplicate same-token result cannot create a second row.
    let err = expect_rejected(
        insert_result_row(&c, &ResultRow::for_task(&t2, &out)).await,
        "duplicate result insert",
    );
    assert!(
        err.contains("duplicate key") || err.to_lowercase().contains("unique"),
        "expected unique/PK violation, got: {err}"
    );
    assert_eq!(count_for_task(&c, "p3_results", &t2.task_id).await, 1);

    // (k) results are append-only (UPDATE and DELETE rejected).
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_results SET output_digest = $1 WHERE task_id = $2",
            &[&"f".repeat(64), &t2.task_id],
        )
        .await,
        "UPDATE p3_results",
    );
    assert!(err.contains("append-only"), "unexpected error: {err}");
    let err = expect_rejected(
        c.execute("DELETE FROM p3_results WHERE task_id = $1", &[&t2.task_id])
            .await,
        "DELETE p3_results",
    );
    assert!(err.contains("append-only"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_results", &t2.task_id).await, 1);
}

// ---------------------------------------------------------------------------
// 3. DB-clock expiry is authoritative for results and effects.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn result_and_effect_triggers_enforce_db_clock_expiry() {
    let c = raw_client_with_schema().await;
    let payload = chain_payload(4, 17);

    // Lease was acquired/expired purely by DB clock (acquired 2s ago, until 1s ago).
    let t = create_running_task_expired(&c, &payload).await;
    let out = execute_pure(&t.task_id, &payload);

    let err = expect_rejected(
        insert_result_row(&c, &ResultRow::for_task(&t, &out)).await,
        "expired-lease result",
    );
    assert!(err.contains("lease expired"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_results", &t.task_id).await, 0);

    let e = EffectRow::for_task(&t, &uniq("expired-effect"), &json!({"op": "charge"}));
    let err = expect_rejected(insert_effect_row(&c, &e).await, "expired-lease effect");
    assert!(err.contains("lease expired"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t.task_id).await, 0);

    // Same for a LEASED task (effect is allowed while LEASED only when the lease is live).
    let leased = create_running_task_with_ttl(&c, &payload, 30_000).await;
    c.execute(
        "UPDATE p3_tasks SET status='LEASED', state_version=state_version+1 WHERE task_id=$1",
        &[&leased.task_id],
    )
    .await
    .expect("RAW RUNNING -> LEASED");
    let live_effect = EffectRow::for_task(&leased, &uniq("leased-effect"), &json!({"op": "ok"}));
    insert_effect_row(&c, &live_effect)
        .await
        .expect("effect with live lease on LEASED task should be allowed");
    assert_eq!(
        count_for_task(&c, "p3_side_effect_ledger", &leased.task_id).await,
        1
    );

    // A result for a LEASED task is rejected even though the lease is live.
    let l_out = execute_pure(&leased.task_id, &payload);
    let err = expect_rejected(
        insert_result_row(&c, &ResultRow::for_task(&leased, &l_out)).await,
        "result for LEASED live task",
    );
    assert!(err.contains("non-RUNNING"), "unexpected error: {err}");
}

// ---------------------------------------------------------------------------
// 4. Fenced side-effect ledger: stale token, terminal task, append-only.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_trigger_rejects_stale_token_terminal_task_and_is_append_only() {
    let c = raw_client_with_schema().await;
    let payload = chain_payload(5, 29);

    let t1 = create_running_task(&c, &payload).await;
    let t2 = takeover_raw(&c, &t1, 30_000).await;
    let effect_payload = json!({"op": "email", "to": "ops@example.test", "seq": 1});

    // (a) stale old-token effect.
    let mut e_old = EffectRow::for_task(&t1, &uniq("effect-old"), &effect_payload);
    let err = expect_rejected(insert_effect_row(&c, &e_old).await, "stale effect");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await, 0);

    // (b) old token, new lease identity.
    e_old = EffectRow::for_task(&t2, &uniq("effect-old2"), &effect_payload);
    e_old.fencing_token = t1.fencing_token;
    e_old.lease_generation = t1.lease_generation;
    let err = expect_rejected(
        insert_effect_row(&c, &e_old).await,
        "old-token effect on new lease",
    );
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");

    // (c) wrong owner on an otherwise valid fence.
    let mut e_wrong = EffectRow::for_task(&t2, &uniq("effect-wrong-owner"), &effect_payload);
    e_wrong.lease_owner = uniq("intruder");
    let err = expect_rejected(insert_effect_row(&c, &e_wrong).await, "wrong-owner effect");
    assert!(err.contains("p3_fencing_rejected"), "unexpected error: {err}");
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await, 0);

    // (d) valid new-token effect is accepted.
    let key = uniq("effect-key");
    let e = EffectRow::for_task(&t2, &key, &effect_payload);
    insert_effect_row(&c, &e).await.expect("valid new-token effect");
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await, 1);

    // (e) same idempotency key with a different effect id is a unique conflict (no second row).
    let mut dup = EffectRow::for_task(&t2, &key, &effect_payload);
    dup.effect_id = uuid_str();
    let err = expect_rejected(insert_effect_row(&c, &dup).await, "duplicate effect key");
    assert!(
        err.contains("duplicate key") || err.to_lowercase().contains("unique"),
        "expected unique violation, got: {err}"
    );
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await, 1);

    // (f) effects/rows are append-only.
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_side_effect_ledger SET payload_digest = 'x' WHERE idempotency_key = $1",
            &[&key],
        )
        .await,
        "UPDATE effect",
    );
    assert!(err.contains("append-only"), "unexpected error: {err}");
    let err = expect_rejected(
        c.execute(
            "DELETE FROM p3_side_effect_ledger WHERE idempotency_key = $1",
            &[&key],
        )
        .await,
        "DELETE effect",
    );
    assert!(err.contains("append-only"), "unexpected error: {err}");

    // (g) after the task is terminal, even a valid-fence effect is rejected.
    let out = execute_pure(&t2.task_id, &payload);
    insert_result_row(&c, &ResultRow::for_task(&t2, &out))
        .await
        .expect("commit result for t2");
    c.execute(
        "UPDATE p3_tasks SET status='SUCCEEDED', state_version=state_version+1, result_ref=$1 WHERE task_id=$2",
        &[&t2.task_id, &t2.task_id],
    )
    .await
    .expect("mark t2 SUCCEEDED");
    let late = EffectRow::for_task(&t2, &uniq("effect-late"), &effect_payload);
    let err = expect_rejected(insert_effect_row(&c, &late).await, "effect on terminal task");
    assert!(
        err.contains("terminal/non-active") || err.contains("p3_fencing_rejected"),
        "unexpected error: {err}"
    );
    assert_eq!(count_for_task(&c, "p3_side_effect_ledger", &t2.task_id).await, 1);
}

// ---------------------------------------------------------------------------
// 5. Checkpoint triggers: fence/version/input/workflow, immutability, cleanup.
// ---------------------------------------------------------------------------
struct CheckpointSpec<'a> {
    checkpoint_id: &'a str,
    version: i32,
    fencing_token: i64,
    lease_id: &'a str,
    source_node_id: &'a str,
    input_digest: &'a str,
    workflow_id: &'a str,
    state_digest: &'a str,
    executor_type: &'a str,
    executor_version: &'a str,
}

async fn insert_checkpoint_row(
    c: &tokio_postgres::Client,
    t: &RunningTask,
    s: &CheckpointSpec<'_>,
) -> Result<Row, tokio_postgres::Error> {
    c.query_one(
        "INSERT INTO p3_checkpoints (checkpoint_id, task_id, workflow_id, checkpoint_version, executor_type,
                executor_version, input_digest, state_digest, fencing_token, lease_id, source_node_id, resume_metadata)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::uuid, $11, '{}'::text::jsonb)
         RETURNING checkpoint_id::text",
        &[
            &s.checkpoint_id,
            &t.task_id,
            &s.workflow_id,
            &s.version,
            &s.executor_type,
            &s.executor_version,
            &s.input_digest,
            &s.state_digest,
            &s.fencing_token,
            &s.lease_id,
            &s.source_node_id,
        ],
    )
    .await
}

async fn insert_blob_row(
    c: &tokio_postgres::Client,
    checkpoint_id: &str,
    content: &str,
    sha: &str,
) -> Result<Row, tokio_postgres::Error> {
    c.query_one(
        "INSERT INTO p3_checkpoint_blobs (checkpoint_id, content, content_sha256)
         VALUES ($1::text::uuid, $2, $3) RETURNING checkpoint_id::text",
        &[&checkpoint_id, &content, &sha],
    )
    .await
}

async fn set_current_checkpoint(c: &tokio_postgres::Client, task_id: &str, cp: &str, version: i32) {
    c.execute(
        "UPDATE p3_tasks SET current_checkpoint_id = $1::text::uuid, current_checkpoint_version = $2,
                state_version = state_version + 1, updated_at = clock_timestamp() WHERE task_id = $3",
        &[&cp, &version, &task_id],
    )
    .await
    .expect("point task at current checkpoint");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_triggers_enforce_fence_version_and_immutability() {
    let c = raw_client_with_schema().await;
    let payload = chain_payload(6, 21);
    let t1 = create_running_task(&c, &payload).await;

    let state1 = advance(&t1.task_id, &payload, &initial_state(&t1.task_id, &payload));
    let state1_json = state_json(&state1);
    let sd1 = state_digest(&state1);
    let content1 = canonical_json(&state1_json);
    let cp1 = uuid_str();

    // --- valid checkpoint v1 + blob ---
    let s1 = CheckpointSpec {
        checkpoint_id: &cp1,
        version: 1,
        fencing_token: t1.fencing_token,
        lease_id: &t1.lease_id,
        source_node_id: &t1.owner_node_id,
        input_digest: &t1.input_digest,
        workflow_id: &t1.workflow_id,
        state_digest: &sd1,
        executor_type: p3_core::EXECUTOR_TYPE,
        executor_version: p3_core::EXECUTOR_VERSION,
    };
    insert_checkpoint_row(&c, &t1, &s1)
        .await
        .expect("valid checkpoint v1 must insert");
    insert_blob_row(&c, &cp1, &content1, &sd1)
        .await
        .expect("valid blob v1 must insert");
    set_current_checkpoint(&c, &t1.task_id, &cp1, 1).await;

    // --- version must be exactly current + 1 ---
    let cp_skip = uuid_str();
    let s_skip = CheckpointSpec {
        checkpoint_id: &cp_skip,
        version: 3,
        ..s1
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &t1, &s_skip).await,
        "checkpoint version skip 1->3",
    );
    assert!(err.contains("not next after"), "unexpected error: {err}");

    let cp_dup_ver = uuid_str();
    let s_dup = CheckpointSpec {
        checkpoint_id: &cp_dup_ver,
        version: 1,
        ..s1
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &t1, &s_dup).await,
        "duplicate checkpoint version 1",
    );
    assert!(err.contains("not next after"), "unexpected error: {err}");

    // Existing v1 row cannot be overwritten/regressed.
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_checkpoints SET checkpoint_version = 1, state_digest = $1 WHERE checkpoint_id = $2::text::uuid",
            &[&"f".repeat(64), &cp1],
        )
        .await,
        "UPDATE checkpoint row",
    );
    assert!(err.contains("immutable"), "unexpected error: {err}");

    // --- blob guard: digest must match metadata state_digest ---
    // (use a not-yet-used checkpoint id so the metadata lookup succeeds)
    let cp_badblob = uuid_str();
    let state2 = advance(&t1.task_id, &payload, &state1);
    let sd2 = state_digest(&state2);
    let s2_badblob = CheckpointSpec {
        checkpoint_id: &cp_badblob,
        version: 2,
        ..s1
    };
    insert_checkpoint_row(&c, &t1, &s2_badblob)
        .await
        .expect("checkpoint v2 (bad blob test)");
    let err = expect_rejected(
        insert_blob_row(&c, &cp_badblob, "{\"step\":99,\"value\":0}", &sd2).await,
        "blob digest mismatch",
    );
    assert!(err.contains("digest mismatch"), "unexpected error: {err}");
    // Blob for a missing checkpoint id is rejected too.
    let err = expect_rejected(
        insert_blob_row(&c, &uuid_str(), &content1, &sd1).await,
        "blob without metadata",
    );
    assert!(
        err.contains("without metadata") || err.contains("foreign key"),
        "unexpected error: {err}"
    );

    // --- wrong input_digest / workflow for v2 ---
    // Note: cp_badblob already occupies version 2 (no blob), and the task still
    // points at v1, so the next valid version is still 2 only for a fresh id.
    // Use a separate task for clean input/workflow mismatch checks.
    let p2 = chain_payload(6, 21);
    let w = create_running_task(&c, &p2).await;
    let w_state = advance(&w.task_id, &p2, &initial_state(&w.task_id, &p2));
    let w_sd = state_digest(&w_state);
    let wf_other = uniq("other-wf");
    insert_workflow_row(&c, &wf_other, "RUNNING").await;

    let cp_bad_in = uuid_str();
    let s_bad_in = CheckpointSpec {
        checkpoint_id: &cp_bad_in,
        version: 1,
        fencing_token: w.fencing_token,
        lease_id: &w.lease_id,
        source_node_id: &w.owner_node_id,
        input_digest: &"0".repeat(64),
        workflow_id: &w.workflow_id,
        state_digest: &w_sd,
        executor_type: p3_core::EXECUTOR_TYPE,
        executor_version: p3_core::EXECUTOR_VERSION,
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &w, &s_bad_in).await,
        "checkpoint input digest mismatch",
    );
    assert!(err.contains("input/workflow mismatch"), "unexpected error: {err}");

    let cp_bad_wf = uuid_str();
    let s_bad_wf = CheckpointSpec {
        checkpoint_id: &cp_bad_wf,
        workflow_id: &wf_other,
        ..s_bad_in
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &w, &s_bad_wf).await,
        "checkpoint workflow mismatch",
    );
    assert!(err.contains("input/workflow mismatch"), "unexpected error: {err}");

    // --- non-RUNNING task refuses checkpoints ---
    c.execute(
        "UPDATE p3_tasks SET status='LEASED', state_version=state_version+1 WHERE task_id=$1",
        &[&w.task_id],
    )
    .await
    .expect("RAW RUNNING -> LEASED");
    let cp_leased = uuid_str();
    let s_leased = CheckpointSpec {
        checkpoint_id: &cp_leased,
        input_digest: &w.input_digest,
        ..s_bad_in
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &w, &s_leased).await,
        "checkpoint for LEASED task",
    );
    assert!(err.contains("non-RUNNING"), "unexpected error: {err}");
    c.execute(
        "UPDATE p3_tasks SET status='RUNNING', state_version=state_version+1 WHERE task_id=$1",
        &[&w.task_id],
    )
    .await
    .expect("RAW LEASED -> RUNNING");

    // --- takeover: old-token checkpoint rejected, new-token checkpoint accepted ---
    let t2 = takeover_raw(&c, &t1, 30_000).await;
    let cp_old_token = uuid_str();
    let s_old = CheckpointSpec {
        checkpoint_id: &cp_old_token,
        version: 2,
        fencing_token: t1.fencing_token,
        lease_id: &t1.lease_id,
        source_node_id: &t1.owner_node_id,
        ..s1
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &t2, &s_old).await,
        "old-token checkpoint after takeover",
    );
    assert!(err.contains("fence mismatch"), "unexpected error: {err}");

    let cp_old_lease = uuid_str();
    let s_old_lease = CheckpointSpec {
        checkpoint_id: &cp_old_lease,
        version: 2,
        lease_id: &t1.lease_id,
        ..s1
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &t2, &s_old_lease).await,
        "old-lease checkpoint after takeover",
    );
    assert!(err.contains("fence mismatch"), "unexpected error: {err}");

    let cp_old_node = uuid_str();
    let s_old_node = CheckpointSpec {
        checkpoint_id: &cp_old_node,
        version: 2,
        source_node_id: &t1.owner_node_id,
        ..s1
    };
    let err = expect_rejected(
        insert_checkpoint_row(&c, &t2, &s_old_node).await,
        "old-node checkpoint after takeover",
    );
    assert!(err.contains("fence mismatch"), "unexpected error: {err}");

    assert_eq!(
        count_for_task(&c, "p3_checkpoints", &t1.task_id).await,
        2,
        "only v1 + bad-blob v2 should exist before takeover"
    );

    // Valid new-owner checkpoint v2 (state advanced one step) + blob.
    let cp2 = uuid_str();
    let s2_new = CheckpointSpec {
        checkpoint_id: &cp2,
        version: 2,
        fencing_token: t2.fencing_token,
        lease_id: &t2.lease_id,
        source_node_id: &t2.owner_node_id,
        input_digest: &t2.input_digest,
        workflow_id: &t2.workflow_id,
        state_digest: &sd2,
        executor_type: p3_core::EXECUTOR_TYPE,
        executor_version: p3_core::EXECUTOR_VERSION,
    };
    // Note: cp_badblob occupies (task, version 2)! The UNIQUE(task_id, version)
    // constraint must reject a second v2 row even with a valid fence.
    let err = expect_rejected(insert_checkpoint_row(&c, &t2, &s2_new).await, "second v2 row");
    assert!(
        err.contains("duplicate key") || err.to_lowercase().contains("unique"),
        "expected unique(task_id,version), got: {err}"
    );

    // The bad-blob v2 metadata row has no blob; delete it is blocked while the
    // task has an ACTIVE lease and is unreferenced -> active-lease guard.
    let err = expect_rejected(
        c.execute(
            "DELETE FROM p3_checkpoints WHERE checkpoint_id = $1::text::uuid",
            &[&cp_badblob],
        )
        .await,
        "delete unreferenced checkpoint with active lease",
    );
    assert!(err.contains("active lease"), "unexpected error: {err}");

    // Since version 2 is occupied by the blob-less row, a new owner can only
    // create v3 if the task's current version were 2; more importantly, the
    // current task still points at v1 and no higher version may be inserted.
    // Verify the higher-version overwrite attempt is blocked and v1 immutability
    // holds; then make cp_badblob current so a valid v3 can be added.
    set_current_checkpoint(&c, &t1.task_id, &cp_badblob, 2).await;
    let cp3 = uuid_str();
    let state3 = advance(&t2.task_id, &payload, &state2);
    let sd3 = state_digest(&state3);
    let content3 = canonical_json(&state_json(&state3));
    let s3 = CheckpointSpec {
        checkpoint_id: &cp3,
        version: 3,
        state_digest: &sd3,
        ..s2_new
    };
    insert_checkpoint_row(&c, &t2, &s3)
        .await
        .expect("new owner valid v3 (state advanced)");
    insert_blob_row(&c, &cp3, &content3, &sd3)
        .await
        .expect("valid blob v3");
    set_current_checkpoint(&c, &t1.task_id, &cp3, 3).await;

    // --- referenced current checkpoint cannot be deleted ---
    let err = expect_rejected(
        c.execute(
            "DELETE FROM p3_checkpoints WHERE checkpoint_id = $1::text::uuid",
            &[&cp3],
        )
        .await,
        "delete current referenced checkpoint",
    );
    assert!(
        err.contains("referenced by current task state"),
        "unexpected error: {err}"
    );

    // --- non-current checkpoint with an ACTIVE lease cannot be deleted ---
    let err = expect_rejected(
        c.execute(
            "DELETE FROM p3_checkpoints WHERE checkpoint_id = $1::text::uuid",
            &[&cp1],
        )
        .await,
        "delete non-current checkpoint under active lease",
    );
    assert!(err.contains("active lease"), "unexpected error: {err}");

    // --- tamper simulation: blob content can be changed (metadata stays) ---
    // Store-level `load_checkpoint` must fail closed on this (see store_checkpoint.rs).
    let tampered = "{\"step\":6,\"value\":0}";
    c.execute(
        "UPDATE p3_checkpoint_blobs SET content = $1 WHERE checkpoint_id = $2::text::uuid",
        &[&tampered, &cp3],
    )
    .await
    .expect("blob UPDATE is permitted so corruption can be simulated");
    let (content, sha): (String, String) = {
        let r = c
            .query_one(
                "SELECT content, content_sha256 FROM p3_checkpoint_blobs WHERE checkpoint_id = $1::text::uuid",
                &[&cp3],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1))
    };
    assert_eq!(content, tampered);
    assert_eq!(sha, sd3, "blob metadata digest unchanged by tamper");

    // --- cleanup of an unreferenced checkpoint is allowed once the lease ends ---
    c.execute(
        "UPDATE p3_leases SET status='EXPIRED', updated_at=clock_timestamp() WHERE task_id=$1",
        &[&t1.task_id],
    )
    .await
    .expect("expire lease for cleanup test");
    // Current cp3 remains protected even after lease expiry.
    let err = expect_rejected(
        c.execute(
            "DELETE FROM p3_checkpoints WHERE checkpoint_id = $1::text::uuid",
            &[&cp3],
        )
        .await,
        "delete current checkpoint after lease expiry",
    );
    assert!(
        err.contains("referenced by current task state"),
        "unexpected error: {err}"
    );
    // cp1 is unreferenced and the lease is no longer ACTIVE -> cleanup allowed.
    c.execute(
        "DELETE FROM p3_checkpoints WHERE checkpoint_id = $1::text::uuid",
        &[&cp1],
    )
    .await
    .expect("unreferenced checkpoint should be deletable when no lease is active");
    assert_eq!(
        count_for_task(&c, "p3_checkpoints", &t1.task_id).await,
        2,
        "cp2(bad blob) + cp3 remain"
    );
}

// ---------------------------------------------------------------------------
// 6. Workflow guard + single workflow-result row.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflow_guard_enforces_legal_transition_and_version_bump() {
    let c = raw_client_with_schema().await;
    let wf = uniq("wf-guard");
    insert_workflow_row(&c, &wf, "RUNNING").await;

    // Status change without a state_version bump is rejected.
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_workflows SET status='SUCCEEDED' WHERE workflow_id=$1",
            &[&wf],
        )
        .await,
        "workflow status change without version bump",
    );
    assert!(
        err.contains("needs state_version increase"),
        "unexpected error: {err}"
    );

    // Illegal transition RUNNING -> PENDING (even with a version bump).
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_workflows SET status='PENDING', state_version=state_version+1 WHERE workflow_id=$1",
            &[&wf],
        )
        .await,
        "workflow RUNNING -> PENDING",
    );
    assert!(
        err.contains("illegal workflow transition"),
        "unexpected error: {err}"
    );

    // Legal RUNNING -> SUCCEEDED with a version bump.
    c.execute(
        "UPDATE p3_workflows SET status='SUCCEEDED', state_version=state_version+1, finished_at=clock_timestamp() WHERE workflow_id=$1",
        &[&wf],
    )
    .await
    .expect("RUNNING -> SUCCEEDED must be allowed");
    // Terminal workflow cannot move again.
    let err = expect_rejected(
        c.execute(
            "UPDATE p3_workflows SET status='FAILED', state_version=state_version+1 WHERE workflow_id=$1",
            &[&wf],
        )
        .await,
        "workflow SUCCEEDED -> FAILED",
    );
    assert!(
        err.contains("illegal workflow transition"),
        "unexpected error: {err}"
    );

    // CHECK constraint rejects unknown statuses at insert time.
    let bad_wf = uniq("wf-bad-status");
    let err = expect_rejected(
        c.execute(
            "INSERT INTO p3_workflows (workflow_id, title, status) VALUES ($1, 'bad', 'PENDING')",
            &[&bad_wf],
        )
        .await,
        "workflow status PENDING at insert",
    );
    assert!(
        err.contains("check constraint") || err.contains("p3_workflows_status_check"),
        "unexpected error: {err}"
    );

    // p3_workflow_results: exactly one aggregate row per workflow (PK).
    let summary = json!({"ok": true}).to_string();
    c.execute(
        "INSERT INTO p3_workflow_results (workflow_id, status, task_count, succeeded_count, failed_count,
                cancelled_count, aggregate_digest, summary_json)
         VALUES ($1, 'SUCCEEDED', 1, 1, 0, 0, $2, $3::text::jsonb)",
        &[&wf, &"a".repeat(64), &summary],
    )
    .await
    .expect("insert workflow result row");
    let err = expect_rejected(
        c.execute(
            "INSERT INTO p3_workflow_results (workflow_id, status, task_count, succeeded_count, failed_count,
                    cancelled_count, aggregate_digest, summary_json)
             VALUES ($1, 'SUCCEEDED', 1, 1, 0, 0, $2, $3::text::jsonb)",
            &[&wf, &"a".repeat(64), &summary],
        )
        .await,
        "second workflow result row",
    );
    assert!(
        err.contains("duplicate key") || err.to_lowercase().contains("unique"),
        "expected PK violation, got: {err}"
    );
}

// ---------------------------------------------------------------------------
// 7. Fencing counter: never regresses, never resets, never deleted.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fencing_counter_cannot_regress_or_reset_via_direct_sql() {
    let c = raw_client_with_schema().await;
    let before = counter_value(&c).await;
    let token = next_fencing_token(&c).await;
    // Other test binaries/tests may increment the shared counter concurrently,
    // so assert monotonic ordering rather than an exact global value.
    assert!(
        token > before,
        "counter must strictly advance: {before} -> {token}"
    );
    assert!(token >= 1);

    let err = expect_rejected(
        c.execute(
            "UPDATE p3_fencing_counter SET value = value - 1 WHERE id = 1",
            &[],
        )
        .await,
        "counter decrement",
    );
    assert!(
        err.to_lowercase().contains("counter") || err.to_lowercase().contains("regress"),
        "expected counter-regression guard message, got: {err}"
    );

    let err = expect_rejected(
        c.execute("UPDATE p3_fencing_counter SET value = 0 WHERE id = 1", &[])
            .await,
        "counter reset to zero",
    );
    assert!(
        err.to_lowercase().contains("counter") || err.to_lowercase().contains("regress"),
        "expected counter-reset guard message, got: {err}"
    );

    let err = expect_rejected(
        c.execute("DELETE FROM p3_fencing_counter WHERE id = 1", &[])
            .await,
        "counter row deletion",
    );
    assert!(
        err.to_lowercase().contains("counter") || err.contains("cannot be deleted"),
        "expected counter-delete guard message, got: {err}"
    );

    let err = expect_rejected(
        c.execute("UPDATE p3_fencing_counter SET id = 2 WHERE id = 1", &[])
            .await,
        "counter id rewrite",
    );
    assert!(
        err.to_lowercase().contains("counter") || err.contains("cannot be deleted"),
        "expected counter guard message, got: {err}"
    );

    // Rejected writes must not lower the counter. Other tests may legitimately
    // increment the shared counter concurrently, so assert a lower bound and
    // strict progress on the next increment rather than an exact value.
    let after_rejected = counter_value(&c).await;
    assert!(
        after_rejected >= token,
        "counter must never go below the last issued token: {after_rejected} < {token}"
    );
    // Deleting then re-inserting 0 must not be possible: row still exists and
    // the next token continues strictly above every token ever issued.
    let after = next_fencing_token(&c).await;
    assert!(
        after > token,
        "next token must strictly increase: {token} -> {after}"
    );
}

// ---------------------------------------------------------------------------
// 8. Digest sanity for checkpoint content (pure; included here as context).
// ---------------------------------------------------------------------------
#[test]
fn checkpoint_blob_content_digest_matches_state_digest_formula() {
    let payload = json!({"steps": 4, "base": 7});
    let mut s = initial_state("blob-task", &payload);
    for _ in 0..3 {
        s = advance("blob-task", &payload, &s);
    }
    let content = canonical_json(&state_json(&s));
    assert_eq!(state_digest(&s), p3_core::sha256_hex(content.as_bytes()));
    let out = execute_pure("blob-task", &payload);
    assert_eq!(out["input_digest"], json!(p3_core::input_digest(&payload)));
    assert_eq!(output_digest(&out).len(), 64);
}
