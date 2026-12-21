//! p3-store integration tests against the isolated `p3test` database
//! (override with `P3_STORE_TEST_DSN` -> a `p3test*` clone).
//!
//! Tests in this binary are serialized with a process-wide async mutex because
//! each test starts from a freshly reset P3 schema (`reset_database`, which the
//! guard only permits on `p3test*`). They never touch p1swarm/p2swarm/
//! p2control/p3swarm/p3ha.

use std::time::Duration;

use futures_util::future::join_all;
use p3_store::*;
use serde_json::{json, Value};
use uuid::Uuid;

const DEFAULT_TEST_DSN: &str = "postgres://p1@127.0.0.1:55432/p3test?sslmode=disable";

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialize tests + start from a clean p3test schema. The returned guard must
/// be held for the duration of the test.
async fn fresh_store() -> (PgStore, tokio::sync::MutexGuard<'static, ()>) {
    let guard = TEST_LOCK.lock().await;
    let dsn = std::env::var("P3_STORE_TEST_DSN").unwrap_or_else(|_| DEFAULT_TEST_DSN.to_owned());
    let store = PgStore::connect(&dsn).expect("connect p3test");
    store.migrate().await.expect("migrate");
    store.reset_database().await.expect("reset_database(p3test)");
    (store, guard)
}

fn payload(steps: u64) -> Value {
    json!({ "steps": steps, "base": 11, "step_delay_ms": 0 })
}

fn state_at(task_id: &str, payload: &Value, k: u64) -> Value {
    let mut s = p3_core::initial_state(task_id, payload);
    while s.step < k {
        s = p3_core::advance(task_id, payload, &s);
    }
    p3_core::state_json(&s)
}

fn final_output(task_id: &str, payload: &Value) -> Value {
    p3_core::execute_pure(task_id, payload)
}

async fn create_single(store: &PgStore, wf: &str, task: &str, steps: u64) -> Value {
    let p = payload(steps);
    store
        .create_workflow(wf, "store test workflow", &[TaskSpec::new(task, p.clone())])
        .await
        .expect("create_workflow");
    p
}

async fn count_events(store: &PgStore, task_id: &str, event_type: &str) -> usize {
    store
        .list_events_for_task(task_id)
        .await
        .expect("list events")
        .iter()
        .filter(|e| e.event_type == event_type)
        .count()
}

async fn count_workflow_events(store: &PgStore, workflow_id: &str, event_type: &str) -> usize {
    store
        .list_events_for_workflow(workflow_id)
        .await
        .expect("list workflow events")
        .iter()
        .filter(|e| e.event_type == event_type)
        .count()
}

async fn count_rejections(store: &PgStore, task_id: &str, op: &str, reason: &str) -> usize {
    store
        .list_rejections_for_task(task_id)
        .await
        .expect("list rejections")
        .iter()
        .filter(|r| r.operation == op && r.reason == reason)
        .count()
}

fn db_msg(err: &p3_store::tokio_postgres::Error) -> String {
    err.as_db_error()
        .map(|d| d.message().to_owned())
        .unwrap_or_else(|| err.to_string())
}

// ===========================================================================
// 1. Acquire: first grant, held conflict, terminal task, missing task
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acquire_grant_conflict_terminal_and_missing() {
    let (store, _guard) = fresh_store().await;
    store
        .create_workflow(
            "wf-acq",
            "acquire",
            &[TaskSpec::new("t1", payload(3)), TaskSpec::new("t2", payload(2))],
        )
        .await
        .unwrap();

    let g = store
        .acquire_lease("t1", "agent-1", "node-1", 2000)
        .await
        .unwrap();
    assert_eq!(g.task_id, "t1");
    assert_eq!(g.workflow_id, "wf-acq");
    assert_eq!(g.lease_owner, "agent-1");
    assert_eq!(g.owner_node_id, "node-1");
    assert_eq!(g.status, p3_core::TaskStatus::Leased);
    assert_eq!(g.lease_status, "ACTIVE");
    assert_eq!(
        g.fencing_token, 1,
        "fresh database counter starts at 0 -> first token 1"
    );
    assert_eq!(g.lease_generation, 1);
    assert_eq!(g.attempt, 1);
    assert_eq!(g.state_version, 2, "PENDING -> LEASED increments state_version");
    assert_eq!(g.ttl_ms, 2000);
    assert_eq!(g.lease_until_ms - g.acquired_at_ms, 2000);
    assert!(g.lease_until_ms > g.acquired_at_ms);
    assert!(g.is_active);
    assert!(!g.is_expired);
    assert_ne!(g.lease_id, Uuid::nil());

    // DB-time fields are epoch milliseconds (sane range: 2020..2100).
    let db_now = store.db_now_ms().await.unwrap();
    assert!(g.acquired_at_ms > 1_577_836_800_000);
    assert!((g.acquired_at_ms - db_now).abs() < 2_000);
    assert!(g.lease_until_ms <= db_now + 2_000 + 50);

    let events = store.list_events_for_task("t1").await.unwrap();
    let acq: Vec<_> = events.iter().filter(|e| e.event_type == EVENT_ACQUIRED).collect();
    assert_eq!(acq.len(), 1);
    assert_eq!(count_events(&store, "t1", EVENT_TAKEOVER).await, 0);
    let ev = acq[0];
    assert_eq!(ev.lease_id, Some(g.lease_id));
    assert_eq!(ev.lease_owner.as_deref(), Some("agent-1"));
    assert_eq!(ev.node_id.as_deref(), Some("node-1"));
    assert_eq!(ev.fencing_token, Some(g.fencing_token));
    assert_eq!(ev.lease_generation, Some(g.lease_generation));
    assert_eq!(ev.detail["ttl_ms"], json!(2000));
    assert_eq!(ev.detail["takeover"], json!(false));
    assert_eq!(ev.detail["lease_until_ms"], json!(g.lease_until_ms));
    assert_eq!(ev.detail["previous_fencing_token"], Value::Null);

    // A second acquirer while the lease is live -> LeaseHeld + recorded rejection.
    let err = store
        .acquire_lease("t1", "agent-2", "node-2", 2000)
        .await
        .expect_err("lease is held");
    assert!(err.is_lease_held(), "expected LeaseHeld, got {err:?}");
    assert!(!err.is_lease_lost());
    match &err {
        StoreError::LeaseHeld { task_id, owner, .. } => {
            assert_eq!(task_id, "t1");
            assert_eq!(owner.as_deref(), Some("agent-1"));
        }
        other => panic!("unexpected error {other:?}"),
    }
    assert_eq!(count_rejections(&store, "t1", "acquire", "lease_held").await, 1);
    let rej = store.list_rejections_for_task("t1").await.unwrap();
    let held = rej
        .iter()
        .find(|r| r.operation == "acquire" && r.reason == "lease_held")
        .unwrap();
    assert_eq!(held.lease_owner.as_deref(), Some("agent-2"));
    assert_eq!(held.detail["holder"]["lease_owner"], json!("agent-1"));
    assert_eq!(held.detail["holder"]["fencing_token"], json!(g.fencing_token));
    assert!(held.detail["holder"]["lease_until_ms"].is_i64());

    // Owner still intact after losers.
    let cur = store.get_lease("t1").await.unwrap().unwrap();
    assert_eq!(cur.lease_owner, "agent-1");
    assert_eq!(cur.lease_id, g.lease_id);

    // Complete t2, then acquire on a terminal task -> TaskTerminal + rejection.
    let g2 = store
        .acquire_lease("t2", "agent-1", "node-1", 2000)
        .await
        .unwrap();
    let g2 = store
        .mark_running("t2", g2.lease_id, "agent-1", "node-1", g2.fencing_token)
        .await
        .unwrap();
    let out = final_output("t2", &payload(2));
    let c = store
        .commit_result_fenced(
            "t2",
            g2.lease_id,
            "agent-1",
            "node-1",
            g2.fencing_token,
            &out,
            None,
        )
        .await
        .unwrap();
    assert!(c.is_committed());
    let err = store
        .acquire_lease("t2", "agent-9", "node-9", 2000)
        .await
        .expect_err("terminal task cannot be acquired");
    assert!(matches!(err, StoreError::TaskTerminal { .. }), "got {err:?}");
    assert!(err.is_task_terminal());
    assert_eq!(
        count_rejections(&store, "t2", "acquire", "task_terminal").await,
        1
    );

    // Missing task.
    let err = store
        .acquire_lease("nope", "agent-1", "node-1", 2000)
        .await
        .unwrap_err();
    assert!(err.is_not_found(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "nope", "acquire", "task_not_found").await,
        1
    );

    // Invalid TTL is rejected before touching the DB.
    let err = store
        .acquire_lease("t1", "agent-1", "node-1", 0)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "got {err:?}");
    let err = store
        .acquire_lease("t1", "agent-1", "node-1", 3_600_001)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "got {err:?}");

    // Counter == max token (invariant at quiescence).
    let client = store.pool().get().await.unwrap();
    let counter: i64 = client
        .query_one("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let max_lease: i64 = client
        .query_one("SELECT COALESCE(max(fencing_token), 0) FROM p3_leases", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let max_task: i64 = client
        .query_one("SELECT COALESCE(max(fencing_token), 0) FROM p3_tasks", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(counter, 2, "t1 + t2 leased => counter 2");
    assert_eq!(max_lease, counter);
    assert_eq!(max_task, counter);
}

// ===========================================================================
// 2. F01: concurrent acquires -> exactly one winner per round, monotonic tokens
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_acquire_exactly_one_winner_and_monotonic_tokens() {
    let (store, _guard) = fresh_store().await;
    let _p = create_single(&store, "wf-f01", "t-f01", 2).await;

    let mut winners: Vec<LeaseGrant> = Vec::new();
    let mut total_conflicts = 0usize;

    // Round 1: 24 concurrent acquirers on a PENDING task, short TTL.
    let futs = (0..24).map(|i| {
        let s = store.clone();
        async move {
            s.acquire_lease("t-f01", &format!("agent-{i}"), &format!("node-{i}"), 140)
                .await
        }
    });
    let results = join_all(futs).await;
    let mut ok = Vec::new();
    let mut held = 0usize;
    for r in results {
        match r {
            Ok(g) => ok.push(g),
            Err(e) if e.is_lease_held() => held += 1,
            Err(e) => panic!("unexpected acquire error: {e:?}"),
        }
    }
    assert_eq!(ok.len(), 1, "exactly one concurrent acquirer must win");
    assert_eq!(held, 23, "all other acquirers must get LeaseHeld");
    total_conflicts += held;
    winners.push(ok[0].clone());
    assert_eq!(ok[0].fencing_token, 1);
    assert_eq!(ok[0].attempt, 1);
    assert_eq!(ok[0].lease_generation, 1);

    // No duplicate ownership: exactly one lease row, ACTIVE for the winner.
    let leases = store.list_leases().await.unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].lease_owner, ok[0].lease_owner);
    assert_eq!(leases[0].lease_id, ok[0].lease_id);
    assert_eq!(
        store
            .active_leases_for_node(&ok[0].owner_node_id)
            .await
            .unwrap()
            .len(),
        1
    );
    // Every held loser has a rejection row.
    assert_eq!(
        store
            .list_rejections()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.operation == "acquire" && r.reason == "lease_held")
            .count(),
        23
    );

    // Rounds 2 & 3: wait for DB-clock expiry, then race again -> takeover with
    // a strictly higher token each time.
    for round in 0..2 {
        tokio::time::sleep(Duration::from_millis(180)).await;
        let n = if round == 0 { 16 } else { 8 };
        let futs = (0..n).map(|i| {
            let s = store.clone();
            async move {
                s.acquire_lease(
                    "t-f01",
                    &format!("round{round}-agent-{i}"),
                    &format!("round{round}-node-{i}"),
                    140,
                )
                .await
            }
        });
        let results = join_all(futs).await;
        let mut ok = Vec::new();
        let mut held = 0usize;
        for r in results {
            match r {
                Ok(g) => ok.push(g),
                Err(e) if e.is_lease_held() => held += 1,
                Err(e) => panic!("unexpected acquire error in round {round}: {e:?}"),
            }
        }
        assert_eq!(ok.len(), 1, "round {round}: exactly one winner");
        assert_eq!(held, n - 1, "round {round}: losers must get LeaseHeld");
        total_conflicts += held;
        winners.push(ok[0].clone());
    }

    let tokens: Vec<i64> = winners.iter().map(|g| g.fencing_token).collect();
    assert_eq!(tokens, vec![1, 2, 3], "tokens strictly increase across takeovers");
    for w in winners.windows(2) {
        assert!(w[1].fencing_token > w[0].fencing_token);
        assert!(w[1].lease_generation > w[0].lease_generation);
        assert_eq!(w[1].attempt, w[0].attempt + 1);
        assert_ne!(w[1].lease_id, w[0].lease_id);
    }
    assert_eq!(total_conflicts, 23 + 15 + 7);

    // Events: one ACQUIRED, two TAKEOVER, each with previous owner/token.
    let events = store.list_events_for_task("t-f01").await.unwrap();
    let acq: Vec<_> = events.iter().filter(|e| e.event_type == EVENT_ACQUIRED).collect();
    let take: Vec<_> = events.iter().filter(|e| e.event_type == EVENT_TAKEOVER).collect();
    assert_eq!(acq.len(), 1);
    assert_eq!(take.len(), 2);
    assert_eq!(take[0].detail["takeover"], json!(true));
    assert_eq!(take[0].detail["previous_fencing_token"], json!(1));
    assert_eq!(take[0].fencing_token, Some(2));
    assert_eq!(take[1].detail["previous_fencing_token"], json!(2));
    assert_eq!(take[1].fencing_token, Some(3));
    assert_eq!(take[1].detail["previous_owner"], json!(winners[1].lease_owner));

    // Counter and uniqueness invariants.
    let client = store.pool().get().await.unwrap();
    let counter: i64 = client
        .query_one("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(counter, 3);
    let dup_tokens: i64 = client
        .query_one(
            "SELECT count(*) FROM (SELECT fencing_token FROM p3_leases GROUP BY 1 HAVING count(*) > 1) x",
            &[],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(dup_tokens, 0);
    assert_eq!(store.get_lease("t-f01").await.unwrap().unwrap().fencing_token, 3);
    assert_eq!(store.get_task("t-f01").await.unwrap().unwrap().fencing_token, 3);
}

// ===========================================================================
// 3. Renew: success, DB-time extension, strict owner/lease/token checks
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renew_success_and_strict_owner_checks() {
    let (store, _guard) = fresh_store().await;
    let _p = create_single(&store, "wf-renew", "t-renew", 4).await;
    let g = store
        .acquire_lease("t-renew", "agent-1", "node-1", 1500)
        .await
        .unwrap();
    let g = store
        .mark_running("t-renew", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();
    let before = store.get_lease("t-renew").await.unwrap().unwrap();

    tokio::time::sleep(Duration::from_millis(40)).await;
    let db_now_before = store.db_now_ms().await.unwrap();
    let r = store
        .renew_lease("t-renew", g.lease_id, "agent-1", "node-1", g.fencing_token, 1800)
        .await
        .unwrap();
    assert_eq!(r.lease_id, g.lease_id);
    assert_eq!(r.fencing_token, g.fencing_token);
    assert_eq!(r.lease_owner, "agent-1");
    assert!(
        r.lease_until_ms >= db_now_before + 1800,
        "renew sets lease_until = DB now + ttl (got {} vs now {} + 1800)",
        r.lease_until_ms,
        db_now_before
    );
    assert!(
        r.lease_until_ms > before.lease_until_ms,
        "renew extends past the previous lease_until"
    );
    assert!(
        r.lease_until_ms - r.acquired_at_ms >= 1800,
        "effective ttl includes requested ttl"
    );
    assert!(r.heartbeat_at_ms >= before.heartbeat_at_ms);
    assert!(r.lease_state_version > before.lease_state_version);
    assert_eq!(
        r.state_version, g.state_version,
        "renew must not change task state_version"
    );
    assert!(r.is_active);
    assert_eq!(count_events(&store, "t-renew", EVENT_RENEWED).await, 1);
    let renewed = store
        .list_events_for_task("t-renew")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_RENEWED)
        .unwrap();
    assert_eq!(renewed.detail["lease_until_ms"], json!(r.lease_until_ms));
    assert_eq!(renewed.detail["ttl_ms"], json!(1800));
    assert_eq!(renewed.fencing_token, Some(g.fencing_token));

    // Wrong token -> FencingRejected stale_fencing_token.
    let err = store
        .renew_lease(
            "t-renew",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token + 7,
            1500,
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert!(err.is_lease_lost());
    assert_eq!(err.reason(), Some("stale_fencing_token"));
    assert_eq!(
        count_rejections(&store, "t-renew", "renew", "stale_fencing_token").await,
        1
    );

    // Wrong lease_id (valid token) -> LeaseLost lease_id_mismatch.
    let err = store
        .renew_lease(
            "t-renew",
            Uuid::new_v4(),
            "agent-1",
            "node-1",
            g.fencing_token,
            1500,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, StoreError::LeaseLost { reason, .. } if reason == "lease_id_mismatch"),
        "got {err:?}"
    );
    assert_eq!(
        count_rejections(&store, "t-renew", "renew", "lease_id_mismatch").await,
        1
    );

    // Wrong owner / node -> LeaseLost owner_mismatch / node_mismatch.
    let err = store
        .renew_lease("t-renew", g.lease_id, "agent-X", "node-1", g.fencing_token, 1500)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, StoreError::LeaseLost { reason, .. } if reason == "owner_mismatch"),
        "got {err:?}"
    );
    let err = store
        .renew_lease("t-renew", g.lease_id, "agent-1", "node-X", g.fencing_token, 1500)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, StoreError::LeaseLost { reason, .. } if reason == "node_mismatch"),
        "got {err:?}"
    );
    assert_eq!(
        count_rejections(&store, "t-renew", "renew", "owner_mismatch").await,
        1
    );
    assert_eq!(
        count_rejections(&store, "t-renew", "renew", "node_mismatch").await,
        1
    );

    // Rejections never modified the lease: current owner still valid.
    let after = store.get_lease("t-renew").await.unwrap().unwrap();
    assert_eq!(after.lease_owner, "agent-1");
    assert_eq!(after.lease_until_ms, r.lease_until_ms);
    let r2 = store
        .renew_lease("t-renew", g.lease_id, "agent-1", "node-1", g.fencing_token, 1800)
        .await
        .unwrap();
    assert!(r2.lease_until_ms >= r.lease_until_ms);
    assert_eq!(r2.lease_id, r.lease_id);
    assert_eq!(count_events(&store, "t-renew", EVENT_RENEWED).await, 2);

    // Lease still held -> another owner cannot acquire.
    let err = store
        .acquire_lease("t-renew", "agent-2", "node-2", 1000)
        .await
        .unwrap_err();
    assert!(err.is_lease_held());
}

// ===========================================================================
// 4. F03/F04/F05: expiry, takeover, old-token renew/mark_running/fail/commit
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_takeover_and_old_token_never_commits() {
    let (store, _guard) = fresh_store().await;
    let p = create_single(&store, "wf-take", "t-take", 3).await;

    let a1 = store
        .acquire_lease("t-take", "agent-a", "node-a", 80)
        .await
        .unwrap();
    let a1 = store
        .mark_running("t-take", a1.lease_id, "agent-a", "node-a", a1.fencing_token)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(130)).await;

    // DB-clock expiry: renewal after lease_until is rejected (not extended).
    let err = store
        .renew_lease("t-take", a1.lease_id, "agent-a", "node-a", a1.fencing_token, 2000)
        .await
        .unwrap_err();
    assert!(err.is_lease_expired(), "got {err:?}");
    assert!(err.is_lease_lost());
    match &err {
        StoreError::LeaseExpired {
            lease_until_ms,
            now_ms,
            ..
        } => {
            assert_eq!(*lease_until_ms, a1.lease_until_ms);
            assert!(now_ms >= lease_until_ms);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        count_rejections(&store, "t-take", "renew", "lease_expired").await,
        1
    );
    // The failed renew did not change the lease timestamp.
    let stale_lease = store.get_lease("t-take").await.unwrap().unwrap();
    assert_eq!(stale_lease.lease_owner, "agent-a");
    assert_eq!(stale_lease.lease_until_ms, a1.lease_until_ms);
    assert!(!stale_lease.is_active);

    // New owner takes over the expired lease.
    let a2 = store
        .acquire_lease("t-take", "agent-b", "node-b", 3000)
        .await
        .unwrap();
    assert!(a2.fencing_token > a1.fencing_token);
    assert!(a2.lease_generation > a1.lease_generation);
    assert_eq!(a2.attempt, a1.attempt + 1);
    assert_ne!(a2.lease_id, a1.lease_id);
    assert_eq!(a2.status, p3_core::TaskStatus::Leased);
    assert_eq!(count_events(&store, "t-take", EVENT_TAKEOVER).await, 1);
    let takeover = store
        .list_events_for_task("t-take")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_TAKEOVER)
        .unwrap();
    assert_eq!(takeover.detail["previous_owner"], json!("agent-a"));
    assert_eq!(takeover.detail["previous_fencing_token"], json!(a1.fencing_token));
    assert_eq!(
        takeover.detail["previous_lease_id"],
        json!(a1.lease_id.to_string())
    );

    // Old owner's renew / mark_running / fail are stale and recorded; no effect
    // on the new owner's lease or task.
    let err = store
        .renew_lease("t-take", a1.lease_id, "agent-a", "node-a", a1.fencing_token, 3000)
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(err.reason(), Some("stale_fencing_token"));
    assert_eq!(
        count_rejections(&store, "t-take", "renew", "stale_fencing_token").await,
        1
    );

    let err = store
        .mark_running("t-take", a1.lease_id, "agent-a", "node-a", a1.fencing_token)
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-take", "mark_running", "stale_fencing_token").await,
        1
    );

    let err = store
        .fail_task_fenced(
            "t-take",
            a1.lease_id,
            "agent-a",
            "node-a",
            a1.fencing_token,
            "old-owner-fail",
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-take", "fail_task", "stale_fencing_token").await,
        1
    );
    assert_eq!(
        store.get_task("t-take").await.unwrap().unwrap().status,
        p3_core::TaskStatus::Leased,
        "old owner must not fail the new owner's task"
    );

    // Old owner's fenced result commit and final effect are rejected; nothing
    // is written to p3_results / p3_side_effect_ledger.
    let output = final_output("t-take", &p);
    let err = store
        .commit_result_fenced(
            "t-take",
            a1.lease_id,
            "agent-a",
            "node-a",
            a1.fencing_token,
            &output,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(err.reason(), Some("stale_fencing_token"));
    assert_eq!(
        count_rejections(&store, "t-take", "result_commit", "stale_fencing_token").await,
        1
    );
    assert!(store.get_result("t-take").await.unwrap().is_none());
    assert!(store.list_effects_for_task("t-take").await.unwrap().is_empty());
    assert_eq!(count_events(&store, "t-take", EVENT_RESULT_COMMITTED).await, 0);
    let rej = store
        .list_rejections_for("t-take", "result_commit")
        .await
        .unwrap();
    assert_eq!(rej.len(), 1);
    assert_eq!(rej[0].fencing_token, Some(a1.fencing_token));
    assert_eq!(
        rej[0].detail["current_lease"]["fencing_token"],
        json!(a2.fencing_token)
    );
    assert_eq!(rej[0].detail["existing_result"], Value::Null);
    assert_eq!(
        rej[0].detail["submitted_output_digest"],
        json!(p3_core::output_digest(&output))
    );

    // New owner completes.
    let a2 = store
        .mark_running("t-take", a2.lease_id, "agent-b", "node-b", a2.fencing_token)
        .await
        .unwrap();
    let ok = store
        .commit_result_fenced(
            "t-take",
            a2.lease_id,
            "agent-b",
            "node-b",
            a2.fencing_token,
            &output,
            None,
        )
        .await
        .unwrap();
    assert!(ok.is_committed());
    let result = store.get_result("t-take").await.unwrap().unwrap();
    assert_eq!(result.fencing_token, a2.fencing_token);
    assert_eq!(result.lease_id, a2.lease_id);
    assert_eq!(result.agent_id, "agent-b");
    assert_eq!(result.output, output);
    let effects = store.list_effects_for_task("t-take").await.unwrap();
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].fencing_token, a2.fencing_token);
    assert_eq!(effects[0].idempotency_key, "t-take:effect:final");
    assert_eq!(effects[0].effect_type, FINAL_EFFECT_TYPE);

    // Old token after the new owner's success: still stale, still no new rows.
    let err = store
        .commit_result_fenced(
            "t-take",
            a1.lease_id,
            "agent-a",
            "node-a",
            a1.fencing_token,
            &output,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(err.reason(), Some("stale_fencing_token"));
    assert_eq!(
        count_rejections(&store, "t-take", "result_commit", "stale_fencing_token").await,
        2
    );
    assert_eq!(store.list_results().await.unwrap().len(), 1);
    assert_eq!(store.list_effects().await.unwrap().len(), 1);
    assert_eq!(count_events(&store, "t-take", EVENT_RESULT_COMMITTED).await, 1);
    assert_eq!(
        store.get_task("t-take").await.unwrap().unwrap().status,
        p3_core::TaskStatus::Succeeded
    );
}

// ===========================================================================
// 5. mark_running: transition, idempotency, stale token, expiry
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mark_running_transition_idempotent_and_fenced() {
    let (store, _guard) = fresh_store().await;
    let _p = create_single(&store, "wf-run", "t-run", 2).await;
    let g = store
        .acquire_lease("t-run", "agent-1", "node-1", 1500)
        .await
        .unwrap();
    assert_eq!(g.status, p3_core::TaskStatus::Leased);

    let r = store
        .mark_running("t-run", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();
    assert_eq!(r.status, p3_core::TaskStatus::Running);
    assert_eq!(r.state_version, g.state_version + 1);
    assert_eq!(count_events(&store, "t-run", EVENT_STARTED).await, 1);
    let started = store
        .list_events_for_task("t-run")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_STARTED)
        .unwrap();
    assert_eq!(started.detail["previous_status"], json!("LEASED"));
    assert_eq!(started.fencing_token, Some(g.fencing_token));

    // Idempotent when already RUNNING.
    let r2 = store
        .mark_running("t-run", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();
    assert_eq!(r2.status, p3_core::TaskStatus::Running);
    assert_eq!(r2.state_version, r.state_version);
    assert_eq!(count_events(&store, "t-run", EVENT_STARTED).await, 1);

    // Wrong token -> FencingRejected + rejection, no event.
    let err = store
        .mark_running("t-run", g.lease_id, "agent-1", "node-1", g.fencing_token + 1)
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected());
    assert_eq!(
        count_rejections(&store, "t-run", "mark_running", "stale_fencing_token").await,
        1
    );
    assert_eq!(count_events(&store, "t-run", EVENT_STARTED).await, 1);

    // Expiry: mark_running after DB-clock expiry -> LeaseExpired.
    let g2 = store.acquire_lease("t-new", "agent-1", "node-1", 1).await;
    assert!(g2.is_err(), "task does not exist");
    store
        .create_workflow("wf-run2", "wf2", &[TaskSpec::new("t-run2", payload(2))])
        .await
        .unwrap();
    let e = store
        .acquire_lease("t-run2", "agent-1", "node-1", 70)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(110)).await;
    let err = store
        .mark_running("t-run2", e.lease_id, "agent-1", "node-1", e.fencing_token)
        .await
        .unwrap_err();
    assert!(err.is_lease_expired(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-run2", "mark_running", "lease_expired").await,
        1
    );
    assert_eq!(
        store.get_task("t-run2").await.unwrap().unwrap().status,
        p3_core::TaskStatus::Leased
    );
}

// ===========================================================================
// 6. Checkpoint save/load roundtrip, version CAS, invalid state, cleanup guard
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_save_load_resume_version_cas_and_cleanup_guard() {
    let (store, _guard) = fresh_store().await;
    let p = create_single(&store, "wf-cp", "t-cp", 5).await;
    let g = store
        .acquire_lease("t-cp", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g = store
        .mark_running("t-cp", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();

    // No checkpoint yet -> Ok(None).
    let none = store
        .load_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    assert!(none.is_none());

    // Save v1 at step 2.
    let s2 = state_at("t-cp", &p, 2);
    let info1 = store
        .save_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            0,
            &s2,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    assert_eq!(info1.checkpoint_version, 1);
    assert_eq!(info1.task_id, "t-cp");
    assert_eq!(info1.workflow_id, "wf-cp");
    assert_eq!(info1.executor_type, p3_core::EXECUTOR_TYPE);
    assert_eq!(info1.executor_version, "1.0");
    assert_eq!(info1.fencing_token, g.fencing_token);
    assert_eq!(info1.lease_id, g.lease_id);
    assert_eq!(info1.source_node_id, "node-1");
    assert_eq!(info1.input_digest, p3_core::input_digest(&p));
    let chain2 = p3_core::state_from_json(&s2).unwrap();
    assert_eq!(info1.state_digest, p3_core::state_digest(&chain2));
    assert_eq!(info1.resume_metadata["expected_version"], json!(0));
    assert_eq!(info1.resume_metadata["checkpoint_version"], json!(1));
    assert_eq!(info1.resume_metadata["executor_version"], json!("1.0"));

    let blob1 = store
        .get_checkpoint_blob(info1.checkpoint_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(blob1.content_sha256, info1.state_digest);
    assert_eq!(blob1.content, p3_core::canonical_json(&s2));
    assert_eq!(p3_core::sha256_hex(blob1.content.as_bytes()), info1.state_digest);

    let task = store.get_task("t-cp").await.unwrap().unwrap();
    assert_eq!(task.current_checkpoint_version, 1);
    assert_eq!(task.current_checkpoint_id, Some(info1.checkpoint_id));
    assert_eq!(task.current_checkpoint_id, Some(info1.checkpoint_id));
    assert!(task.state_version > g.state_version);
    assert_eq!(count_events(&store, "t-cp", EVENT_CHECKPOINT_SAVED).await, 1);
    let cp_ev = store
        .list_events_for_task("t-cp")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_CHECKPOINT_SAVED)
        .unwrap();
    assert_eq!(cp_ev.detail["checkpoint_version"], json!(1));
    assert_eq!(
        cp_ev.detail["checkpoint_id"],
        json!(info1.checkpoint_id.to_string())
    );
    assert_eq!(cp_ev.detail["step"], json!(2));
    assert_eq!(cp_ev.fencing_token, Some(g.fencing_token));

    // Stale expected_version -> VersionConflict + rejection, no new row.
    let err = store
        .save_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            0,
            &s2,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                expected: 0,
                current: 1,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        err.checkpoint_failure_reason(),
        Some("checkpoint_version_mismatch")
    );
    assert_eq!(
        count_rejections(&store, "t-cp", "checkpoint_save", "checkpoint_version_mismatch").await,
        1
    );
    assert_eq!(store.list_checkpoints_for_task("t-cp").await.unwrap().len(), 1);

    // Invalid state (tampered value) fails validate_state; no new row.
    let bad_state = json!({"step": 2, "value": chain2.value.wrapping_add(1)});
    let err = store
        .save_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            1,
            &bad_state,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::StateInvalid,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(err.checkpoint_failure_reason(), Some("checkpoint_state_invalid"));
    assert_eq!(
        count_rejections(&store, "t-cp", "checkpoint_save", "checkpoint_state_invalid").await,
        1
    );
    assert_eq!(store.list_checkpoints_for_task("t-cp").await.unwrap().len(), 1);

    // Load v1 -> validated state, resume chain equals pure execution.
    let loaded = store
        .load_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap()
        .expect("checkpoint exists");
    assert_eq!(loaded.checkpoint_id, info1.checkpoint_id);
    assert_eq!(loaded.checkpoint_version, 1);
    assert_eq!(loaded.state, s2);
    assert_eq!(loaded.chain_state, chain2);
    assert_eq!(loaded.payload, p);
    assert_eq!(loaded.steps, 5);
    assert_eq!(loaded.state_digest, info1.state_digest);
    assert_eq!(loaded.input_digest, info1.input_digest);
    assert_eq!(loaded.fencing_token, g.fencing_token);
    assert_eq!(loaded.lease_id, g.lease_id);
    assert_eq!(loaded.source_node_id, "node-1");
    let resumed = p3_core::run_from("t-cp", &loaded.payload, loaded.chain_state);
    assert_eq!(
        p3_core::final_output("t-cp", &loaded.payload, &resumed),
        final_output("t-cp", &p)
    );

    // Save v2 at step 4 with expected_version = 1.
    let s4 = state_at("t-cp", &p, 4);
    let info2 = store
        .save_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            1,
            &s4,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    assert_eq!(info2.checkpoint_version, 2);
    let loaded2 = store
        .load_checkpoint(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded2.checkpoint_version, 2);
    assert_eq!(loaded2.state, s4);
    assert_eq!(loaded2.chain_state.step, 4);

    // Cleanup guard: while the task has an ACTIVE lease, cleanup is blocked.
    let err = store.checkpoint_cleanup("t-cp", true).await.unwrap_err();
    assert!(matches!(err, StoreError::CleanupBlocked(_)), "got {err:?}");
    assert_eq!(store.list_checkpoints_for_task("t-cp").await.unwrap().len(), 2);

    // Complete the task -> lease EXPIRED by commit; cleanup now deletes old v1
    // (keep_latest keeps v2 = current), blob cascades away.
    let out = final_output("t-cp", &p);
    let c = store
        .commit_result_fenced(
            "t-cp",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            &out,
            None,
        )
        .await
        .unwrap();
    assert!(c.is_committed());
    let deleted = store.checkpoint_cleanup("t-cp", true).await.unwrap();
    assert_eq!(deleted, 1);
    let remaining = store.list_checkpoints_for_task("t-cp").await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].checkpoint_id, info2.checkpoint_id);
    assert!(store
        .get_checkpoint_blob(info1.checkpoint_id)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .get_checkpoint_blob(info2.checkpoint_id)
        .await
        .unwrap()
        .is_some());
    // Second cleanup is a no-op.
    assert_eq!(store.checkpoint_cleanup("t-cp", true).await.unwrap(), 0);
    assert_eq!(count_events(&store, "t-cp", "CHECKPOINTS_CLEANED").await, 1);
}

// ===========================================================================
// 7. F08: corrupt blob -> fail closed; node fails task; no result
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_checkpoint_blob_fails_closed_then_fail_task() {
    let (store, _guard) = fresh_store().await;
    let p = create_single(&store, "wf-f08", "t-f08", 4).await;
    let g = store
        .acquire_lease("t-f08", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g = store
        .mark_running("t-f08", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();
    let s2 = state_at("t-f08", &p, 2);
    let info = store
        .save_checkpoint(
            "t-f08",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            0,
            &s2,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();

    // Tamper the blob content only (metadata/digest unchanged). The blob table
    // is insert-only at trigger level, so this simulates storage corruption.
    let client = store.pool().get().await.unwrap();
    let n = client
        .execute(
            "UPDATE p3_checkpoint_blobs SET content = content || ' ' WHERE checkpoint_id = $1",
            &[&info.checkpoint_id],
        )
        .await
        .unwrap();
    assert_eq!(n, 1);
    drop(client);

    let err = store
        .load_checkpoint(
            "t-f08",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .expect_err("corrupt checkpoint must fail closed");
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::Corrupt,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(err.checkpoint_failure_reason(), Some("checkpoint_corrupt"));
    assert!(err.is_checkpoint_failure());
    assert!(!err.is_lease_lost());
    assert_eq!(
        count_rejections(&store, "t-f08", "checkpoint_load", "checkpoint_corrupt").await,
        1
    );
    // No state change from the failed load.
    let task = store.get_task("t-f08").await.unwrap().unwrap();
    assert_eq!(task.status, p3_core::TaskStatus::Running);
    assert_eq!(task.current_checkpoint_version, 1);
    assert!(store.get_result("t-f08").await.unwrap().is_none());
    assert!(store.list_effects_for_task("t-f08").await.unwrap().is_empty());

    // Node fails the task closed with the checkpoint reason; no result.
    let failed = store
        .fail_task_fenced(
            "t-f08",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            "checkpoint_corrupt",
        )
        .await
        .unwrap();
    assert_eq!(failed.status, p3_core::TaskStatus::Failed);
    assert_eq!(failed.last_error.as_deref(), Some("checkpoint_corrupt"));
    assert!(failed.completed_at_ms.is_some());
    assert_eq!(failed.result_ref, None);
    assert_eq!(count_events(&store, "t-f08", EVENT_TASK_FAILED).await, 1);
    let failed_ev = store
        .list_events_for_task("t-f08")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_TASK_FAILED)
        .unwrap();
    assert_eq!(failed_ev.detail["error"], json!("checkpoint_corrupt"));
    let lease = store.get_lease("t-f08").await.unwrap().unwrap();
    assert_eq!(lease.lease_status, "EXPIRED");
    assert!(!lease.is_active);
    assert!(store.get_result("t-f08").await.unwrap().is_none());
    assert!(store.list_effects_for_task("t-f08").await.unwrap().is_empty());
    // Single-task workflow -> FAILED with status/counts aggregate.
    let wr = store.get_workflow_result("wf-f08").await.unwrap().unwrap();
    assert_eq!(wr.status, "FAILED");
    assert_eq!(wr.failed_count, 1);
    let expected_agg = p3_core::sha256_value(&json!({
        "workflow_id": "wf-f08", "status": "FAILED", "task_count": 1,
        "succeeded_count": 0, "failed_count": 1, "cancelled_count": 0
    }));
    assert_eq!(wr.aggregate_digest, expected_agg);
    assert_eq!(
        (store.get_workflow("wf-f08").await.unwrap().unwrap()).status,
        "FAILED"
    );

    // Old token cannot acquire a FAILED task.
    let err = store
        .acquire_lease("t-f08", "agent-2", "node-2", 1000)
        .await
        .unwrap_err();
    assert!(err.is_task_terminal(), "got {err:?}");
}

// ===========================================================================
// 8. Checkpoint missing / stale task pointer / missing blob fail closed
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_stale_pointer_missing_and_missing_blob_fail_closed() {
    let (store, _guard) = fresh_store().await;
    let p = create_single(&store, "wf-cp2", "t-cp2", 4).await;
    let g = store
        .acquire_lease("t-cp2", "agent-1", "node-1", 4000)
        .await
        .unwrap();
    let g = store
        .mark_running("t-cp2", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();
    let info1 = store
        .save_checkpoint(
            "t-cp2",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            0,
            &state_at("t-cp2", &p, 1),
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    let info2 = store
        .save_checkpoint(
            "t-cp2",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            1,
            &state_at("t-cp2", &p, 2),
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    assert_eq!(info2.checkpoint_version, 2);

    // Direct-SQL tamper: roll the task pointer back to older checkpoint v1
    // while a newer v2 exists -> must fail closed as version mismatch.
    let client = store.pool().get().await.unwrap();
    client
        .execute(
            "UPDATE p3_tasks SET current_checkpoint_id = $2, current_checkpoint_version = 1 WHERE task_id = $1",
            &[&"t-cp2", &info1.checkpoint_id],
        )
        .await
        .unwrap();
    drop(client);
    let err = store
        .load_checkpoint(
            "t-cp2",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .expect_err("stale pointer must fail closed");
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::VersionMismatch,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        err.checkpoint_failure_reason(),
        Some("checkpoint_version_mismatch")
    );
    assert_eq!(
        count_rejections(&store, "t-cp2", "checkpoint_load", "checkpoint_version_mismatch").await,
        1
    );

    // Restore pointer to v2, then delete the v2 blob (metadata intact) ->
    // checkpoint_corrupt.
    let client = store.pool().get().await.unwrap();
    client
        .execute(
            "UPDATE p3_tasks SET current_checkpoint_id = $2, current_checkpoint_version = 2 WHERE task_id = $1",
            &[&"t-cp2", &info2.checkpoint_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "DELETE FROM p3_checkpoint_blobs WHERE checkpoint_id = $1",
            &[&info2.checkpoint_id],
        )
        .await
        .unwrap();
    drop(client);
    let err = store
        .load_checkpoint(
            "t-cp2",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .expect_err("missing blob must fail closed");
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::Corrupt,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(err.checkpoint_failure_reason(), Some("checkpoint_corrupt"));
    assert_eq!(
        count_rejections(&store, "t-cp2", "checkpoint_load", "checkpoint_corrupt").await,
        1
    );

    // Missing checkpoint row (pointer NULL, version > 0) -> checkpoint_missing.
    let client = store.pool().get().await.unwrap();
    client
        .execute(
            "UPDATE p3_tasks SET current_checkpoint_id = NULL, current_checkpoint_version = 1 WHERE task_id = $1",
            &[&"t-cp2"],
        )
        .await
        .unwrap();
    drop(client);
    let err = store
        .load_checkpoint(
            "t-cp2",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .expect_err("missing checkpoint must fail closed");
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::Missing,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(err.checkpoint_failure_reason(), Some("checkpoint_missing"));
    assert_eq!(
        count_rejections(&store, "t-cp2", "checkpoint_load", "checkpoint_missing").await,
        1
    );

    // Old-token loader is rejected with a lease error and recorded.
    let err = store
        .load_checkpoint(
            "t-cp2",
            Uuid::new_v4(),
            "agent-1",
            "node-1",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .expect_err("wrong lease id must be rejected");
    assert!(err.is_lease_lost(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-cp2", "checkpoint_load", "lease_id_mismatch").await,
        1
    );
}

// ===========================================================================
// 9. F10: executor version incompatible (old checkpoint vs new node version)
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn executor_version_mismatch_fails_closed_and_old_state_still_works_for_old_node() {
    let (store, _guard) = fresh_store().await;
    let p = create_single(&store, "wf-f10", "t-f10", 4).await;
    let g = store
        .acquire_lease("t-f10", "agent-old", "node-old", 4000)
        .await
        .unwrap();
    let g = store
        .mark_running("t-f10", g.lease_id, "agent-old", "node-old", g.fencing_token)
        .await
        .unwrap();
    let s1 = state_at("t-f10", &p, 1);
    let info = store
        .save_checkpoint(
            "t-f10",
            g.lease_id,
            "agent-old",
            "node-old",
            g.fencing_token,
            0,
            &s1,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    assert_eq!(info.executor_version, "1.0");

    // New node (executor 2.0) takes over and loads the 1.0 checkpoint.
    let g = store
        .mark_running("t-f10", g.lease_id, "agent-old", "node-old", g.fencing_token)
        .await
        .unwrap();
    let _ = g;
    let out = final_output("t-f10", &p);
    let now = store.db_now_ms().await.unwrap();
    // Force a takeover by expiring the lease via a short-TTL task in a fresh
    // workflow would complicate this test; instead run the new node with the
    // same valid lease but executor-version 2.0 (F10's fail-closed property is
    // about the checkpoint's executor version, not ownership).
    let err = store
        .load_checkpoint(
            "t-f10",
            g.lease_id,
            "agent-old",
            "node-old",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "2.0",
        )
        .await
        .expect_err("executor 2.0 must not load a 1.0 checkpoint");
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::ExecutorVersionIncompatible,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        err.checkpoint_failure_reason(),
        Some("executor_version_incompatible")
    );
    assert_eq!(
        count_rejections(
            &store,
            "t-f10",
            "checkpoint_load",
            "executor_version_incompatible"
        )
        .await,
        1
    );
    assert!(now > 0, "db clock observed");

    // Wrong executor type is also incompatible.
    let err = store
        .load_checkpoint(
            "t-f10",
            g.lease_id,
            "agent-old",
            "node-old",
            g.fencing_token,
            "other_executor",
            "1.0",
        )
        .await
        .expect_err("wrong executor type must fail closed");
    assert!(
        matches!(
            &err,
            StoreError::Checkpoint {
                code: CheckpointErrorCode::ExecutorVersionIncompatible,
                ..
            }
        ),
        "got {err:?}"
    );

    // The old node with the matching version can still load (sanity).
    let ok = store
        .load_checkpoint(
            "t-f10",
            g.lease_id,
            "agent-old",
            "node-old",
            g.fencing_token,
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap()
        .expect("1.0 checkpoint loads for 1.0 node");
    assert_eq!(ok.checkpoint_version, 1);
    assert_eq!(ok.state, s1);

    // Fail-closed path: node fails the task with the checkpoint reason; no result.
    let failed = store
        .fail_task_fenced(
            "t-f10",
            g.lease_id,
            "agent-old",
            "node-old",
            g.fencing_token,
            "executor_version_incompatible",
        )
        .await
        .unwrap();
    assert_eq!(failed.status, p3_core::TaskStatus::Failed);
    assert_eq!(
        failed.last_error.as_deref(),
        Some("executor_version_incompatible")
    );
    assert!(store.get_result("t-f10").await.unwrap().is_none());
    assert!(store.list_effects_for_task("t-f10").await.unwrap().is_empty());
    assert_eq!(count_events(&store, "t-f10", EVENT_RESULT_COMMITTED).await, 0);
    // The saved checkpoint remained immutable/untouched.
    let cps = store.list_checkpoints_for_task("t-f10").await.unwrap();
    assert_eq!(cps.len(), 1);
    assert_eq!(cps[0].state_digest, info.state_digest);
    let _ = out;
}

// ===========================================================================
// 10. Result commit: success + duplicate + same-token output conflict
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commit_result_success_duplicate_and_output_conflict() {
    let (store, _guard) = fresh_store().await;
    let p1 = payload(3);
    let p2 = payload(2);
    store
        .create_workflow(
            "wf-res",
            "result commit",
            &[
                TaskSpec::new("t-r1", p1.clone()),
                TaskSpec::new("t-r2", p2.clone()),
            ],
        )
        .await
        .unwrap();
    let g = store
        .acquire_lease("t-r1", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g = store
        .mark_running("t-r1", g.lease_id, "agent-1", "node-1", g.fencing_token)
        .await
        .unwrap();
    let out = final_output("t-r1", &p1);

    let outcome = store
        .commit_result_fenced(
            "t-r1",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            &out,
            None,
        )
        .await
        .unwrap();
    assert!(outcome.is_committed(), "first commit must be Committed");
    let rc = outcome.receipt();
    assert_eq!(rc.task_id, "t-r1");
    assert_eq!(rc.workflow_id, "wf-res");
    assert_eq!(rc.fencing_token, g.fencing_token);
    assert_eq!(rc.output_digest, p3_core::output_digest(&out));
    assert_eq!(rc.idempotency_key, "t-r1:result");
    assert_eq!(rc.effect_idempotency_key, "t-r1:effect:final");
    assert_eq!(rc.effect_type, FINAL_EFFECT_TYPE);
    assert_ne!(rc.effect_id, Uuid::nil());
    assert_eq!(rc.workflow_status.as_deref(), Some("RUNNING"));
    assert!(!rc.workflow_finalized, "t-r2 is still pending");
    assert!(rc.completed_at_ms > 0);

    let result = store.get_result("t-r1").await.unwrap().unwrap();
    assert_eq!(result.task_id, "t-r1");
    assert_eq!(result.workflow_id, "wf-res");
    assert_eq!(result.agent_id, "agent-1");
    assert_eq!(result.node_id, "node-1");
    assert_eq!(result.lease_id, g.lease_id);
    assert_eq!(result.fencing_token, g.fencing_token);
    assert_eq!(result.lease_generation, g.lease_generation);
    assert_eq!(result.idempotency_key, "t-r1:result");
    assert_eq!(result.input_digest, p3_core::input_digest(&p1));
    assert_eq!(result.output_digest, p3_core::output_digest(&out));
    assert_eq!(result.output, out);
    assert_eq!(result.created_at_ms, rc.committed_at_ms);

    let effects = store.list_effects_for_task("t-r1").await.unwrap();
    assert_eq!(effects.len(), 1);
    let eff = &effects[0];
    assert_eq!(eff.effect_id, rc.effect_id);
    assert_eq!(eff.idempotency_key, "t-r1:effect:final");
    assert_eq!(eff.effect_type, FINAL_EFFECT_TYPE);
    assert_eq!(eff.task_id, "t-r1");
    assert_eq!(eff.lease_id, g.lease_id);
    assert_eq!(eff.lease_owner, "agent-1");
    assert_eq!(eff.owner_node_id, "node-1");
    assert_eq!(eff.fencing_token, g.fencing_token);
    assert_eq!(eff.payload, json!({"output_digest": rc.output_digest}));
    assert_eq!(
        eff.payload_digest,
        p3_core::sha256_value(&json!({"output_digest": rc.output_digest}))
    );

    let task = store.get_task("t-r1").await.unwrap().unwrap();
    assert_eq!(task.status, p3_core::TaskStatus::Succeeded);
    assert_eq!(
        task.result_ref.as_deref(),
        Some("t-r1"),
        "result_ref = p3_results PK"
    );
    assert_eq!(task.fencing_token, g.fencing_token);
    assert!(task.completed_at_ms.is_some());
    assert_eq!(task.last_error, None);

    let lease = store.get_lease("t-r1").await.unwrap().unwrap();
    assert_eq!(lease.lease_status, "EXPIRED");
    assert!(!lease.is_active);
    assert!(store.active_leases_for_node("node-1").await.unwrap().is_empty());

    let ev = store
        .list_events_for_task("t-r1")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_RESULT_COMMITTED)
        .expect("RESULT_COMMITTED event");
    assert_eq!(ev.detail["output_digest"], json!(rc.output_digest));
    assert_eq!(ev.detail["result_ref"], json!("t-r1"));
    assert_eq!(ev.detail["effect_id"], json!(rc.effect_id.to_string()));
    assert_eq!(ev.detail["effect_reused"], json!(false));
    assert_eq!(ev.fencing_token, Some(g.fencing_token));
    assert_eq!(ev.state_version, Some(task.state_version));

    // Outbox: one pending RESULT_COMMITTED row tied to the same event id.
    let outbox = store.list_outbox().await.unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].event_id, ev.event_id);
    assert_eq!(outbox[0].publisher, OUTBOX_PUBLISHER);
    assert_eq!(outbox[0].subject, OUTBOX_SUBJECT_RESULT);
    assert_eq!(outbox[0].published_at_ms, None);
    assert_eq!(outbox[0].envelope["event_type"], json!("RESULT_COMMITTED"));
    assert_eq!(outbox[0].envelope["output_digest"], json!(rc.output_digest));
    assert_eq!(outbox[0].envelope["fencing_token"], json!(g.fencing_token));
    let counts = store.outbox_counts().await.unwrap();
    assert_eq!((counts.total, counts.pending, counts.published), (1, 1, 0));

    // Idempotent retry with the same fence/output -> Duplicate, no new rows.
    let dup = store
        .commit_result_fenced(
            "t-r1",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            &out,
            None,
        )
        .await
        .unwrap();
    assert!(dup.is_duplicate(), "same fence + output must be Duplicate");
    assert_eq!(dup.receipt().effect_id, rc.effect_id);
    assert_eq!(dup.receipt().output_digest, rc.output_digest);
    assert_eq!(store.list_results().await.unwrap().len(), 1);
    assert_eq!(store.list_effects().await.unwrap().len(), 1);
    assert_eq!(count_events(&store, "t-r1", EVENT_RESULT_COMMITTED).await, 1);
    assert_eq!(store.list_outbox().await.unwrap().len(), 1);
    assert_eq!(
        store.get_task("t-r1").await.unwrap().unwrap().state_version,
        task.state_version
    );

    // Same token, different output -> ResultConflict (recorded), no new rows.
    let bad = json!({"task_id": "t-r1", "value": "not-the-real-output"});
    let err = store
        .commit_result_fenced(
            "t-r1",
            g.lease_id,
            "agent-1",
            "node-1",
            g.fencing_token,
            &bad,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::ResultConflict { .. }), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-r1", "result_commit", "result_conflict").await,
        1
    );
    assert_eq!(store.list_results().await.unwrap().len(), 1);
    assert_eq!(
        store.get_result("t-r1").await.unwrap().unwrap().output_digest,
        rc.output_digest
    );
    assert_eq!(store.list_effects().await.unwrap().len(), 1);
    assert_eq!(count_events(&store, "t-r1", EVENT_RESULT_COMMITTED).await, 1);
    assert_eq!(store.list_outbox().await.unwrap().len(), 1);

    // Complete t-r2: workflow finalizes in the same transaction.
    let g2 = store
        .acquire_lease("t-r2", "agent-2", "node-2", 3000)
        .await
        .unwrap();
    let g2 = store
        .mark_running("t-r2", g2.lease_id, "agent-2", "node-2", g2.fencing_token)
        .await
        .unwrap();
    let out2 = final_output("t-r2", &p2);
    let c2 = store
        .commit_result_fenced(
            "t-r2",
            g2.lease_id,
            "agent-2",
            "node-2",
            g2.fencing_token,
            &out2,
            None,
        )
        .await
        .unwrap();
    assert!(c2.is_committed());
    assert_eq!(c2.receipt().workflow_status.as_deref(), Some("SUCCEEDED"));
    assert!(c2.receipt().workflow_finalized);

    let wf = store.get_workflow("wf-res").await.unwrap().unwrap();
    assert_eq!(wf.status, "SUCCEEDED");
    assert!(wf.finished_at_ms.is_some());
    let wr = store.get_workflow_result("wf-res").await.unwrap().unwrap();
    assert_eq!(wr.status, "SUCCEEDED");
    assert_eq!(
        (
            wr.task_count,
            wr.succeeded_count,
            wr.failed_count,
            wr.cancelled_count
        ),
        (2, 2, 0, 0)
    );
    let expected_agg = p3_core::sha256_value(&json!([
        {"task_id": "t-r1", "output_digest": p3_core::output_digest(&out)},
        {"task_id": "t-r2", "output_digest": p3_core::output_digest(&out2)},
    ]));
    assert_eq!(wr.aggregate_digest, expected_agg);
    assert_eq!(wr.summary["aggregate_digest"], json!(expected_agg));
    assert_eq!(wr.summary["tasks"].as_array().unwrap().len(), 2);
    assert_eq!(wr.summary["tasks"][0]["task_id"], json!("t-r1"));
    assert_eq!(wr.summary["tasks"][1]["task_id"], json!("t-r2"));
    assert_eq!(
        count_workflow_events(&store, "wf-res", "WORKFLOW_FINALIZED").await,
        1
    );

    // Outbox now: two result rows + one workflow_finalized row.
    let outbox = store.list_outbox().await.unwrap();
    assert_eq!(outbox.len(), 3);
    let wf_out = outbox
        .iter()
        .find(|o| o.subject == OUTBOX_SUBJECT_WORKFLOW)
        .expect("workflow outbox row");
    assert_eq!(wf_out.envelope["event_type"], json!("WORKFLOW_FINALIZED"));
    assert_eq!(wf_out.envelope["aggregate_digest"], json!(expected_agg));
    assert_eq!(wf_out.envelope["status"], json!("SUCCEEDED"));

    // Re-running finalize is idempotent: no new event/outbox/result rows.
    let before_events = store.list_events().await.unwrap().len();
    let again = store
        .finalize_workflow_if_complete("wf-res")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.aggregate_digest, expected_agg);
    assert_eq!(store.list_events().await.unwrap().len(), before_events);
    assert_eq!(store.list_outbox().await.unwrap().len(), 3);
    assert_eq!(store.list_workflow_results().await.unwrap().len(), 1);
    assert_eq!(
        count_workflow_events(&store, "wf-res", "WORKFLOW_FINALIZED").await,
        1
    );
}

// ===========================================================================
// 11. Generic fenced effect gateway: idempotency, conflict, stale token
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fenced_effect_gateway_idempotency_conflict_and_stale_token() {
    let (store, _guard) = fresh_store().await;
    store
        .create_workflow(
            "wf-eff",
            "effects",
            &[
                TaskSpec::new("t-e1", payload(3)),
                TaskSpec::new("t-e2", payload(3)),
            ],
        )
        .await
        .unwrap();
    let g = store
        .acquire_lease("t-e1", "agent-a", "node-a", 3000)
        .await
        .unwrap();
    let g = store
        .mark_running("t-e1", g.lease_id, "agent-a", "node-a", g.fencing_token)
        .await
        .unwrap();
    let key = "t-e1:effect:email";
    let payload = json!({"to": "ops@example.test", "subject": "done"});
    let out = store
        .commit_effect_fenced(
            "t-e1",
            g.lease_id,
            "agent-a",
            "node-a",
            g.fencing_token,
            key,
            "email",
            &payload,
        )
        .await
        .unwrap();
    assert!(out.is_committed(), "new key must commit");
    let rec = out.record();
    assert_eq!(rec.idempotency_key, key);
    assert_eq!(rec.effect_type, "email");
    assert_eq!(rec.task_id, "t-e1");
    assert_eq!(rec.lease_id, g.lease_id);
    assert_eq!(rec.lease_owner, "agent-a");
    assert_eq!(rec.owner_node_id, "node-a");
    assert_eq!(rec.fencing_token, g.fencing_token);
    assert_eq!(rec.lease_generation, g.lease_generation);
    assert_eq!(rec.payload, payload);
    assert_eq!(rec.payload_digest, p3_core::sha256_value(&payload));
    assert_eq!(count_events(&store, "t-e1", EVENT_EFFECT_COMMITTED).await, 1);

    // Same key + payload + fence -> Duplicate, nothing new.
    let dup = store
        .commit_effect_fenced(
            "t-e1",
            g.lease_id,
            "agent-a",
            "node-a",
            g.fencing_token,
            key,
            "email",
            &payload,
        )
        .await
        .unwrap();
    assert!(dup.is_duplicate());
    assert_eq!(dup.record().effect_id, rec.effect_id);
    assert_eq!(store.list_effects_for_task("t-e1").await.unwrap().len(), 1);
    assert_eq!(count_events(&store, "t-e1", EVENT_EFFECT_COMMITTED).await, 1);

    // Same key, different payload -> EffectConflict + rejection, no new row.
    let err = store
        .commit_effect_fenced(
            "t-e1",
            g.lease_id,
            "agent-a",
            "node-a",
            g.fencing_token,
            key,
            "email",
            &json!({"to": "evil@example.test"}),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::EffectConflict { .. }), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-e1", "effect_commit", "effect_conflict").await,
        1
    );
    assert_eq!(store.list_effects_for_task("t-e1").await.unwrap().len(), 1);

    // A different key commits.
    let out2 = store
        .commit_effect_fenced(
            "t-e1",
            g.lease_id,
            "agent-a",
            "node-a",
            g.fencing_token,
            "t-e1:effect:webhook",
            "webhook",
            &json!({"url": "http://local"}),
        )
        .await
        .unwrap();
    assert!(out2.is_committed());
    assert_eq!(store.list_effects_for_task("t-e1").await.unwrap().len(), 2);

    // Stale token (wrong owner token) -> FencingRejected, no row for new key.
    let err = store
        .commit_effect_fenced(
            "t-e1",
            g.lease_id,
            "agent-a",
            "node-a",
            g.fencing_token + 5,
            "t-e1:effect:stale",
            "email",
            &json!({"x": 1}),
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(err.reason(), Some("stale_fencing_token"));
    assert_eq!(
        count_rejections(&store, "t-e1", "effect_commit", "stale_fencing_token").await,
        1
    );
    assert!(store
        .get_effect_by_key("t-e1:effect:stale")
        .await
        .unwrap()
        .is_none());
    assert_eq!(store.list_effects_for_task("t-e1").await.unwrap().len(), 2);

    // Expiry/takeover: old owner's generic effect after takeover is rejected and
    // never reaches the ledger; the new owner can commit its own effect.
    let e2 = store
        .acquire_lease("t-e2", "agent-old", "node-old", 80)
        .await
        .unwrap();
    let e2 = store
        .mark_running("t-e2", e2.lease_id, "agent-old", "node-old", e2.fencing_token)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(130)).await;
    let e2_new = store
        .acquire_lease("t-e2", "agent-new", "node-new", 3000)
        .await
        .unwrap();
    assert!(e2_new.fencing_token > e2.fencing_token);
    let e2_new = store
        .mark_running(
            "t-e2",
            e2_new.lease_id,
            "agent-new",
            "node-new",
            e2_new.fencing_token,
        )
        .await
        .unwrap();
    let err = store
        .commit_effect_fenced(
            "t-e2",
            e2.lease_id,
            "agent-old",
            "node-old",
            e2.fencing_token,
            "t-e2:effect:old",
            "email",
            &json!({"old": true}),
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-e2", "effect_commit", "stale_fencing_token").await,
        1
    );
    assert!(store
        .get_effect_by_key("t-e2:effect:old")
        .await
        .unwrap()
        .is_none());
    assert!(store.list_effects_for_task("t-e2").await.unwrap().is_empty());
    let new_effect = store
        .commit_effect_fenced(
            "t-e2",
            e2_new.lease_id,
            "agent-new",
            "node-new",
            e2_new.fencing_token,
            "t-e2:effect:new",
            "email",
            &json!({"new": true}),
        )
        .await
        .unwrap();
    assert!(new_effect.is_committed());
    assert_eq!(new_effect.record().fencing_token, e2_new.fencing_token);

    // Old owner re-using a key that the new owner now owns -> stale rejection
    // (fence is validated before idempotency), never Duplicate for an old token.
    let err = store
        .commit_effect_fenced(
            "t-e2",
            e2.lease_id,
            "agent-old",
            "node-old",
            e2.fencing_token,
            "t-e2:effect:new",
            "email",
            &json!({"new": true}),
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(store.list_effects_for_task("t-e2").await.unwrap().len(), 1);
}

// ===========================================================================
// 12. fail_task_fenced + workflow FAILED finalize + idempotency
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_task_fenced_and_workflow_failed_finalize() {
    let (store, _guard) = fresh_store().await;
    let p1 = payload(3);
    let p2 = payload(2);
    store
        .create_workflow(
            "wf-fail",
            "fail path",
            &[
                TaskSpec::new("t-f1", p1.clone()),
                TaskSpec::new("t-f2", p2.clone()),
            ],
        )
        .await
        .unwrap();

    // t-f1 fails under the fenced owner.
    let g1 = store
        .acquire_lease("t-f1", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g1 = store
        .mark_running("t-f1", g1.lease_id, "agent-1", "node-1", g1.fencing_token)
        .await
        .unwrap();
    let failed = store
        .fail_task_fenced(
            "t-f1",
            g1.lease_id,
            "agent-1",
            "node-1",
            g1.fencing_token,
            "checkpoint_corrupt",
        )
        .await
        .unwrap();
    assert_eq!(failed.status, p3_core::TaskStatus::Failed);
    assert_eq!(failed.last_error.as_deref(), Some("checkpoint_corrupt"));
    assert!(failed.completed_at_ms.is_some());
    assert_eq!(failed.result_ref, None);
    assert!(failed.state_version > g1.state_version);
    assert_eq!(count_events(&store, "t-f1", EVENT_TASK_FAILED).await, 1);
    let ev = store
        .list_events_for_task("t-f1")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == EVENT_TASK_FAILED)
        .unwrap();
    assert_eq!(ev.detail["error"], json!("checkpoint_corrupt"));
    assert_eq!(ev.fencing_token, Some(g1.fencing_token));
    assert_eq!(
        store.get_lease("t-f1").await.unwrap().unwrap().lease_status,
        "EXPIRED"
    );
    assert!(store.get_result("t-f1").await.unwrap().is_none());
    assert!(store.list_effects_for_task("t-f1").await.unwrap().is_empty());
    assert_eq!(count_events(&store, "t-f1", EVENT_RESULT_COMMITTED).await, 0);
    // Workflow still RUNNING while t-f2 is pending.
    assert_eq!(
        store.get_workflow("wf-fail").await.unwrap().unwrap().status,
        "RUNNING"
    );
    assert!(store
        .finalize_workflow_if_complete("wf-fail")
        .await
        .unwrap()
        .is_none());
    assert!(store.get_workflow_result("wf-fail").await.unwrap().is_none());

    // Old token cannot fail the task again: terminal -> TaskTerminal, recorded.
    let err = store
        .fail_task_fenced(
            "t-f1",
            g1.lease_id,
            "agent-1",
            "node-1",
            g1.fencing_token,
            "again",
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::TaskTerminal { .. }), "got {err:?}");
    assert!(err.is_lease_lost());
    assert_eq!(
        count_rejections(&store, "t-f1", "fail_task", "task_terminal").await,
        1
    );

    // t-f2 succeeds -> workflow FAILED (not SUCCEEDED) in the same transaction.
    let g2 = store
        .acquire_lease("t-f2", "agent-2", "node-2", 3000)
        .await
        .unwrap();
    let g2 = store
        .mark_running("t-f2", g2.lease_id, "agent-2", "node-2", g2.fencing_token)
        .await
        .unwrap();
    let out2 = final_output("t-f2", &p2);
    let c = store
        .commit_result_fenced(
            "t-f2",
            g2.lease_id,
            "agent-2",
            "node-2",
            g2.fencing_token,
            &out2,
            None,
        )
        .await
        .unwrap();
    assert!(c.is_committed());
    assert_eq!(c.receipt().workflow_status.as_deref(), Some("FAILED"));
    assert!(c.receipt().workflow_finalized);

    let wf = store.get_workflow("wf-fail").await.unwrap().unwrap();
    assert_eq!(wf.status, "FAILED");
    assert!(wf.finished_at_ms.is_some());
    let wr = store.get_workflow_result("wf-fail").await.unwrap().unwrap();
    let expected_agg = p3_core::sha256_value(&json!({
        "workflow_id": "wf-fail", "status": "FAILED", "task_count": 2,
        "succeeded_count": 1, "failed_count": 1, "cancelled_count": 0
    }));
    assert_eq!(wr.status, "FAILED");
    assert_eq!(
        (
            wr.task_count,
            wr.succeeded_count,
            wr.failed_count,
            wr.cancelled_count
        ),
        (2, 1, 1, 0)
    );
    assert_eq!(wr.aggregate_digest, expected_agg);
    assert_eq!(wr.summary["aggregate_digest"], json!(expected_agg));
    assert_eq!(wr.summary["tasks"][0]["task_id"], json!("t-f1"));
    assert_eq!(wr.summary["tasks"][0]["status"], json!("FAILED"));
    assert_eq!(wr.summary["tasks"][1]["task_id"], json!("t-f2"));
    assert_eq!(wr.summary["tasks"][1]["status"], json!("SUCCEEDED"));
    assert_eq!(
        wr.summary["tasks"][1]["output_digest"],
        json!(p3_core::output_digest(&out2))
    );

    // Finalize event + workflow outbox row exactly once; re-running is a no-op.
    assert_eq!(
        count_workflow_events(&store, "wf-fail", "WORKFLOW_FINALIZED").await,
        1
    );
    let outbox = store.list_outbox().await.unwrap();
    assert_eq!(
        outbox
            .iter()
            .filter(|o| o.subject == OUTBOX_SUBJECT_WORKFLOW)
            .count(),
        1
    );
    assert_eq!(
        outbox
            .iter()
            .filter(|o| o.subject == OUTBOX_SUBJECT_RESULT)
            .count(),
        1
    );
    let before = store.list_events().await.unwrap().len();
    let again = store
        .finalize_workflow_if_complete("wf-fail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.aggregate_digest, expected_agg);
    assert_eq!(store.list_events().await.unwrap().len(), before);
    assert_eq!(store.list_outbox().await.unwrap().len(), 2);

    let counts = store.task_counts().await.unwrap();
    assert_eq!(
        (counts.total, counts.succeeded, counts.failed, counts.cancelled),
        (2, 1, 1, 0)
    );
    let wcounts = store.workflow_counts().await.unwrap();
    assert_eq!(
        (
            wcounts.total,
            wcounts.running,
            wcounts.succeeded,
            wcounts.failed,
            wcounts.cancelled
        ),
        (1, 0, 0, 1, 0)
    );

    // Failed task cannot be acquired.
    let err = store
        .acquire_lease("t-f1", "agent-3", "node-3", 1000)
        .await
        .unwrap_err();
    assert!(err.is_task_terminal(), "got {err:?}");
}

// ===========================================================================
// 13. Multi-task all-success workflow aggregate + idempotent finalize
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn workflow_all_success_aggregate_and_idempotent_finalize() {
    let (store, _guard) = fresh_store().await;
    let specs: Vec<TaskSpec> = ["t-s1", "t-s2", "t-s3"]
        .iter()
        .map(|id| TaskSpec::new(*id, payload(2)))
        .collect();
    store
        .create_workflow("wf-ok", "all success", &specs)
        .await
        .unwrap();

    let mut outputs: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();
    for (i, id) in ["t-s1", "t-s2", "t-s3"].iter().enumerate() {
        let p = payload(2);
        let g = store
            .acquire_lease(id, &format!("agent-{i}"), &format!("node-{i}"), 3000)
            .await
            .unwrap();
        let g = store
            .mark_running(
                id,
                g.lease_id,
                &format!("agent-{i}"),
                &format!("node-{i}"),
                g.fencing_token,
            )
            .await
            .unwrap();
        let out = final_output(id, &p);
        outputs.insert((*id).to_string(), out.clone());
        let c = store
            .commit_result_fenced(
                id,
                g.lease_id,
                &format!("agent-{i}"),
                &format!("node-{i}"),
                g.fencing_token,
                &out,
                None,
            )
            .await
            .unwrap();
        assert!(c.is_committed());
        assert_eq!(
            c.receipt().workflow_finalized,
            i == 2,
            "only the last task finalizes the workflow"
        );
    }

    let wf = store.get_workflow("wf-ok").await.unwrap().unwrap();
    assert_eq!(wf.status, "SUCCEEDED");
    assert!(wf.finished_at_ms.is_some());
    let wr = store.get_workflow_result("wf-ok").await.unwrap().unwrap();
    let list: Vec<Value> = outputs
        .iter()
        .map(|(task_id, out)| json!({"task_id": task_id, "output_digest": p3_core::output_digest(out)}))
        .collect();
    let expected_agg = p3_core::sha256_value(&Value::Array(list));
    assert_eq!(wr.aggregate_digest, expected_agg);
    assert_eq!(wr.summary["aggregate_digest"], json!(expected_agg));
    assert_eq!(
        (
            wr.task_count,
            wr.succeeded_count,
            wr.failed_count,
            wr.cancelled_count
        ),
        (3, 3, 0, 0)
    );
    // Reference helper agrees with the stored aggregate.
    let tasks: Vec<(String, p3_core::TaskStatus)> = store
        .list_tasks_for_workflow("wf-ok")
        .await
        .unwrap()
        .into_iter()
        .map(|t| (t.task_id, t.status))
        .collect();
    let digests: std::collections::BTreeMap<String, String> = outputs
        .iter()
        .map(|(id, out)| (id.clone(), p3_core::output_digest(out)))
        .collect();
    let (status, agg, summary) =
        p3_store::workflow::compute_workflow_aggregate("wf-ok", &tasks, &digests).unwrap();
    assert_eq!(status, "SUCCEEDED");
    assert_eq!(agg, wr.aggregate_digest);
    assert_eq!(summary, wr.summary);

    // Every result's output recomputes from the task payload via p3-core.
    for id in ["t-s1", "t-s2", "t-s3"] {
        let r = store.get_result(id).await.unwrap().unwrap();
        assert_eq!(r.output, outputs[id]);
        assert_eq!(r.output_digest, p3_core::output_digest(&r.output));
        let t = store.get_task(id).await.unwrap().unwrap();
        assert!(p3_store::lease::verify_output(id, &t.payload, &r.output));
        assert_eq!(t.result_ref.as_deref(), Some(id));
    }

    // Events/outbox exactly once.
    assert_eq!(
        count_workflow_events(&store, "wf-ok", "WORKFLOW_FINALIZED").await,
        1
    );
    let outbox = store.list_outbox().await.unwrap();
    assert_eq!(
        outbox
            .iter()
            .filter(|o| o.subject == OUTBOX_SUBJECT_RESULT)
            .count(),
        3
    );
    assert_eq!(
        outbox
            .iter()
            .filter(|o| o.subject == OUTBOX_SUBJECT_WORKFLOW)
            .count(),
        1
    );
    assert_eq!(store.list_results().await.unwrap().len(), 3);
    assert_eq!(store.list_effects().await.unwrap().len(), 3);
    // Every task's final effect key is present once.
    for id in ["t-s1", "t-s2", "t-s3"] {
        assert!(store
            .get_effect_by_key(&format!("{id}:effect:final"))
            .await
            .unwrap()
            .is_some());
    }

    // Idempotent finalize: same result, no new event/outbox rows.
    let before = store.list_events().await.unwrap().len();
    for _ in 0..3 {
        let again = store
            .finalize_workflow_if_complete("wf-ok")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.aggregate_digest, expected_agg);
        assert_eq!(again.summary, wr.summary);
    }
    assert_eq!(store.list_events().await.unwrap().len(), before);
    assert_eq!(store.list_outbox().await.unwrap().len(), 4);
    assert_eq!(store.list_workflow_results().await.unwrap().len(), 1);
    assert_eq!(store.task_counts().await.unwrap().succeeded, 3);
    assert_eq!(store.workflow_counts().await.unwrap().succeeded, 1);
}

// ===========================================================================
// 14. cancel_workflow: tasks cancelled, leases expired, aggregate, idempotent
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_workflow_cancels_tasks_expires_leases_and_finalizes() {
    let (store, _guard) = fresh_store().await;
    let p = payload(2);
    store
        .create_workflow(
            "wf-cancel",
            "cancel me",
            &[
                TaskSpec::new("t-c1", p.clone()),
                TaskSpec::new("t-c2", p.clone()),
                TaskSpec::new("t-c3", p.clone()),
            ],
        )
        .await
        .unwrap();

    // t-c1 succeeds; t-c2 is running with an active lease; t-c3 stays pending.
    let g1 = store
        .acquire_lease("t-c1", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g1 = store
        .mark_running("t-c1", g1.lease_id, "agent-1", "node-1", g1.fencing_token)
        .await
        .unwrap();
    let out1 = final_output("t-c1", &p);
    store
        .commit_result_fenced(
            "t-c1",
            g1.lease_id,
            "agent-1",
            "node-1",
            g1.fencing_token,
            &out1,
            None,
        )
        .await
        .unwrap();
    let g2 = store
        .acquire_lease("t-c2", "agent-2", "node-2", 3000)
        .await
        .unwrap();
    let g2 = store
        .mark_running("t-c2", g2.lease_id, "agent-2", "node-2", g2.fencing_token)
        .await
        .unwrap();

    let wr = store.cancel_workflow("wf-cancel", "operator stop").await.unwrap();
    assert_eq!(wr.status, "CANCELLED");
    assert_eq!(
        (
            wr.task_count,
            wr.succeeded_count,
            wr.failed_count,
            wr.cancelled_count
        ),
        (3, 1, 0, 2)
    );
    let expected_agg = p3_core::sha256_value(&json!({
        "workflow_id": "wf-cancel", "status": "CANCELLED", "task_count": 3,
        "succeeded_count": 1, "failed_count": 0, "cancelled_count": 2
    }));
    assert_eq!(wr.aggregate_digest, expected_agg);
    assert_eq!(wr.summary["status"], json!("CANCELLED"));

    let wf = store.get_workflow("wf-cancel").await.unwrap().unwrap();
    assert_eq!(wf.status, "CANCELLED");
    assert_eq!(wf.metadata["cancel_reason"], json!("operator stop"));
    assert!(wf.finished_at_ms.is_some());

    let t1 = store.get_task("t-c1").await.unwrap().unwrap();
    assert_eq!(t1.status, p3_core::TaskStatus::Succeeded);
    let t2 = store.get_task("t-c2").await.unwrap().unwrap();
    assert_eq!(t2.status, p3_core::TaskStatus::Cancelled);
    assert_eq!(t2.last_error.as_deref(), Some("operator stop"));
    assert!(t2.completed_at_ms.is_some());
    let t3 = store.get_task("t-c3").await.unwrap().unwrap();
    assert_eq!(t3.status, p3_core::TaskStatus::Cancelled);

    // The ACTIVE lease of the cancelled running task is EXPIRED; old owner can
    // neither renew nor commit a result or effect.
    let lease2 = store.get_lease("t-c2").await.unwrap().unwrap();
    assert_eq!(lease2.lease_status, "EXPIRED");
    assert!(!lease2.is_active);
    let err = store
        .renew_lease("t-c2", g2.lease_id, "agent-2", "node-2", g2.fencing_token, 2000)
        .await
        .unwrap_err();
    assert!(err.is_lease_lost(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-c2", "renew", "task_terminal").await,
        1
    );
    let err = store
        .commit_result_fenced(
            "t-c2",
            g2.lease_id,
            "agent-2",
            "node-2",
            g2.fencing_token,
            &final_output("t-c2", &p),
            None,
        )
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-c2", "result_commit", "task_terminal").await,
        1
    );
    assert!(store.get_result("t-c2").await.unwrap().is_none());
    assert!(store.list_effects_for_task("t-c2").await.unwrap().is_empty());
    let err = store
        .commit_effect_fenced(
            "t-c2",
            g2.lease_id,
            "agent-2",
            "node-2",
            g2.fencing_token,
            "t-c2:effect:x",
            "email",
            &json!({"x": 1}),
        )
        .await
        .unwrap_err();
    assert!(err.is_lease_lost(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-c2", "effect_commit", "task_terminal").await,
        1
    );
    assert!(store.get_effect_by_key("t-c2:effect:x").await.unwrap().is_none());

    // Events: 2 TASK_CANCELLED, 1 WORKFLOW_FINALIZED, 1 WORKFLOW_CANCELLED.
    assert_eq!(count_events(&store, "t-c2", "TASK_CANCELLED").await, 1);
    assert_eq!(count_events(&store, "t-c3", "TASK_CANCELLED").await, 1);
    assert_eq!(
        count_workflow_events(&store, "wf-cancel", "WORKFLOW_FINALIZED").await,
        1
    );
    assert_eq!(
        count_workflow_events(&store, "wf-cancel", "WORKFLOW_CANCELLED").await,
        1
    );
    let cancel_ev = store
        .list_events_for_workflow("wf-cancel")
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.event_type == "WORKFLOW_CANCELLED")
        .unwrap();
    assert_eq!(cancel_ev.detail["reason"], json!("operator stop"));
    assert_eq!(cancel_ev.detail["cancelled_task_ids"], json!(["t-c2", "t-c3"]));
    assert_eq!(cancel_ev.detail["aggregate_digest"], json!(expected_agg));
    // Workflow outbox row exactly once.
    assert_eq!(
        store
            .list_outbox()
            .await
            .unwrap()
            .iter()
            .filter(|o| o.subject == OUTBOX_SUBJECT_WORKFLOW)
            .count(),
        1
    );

    // Cancelling again is idempotent: same result, no new events/outbox rows.
    let before_events = store.list_events().await.unwrap().len();
    let again = store.cancel_workflow("wf-cancel", "operator stop").await.unwrap();
    assert_eq!(again.aggregate_digest, expected_agg);
    assert_eq!(store.list_events().await.unwrap().len(), before_events);
    assert_eq!(
        store.list_outbox().await.unwrap().len(),
        2,
        "1 result + 1 workflow outbox row"
    );

    // A workflow whose tasks are all succeeded stays SUCCEEDED when cancel is
    // called late (cancel only cancels non-terminal tasks).
    store
        .create_workflow("wf-late", "late cancel", &[TaskSpec::new("t-l1", payload(1))])
        .await
        .unwrap();
    let gl = store
        .acquire_lease("t-l1", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let gl = store
        .mark_running("t-l1", gl.lease_id, "agent-1", "node-1", gl.fencing_token)
        .await
        .unwrap();
    store
        .commit_result_fenced(
            "t-l1",
            gl.lease_id,
            "agent-1",
            "node-1",
            gl.fencing_token,
            &final_output("t-l1", &payload(1)),
            None,
        )
        .await
        .unwrap();
    let late = store.cancel_workflow("wf-late", "too late").await.unwrap();
    assert_eq!(late.status, "SUCCEEDED");
    assert_eq!(
        store.get_workflow("wf-late").await.unwrap().unwrap().status,
        "SUCCEEDED"
    );
    assert_eq!(
        store.get_task("t-l1").await.unwrap().unwrap().status,
        p3_core::TaskStatus::Succeeded
    );
    // Cancel of unknown workflow -> NotFound.
    let err = store.cancel_workflow("wf-nope", "x").await.unwrap_err();
    assert!(err.is_not_found(), "got {err:?}");
}

// ===========================================================================
// 15. DB triggers as final boundary: direct-SQL stale/expired writes rejected
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn db_triggers_enforce_fence_append_only_and_immutability() {
    let (store, _guard) = fresh_store().await;
    let p = payload(2);
    store
        .create_workflow(
            "wf-tr",
            "triggers",
            &[
                TaskSpec::new("t-tr1", p.clone()),
                TaskSpec::new("t-tr2", p.clone()),
                TaskSpec::new("t-tr3", p.clone()),
                TaskSpec::new("t-tr4", p.clone()),
            ],
        )
        .await
        .unwrap();

    // --- t-tr1: valid fence but task is still LEASED -> trigger rejects result.
    let g1 = store
        .acquire_lease("t-tr1", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let t = store.get_task("t-tr1").await.unwrap().unwrap();
    let l = store.get_lease("t-tr1").await.unwrap().unwrap();
    let out = final_output("t-tr1", &p);
    let out_digest = p3_core::output_digest(&out);
    let client = store.pool().get().await.unwrap();
    let err = client
        .execute(
            "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, \
             fencing_token, idempotency_key, input_digest, output_digest, output_json) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            &[
                &"t-tr1",
                &"wf-tr",
                &"agent-1",
                &"node-1",
                &l.lease_id,
                &l.lease_generation,
                &l.fencing_token,
                &t.idempotency_key,
                &t.input_digest,
                &out_digest,
                &out,
            ],
        )
        .await
        .expect_err("result insert for LEASED task must be rejected by DB trigger");
    let msg = db_msg(&err);
    assert!(
        msg.contains("p3_fencing_rejected") && msg.contains("non-RUNNING"),
        "unexpected: {msg}"
    );

    // Now RUNNING: a stale token (token-1) is rejected by the DB trigger even
    // when the application checks are bypassed with direct SQL.
    store
        .mark_running("t-tr1", g1.lease_id, "agent-1", "node-1", g1.fencing_token)
        .await
        .unwrap();
    let bad_token = g1.fencing_token - 1;
    let err = client
        .execute(
            "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, \
             fencing_token, idempotency_key, input_digest, output_digest, output_json) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            &[
                &"t-tr1",
                &"wf-tr",
                &"agent-1",
                &"node-1",
                &l.lease_id,
                &l.lease_generation,
                &bad_token,
                &t.idempotency_key,
                &t.input_digest,
                &out_digest,
                &out,
            ],
        )
        .await
        .expect_err("stale-token direct result insert must be rejected");
    let msg = db_msg(&err);
    assert!(
        msg.contains("p3_fencing_rejected") && msg.contains("stale result"),
        "unexpected: {msg}"
    );

    // Stale effect insert -> rejected.
    let effect_key = "t-tr1:effect:direct-stale";
    let err = client
        .execute(
            "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, \
             lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            &[
                &Uuid::new_v4(), &effect_key, &"t-tr1", &l.lease_id, &"agent-1", &"node-1",
                &l.lease_generation, &bad_token, &"email", &p3_core::sha256_value(&json!({"x": 1})), &json!({"x": 1}),
            ],
        )
        .await
        .expect_err("stale-token direct effect insert must be rejected");
    let msg = db_msg(&err);
    assert!(
        msg.contains("p3_fencing_rejected") && msg.contains("stale effect"),
        "unexpected: {msg}"
    );
    // Wrong owner with valid token -> also rejected.
    let err = client
        .execute(
            "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, \
             lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            &[
                &Uuid::new_v4(), &"t-tr1:effect:direct-intruder", &"t-tr1", &l.lease_id, &"intruder", &"node-1",
                &l.lease_generation, &l.fencing_token, &"email", &p3_core::sha256_value(&json!({"x": 1})), &json!({"x": 1}),
            ],
        )
        .await
        .expect_err("intruder direct effect insert must be rejected");
    let msg = db_msg(&err);
    assert!(
        msg.contains("p3_fencing_rejected") && msg.contains("stale effect"),
        "unexpected: {msg}"
    );

    // --- t-tr2: expired lease boundary enforced with DB clock.
    let g2 = store
        .acquire_lease("t-tr2", "agent-1", "node-1", 70)
        .await
        .unwrap();
    store
        .mark_running("t-tr2", g2.lease_id, "agent-1", "node-1", g2.fencing_token)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(110)).await;
    let t2 = store.get_task("t-tr2").await.unwrap().unwrap();
    let err = client
        .execute(
            "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, \
             fencing_token, idempotency_key, input_digest, output_digest, output_json) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
            &[
                &"t-tr2",
                &"wf-tr",
                &"agent-1",
                &"node-1",
                &g2.lease_id,
                &g2.lease_generation,
                &g2.fencing_token,
                &t2.idempotency_key,
                &t2.input_digest,
                &out_digest,
                &final_output("t-tr2", &p),
            ],
        )
        .await
        .expect_err("expired-lease direct result insert must be rejected");
    let msg = db_msg(&err);
    assert!(
        msg.contains("p3_fencing_rejected") && msg.contains("lease expired"),
        "unexpected: {msg}"
    );

    // --- t-tr3: valid commit through the store, then append-only guards.
    let g3 = store
        .acquire_lease("t-tr3", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g3 = store
        .mark_running("t-tr3", g3.lease_id, "agent-1", "node-1", g3.fencing_token)
        .await
        .unwrap();
    let out3 = final_output("t-tr3", &p);
    store
        .commit_result_fenced(
            "t-tr3",
            g3.lease_id,
            "agent-1",
            "node-1",
            g3.fencing_token,
            &out3,
            None,
        )
        .await
        .unwrap();
    for (sql, what) in [
        (
            "UPDATE p3_results SET output_digest = 'tampered' WHERE task_id = 't-tr3'",
            "results update",
        ),
        ("DELETE FROM p3_results WHERE task_id = 't-tr3'", "results delete"),
        (
            "UPDATE p3_events SET event_type = 'TAMPERED' WHERE task_id = 't-tr3'",
            "events update",
        ),
        ("DELETE FROM p3_events WHERE task_id = 't-tr3'", "events delete"),
        (
            "UPDATE p3_side_effect_ledger SET payload_json = '{}'::jsonb WHERE task_id = 't-tr3'",
            "ledger update",
        ),
        (
            "DELETE FROM p3_side_effect_ledger WHERE task_id = 't-tr3'",
            "ledger delete",
        ),
    ] {
        let err = client
            .execute(sql, &[])
            .await
            .expect_err(&format!("{what} must be blocked"));
        let msg = db_msg(&err);
        assert!(msg.contains("append-only"), "{what}: unexpected: {msg}");
    }
    // Task fence/lease_generation regression blocked; duplicate token on lease
    // is impossible (unique) and token regression on task rejected.
    let err = client
        .execute(
            "UPDATE p3_tasks SET fencing_token = 0 WHERE task_id = 't-tr3'",
            &[],
        )
        .await
        .expect_err("task fencing token regression must be blocked");
    assert!(
        db_msg(&err).contains("regression"),
        "unexpected: {}",
        db_msg(&err)
    );
    let err = client
        .execute(
            "UPDATE p3_tasks SET lease_generation = 0 WHERE task_id = 't-tr3'",
            &[],
        )
        .await
        .expect_err("task lease_generation regression must be blocked");
    assert!(
        db_msg(&err).contains("lease_generation regression"),
        "unexpected: {}",
        db_msg(&err)
    );

    // Illegal workflow/task transitions: a terminal workflow/task cannot go
    // back to RUNNING (a separate single-task workflow is finalized first).
    store
        .create_workflow(
            "wf-ill",
            "illegal transitions",
            &[TaskSpec::new("t-ill", p.clone())],
        )
        .await
        .unwrap();
    let gi = store
        .acquire_lease("t-ill", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let gi = store
        .mark_running("t-ill", gi.lease_id, "agent-1", "node-1", gi.fencing_token)
        .await
        .unwrap();
    store
        .commit_result_fenced(
            "t-ill",
            gi.lease_id,
            "agent-1",
            "node-1",
            gi.fencing_token,
            &final_output("t-ill", &p),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        store.get_workflow("wf-ill").await.unwrap().unwrap().status,
        "SUCCEEDED"
    );
    let err = client
        .execute(
            "UPDATE p3_workflows SET status = 'RUNNING', state_version = state_version + 1 WHERE workflow_id = 'wf-ill'",
            &[],
        )
        .await
        .expect_err("illegal workflow transition must be blocked");
    let msg = db_msg(&err);
    assert!(msg.contains("illegal workflow transition"), "unexpected: {msg}");
    let err = client
        .execute(
            "UPDATE p3_tasks SET status = 'RUNNING', state_version = state_version + 1 WHERE task_id = 't-ill'",
            &[],
        )
        .await
        .expect_err("terminal task must not transition");
    let msg = db_msg(&err);
    assert!(
        msg.contains("terminal task") || msg.contains("illegal task transition"),
        "unexpected: {msg}"
    );
    // wf-tr itself is still RUNNING with t-tr4 pending.
    assert_eq!(
        store.get_workflow("wf-tr").await.unwrap().unwrap().status,
        "RUNNING"
    );

    // --- t-tr4: checkpoint immutability + cleanup guard at DB level.
    let g4 = store
        .acquire_lease("t-tr4", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g4 = store
        .mark_running("t-tr4", g4.lease_id, "agent-1", "node-1", g4.fencing_token)
        .await
        .unwrap();
    let cp = store
        .save_checkpoint(
            "t-tr4",
            g4.lease_id,
            "agent-1",
            "node-1",
            g4.fencing_token,
            0,
            &state_at("t-tr4", &p, 1),
            p3_core::EXECUTOR_TYPE,
            "1.0",
        )
        .await
        .unwrap();
    let err = client
        .execute(
            "UPDATE p3_checkpoints SET state_digest = 'tampered' WHERE checkpoint_id = $1",
            &[&cp.checkpoint_id],
        )
        .await
        .expect_err("checkpoint update must be blocked");
    assert!(db_msg(&err).contains("immutable"), "unexpected: {}", db_msg(&err));
    let err = client
        .execute(
            "DELETE FROM p3_checkpoints WHERE checkpoint_id = $1",
            &[&cp.checkpoint_id],
        )
        .await
        .expect_err("deleting the current checkpoint must be blocked");
    assert!(
        db_msg(&err).contains("referenced by current task state"),
        "unexpected: {}",
        db_msg(&err)
    );
    // Blob digest mismatch on direct insert blocked.
    let err = client
        .execute(
            "INSERT INTO p3_checkpoint_blobs (checkpoint_id, content, content_sha256) VALUES ($1, 'x', 'y')",
            &[&Uuid::new_v4()],
        )
        .await
        .expect_err("blob without checkpoint metadata must be blocked");
    assert!(
        db_msg(&err).contains("without metadata"),
        "unexpected: {}",
        db_msg(&err)
    );

    // Counter guard (accepted by lead; p3_fencing_counter_guard): reset/regress
    // and delete are blocked at DB level.
    let before: i64 = client
        .query_one("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    let err = client
        .execute("UPDATE p3_fencing_counter SET value = 0 WHERE id = 1", &[])
        .await
        .expect_err("counter reset must be blocked by DB guard");
    assert!(
        db_msg(&err).to_lowercase().contains("counter"),
        "unexpected: {}",
        db_msg(&err)
    );
    let err = client
        .execute("DELETE FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .expect_err("counter delete must be blocked by DB guard");
    assert!(
        db_msg(&err).to_lowercase().contains("counter"),
        "unexpected: {}",
        db_msg(&err)
    );
    let after: i64 = client
        .query_one("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(before, after);
    assert!(before >= 4);
}

// ===========================================================================
// 16. Registry: nodes, agents, schedulers, heartbeats, stale detection
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registry_nodes_agents_schedulers_heartbeats_and_stale() {
    let (store, _guard) = fresh_store().await;
    let boot1 = Uuid::new_v4();
    let n1 = store
        .register_node("node-1", "local-host", boot1, 2)
        .await
        .unwrap();
    assert_eq!(n1.status, "ACTIVE");
    assert_eq!(n1.restart_count, 0);
    assert_eq!(n1.agents_total, 2);
    assert_eq!(n1.boot_id, boot1);
    assert!(n1.stopped_at_ms.is_none());

    // Same boot re-register: no restart increment.
    let n1b = store
        .register_node("node-1", "local-host", boot1, 2)
        .await
        .unwrap();
    assert_eq!(n1b.restart_count, 0);
    assert_eq!(n1b.started_at_ms, n1.started_at_ms);

    // New boot: restart_count++ and started_at advances.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let boot2 = Uuid::new_v4();
    let n1c = store
        .register_node("node-1", "local-host", boot2, 3)
        .await
        .unwrap();
    assert_eq!(n1c.restart_count, 1);
    assert!(n1c.started_at_ms >= n1.started_at_ms);
    assert_eq!(n1c.agents_total, 3);
    assert_eq!(n1c.boot_id, boot2);
    assert_eq!(count_events(&store, "node-1-ignore", "NODE_REGISTERED").await, 0); // node events have no task_id
    let node_events: Vec<_> = store
        .list_events()
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.event_type == "NODE_REGISTERED" && e.node_id.as_deref() == Some("node-1"))
        .collect();
    assert_eq!(node_events.len(), 3);
    assert_eq!(node_events[2].detail["restart_count"], json!(1));
    assert_eq!(node_events[2].detail["new_boot"], json!(true));

    // Agents.
    let agents = store
        .register_agents(
            "node-1",
            &[
                AgentSpec::new("agent-1"),
                AgentSpec::new("agent-2")
                    .with_team("verify")
                    .with_concurrency_limit(4),
            ],
        )
        .await
        .unwrap();
    assert_eq!(agents.len(), 2);
    let a1 = agents.iter().find(|a| a.agent_id == "agent-1").unwrap();
    assert_eq!(a1.node_id, "node-1");
    assert_eq!(a1.team, "general");
    assert_eq!(a1.concurrency_limit, 1);
    assert_eq!(a1.status, "ACTIVE");
    let a2 = agents.iter().find(|a| a.agent_id == "agent-2").unwrap();
    assert_eq!(a2.team, "verify");
    assert_eq!(a2.concurrency_limit, 4);
    let active = store.list_active_agents().await.unwrap();
    assert_eq!(active.len(), 2);
    assert_eq!(store.list_agents().await.unwrap().len(), 2);
    // Invalid specs.
    let err = store
        .register_agents("node-1", &[AgentSpec::new("bad").with_concurrency_limit(0)])
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "got {err:?}");
    let err = store
        .register_agents("missing-node", &[AgentSpec::new("x")])
        .await
        .unwrap_err();
    assert!(err.is_not_found(), "got {err:?}");

    // Heartbeats.
    assert!(store.heartbeat_node("node-1").await.unwrap());
    assert!(!store.heartbeat_node("missing").await.unwrap());
    assert_eq!(store.heartbeat_agents("node-1").await.unwrap(), 2);

    // Stale detection (DB clock): wait past offline_ms.
    tokio::time::sleep(Duration::from_millis(90)).await;
    let report = store.mark_stale_nodes(50).await.unwrap();
    assert_eq!(report.nodes_marked, vec!["node-1".to_string()]);
    assert_eq!(report.agents_marked, 2);
    assert_eq!(report.offline_ms, 50);
    let n = store.get_node("node-1").await.unwrap().unwrap();
    assert_eq!(n.status, "OFFLINE");
    assert!(n.stopped_at_ms.is_some());
    assert!(
        store.list_active_agents().await.unwrap().is_empty(),
        "stale node agents are not schedulable"
    );
    let stale_ev: Vec<_> = store
        .list_events()
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.event_type == "NODE_STALE")
        .collect();
    assert_eq!(stale_ev.len(), 1);
    assert_eq!(stale_ev[0].node_id.as_deref(), Some("node-1"));
    // No nodes stale now -> empty report.
    let report2 = store.mark_stale_nodes(50).await.unwrap();
    assert!(report2.nodes_marked.is_empty());
    assert_eq!(report2.agents_marked, 0);

    // Heartbeat revives node + agents.
    assert!(store.heartbeat_node("node-1").await.unwrap());
    assert_eq!(store.heartbeat_agents("node-1").await.unwrap(), 2);
    assert_eq!(store.get_node("node-1").await.unwrap().unwrap().status, "ACTIVE");
    assert_eq!(store.list_active_agents().await.unwrap().len(), 2);

    // Graceful stop: node + agents OFFLINE, not schedulable.
    assert!(store.stop_node("node-1").await.unwrap());
    assert!(!store.stop_node("node-1-missing").await.unwrap());
    assert_eq!(store.get_node("node-1").await.unwrap().unwrap().status, "OFFLINE");
    assert!(store.list_active_agents().await.unwrap().is_empty());
    let stopped_ev: Vec<_> = store
        .list_events()
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.event_type == "NODE_STOPPED")
        .collect();
    assert_eq!(stopped_ev.len(), 1);

    // Schedulers: register/restart/heartbeat/stop + claim counters.
    let sb1 = Uuid::new_v4();
    let s1 = store.register_scheduler("sched-1", sb1).await.unwrap();
    assert_eq!(s1.status, "ACTIVE");
    assert_eq!(s1.restart_count, 0);
    let s1b = store.register_scheduler("sched-1", sb1).await.unwrap();
    assert_eq!(s1b.restart_count, 0);
    let s1c = store.register_scheduler("sched-1", Uuid::new_v4()).await.unwrap();
    assert_eq!(s1c.restart_count, 1);
    assert!(store.heartbeat_scheduler("sched-1").await.unwrap());
    assert!(!store.heartbeat_scheduler("nope").await.unwrap());
    assert!(store.bump_scheduler_claim("sched-1", true).await.unwrap());
    assert!(store.bump_scheduler_claim("sched-1", true).await.unwrap());
    assert!(store.bump_scheduler_claim("sched-1", false).await.unwrap());
    let s = store.list_schedulers().await.unwrap();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].claim_wins, 2);
    assert_eq!(s[0].claim_rejections, 1);
    assert!(store.stop_scheduler("sched-1").await.unwrap());
    assert!(!store.stop_scheduler("nope").await.unwrap());
    let s = store.list_schedulers().await.unwrap();
    assert_eq!(s[0].status, "STOPPED");
    assert!(s[0].stopped_at_ms.is_some());
    // Heartbeat of a stopped scheduler revives it (restart without new boot id).
    assert!(store.heartbeat_scheduler("sched-1").await.unwrap());
    assert_eq!(store.list_schedulers().await.unwrap()[0].status, "ACTIVE");

    // mark_stale_nodes invalid argument.
    let err = store.mark_stale_nodes(0).await.unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "got {err:?}");
}

// ===========================================================================
// 17. claimable_tasks / active lease queries / expire_leases
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claimable_tasks_lease_queries_and_expire() {
    let (store, _guard) = fresh_store().await;
    let p = payload(2);
    store
        .create_workflow(
            "wf-claim",
            "claim",
            &[
                TaskSpec::new("t-q1", p.clone()),
                TaskSpec::new("t-q2", p.clone()),
                TaskSpec::new("t-q3", p.clone()),
            ],
        )
        .await
        .unwrap();
    let ids = |v: &[TaskRecord]| -> Vec<String> { v.iter().map(|t| t.task_id.clone()).collect() };
    let lease_ids = |v: &[LeaseGrant]| -> Vec<String> { v.iter().map(|l| l.task_id.clone()).collect() };

    // All three PENDING tasks are claimable; limit is honored.
    assert_eq!(store.claimable_tasks(10).await.unwrap().len(), 3);
    assert_eq!(store.claimable_tasks(1).await.unwrap().len(), 1);
    assert_eq!(store.claimable_tasks(0).await.unwrap().len(), 0);

    // t-q1 leased with long TTL (not claimable); t-q2 leased with short TTL.
    let g1 = store
        .acquire_lease("t-q1", "agent-1", "node-1", 3000)
        .await
        .unwrap();
    let g2 = store
        .acquire_lease("t-q2", "agent-1", "node-1", 70)
        .await
        .unwrap();
    let c = store.claimable_tasks(10).await.unwrap();
    assert_eq!(
        ids(&c),
        vec!["t-q3".to_string()],
        "only pending t-q3 is claimable while leases are live"
    );

    // Ordered by lease_until (the short-TTL t-q2 expires first), then task_id.
    assert_eq!(
        lease_ids(&store.active_leases_for_node("node-1").await.unwrap()),
        vec!["t-q2".to_string(), "t-q1".to_string()]
    );
    assert!(store
        .active_leases_for_node("node-other")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(store.active_leases_for_owner("agent-1").await.unwrap().len(), 2);
    assert!(store
        .active_leases_for_owner("agent-other")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(store.list_active_leases().await.unwrap().len(), 2);
    let counts = store.active_lease_counts().await.unwrap();
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].agent_id, "agent-1");
    assert_eq!(counts[0].node_id, "node-1");
    assert_eq!(counts[0].active_leases, 2);

    // Wait past t-q2's TTL: DB-clock claimability includes the expired task.
    tokio::time::sleep(Duration::from_millis(110)).await;
    let c = store.claimable_tasks(10).await.unwrap();
    let mut got = ids(&c);
    got.sort();
    assert_eq!(got, vec!["t-q2".to_string(), "t-q3".to_string()]);
    assert_eq!(store.active_leases_for_node("node-1").await.unwrap().len(), 1);
    assert_eq!(store.active_leases_for_owner("agent-1").await.unwrap().len(), 1);
    assert_eq!(store.active_lease_counts().await.unwrap()[0].active_leases, 1);

    // expire_leases marks only the expired one, emits LEASE_EXPIRED, leaves
    // task status untouched; task becomes claimable for takeover.
    let report = store.expire_leases().await.unwrap();
    assert_eq!(report.count, 1);
    assert_eq!(report.expired[0].task_id, "t-q2");
    assert_eq!(report.expired[0].lease_id, g2.lease_id);
    assert_eq!(report.expired[0].lease_owner, "agent-1");
    assert!(report.now_ms >= g2.lease_until_ms);
    let l2 = store.get_lease("t-q2").await.unwrap().unwrap();
    assert_eq!(l2.lease_status, "EXPIRED");
    assert!(!l2.is_active);
    assert_eq!(
        store.get_task("t-q2").await.unwrap().unwrap().status,
        p3_core::TaskStatus::Leased
    );
    assert_eq!(count_events(&store, "t-q2", EVENT_LEASE_EXPIRED).await, 1);
    assert_eq!(count_events(&store, "t-q1", EVENT_LEASE_EXPIRED).await, 0);
    // expire_leases is idempotent.
    assert_eq!(store.expire_leases().await.unwrap().count, 0);

    // Release t-q1 -> claimable, lease RELEASED, event.
    let rel = store
        .release_lease("t-q1", g1.lease_id, "agent-1", g1.fencing_token)
        .await
        .unwrap();
    assert_eq!(rel.lease_status, "RELEASED");
    assert!(!rel.is_active);
    assert_eq!(count_events(&store, "t-q1", EVENT_LEASE_RELEASED).await, 1);
    let c = store.claimable_tasks(10).await.unwrap();
    let mut got = ids(&c);
    got.sort();
    assert_eq!(
        got,
        vec!["t-q1".to_string(), "t-q2".to_string(), "t-q3".to_string()]
    );

    // A second owner takes over t-q2 after expiry -> TAKEOVER with higher token.
    let g2b = store
        .acquire_lease("t-q2", "agent-2", "node-2", 3000)
        .await
        .unwrap();
    assert!(g2b.fencing_token > g2.fencing_token);
    assert_eq!(g2b.lease_owner, "agent-2");
    assert_eq!(g2b.owner_node_id, "node-2");
    assert_eq!(count_events(&store, "t-q2", EVENT_TAKEOVER).await, 1);
    assert_eq!(store.active_leases_for_node("node-2").await.unwrap().len(), 1);
    assert_eq!(
        lease_ids(&store.active_leases_for_node("node-2").await.unwrap()),
        vec!["t-q2".to_string()]
    );

    // Releasing with a stale token/owner is rejected and recorded.
    let err = store
        .release_lease("t-q2", g2.lease_id, "agent-1", g2.fencing_token)
        .await
        .unwrap_err();
    assert!(err.is_fencing_rejected(), "got {err:?}");
    assert_eq!(
        count_rejections(&store, "t-q2", "release", "stale_fencing_token").await,
        1
    );
    assert_eq!(
        store.get_lease("t-q2").await.unwrap().unwrap().lease_owner,
        "agent-2"
    );

    // Counts reflect current state: t-q1 RELEASED, t-q2 LEASED, t-q3 PENDING.
    let tc = store.task_counts().await.unwrap();
    assert_eq!(
        (
            tc.total,
            tc.pending,
            tc.leased,
            tc.running,
            tc.succeeded,
            tc.failed,
            tc.cancelled
        ),
        (3, 1, 2, 0, 0, 0, 0)
    );
    let wc = store.workflow_counts().await.unwrap();
    assert_eq!((wc.total, wc.running), (1, 1));
}

// ===========================================================================
// 18. Lifecycle: health, migrate idempotent, meta, reset guards, reset semantics
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_meta_reset_guards_and_fresh_state() {
    let (store, _guard) = fresh_store().await;
    assert!(store.schema_ready().await.unwrap());
    store.health().await.unwrap();
    // migrate on an existing schema is a no-op and keeps data/counter.
    store.set_meta("run_id", "abc-123").await.unwrap();
    store.migrate().await.unwrap();
    store.migrate().await.unwrap();
    assert_eq!(
        store.get_meta("run_id").await.unwrap().as_deref(),
        Some("abc-123")
    );
    let meta = store.all_meta().await.unwrap();
    assert_eq!(meta.get("run_id").map(String::as_str), Some("abc-123"));
    assert_eq!(meta.get("schema_version").map(String::as_str), Some("1"));

    // Guard predicates.
    assert!(check_reset_guard("p3test").is_ok());
    assert!(check_reset_guard("p3test_clone").is_ok());
    assert!(check_reset_guard("p3swarm").is_err());
    assert!(check_reset_guard("p3ha").is_err());
    assert!(check_reset_guard("p1swarm").is_err());
    assert!(check_reset_guard("p2swarm").is_err());
    assert!(check_reset_guard("p2control").is_err());
    assert!(check_reset_guard("postgres").is_err());
    assert!(check_benchmark_reset_guard("p3swarm").is_ok());
    assert!(check_benchmark_reset_guard("p3ha").is_ok());
    assert!(check_benchmark_reset_guard("p3test").is_err());
    assert!(check_benchmark_reset_guard("p3test_tests").is_err());
    assert!(check_benchmark_reset_guard("p2swarm").is_err());
    assert!(check_benchmark_reset_guard("p1swarm").is_err());
    assert!(check_benchmark_reset_guard("p2control").is_err());

    // reset_for_benchmark must refuse this p3test database and change nothing.
    let err = store.reset_for_benchmark().await.unwrap_err();
    assert!(matches!(err, StoreError::ResetGuard(_)), "got {err:?}");
    assert_eq!(
        store.get_meta("run_id").await.unwrap().as_deref(),
        Some("abc-123")
    );

    // Fresh state: create workflow + lease -> token 1; reset_database -> all
    // state cleared, counter 0, next lease token 1 again.
    let _p = create_single(&store, "wf-life", "t-life", 2).await;
    let g = store
        .acquire_lease("t-life", "agent-1", "node-1", 2000)
        .await
        .unwrap();
    assert_eq!(g.fencing_token, 1);
    store.reset_database().await.unwrap();
    assert!(store.list_tasks().await.unwrap().is_empty());
    assert!(store.list_leases().await.unwrap().is_empty());
    assert!(store.list_events().await.unwrap().is_empty());
    assert!(store.list_results().await.unwrap().is_empty());
    assert!(store.get_meta("run_id").await.unwrap().is_none());
    let counter: i64 = store
        .pool()
        .get()
        .await
        .unwrap()
        .query_one("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(counter, 0);
    let _p = create_single(&store, "wf-life2", "t-life2", 2).await;
    let g2 = store
        .acquire_lease("t-life2", "agent-1", "node-1", 2000)
        .await
        .unwrap();
    assert_eq!(
        g2.fencing_token, 1,
        "fresh test DB counter restarts at 0 -> token 1"
    );
    store.health().await.unwrap();
    assert!(store.schema_ready().await.unwrap());
}
