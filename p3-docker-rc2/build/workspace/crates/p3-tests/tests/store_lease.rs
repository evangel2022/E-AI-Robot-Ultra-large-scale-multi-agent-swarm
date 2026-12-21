//! Store-level lease adversarial tests against real PostgreSQL (`p3test*`):
//! concurrent acquisition, strictly increasing fencing tokens across
//! takeovers, renewal validation, DB-clock expiry authority (client clock
//! offsets irrelevant), `mark_running`, `expire_leases` and claimability.
//!
//! Every test runs against the isolated `p3test_tests` clone by default (see
//! `tests/common/mod.rs`); no test resets the database, so tests may run in
//! parallel with unique workflow/task ids.

mod common;

use common::*;
use p3_store::{LeaseGrant, PgStore, StoreError};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;
use uuid::Uuid;

fn assert_lease_held(err: &StoreError, ctx: &str) {
    assert!(
        err.is_lease_held(),
        "{ctx}: expected LeaseHeld, got {err:?} ({err})"
    );
}

fn assert_lease_lost_or_fenced(err: &StoreError, ctx: &str) {
    assert!(
        err.is_lease_lost() || err.is_fencing_rejected() || err.is_lease_expired(),
        "{ctx}: expected LeaseLost/FencingRejected/LeaseExpired, got {err:?} ({err})"
    );
}

async fn count_rejections(c: &tokio_postgres::Client, task_id: &str, operation: &str) -> i64 {
    c.query_one(
        "SELECT count(*) FROM p3_rejections WHERE task_id = $1 AND operation = $2",
        &[&task_id, &operation],
    )
    .await
    .expect("count rejections")
    .get(0)
}

async fn count_events(c: &tokio_postgres::Client, task_id: &str, event_type: &str) -> i64 {
    c.query_one(
        "SELECT count(*) FROM p3_events WHERE task_id = $1 AND event_type = $2",
        &[&task_id, &event_type],
    )
    .await
    .expect("count events")
    .get(0)
}

// ---------------------------------------------------------------------------
// L1: 32 concurrent workers race for the same task -> exactly one ACTIVE owner.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_acquire_same_task_yields_exactly_one_active_owner() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 1, 3).await;
    let task_id = task_ids[0].clone();
    let counter_before = counter_value(&c).await;

    const WORKERS: usize = 32;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut handles = Vec::with_capacity(WORKERS);
    for i in 0..WORKERS {
        let store = store.clone();
        let barrier = barrier.clone();
        let task = task_id.clone();
        let owner = format!("agent-race-{i:02}");
        let node = format!("node-race-{i:02}");
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            store.acquire_lease(&task, &owner, &node, 5_000).await
        }));
    }

    let mut wins: Vec<LeaseGrant> = Vec::new();
    let mut losses: Vec<StoreError> = Vec::new();
    for h in handles {
        match h.await.expect("worker task panicked") {
            Ok(g) => wins.push(g),
            Err(e) => losses.push(e),
        }
    }

    assert_eq!(
        wins.len(),
        1,
        "exactly one concurrent acquirer must win; wins={wins:?}"
    );
    assert_eq!(losses.len(), WORKERS - 1, "all other acquirers must lose");
    for e in &losses {
        assert_lease_held(e, "concurrent acquire loser");
    }
    let win = &wins[0];
    assert_eq!(win.task_id, task_id);
    assert_eq!(win.lease_generation, 1);
    assert_eq!(win.attempt, 1);
    assert_eq!(win.lease_status, "ACTIVE");
    assert!(win.is_active);
    assert!(win.lease_until_ms > win.acquired_at_ms);
    assert!(win.fencing_token > 0);
    assert!(win.fencing_token > counter_before);

    // Exactly one ACTIVE lease row and one lease row overall for the task.
    let leased: LeaseGrant = store
        .get_lease(&task_id)
        .await
        .expect("get_lease")
        .expect("lease row must exist");
    assert_eq!(leased.lease_id, win.lease_id);
    assert_eq!(leased.lease_owner, win.lease_owner);
    assert_eq!(leased.owner_node_id, win.owner_node_id);
    assert_eq!(leased.fencing_token, win.fencing_token);
    assert!(leased.is_active);
    let rows: i64 = c
        .query_one("SELECT count(*) FROM p3_leases WHERE task_id = $1", &[&task_id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 1, "p3_leases is keyed by task_id; exactly one row");
    let active: i64 = c
        .query_one(
            "SELECT count(*) FROM p3_leases WHERE task_id = $1 AND status = 'ACTIVE'",
            &[&task_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(active, 1, "exactly one ACTIVE owner");

    // Task row reflects the single winner.
    let t = store.get_task(&task_id).await.unwrap().expect("task row");
    assert_eq!(t.status.as_str(), "LEASED");
    assert_eq!(t.fencing_token, win.fencing_token);
    assert_eq!(t.lease_generation, 1);
    assert_eq!(t.attempt, 1);

    // Losers are recorded: one acquire/lease_held rejection per loser.
    let rej = count_rejections(&c, &task_id, "acquire").await;
    assert_eq!(rej, (WORKERS - 1) as i64, "every loser must be recorded");
    let held: i64 = c
        .query_one(
            "SELECT count(*) FROM p3_rejections WHERE task_id = $1 AND operation = 'acquire' AND reason = 'lease_held'",
            &[&task_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(held, (WORKERS - 1) as i64);

    // Query helpers agree on the active owner.
    let by_node = store
        .active_leases_for_node(&win.owner_node_id)
        .await
        .expect("active_leases_for_node");
    assert!(by_node
        .iter()
        .any(|g| g.task_id == task_id && g.lease_id == win.lease_id));
    let by_owner = store
        .active_leases_for_owner(&win.lease_owner)
        .await
        .expect("active_leases_for_owner");
    assert!(by_owner
        .iter()
        .any(|g| g.task_id == task_id && g.lease_id == win.lease_id));
    // A non-winner's node/owner has no active lease for this task.
    assert!(store
        .active_leases_for_node("node-race-00")
        .await
        .unwrap()
        .iter()
        .all(|g| g.task_id != task_id || win.owner_node_id == "node-race-00"));

    // Lease event recorded exactly once for the task.
    let ev = count_events(&c, &task_id, "ACQUIRED").await;
    assert_eq!(ev, 1, "one ACQUIRED event for the single winner");

    // Fencing counter advanced and never below the issued token.
    let counter_after = counter_value(&c).await;
    assert!(counter_after >= win.fencing_token);
    assert!(counter_after >= counter_before);
}

// ---------------------------------------------------------------------------
// L2: 24 concurrent workers racing over a batch of 12 tasks: each task has
// exactly one owner; every task is granted exactly once; all tokens are unique.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_acquire_batch_has_one_owner_per_task_and_unique_tokens() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 12, 2).await;

    const WORKERS: usize = 24;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut handles = Vec::with_capacity(WORKERS);
    for i in 0..WORKERS {
        let store = store.clone();
        let barrier = barrier.clone();
        let tasks = task_ids.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut wins = Vec::new();
            let mut losses = 0usize;
            for (j, _task) in tasks.iter().enumerate() {
                // Rotate order so workers contend from different starting points.
                let idx = (j + i) % tasks.len();
                let task = &tasks[idx];
                let owner = format!("agent-batch-{i:02}");
                let node = format!("node-batch-{i:02}");
                match store.acquire_lease(task, &owner, &node, 5_000).await {
                    Ok(g) => wins.push(g),
                    Err(e) => {
                        assert!(e.is_lease_held(), "unexpected acquire error: {e:?} ({e})");
                        losses += 1;
                    }
                }
            }
            (wins, losses)
        }));
    }

    let mut all_wins: Vec<LeaseGrant> = Vec::new();
    let mut all_losses = 0usize;
    for h in handles {
        let (w, l) = h.await.expect("worker panicked");
        all_wins.extend(w);
        all_losses += l;
    }

    assert_eq!(
        all_wins.len(),
        task_ids.len(),
        "each of the 12 tasks must be granted exactly once"
    );
    assert_eq!(
        all_losses,
        task_ids.len() * (WORKERS - 1),
        "each task must reject the other 23 workers"
    );

    // One win per task and globally unique tokens / lease ids.
    let mut tokens: Vec<i64> = all_wins.iter().map(|g| g.fencing_token).collect();
    tokens.sort_unstable();
    tokens.dedup();
    assert_eq!(
        tokens.len(),
        task_ids.len(),
        "fencing tokens must be unique per grant"
    );
    let mut lease_ids: Vec<Uuid> = all_wins.iter().map(|g| g.lease_id).collect();
    lease_ids.sort();
    lease_ids.dedup();
    assert_eq!(lease_ids.len(), task_ids.len(), "lease ids must be unique");
    for g in &all_wins {
        assert!(g.is_active, "winner grant must be active");
        assert!(task_ids.contains(&g.task_id));
    }
    for task in &task_ids {
        let wins_for_task = all_wins.iter().filter(|g| &g.task_id == task).count();
        assert_eq!(wins_for_task, 1, "task {task} must have exactly one winner");
        let active: i64 = c
            .query_one(
                "SELECT count(*) FROM p3_leases WHERE task_id = $1 AND status = 'ACTIVE'",
                &[task],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(active, 1, "task {task} must have exactly one ACTIVE lease row");
        let t = store.get_task(task).await.unwrap().unwrap();
        assert_eq!(t.status.as_str(), "LEASED");
        let rejections = count_rejections(&c, task, "acquire").await;
        assert_eq!(
            rejections as usize,
            WORKERS - 1,
            "task {task}: all losers recorded"
        );
    }
}

// ---------------------------------------------------------------------------
// L3: sequential takeovers after DB-clock expiry -> strictly increasing tokens.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sequential_takeovers_strictly_increase_tokens_and_losers_are_recorded() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 1, 3).await;
    let task_id = task_ids[0].clone();
    let counter_before = counter_value(&c).await;

    // Takeover 1: owner A, short TTL.
    let a = store
        .acquire_lease(&task_id, "agent-owner-a", "node-owner-a", 300)
        .await
        .expect("initial acquire");
    assert_eq!(a.lease_generation, 1);
    assert_eq!(a.attempt, 1);
    assert!(a.fencing_token > counter_before);

    // A live lease cannot be stolen by another owner.
    let held = store
        .acquire_lease(&task_id, "agent-owner-b", "node-owner-b", 3_000)
        .await
        .expect_err("live lease must not be stolen");
    assert_lease_held(&held, "acquire while live");
    assert_eq!(count_rejections(&c, &task_id, "acquire").await, 1);
    let unchanged = store.get_lease(&task_id).await.unwrap().unwrap();
    assert_eq!(unchanged.lease_id, a.lease_id);
    assert_eq!(unchanged.lease_owner, "agent-owner-a");
    assert_eq!(unchanged.fencing_token, a.fencing_token);

    // Let DB clock pass lease_until, then owner B takes over.
    tokio::time::sleep(Duration::from_millis(450)).await;
    let db_now = store.db_now_ms().await.unwrap();
    assert!(
        db_now >= a.lease_until_ms,
        "DB clock should have reached lease_until ({db_now} >= {})",
        a.lease_until_ms
    );
    let b = store
        .acquire_lease(&task_id, "agent-owner-b", "node-owner-b", 1_500)
        .await
        .expect("takeover after expiry");
    assert!(
        b.fencing_token > a.fencing_token,
        "takeover token must strictly increase: {} -> {}",
        a.fencing_token,
        b.fencing_token
    );
    assert_ne!(b.lease_id, a.lease_id);
    assert_eq!(b.lease_owner, "agent-owner-b");
    assert_eq!(b.owner_node_id, "node-owner-b");
    assert_eq!(b.lease_generation, a.lease_generation + 1);
    assert_eq!(b.attempt, a.attempt + 1);
    assert!(b.is_active);

    // Exactly one ACTIVE lease; the old lease row has been replaced.
    let active: i64 = c
        .query_one(
            "SELECT count(*) FROM p3_leases WHERE task_id = $1 AND status = 'ACTIVE'",
            &[&task_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(active, 1);
    let lease_row: (String, i64, i64) = {
        let r = c
            .query_one(
                "SELECT lease_id::text, fencing_token, lease_generation FROM p3_leases WHERE task_id = $1",
                &[&task_id],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(
        lease_row,
        (b.lease_id.to_string(), b.fencing_token, b.lease_generation)
    );

    // Old owner/token can no longer renew or mark_running, and cannot re-acquire
    // while B's lease is live.
    let old_renew = store
        .renew_lease(
            &task_id,
            a.lease_id,
            "agent-owner-a",
            "node-owner-a",
            a.fencing_token,
            3_000,
        )
        .await
        .expect_err("old owner renew after takeover must be rejected");
    assert_lease_lost_or_fenced(&old_renew, "old owner renew after takeover");
    let old_mark = store
        .mark_running(
            &task_id,
            a.lease_id,
            "agent-owner-a",
            "node-owner-a",
            a.fencing_token,
        )
        .await
        .expect_err("old owner mark_running after takeover must be rejected");
    assert_lease_lost_or_fenced(&old_mark, "old owner mark_running after takeover");
    let old_acquire = store
        .acquire_lease(&task_id, "agent-owner-a", "node-owner-a", 3_000)
        .await
        .expect_err("old owner acquire during B's live lease must be lease-held");
    assert_lease_held(&old_acquire, "old owner acquire during B lease");

    // Takeover 2: after B expires, owner C takes over, token still increasing.
    tokio::time::sleep(Duration::from_millis(1_700)).await;
    let cw = store
        .acquire_lease(&task_id, "agent-owner-c", "node-owner-c", 3_000)
        .await
        .expect("second takeover after expiry");
    assert!(
        cw.fencing_token > b.fencing_token,
        "second takeover token must increase: {} -> {}",
        b.fencing_token,
        cw.fencing_token
    );
    assert_eq!(cw.lease_generation, b.lease_generation + 1);
    assert_eq!(cw.attempt, b.attempt + 1);

    // Event chain: one ACQUIRED, two TAKEOVERs, same task, tokens ascending.
    let events: Vec<(String, Option<i64>)> = c
        .query(
            "SELECT event_type, fencing_token FROM p3_events WHERE task_id = $1 AND event_type IN ('ACQUIRED','TAKEOVER') ORDER BY seq",
            &[&task_id],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let types: Vec<&str> = events.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        types,
        vec!["ACQUIRED", "TAKEOVER", "TAKEOVER"],
        "unexpected lease event chain"
    );
    let ev_tokens: Vec<i64> = events.iter().map(|(_, t)| t.expect("token")).collect();
    assert_eq!(
        ev_tokens,
        vec![a.fencing_token, b.fencing_token, cw.fencing_token]
    );
    assert!(
        ev_tokens.windows(2).all(|w| w[0] < w[1]),
        "event tokens must strictly increase"
    );

    // Counter strictly advanced across the three grants and never below the max token.
    let counter_after = counter_value(&c).await;
    assert!(counter_after >= cw.fencing_token);
    assert!(counter_after >= counter_before + 3);
}

// ---------------------------------------------------------------------------
// L4: renewal validation (owner / token / lease_id / node), duplicate and
// concurrent renews, mark_running validation.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renew_validates_owner_token_lease_node_and_allows_duplicate_renewals() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 1, 3).await;
    let task_id = task_ids[0].clone();

    let acquired = store
        .acquire_lease(&task_id, "agent-ren", "node-ren", 3_000)
        .await
        .expect("acquire");
    assert_eq!(acquired.status.as_str(), "LEASED");

    // Renewal is allowed while LEASED (before mark_running).
    let leased_renew = store
        .renew_lease(
            &task_id,
            acquired.lease_id,
            "agent-ren",
            "node-ren",
            acquired.fencing_token,
            3_000,
        )
        .await
        .expect("renew on LEASED task should be allowed");
    assert_eq!(leased_renew.status.as_str(), "LEASED");
    assert!(leased_renew.lease_until_ms >= acquired.lease_until_ms);
    assert_eq!(leased_renew.fencing_token, acquired.fencing_token);

    let running = store
        .mark_running(
            &task_id,
            acquired.lease_id,
            "agent-ren",
            "node-ren",
            acquired.fencing_token,
        )
        .await
        .expect("mark_running");
    assert_eq!(running.status.as_str(), "RUNNING");
    assert_eq!(running.fencing_token, acquired.fencing_token);
    assert_eq!(running.lease_id, acquired.lease_id);
    assert!(
        running.state_version > leased_renew.state_version,
        "mark_running must bump state_version"
    );
    assert_eq!(
        count_events(&c, &task_id, "STARTED").await,
        1,
        "one STARTED event"
    );

    // mark_running again on an already RUNNING task: idempotent, lease unchanged.
    let again = store
        .mark_running(
            &task_id,
            acquired.lease_id,
            "agent-ren",
            "node-ren",
            acquired.fencing_token,
        )
        .await
        .expect("mark_running on RUNNING task should be idempotent");
    assert_eq!(again.status.as_str(), "RUNNING");
    assert_eq!(again.fencing_token, acquired.fencing_token);
    assert_eq!(
        count_events(&c, &task_id, "STARTED").await,
        1,
        "idempotent mark_running must not duplicate STARTED event"
    );

    // Valid renewal extends lease_until / state_version, keeps identity.
    let r1 = store
        .renew_lease(
            &task_id,
            running.lease_id,
            "agent-ren",
            "node-ren",
            running.fencing_token,
            3_000,
        )
        .await
        .expect("valid renew");
    assert_eq!(r1.lease_id, running.lease_id);
    assert_eq!(r1.fencing_token, running.fencing_token);
    assert_eq!(r1.lease_owner, "agent-ren");
    assert_eq!(r1.owner_node_id, "node-ren");
    assert!(r1.lease_until_ms >= running.lease_until_ms);
    // Renew bumps the lease row's state_version; task state_version is unchanged.
    assert!(
        r1.lease_state_version > running.lease_state_version,
        "renew must bump lease_state_version"
    );
    assert_eq!(
        r1.state_version, running.state_version,
        "renew must not change task state_version"
    );
    assert!(r1.is_active);
    let heartbeat_before = r1.lease_until_ms;

    // --- wrong owner ---
    let e = store
        .renew_lease(
            &task_id,
            r1.lease_id,
            "agent-intruder",
            "node-ren",
            r1.fencing_token,
            3_000,
        )
        .await
        .expect_err("wrong owner renew must be rejected");
    assert_lease_lost_or_fenced(&e, "wrong owner renew");

    // --- wrong node ---
    let e = store
        .renew_lease(
            &task_id,
            r1.lease_id,
            "agent-ren",
            "node-intruder",
            r1.fencing_token,
            3_000,
        )
        .await
        .expect_err("wrong node renew must be rejected");
    assert_lease_lost_or_fenced(&e, "wrong node renew");

    // --- wrong lease_id (random uuid) ---
    let e = store
        .renew_lease(
            &task_id,
            Uuid::new_v4(),
            "agent-ren",
            "node-ren",
            r1.fencing_token,
            3_000,
        )
        .await
        .expect_err("wrong lease_id renew must be rejected");
    assert_lease_lost_or_fenced(&e, "wrong lease_id renew");

    // --- wrong fencing token ---
    let e = store
        .renew_lease(
            &task_id,
            r1.lease_id,
            "agent-ren",
            "node-ren",
            r1.fencing_token - 1,
            3_000,
        )
        .await
        .expect_err("wrong token renew must be rejected");
    assert_lease_lost_or_fenced(&e, "wrong token renew");

    // --- wrong token but correct owner: also rejected ---
    let e = store
        .renew_lease(
            &task_id,
            r1.lease_id,
            "agent-ren",
            "node-ren",
            r1.fencing_token + 7,
            3_000,
        )
        .await
        .expect_err("bogus high token renew must be rejected");
    assert_lease_lost_or_fenced(&e, "bogus token renew");

    // Rejected renewals must not extend/alter the lease.
    let after_rejects = store.get_lease(&task_id).await.unwrap().unwrap();
    assert_eq!(after_rejects.lease_id, r1.lease_id);
    assert_eq!(
        after_rejects.lease_until_ms, heartbeat_before,
        "rejected renew must not change lease_until"
    );
    assert!(after_rejects.is_active);
    let rej = count_rejections(&c, &task_id, "renew").await;
    assert!(rej >= 5, "each rejected renew must be recorded; got {rej}");

    // Duplicate/consecutive renewals by the valid owner all succeed idempotently
    // at the same fence (same token + lease_id, no new lease row).
    let mut last = after_rejects.clone();
    for _ in 0..3 {
        let next = store
            .renew_lease(
                &task_id,
                r1.lease_id,
                "agent-ren",
                "node-ren",
                r1.fencing_token,
                3_000,
            )
            .await
            .expect("duplicate renew must succeed");
        assert_eq!(next.fencing_token, r1.fencing_token);
        assert_eq!(next.lease_id, r1.lease_id);
        assert!(
            next.lease_until_ms >= last.lease_until_ms,
            "lease_until must be non-decreasing"
        );
        assert!(
            next.lease_state_version > last.lease_state_version,
            "each accepted renew bumps lease_state_version"
        );
        assert_eq!(
            next.state_version, last.state_version,
            "renew must not change task state_version"
        );
        last = next;
    }
    let lease_rows: i64 = c
        .query_one("SELECT count(*) FROM p3_leases WHERE task_id = $1", &[&task_id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(lease_rows, 1, "renewals must not create extra lease rows");

    // --- concurrent renewals by the same valid owner: serialized, all valid ---
    const N: usize = 8;
    let barrier = Arc::new(Barrier::new(N));
    let mut handles = Vec::new();
    for _ in 0..N {
        let store = store.clone();
        let barrier = barrier.clone();
        let task = task_id.clone();
        let lease_id = r1.lease_id;
        let token = r1.fencing_token;
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            store
                .renew_lease(&task, lease_id, "agent-ren", "node-ren", token, 3_000)
                .await
        }));
    }
    let mut max_until = last.lease_until_ms;
    let mut max_lease_version = last.lease_state_version;
    for h in handles {
        let g = h
            .await
            .expect("renew task panicked")
            .expect("concurrent valid renew must succeed");
        assert_eq!(g.fencing_token, r1.fencing_token);
        assert_eq!(g.lease_id, r1.lease_id);
        assert_eq!(
            g.state_version, last.state_version,
            "concurrent renew must not change task state_version"
        );
        max_until = max_until.max(g.lease_until_ms);
        max_lease_version = max_lease_version.max(g.lease_state_version);
    }
    let final_lease = store.get_lease(&task_id).await.unwrap().unwrap();
    assert_eq!(final_lease.lease_until_ms, max_until);
    assert_eq!(final_lease.lease_state_version, max_lease_version);
    assert_eq!(final_lease.state_version, last.state_version);
    assert_eq!(final_lease.fencing_token, r1.fencing_token);
    assert!(final_lease.is_active);
    let lease_rows: i64 = c
        .query_one("SELECT count(*) FROM p3_leases WHERE task_id = $1", &[&task_id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(lease_rows, 1);

    // mark_running with wrong owner/token/lease_id is rejected and task stays RUNNING.
    for (label, lease_id, owner, node, token) in [
        (
            "wrong owner",
            r1.lease_id,
            "agent-intruder",
            "node-ren",
            r1.fencing_token,
        ),
        (
            "wrong lease",
            Uuid::new_v4(),
            "agent-ren",
            "node-ren",
            r1.fencing_token,
        ),
        (
            "wrong token",
            r1.lease_id,
            "agent-ren",
            "node-ren",
            r1.fencing_token - 1,
        ),
        (
            "wrong node",
            r1.lease_id,
            "agent-ren",
            "node-other",
            r1.fencing_token,
        ),
    ] {
        let e = store
            .mark_running(&task_id, lease_id, owner, node, token)
            .await
            .expect_err(&format!("mark_running with {label} must be rejected"));
        assert_lease_lost_or_fenced(&e, label);
    }
    assert_eq!(
        store.get_task(&task_id).await.unwrap().unwrap().status.as_str(),
        "RUNNING"
    );
    assert_eq!(count_events(&c, &task_id, "STARTED").await, 1);
}

// ---------------------------------------------------------------------------
// L5: renewal after DB-clock expiry is rejected; takeover follows; client
// clock offsets (+30s / -30s simulated in-process) never influence validity.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renew_after_db_clock_expiry_rejected_and_client_clock_offsets_irrelevant() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 3, 2).await;
    let task_exp = task_ids[0].clone();

    // --- Short TTL: renewal after DB-clock expiry must fail ---
    let g1 = store
        .acquire_lease(&task_exp, "agent-exp", "node-exp", 300)
        .await
        .expect("acquire short ttl");
    let running = store
        .mark_running(&task_exp, g1.lease_id, "agent-exp", "node-exp", g1.fencing_token)
        .await
        .expect("mark_running");
    tokio::time::sleep(Duration::from_millis(450)).await;
    let db_now = store.db_now_ms().await.unwrap();
    assert!(
        db_now >= running.lease_until_ms,
        "DB clock must have passed lease_until"
    );

    let e = store
        .renew_lease(
            &task_exp,
            g1.lease_id,
            "agent-exp",
            "node-exp",
            g1.fencing_token,
            3_000,
        )
        .await
        .expect_err("renew after DB-clock expiry must be rejected");
    assert!(
        e.is_lease_expired() || e.is_lease_lost(),
        "expected LeaseExpired/LeaseLost, got {e:?} ({e})"
    );
    // Expired token cannot mark_running either.
    let e = store
        .mark_running(&task_exp, g1.lease_id, "agent-exp", "node-exp", g1.fencing_token)
        .await
        .expect_err("mark_running after expiry must be rejected");
    assert!(
        e.is_lease_expired() || e.is_lease_lost(),
        "unexpected error: {e:?} ({e})"
    );
    // Rejection recorded for the expired renew.
    let rejected: Vec<(String, String)> = c
        .query(
            "SELECT reason, COALESCE(detail::text, '') FROM p3_rejections WHERE task_id = $1 AND operation = 'renew' ORDER BY seq",
            &[&task_exp],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert!(!rejected.is_empty(), "expired renew must leave a rejection row");
    assert!(
        rejected
            .iter()
            .any(|(reason, detail)| reason.contains("expired") || detail.contains("expired")),
        "rejection should mention expiry: {rejected:?}"
    );

    // A new owner can take over after DB-clock expiry with a higher token.
    let g2 = store
        .acquire_lease(&task_exp, "agent-new", "node-new", 3_000)
        .await
        .expect("takeover after expiry");
    assert!(g2.fencing_token > g1.fencing_token);
    assert_eq!(g2.lease_owner, "agent-new");
    assert_eq!(g2.lease_generation, g1.lease_generation + 1);
    // Old lease id/token stays dead after takeover.
    let e = store
        .renew_lease(
            &task_exp,
            g1.lease_id,
            "agent-exp",
            "node-exp",
            g1.fencing_token,
            3_000,
        )
        .await
        .expect_err("expired old token renew after takeover");
    assert_lease_lost_or_fenced(&e, "old renew after takeover");

    // --- Client clock +30s ahead: DB still says lease is live -> renew succeeds ---
    let task_ahead = task_ids[1].clone();
    let g_ahead = store
        .acquire_lease(&task_ahead, "agent-ahead", "node-ahead", 1_500)
        .await
        .expect("acquire for +30s client clock case");
    let db_now_before = store.db_now_ms().await.unwrap();
    // A client with a +30s offset would believe the lease has expired:
    let client_ahead_now_ms = db_now_before + 30_000;
    assert!(
        client_ahead_now_ms > g_ahead.lease_until_ms,
        "simulated +30s client clock would consider the lease expired"
    );
    // DB clock, however, is still before lease_until.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let db_now_live = store.db_now_ms().await.unwrap();
    assert!(
        db_now_live < g_ahead.lease_until_ms,
        "DB clock should still be inside TTL"
    );
    let renewed_ahead = store
        .renew_lease(
            &task_ahead,
            g_ahead.lease_id,
            "agent-ahead",
            "node-ahead",
            g_ahead.fencing_token,
            2_000,
        )
        .await
        .expect("renew must succeed based on DB clock even if client clock is +30s");
    assert!(renewed_ahead.is_active);
    assert!(renewed_ahead.lease_until_ms > db_now_live);
    let db_now_after = store.db_now_ms().await.unwrap();
    assert!(renewed_ahead.lease_until_ms > db_now_after);

    // --- Client clock -30s behind: DB says expired -> renew rejected ---
    let task_behind = task_ids[2].clone();
    let g_behind = store
        .acquire_lease(&task_behind, "agent-behind", "node-behind", 300)
        .await
        .expect("acquire for -30s client clock case");
    tokio::time::sleep(Duration::from_millis(450)).await;
    let db_now_expired = store.db_now_ms().await.unwrap();
    assert!(
        db_now_expired >= g_behind.lease_until_ms,
        "DB clock must have passed lease_until"
    );
    let client_behind_now_ms = db_now_expired - 30_000;
    assert!(
        client_behind_now_ms < g_behind.lease_until_ms,
        "simulated -30s client clock would consider the lease still valid"
    );
    let e = store
        .renew_lease(
            &task_behind,
            g_behind.lease_id,
            "agent-behind",
            "node-behind",
            g_behind.fencing_token,
            2_000,
        )
        .await
        .expect_err("renew must be rejected based on DB clock even if client clock is -30s");
    assert!(
        e.is_lease_expired() || e.is_lease_lost(),
        "unexpected error: {e:?} ({e})"
    );

    // --- TTL grant is derived from DB time, not client wall clock ---
    let db_before_grant = store.db_now_ms().await.unwrap();
    let g_ttl = store.acquire_lease("no-such-task", "owner", "node", 1_000).await;
    assert!(g_ttl.is_err(), "unknown task must be rejected");
    // Use a fresh real task for the TTL check.
    let (wf_ttl, ids_ttl, payloads_ttl) = {
        let id = uniq("task-ttl");
        let payload = chain_payload(1, 1);
        let wf = uniq("wf-ttl");
        store
            .create_workflow(
                &wf,
                "ttl check",
                &[p3_store::TaskSpec::new(id.clone(), payload.clone())],
            )
            .await
            .expect("create ttl wf");
        (wf, vec![id], vec![payload])
    };
    let _ = (wf_ttl, payloads_ttl);
    let ttl_task = &ids_ttl[0];
    let g_ttl = store
        .acquire_lease(ttl_task, "agent-ttl", "node-ttl", 1_000)
        .await
        .expect("acquire ttl task");
    let db_after_grant = store.db_now_ms().await.unwrap();
    let granted_ttl = g_ttl.lease_until_ms - g_ttl.acquired_at_ms;
    assert!(
        (1_000..=6_000).contains(&granted_ttl),
        "granted TTL should be the requested DB-clock TTL, got {granted_ttl}ms"
    );
    assert!(
        g_ttl.acquired_at_ms >= db_before_grant - 50 && g_ttl.acquired_at_ms <= db_after_grant + 50,
        "acquired_at_ms must come from DB clock (before={db_before_grant}, acquired={}, after={db_after_grant})",
        g_ttl.acquired_at_ms
    );
    let remaining_at_acquire = g_ttl.lease_until_ms - db_before_grant;
    assert!(
        remaining_at_acquire <= 1_000 + 5_000,
        "lease_until must be DB now + TTL, not far future"
    );
}

// ---------------------------------------------------------------------------
// L6: expire_leases marks DB-expired leases EXPIRED + event and frees tasks
// for takeover; live leases are untouched; claimable_tasks includes pending
// tasks and tasks with expired leases.
// ---------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expire_leases_marks_expired_and_claimable_tasks_are_takeover_eligible() {
    let (store, c) = store_fixture().await;
    let (_wf, task_ids, _payloads) = create_chain_workflow(&store, 3, 2).await;
    let (t_exp, t_live, t_pending) = (task_ids[0].clone(), task_ids[1].clone(), task_ids[2].clone());

    let g_exp = store
        .acquire_lease(&t_exp, "agent-expire", "node-expire", 300)
        .await
        .expect("acquire short lease");
    let running = store
        .mark_running(
            &t_exp,
            g_exp.lease_id,
            "agent-expire",
            "node-expire",
            g_exp.fencing_token,
        )
        .await
        .expect("mark_running");
    let g_live = store
        .acquire_lease(&t_live, "agent-live", "node-live", 10_000)
        .await
        .expect("acquire live lease");
    let _ = store
        .mark_running(
            &t_live,
            g_live.lease_id,
            "agent-live",
            "node-live",
            g_live.fencing_token,
        )
        .await
        .expect("mark_running live");

    // Before expiry: t_exp is NOT claimable while its lease is live.
    let early_claimable = store.claimable_tasks(10_000).await.expect("claimable_tasks");
    assert!(
        !claimable_contains(&early_claimable, &t_exp),
        "a live-leased task must not be claimable"
    );
    assert!(
        claimable_contains(&early_claimable, &t_pending),
        "pending task must be claimable"
    );

    tokio::time::sleep(Duration::from_millis(450)).await;
    let db_now = store.db_now_ms().await.unwrap();
    assert!(db_now >= running.lease_until_ms);

    // Claimable list now includes the expired-lease task (takeover eligible).
    let claimable = store
        .claimable_tasks(10_000)
        .await
        .expect("claimable_tasks after expiry");
    assert!(
        claimable_contains(&claimable, &t_exp),
        "expired-lease task must be claimable for takeover"
    );
    assert!(
        claimable_contains(&claimable, &t_pending),
        "pending task must stay claimable"
    );
    assert!(
        !claimable_contains(&claimable, &t_live),
        "live-leased task must not be claimable"
    );

    // expire_leases reports our expired lease and marks it EXPIRED.
    let report = store.expire_leases().await.expect("expire_leases");
    assert!(
        report
            .expired
            .iter()
            .any(|l| l.task_id == t_exp && l.lease_id == g_exp.lease_id),
        "expire_leases must report our expired lease"
    );
    assert!(report.now_ms > 0);
    let after_expire = store.get_lease(&t_exp).await.unwrap().unwrap();
    assert_eq!(after_expire.lease_status, "EXPIRED");
    assert!(!after_expire.is_active);
    assert!(after_expire.is_expired);
    let ev = count_events(&c, &t_exp, "LEASE_EXPIRED").await;
    assert_eq!(ev, 1, "expire_leases must emit LEASE_EXPIRED");
    // Live lease untouched.
    let live_after = store.get_lease(&t_live).await.unwrap().unwrap();
    assert_eq!(live_after.lease_status, "ACTIVE");
    assert!(live_after.is_active);
    assert_eq!(live_after.lease_until_ms, g_live.lease_until_ms);
    assert_eq!(count_events(&c, &t_live, "LEASE_EXPIRED").await, 0);

    // Expired lease row still blocks nothing: second expire is idempotent for it.
    let report2 = store.expire_leases().await.expect("second expire_leases");
    assert!(
        !report2.expired.iter().any(|l| l.task_id == t_exp),
        "already-expired lease must not be reported twice"
    );

    // Old owner cannot renew the expired lease; new owner takes over.
    let e = store
        .renew_lease(
            &t_exp,
            g_exp.lease_id,
            "agent-expire",
            "node-expire",
            g_exp.fencing_token,
            2_000,
        )
        .await
        .expect_err("renew after expire_leases must be rejected");
    assert!(
        e.is_lease_expired() || e.is_lease_lost(),
        "unexpected error: {e:?} ({e})"
    );

    let takeover = store
        .acquire_lease(&t_exp, "agent-takeover", "node-takeover", 3_000)
        .await
        .expect("takeover of expired lease must succeed");
    assert!(takeover.fencing_token > g_exp.fencing_token);
    assert_eq!(takeover.lease_generation, g_exp.lease_generation + 1);
    assert_eq!(takeover.attempt, g_exp.attempt + 1);
    assert_eq!(takeover.lease_owner, "agent-takeover");
    assert!(takeover.is_active);

    // Task counts and workflow counts sanity while partial.
    let counts = store.task_counts().await.unwrap();
    assert!(counts.total >= 3);
    assert!(
        counts.running >= 1,
        "takeover task should be LEASED, live one RUNNING"
    );
    assert!(counts.pending >= 1);

    // A fresh pending task gets a token strictly above every prior grant.
    let fresh = store
        .acquire_lease(&t_pending, "agent-fresh", "node-fresh", 3_000)
        .await
        .expect("acquire pending");
    assert!(
        fresh.fencing_token > takeover.fencing_token,
        "tokens must increase globally across tasks"
    );
}

/// `claimable_tasks` may return either task ids or task records; support both
/// via a small trait to keep assertions readable across API variants.
trait Claimable {
    fn task_id(&self) -> &str;
}
impl Claimable for String {
    fn task_id(&self) -> &str {
        self.as_str()
    }
}
impl Claimable for p3_store::TaskRecord {
    fn task_id(&self) -> &str {
        &self.task_id
    }
}
fn claimable_contains<T: Claimable>(items: &[T], task_id: &str) -> bool {
    items.iter().any(|t| t.task_id() == task_id)
}

// Keep PgStore import used even if helpers change.
#[allow(dead_code)]
fn _type_check(_: Option<PgStore>) {}
