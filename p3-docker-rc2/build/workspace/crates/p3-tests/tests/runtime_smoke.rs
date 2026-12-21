//! OPTIONAL local runtime E2E smoke: real `p3-node` + `p3-scheduler` processes
//! against the real store on an isolated `p3test*` database.
//!
//! This test is `#[ignore]` by default so the deterministic store/adversarial
//! suite (`cargo test -p p3-tests`) does not depend on runtime binaries or
//! ports. Run it explicitly after building `p3-node` and `p3-scheduler`:
//!
//! ```text
//! cargo build -p p3-node -p p3-scheduler
//! cargo test -p p3-tests --test runtime_smoke -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! Dedicated database: `p3test_tests_runtime` (created once with
//! `CREATE DATABASE p3test_tests_runtime OWNER p1`). It is truncated by the
//! store's `reset_database()` guard (p3test* only). Admin ports 19390/19391 are
//! used so a bench run on p3swarm / 19201 / 19301 is not disturbed.
//!
//! Binaries are resolved from `P3_NODE_BIN` / `P3_SCHEDULER_BIN` when set,
//! else a `.runtime-bin/` copy when present, else `../../target/debug/` built
//! by `cargo build -p p3-node -p p3-scheduler`.
//!
//! Label: LOCAL_MULTI_PROCESS single-host runtime smoke — not multi-host.

mod common;

use common::*;
use p3_core::{
    advance, canonical_json, execute_pure, initial_state, output_digest, run_from, state_digest, state_json,
    TaskStatus,
};
use p3_store::{PgStore, TaskSpec};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const RUNTIME_DSN: &str = "postgres://p1@127.0.0.1:55432/p3test_tests_runtime?sslmode=disable";
const NODE_ADMIN: &str = "127.0.0.1:19391";
const SCHED_ADMIN: &str = "127.0.0.1:19390";

fn bin_path(env_key: &str, name: &str) -> PathBuf {
    if let Ok(p) = std::env::var(env_key) {
        return PathBuf::from(p);
    }
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let local = PathBuf::from(".runtime-bin").join(&exe);
    if local.exists() {
        return local;
    }
    PathBuf::from("../../target/debug").join(exe)
}

struct ProcGuard {
    child: Child,
    log_path: PathBuf,
}

impl ProcGuard {
    fn spawn(name: &'static str, program: &PathBuf, args: &[String], log_path: PathBuf) -> Self {
        let stdout = std::fs::File::create(&log_path)
            .unwrap_or_else(|e| panic!("create log {}: {e}", log_path.display()));
        let stderr = stdout.try_clone().expect("clone log file handle");
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {name} ({}): {e}", program.display()));
        ProcGuard { child, log_path }
    }

    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("try_wait")
    }

    fn log_tail(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for ProcGuard {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn state_at(task_id: &str, payload: &Value, step: u64) -> p3_core::ChainState {
    let mut s = initial_state(task_id, payload);
    for _ in 0..step {
        s = advance(task_id, payload, &s);
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "optional runtime E2E: requires p3-node/p3-scheduler binaries and p3test_tests_runtime DB"]
async fn node_and_scheduler_complete_checkpointed_workflow_e2e() {
    check_dsn_guard(RUNTIME_DSN).expect("runtime smoke DSN must be a p3test* database");
    let store = PgStore::connect(RUNTIME_DSN).expect("connect runtime smoke store");
    store.migrate().await.expect("migrate runtime smoke DB");
    store
        .reset_database()
        .await
        .expect("reset isolated p3test_tests_runtime DB (p3test* guard)");
    let c = connect(RUNTIME_DSN).await;

    // ---- seed a 4-task checkpointable workflow with real step delays ----
    let wf = uniq("wf-runtime");
    let steps_list: [u64; 4] = [4, 3, 5, 2];
    let mut ids: Vec<String> = Vec::new();
    let mut payloads: Vec<Value> = Vec::new();
    let mut specs = Vec::new();
    for (i, steps) in steps_list.iter().enumerate() {
        let id = uniq("task-rt");
        let payload = json!({"steps": steps, "base": 500 + i as i64, "step_delay_ms": 20});
        specs.push(TaskSpec::new(id.clone(), payload.clone()));
        ids.push(id);
        payloads.push(payload);
    }
    store
        .create_workflow(&wf, "runtime smoke workflow", &specs)
        .await
        .expect("create runtime workflow");

    // ---- spawn node + scheduler on dedicated ports ----
    let log_dir = PathBuf::from("../../artifacts/logs");
    std::fs::create_dir_all(&log_dir).ok();
    let node_bin = bin_path("P3_NODE_BIN", "p3-node");
    let sched_bin = bin_path("P3_SCHEDULER_BIN", "p3-scheduler");
    assert!(
        node_bin.exists(),
        "p3-node binary not found at {}",
        node_bin.display()
    );
    assert!(
        sched_bin.exists(),
        "p3-scheduler binary not found at {}",
        sched_bin.display()
    );

    let marker_dir = std::env::temp_dir().join(format!("p3-runtime-smoke-{}", uid()));
    let node_args: Vec<String> = [
        "--node-id",
        "smoke-node-1",
        "--dsn",
        RUNTIME_DSN,
        "--host-label",
        "local-smoke-host",
        "--agents",
        "2",
        "--agent-prefix",
        "smokeagent",
        "--lease-ttl-ms",
        "3000",
        "--renew-interval-ms",
        "500",
        "--heartbeat-ms",
        "200",
        "--poll-ms",
        "40",
        "--admin-bind",
        NODE_ADMIN,
        "--executor-version",
        "1.0",
        "--fault-marker-dir",
        marker_dir.to_str().expect("marker dir utf8"),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let sched_args: Vec<String> = [
        "--scheduler-id",
        "smoke-sched-1",
        "--dsn",
        RUNTIME_DSN,
        "--tick-ms",
        "50",
        "--lease-ttl-ms",
        "3000",
        "--admin-bind",
        SCHED_ADMIN,
        "--claim-batch",
        "8",
        "--node-offline-ms",
        "2500",
        "--heartbeat-ms",
        "200",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let mut node = ProcGuard::spawn(
        "p3-node",
        &node_bin,
        &node_args,
        log_dir.join("p3-runtime-smoke-node.log"),
    );
    let mut sched = ProcGuard::spawn(
        "p3-scheduler",
        &sched_bin,
        &sched_args,
        log_dir.join("p3-runtime-smoke-scheduler.log"),
    );

    // ---- wait for the workflow to finalize ----
    let started = Instant::now();
    let mut wf_result = None;
    let deadline = started + Duration::from_secs(45);
    while Instant::now() < deadline {
        if let Some(er) = node.exited() {
            panic!("p3-node exited early ({er}); log tail:\n{}", node.log_tail());
        }
        if let Some(er) = sched.exited() {
            panic!(
                "p3-scheduler exited early ({er}); log tail:\n{}",
                sched.log_tail()
            );
        }
        if let Ok(Some(res)) = store.get_workflow_result(&wf).await {
            wf_result = Some(res);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let planned_steps: u64 = steps_list.iter().sum();
    let elapsed_ms = started.elapsed().as_millis();
    let wf_res = wf_result.unwrap_or_else(|| {
        panic!(
            "workflow did not finalize within 45s; node log tail:\n{}\nscheduler log tail:\n{}",
            node.log_tail(),
            sched.log_tail()
        )
    });
    // Give the processes a moment to finish post-commit bookkeeping, then stop them.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(sched);
    drop(node);

    // ---- workflow aggregate assertions ----
    assert_eq!(wf_res.status, "SUCCEEDED", "runtime workflow must succeed");
    assert_eq!(
        (
            wf_res.task_count,
            wf_res.succeeded_count,
            wf_res.failed_count,
            wf_res.cancelled_count
        ),
        (4, 4, 0, 0)
    );
    let wf_rec = store.get_workflow(&wf).await.unwrap().expect("workflow row");
    assert_eq!(wf_rec.status, "SUCCEEDED");
    let results = store.list_results_for_workflow(&wf).await.unwrap();
    assert_eq!(results.len(), 4, "one result per task");
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (task_id, payload) in ids.iter().zip(payloads.iter()) {
        let r = store
            .get_result(task_id)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("missing result for {task_id}"));
        let pure = execute_pure(task_id, payload);
        assert_eq!(
            r.output, pure,
            "runtime result for {task_id} must equal execute_pure"
        );
        assert_eq!(
            r.output_digest,
            output_digest(&pure),
            "runtime result digest must recompute"
        );
        assert_eq!(output_digest(&r.output), r.output_digest);
        assert_eq!(r.workflow_id, wf);
        assert!(r.fencing_token > 0);
        assert!(
            r.agent_id.starts_with("smokeagent-smoke-node-1-"),
            "result must come from a registered node agent: {}",
            r.agent_id
        );
        pairs.push((task_id.clone(), r.output_digest.clone()));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let expected_agg = p3_core::sha256_value(&Value::Array(
        pairs
            .iter()
            .map(|(id, d)| json!({"task_id": id, "output_digest": d}))
            .collect(),
    ));
    assert_eq!(
        wf_res.aggregate_digest, expected_agg,
        "runtime workflow aggregate must recompute"
    );
    assert_eq!(wf_res.summary["aggregate_digest"], json!(expected_agg));

    // ---- checkpoints written by the real node: chain-valid at every step ----
    let mut total_checkpoints = 0i64;
    for (idx, (task_id, payload)) in ids.iter().zip(payloads.iter()).enumerate() {
        let steps = steps_list[idx];
        let cps = store.list_checkpoints_for_task(task_id).await.unwrap();
        assert_eq!(
            cps.len() as u64,
            steps,
            "node must save one checkpoint per step for {task_id}"
        );
        total_checkpoints += cps.len() as i64;
        for (k, cp) in cps.iter().enumerate() {
            let step = (k as u64) + 1;
            assert_eq!(
                cp.checkpoint_version, step as i32,
                "checkpoint versions must be 1..=steps"
            );
            let expected_state = state_at(task_id, payload, step);
            assert_eq!(
                cp.state_digest,
                state_digest(&expected_state),
                "checkpoint v{step} state digest must match chain state"
            );
            assert_eq!(cp.input_digest, p3_core::input_digest(payload));
            let blob = store
                .get_checkpoint_blob(cp.checkpoint_id)
                .await
                .unwrap()
                .expect("checkpoint blob");
            assert_eq!(
                blob.content,
                canonical_json(&state_json(&expected_state)),
                "blob content must be canonical chain state at step {step}"
            );
            assert_eq!(blob.content_sha256, cp.state_digest);
            assert_eq!(p3_core::sha256_hex(blob.content.as_bytes()), cp.state_digest);
            p3_core::validate_state(task_id, payload, &expected_state).expect("checkpoint state validates");
            // checkpoint fence token matches the result's token (same lease owner/attempt).
            let res = store.get_result(task_id).await.unwrap().unwrap();
            assert_eq!(
                cp.fencing_token, res.fencing_token,
                "checkpoint and result must share the winning token"
            );
        }
        // Final checkpoint state -> run_from -> execute_pure.
        let last = cps.last().unwrap();
        let loaded = store.get_task(task_id).await.unwrap().unwrap();
        assert_eq!(loaded.status, TaskStatus::Succeeded);
        let final_state = run_from(task_id, payload, state_at(task_id, payload, steps));
        assert_eq!(
            p3_core::final_output(task_id, payload, &final_state),
            execute_pure(task_id, payload)
        );
        let _ = last;
    }
    assert_eq!(total_checkpoints, planned_steps as i64);

    // ---- lease/event/outbox/rejection evidence ----
    let leases = store.list_leases().await.unwrap();
    let task_leases: Vec<_> = leases.iter().filter(|l| ids.contains(&l.task_id)).collect();
    assert_eq!(task_leases.len(), 4, "one lease row per task");
    for l in &task_leases {
        assert_eq!(l.lease_status, "EXPIRED", "committed task lease must be EXPIRED");
        assert!(!l.is_active);
    }
    let mut tokens: Vec<i64> = task_leases.iter().map(|l| l.fencing_token).collect();
    tokens.sort_unstable();
    tokens.dedup();
    assert_eq!(tokens.len(), 4, "one distinct fencing token per task");

    for (idx, task_id) in ids.iter().enumerate() {
        let ev = store.list_events_for_task(task_id).await.unwrap();
        let types: Vec<&str> = ev.iter().map(|e| e.event_type.as_str()).collect();
        let expect = ["ACQUIRED", "STARTED", "CHECKPOINT_SAVED", "RESULT_COMMITTED"];
        assert_eq!(
            types.first(),
            Some(&expect[0]),
            "event chain for {task_id}: {types:?}"
        );
        assert_eq!(
            types.get(1),
            Some(&expect[1]),
            "event chain for {task_id}: {types:?}"
        );
        assert_eq!(
            types.iter().filter(|t| **t == "CHECKPOINT_SAVED").count() as u64,
            steps_list[idx],
            "one CHECKPOINT_SAVED per step: {types:?}"
        );
        assert_eq!(
            types.last(),
            Some(&expect[3]),
            "event chain for {task_id}: {types:?}"
        );
        assert!(
            !types.contains(&"TASK_FAILED"),
            "no task failure expected: {types:?}"
        );
        assert!(ev.windows(2).all(|w| w[0].seq < w[1].seq));
        let r = store.get_result(task_id).await.unwrap().unwrap();
        for e in &ev {
            assert_eq!(
                e.fencing_token,
                Some(r.fencing_token),
                "all task events carry winning token"
            );
            assert_eq!(e.lease_owner.as_deref(), Some(r.agent_id.as_str()));
        }
        let rej = store.list_rejections_for_task(task_id).await.unwrap();
        assert!(
            rej.is_empty(),
            "clean single-scheduler run must record no rejections for {task_id}: {rej:?}"
        );
    }

    let wf_events = store.list_events_for_workflow(&wf).await.unwrap();
    let wf_types: Vec<&str> = wf_events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(wf_types.iter().filter(|t| **t == "WORKFLOW_CREATED").count(), 1);
    assert_eq!(wf_types.iter().filter(|t| **t == "WORKFLOW_FINALIZED").count(), 1);
    assert_eq!(wf_types.last(), Some(&"WORKFLOW_FINALIZED"));

    let outbox = store.list_outbox().await.unwrap();
    let result_rows = outbox
        .iter()
        .filter(|o| {
            o.subject == "p3.events.result_committed"
                && ids.iter().any(|id| o.envelope.to_string().contains(id))
        })
        .count();
    assert_eq!(result_rows, 4, "one result outbox row per task");
    let wf_rows = outbox
        .iter()
        .filter(|o| o.subject == "p3.events.workflow_finalized" && o.envelope.to_string().contains(&wf))
        .count();
    assert_eq!(wf_rows, 1, "one workflow-finalized outbox row");

    // ---- registry evidence: node/agents/schedulers registered and active ----
    let nodes = store.list_nodes().await.unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n.node_id == "smoke-node-1" && n.status == "ACTIVE"),
        "node must be registered ACTIVE: {nodes:?}"
    );
    let agents = store.list_agents().await.unwrap();
    assert_eq!(
        agents.iter().filter(|a| a.node_id == "smoke-node-1").count(),
        2,
        "2 agents registered on the node"
    );
    assert!(agents
        .iter()
        .filter(|a| a.node_id == "smoke-node-1")
        .all(|a| a.agent_id.starts_with("smokeagent-smoke-node-1-")));
    let scheds = store.list_schedulers().await.unwrap();
    assert!(
        scheds.iter().any(|s| s.scheduler_id == "smoke-sched-1"),
        "scheduler must be registered"
    );

    // Cleanup transient counter/state leftovers are not required; DB is dedicated
    // and reset at the start of each smoke run.
    let _ = c;
    println!(
        "RUNTIME_SMOKE_OK wf={wf} tasks=4 steps={planned_steps} checkpoints={total_checkpoints} elapsed_ms={elapsed_ms} (LOCAL_MULTI_PROCESS single-host, not multi-host)"
    );
}
