//! Smoke helper for p3-node/p3-scheduler (test databases only, `p3test*`).
//!
//! Usage (DSN from `P3_TEST_DSN`, default p3test_runtime):
//!   seed reset
//!   seed workflow <workflow_id> <task_id> <steps> <delay_ms> [fault_json]
//!   seed many <workflow_id> <task_prefix> <count> <steps> <delay_ms>
//!   seed oldtoken <task_id> <old_lease_id> <old_fencing_token> <old_agent> <old_node>
//!   seed show <task_id>
//!
//! `oldtoken` attempts a fenced result commit with a captured old token and
//! prints whether the store rejected it (it must never create a result).

use std::time::Duration;

use p3_store::{PgStore, TaskSpec};
use serde_json::{json, Value};
use uuid::Uuid;

const DEFAULT_TEST_DSN: &str = "postgres://p1@127.0.0.1:55432/p3test_runtime?sslmode=disable";

fn usage() -> ! {
    eprintln!("usage: seed reset | workflow <wf> <task> <steps> <delay_ms> [fault_json] | many <wf> <prefix> <count> <steps> <delay_ms> | oldtoken <task> <lease_id> <token> <agent> <node> | show <task>");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let dsn = std::env::var("P3_TEST_DSN").unwrap_or_else(|_| DEFAULT_TEST_DSN.to_owned());
    let store = PgStore::connect(&dsn).expect("invalid DSN");
    store.migrate().await.expect("migrate failed");
    match args[0].as_str() {
        "reset" => {
            store.reset_database().await.expect("reset failed");
            println!("reset_ok db=p3test*");
        }
        "workflow" => {
            let wf = &args[1];
            let task = &args[2];
            let steps: u64 = args[3].parse().unwrap_or(4);
            let delay: u64 = args.get(4).map(|s| s.parse().unwrap_or(120)).unwrap_or(120);
            let fault: Value = args
                .get(5)
                .map(|s| serde_json::from_str(s).expect("invalid fault json"))
                .unwrap_or(Value::Null);
            let mut payload = json!({"steps": steps, "step_delay_ms": delay});
            if !fault.is_null() {
                payload["fault"] = fault;
            }
            store
                .create_workflow(wf, "p3 runtime smoke", &[TaskSpec::new(task.clone(), payload)])
                .await
                .expect("create_workflow failed");
            println!("seeded workflow={wf} task={task} steps={steps} delay_ms={delay}");
        }
        "many" => {
            let wf = &args[1];
            let prefix = &args[2];
            let count: u64 = args[3].parse().unwrap_or(8);
            let steps: u64 = args.get(4).map(|s| s.parse().unwrap_or(2)).unwrap_or(2);
            let delay: u64 = args.get(5).map(|s| s.parse().unwrap_or(60)).unwrap_or(60);
            let mut tasks = Vec::with_capacity(count as usize);
            for i in 0..count {
                let task_id = format!("{prefix}-{i:03}");
                tasks.push(TaskSpec::new(
                    task_id,
                    json!({"steps": steps, "step_delay_ms": delay}),
                ));
            }
            store
                .create_workflow(wf, "p3 scheduler race smoke", &tasks)
                .await
                .expect("create_workflow failed");
            println!("seeded workflow={wf} tasks={count} prefix={prefix}");
        }
        "oldtoken" => {
            let task = &args[1];
            let lease_id = Uuid::parse_str(&args[2]).expect("lease_id uuid");
            let token: i64 = args[3].parse().expect("token");
            let agent = &args[4];
            let node = &args[5];
            let forged = json!({"forged_by": "old-token-probe", "task_id": task});
            match store
                .commit_result_fenced(task, lease_id, agent, node, token, &forged, None)
                .await
            {
                Ok(outcome) => {
                    println!("UNEXPECTED_OK outcome={}", outcome.outcome_str());
                    std::process::exit(3);
                }
                Err(error) => {
                    println!(
                        "rejected is_lease_lost={} is_fencing_rejected={} reason={} error={}",
                        error.is_lease_lost(),
                        error.is_fencing_rejected(),
                        error.reason().unwrap_or("?"),
                        error
                    );
                }
            }
        }
        "verify" => {
            // Independent recomputation: every stored result must equal
            // p3_core::execute_pure(task_id, payload) and its digest.
            let tasks = store.list_tasks().await.expect("list_tasks");
            let results = store.list_results().await.expect("list_results");
            let mut ok = 0usize;
            let mut bad = 0usize;
            for r in &results {
                let Some(t) = tasks.iter().find(|t| t.task_id == r.task_id) else {
                    bad += 1;
                    eprintln!("MISMATCH result without task {}", r.task_id);
                    continue;
                };
                let expected = p3_core::execute_pure(&t.task_id, &t.payload);
                let expected_digest = p3_core::output_digest(&expected);
                if expected_digest == r.output_digest && expected == r.output {
                    ok += 1;
                } else {
                    bad += 1;
                    eprintln!(
                        "MISMATCH {} expected_digest={} stored_digest={}",
                        r.task_id, expected_digest, r.output_digest
                    );
                }
            }
            println!(
                "{}",
                json!({"results": results.len(), "ok": ok, "bad": bad, "tasks": tasks.len()})
            );
            if bad > 0 {
                std::process::exit(4);
            }
        }
        "summary" => {
            let tasks = store.list_tasks().await.expect("list_tasks");
            let results = store.list_results().await.expect("list_results");
            let checkpoints = store.list_checkpoints().await.expect("list_checkpoints");
            let rejections = store.list_rejections().await.expect("list_rejections");
            let events = store.list_events().await.expect("list_events");
            let leases = store.list_leases().await.expect("list_leases");
            let workflows = store.list_workflows().await.expect("list_workflows");
            let mut by_status = serde_json::Map::new();
            for t in &tasks {
                let key = format!("{:?}", t.status);
                let n = by_status.get(&key).and_then(Value::as_u64).unwrap_or(0);
                by_status.insert(key, json!(n + 1));
            }
            let mut rej_by_op = serde_json::Map::new();
            for r in &rejections {
                let key = format!("{}:{}", r.operation, r.reason);
                let n = rej_by_op.get(&key).and_then(Value::as_u64).unwrap_or(0);
                rej_by_op.insert(key, json!(n + 1));
            }
            let mut ev_by_type = serde_json::Map::new();
            for e in &events {
                let n = ev_by_type.get(&e.event_type).and_then(Value::as_u64).unwrap_or(0);
                ev_by_type.insert(e.event_type.clone(), json!(n + 1));
            }
            let attempts: Vec<Value> = tasks
                .iter()
                .map(|t| json!({"task_id": t.task_id, "status": format!("{:?}", t.status), "attempt": t.attempt, "checkpoint_version": t.current_checkpoint_version, "fencing_token": t.fencing_token, "last_error": t.last_error}))
                .collect();
            let result_nodes: Vec<Value> = results
                .iter()
                .map(|r| json!({"task_id": r.task_id, "node": r.node_id, "agent": r.agent_id, "token": r.fencing_token, "output_digest": r.output_digest}))
                .collect();
            let summary = json!({
                "tasks_total": tasks.len(),
                "results_total": results.len(),
                "checkpoints_total": checkpoints.len(),
                "rejections_total": rejections.len(),
                "events_total": events.len(),
                "leases_total": leases.len(),
                "workflows": workflows.iter().map(|w| json!({"workflow_id": w.workflow_id, "status": w.status, "state_version": w.state_version})).collect::<Vec<_>>(),
                "tasks_by_status": by_status,
                "rejections_by_op_reason": rej_by_op,
                "events_by_type": ev_by_type,
                "tasks": attempts,
                "results": result_nodes,
            });
            println!("{}", serde_json::to_string(&summary).unwrap());
        }
        "show" => {
            let task = &args[1];
            let t = store.get_task(task).await.expect("get_task");
            let lease = store.get_lease(task).await.expect("get_lease");
            let result = store.get_result(task).await.expect("get_result");
            let cps = store.list_checkpoints_for_task(task).await.expect("checkpoints");
            let events = store.list_events_for_task(task).await.expect("events");
            let rejections = store.list_rejections_for_task(task).await.expect("rejections");
            let summary = json!({
                "task": t.map(|t| json!({"status": format!("{:?}", t.status), "attempt": t.attempt, "checkpoint_version": t.current_checkpoint_version, "fencing_token": t.fencing_token, "lease_generation": t.lease_generation, "last_error": t.last_error})),
                "lease": lease.map(|l| json!({"lease_id": l.lease_id.to_string(), "owner": l.lease_owner, "node": l.owner_node_id, "token": l.fencing_token, "status": l.lease_status, "is_active": l.is_active})),
                "result": result.map(|r| json!({"output_digest": r.output_digest, "token": r.fencing_token, "agent": r.agent_id, "node": r.node_id, "output": r.output})),
                "checkpoints": cps.iter().map(|c| json!({"version": c.checkpoint_version, "state_digest": c.state_digest, "token": c.fencing_token, "node": c.source_node_id})).collect::<Vec<_>>(),
                "events": events.iter().map(|e| e.event_type.clone()).collect::<Vec<_>>(),
                "rejections": rejections.iter().map(|r| json!({"op": r.operation, "reason": r.reason, "token": r.fencing_token})).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        }
        _ => usage(),
    }
    // Give any pooled connections time to close cleanly before process exit.
    tokio::time::sleep(Duration::from_millis(10)).await;
}
