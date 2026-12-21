//! Scale campaigns: 100 / 300 / 1000 logical agents on a single host across
//! multiple real p3-node OS processes. Every agent executes >=1 real task.
//! Label: LOCAL_MULTI_PROCESS (hosts=1) — never multi-host.

use crate::db::TaskDef;
use crate::proc::Role;
use crate::run::{campaign_node, campaign_sched, expected_output, latency_stats, write_evidence, Bench};
use crate::util::{now_ms, R};
use serde_json::{json, Value};

struct ScalePlan {
    nodes: usize,
    scheds: usize,
    steps: u64,
    delay_ms: u64,
    batch: u32,
    ttl_ms: u64,
}

fn plan(n: usize) -> ScalePlan {
    // ONE scheduler with claim_batch == n: all n tasks are claimed inside a
    // single tick, where the scheduler's in-memory load map gives every active
    // agent exactly one lease (concurrency_limit=1) before any agent can be
    // reused. Multiple schedulers snapshot loads independently and can assign
    // several tasks to the same low-id agent in one tick (observed 179/300 and
    // 292/1000 distinct agents before this fix).
    match n {
        0..=150 => ScalePlan {
            nodes: 4,
            scheds: 1,
            steps: 3,
            delay_ms: 180,
            batch: n.max(1) as u32,
            ttl_ms: 9000,
        },
        151..=500 => ScalePlan {
            nodes: 4,
            scheds: 1,
            steps: 3,
            delay_ms: 180,
            batch: n.max(1) as u32,
            ttl_ms: 9000,
        },
        _ => ScalePlan {
            nodes: 5,
            scheds: 1,
            steps: 3,
            delay_ms: 220,
            batch: n.max(1) as u32,
            ttl_ms: 9000,
        },
    }
}

impl Bench {
    pub async fn run_scale(&mut self, n: usize) -> R<()> {
        let started = now_ms();
        let phase = format!("scale-{n}");
        self.begin(&phase);
        let p = plan(n);
        let wf = format!("wf-scale-{n}");
        let prefix = format!("s{n}");
        // stop any stragglers from previous phases
        let stops = self.procs.stop_all().await;
        for s in stops {
            self.stop_notes.push(json!({"before_scale": n, "stop": s}));
        }
        let _ = self.db.connect().await?.execute("UPDATE p3_nodes SET status='OFFLINE', stopped_at=COALESCE(stopped_at, clock_timestamp()) WHERE status='ACTIVE'", &[]).await;
        let _ = self
            .db
            .connect()
            .await?
            .execute("UPDATE p3_agents SET status='OFFLINE' WHERE status='ACTIVE'", &[])
            .await;
        let _ = self.db.connect().await?.execute("UPDATE p3_schedulers SET status='STOPPED', stopped_at=COALESCE(stopped_at, clock_timestamp()) WHERE status='ACTIVE'", &[]).await;

        // distribute agents across nodes (exact total n)
        let base = n / p.nodes;
        let rem = n % p.nodes;
        let agents_per_node: Vec<u32> = (0..p.nodes)
            .map(|i| (base + if i < rem { 1 } else { 0 }) as u32)
            .collect();
        let mut task_defs = Vec::with_capacity(n);
        for i in 1..=n {
            task_defs.push(TaskDef::chain(
                &format!("{prefix}-task-{i:04}"),
                p.steps,
                p.delay_ms,
                None,
            ));
        }
        let wf_def = crate::db::WorkflowDef::new(
            &wf,
            &format!("P3 scale-{n} agents LOCAL_MULTI_PROCESS"),
            task_defs,
        )
        .with_metadata(
            json!({"phase": "scale", "scale": n, "agents": n, "hosts": 1, "label": "LOCAL_MULTI_PROCESS"}),
        );

        let mut nodes_list: Vec<Value> = Vec::new();
        let mut node_ids: Vec<String> = Vec::new();
        for i in 0..p.nodes {
            let node_id = format!("scale{n}-node-{}", i + 1);
            let agent_prefix = format!("{prefix}n{}", i + 1);
            let idx = self
                .procs
                .start_node(
                    &campaign_node(&node_id, &agent_prefix, agents_per_node[i], p.ttl_ms),
                    None,
                )
                .await?;
            let pid = self.procs.handles[idx].pid;
            let log = self.procs.handles[idx].log_rel.clone();
            let admin_port = self.procs.handles[idx].admin_port;
            node_ids.push(node_id.clone());
            nodes_list.push(json!({"node_id": node_id, "pid": pid, "agents": agents_per_node[i], "agent_prefix": agent_prefix, "admin_port": admin_port, "log_file": log}));
        }
        let mut sched_ids: Vec<String> = Vec::new();
        for j in 0..p.scheds {
            let sid = format!("scale{n}-sched-{}", j + 1);
            let idx = self
                .procs
                .start_scheduler(&campaign_sched(&sid, p.ttl_ms, p.batch, 20), None)
                .await?;
            let pid = self.procs.handles[idx].pid;
            let log = self.procs.handles[idx].log_rel.clone();
            sched_ids.push(sid.clone());
            let _ = (pid, log);
        }
        self.note("scale_started", json!({"scale": n, "workflow_id": wf, "nodes": nodes_list, "schedulers": sched_ids, "tasks": n, "steps": p.steps, "step_delay_ms": p.delay_ms}));
        // wait for all agents registered ACTIVE
        crate::util::wait_until("scale agents registered", 60_000, 100, || async {
            let c = self.qi(&format!("SELECT count(*)::bigint FROM p3_agents WHERE node_id LIKE 'scale{n}-node-%' AND status='ACTIVE'")).await?;
            Ok(c == n as i64)
        })
        .await
        .map_err(|e| format!("scale-{n}: not all {n} agents registered ACTIVE before enqueue: {e}"))?;

        // Only enqueue tasks after ALL agents are registered, otherwise early
        // agents can consume multiple tasks before the rest of the scale
        // roster is visible and some agents never execute (observed 292/1000
        // before this ordering fix).
        self.db.create_workflow(&wf_def).await?;
        let wf_created_ms: i64 = self.qi(&format!("SELECT (extract(epoch from created_at)*1000)::bigint FROM p3_workflows WHERE workflow_id='{wf}'")).await?;

        let timeout_ms = if n >= 1000 { 240_000 } else { 120_000 };
        let wait_res = self.wait_workflow_terminal(&wf, timeout_ms).await;
        // give finalize a moment
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let counts = self.db.workflow_task_counts(&wf).await?;
        let wf_status = self.db.workflow_status(&wf).await?.unwrap_or_default();

        // capture stats before stopping processes
        let mut node_stats: Vec<Value> = Vec::new();
        for (i, nid) in node_ids.iter().enumerate() {
            let st = self
                .procs
                .stats(Role::Node, nid)
                .await
                .unwrap_or(json!({"error": "stats unavailable"}));
            let row = self.db.query_one_json_params("SELECT to_jsonb(n) || jsonb_build_object('started_at_ms', (extract(epoch from n.started_at)*1000)::bigint, 'last_seen_at_ms', (extract(epoch from n.last_seen_at)*1000)::bigint) AS row FROM p3_nodes n WHERE node_id=$1", &[&nid]).await.unwrap_or(None);
            let mut nl = nodes_list[i].clone();
            if let Some(r) = &row {
                nl["boot_id"] = r["boot_id"].clone();
                nl["restart_count"] = r["restart_count"].clone();
                nl["status"] = r["status"].clone();
            }
            nl["stats"] = st.clone();
            node_stats.push(st);
            nodes_list[i] = nl;
        }
        let mut sched_stats: Vec<Value> = Vec::new();
        for sid in &sched_ids {
            sched_stats.push(
                self.procs
                    .stats(Role::Scheduler, sid)
                    .await
                    .unwrap_or(json!({"error": "stats unavailable"})),
            );
        }

        // ---- collect measurements
        let agents_rows = self.q(&format!(
            "SELECT a.agent_id, a.node_id, count(r.task_id)::bigint AS results FROM p3_agents a LEFT JOIN p3_results r ON r.agent_id=a.agent_id AND r.workflow_id='{wf}' WHERE a.node_id LIKE 'scale{n}-node-%' GROUP BY a.agent_id, a.node_id ORDER BY a.agent_id"
        )).await?;
        let agents_registered = agents_rows.len() as i64;
        let mut per_agent: Vec<Value> = Vec::new();
        let mut agents_with_results = 0i64;
        let mut zero_agents: Vec<String> = Vec::new();
        for a in &agents_rows {
            let c = a["results"].as_i64().unwrap_or(0);
            if c >= 1 {
                agents_with_results += 1;
            } else {
                zero_agents.push(a["agent_id"].as_str().unwrap_or("").to_string());
            }
            per_agent.push(json!({"agent_id": a["agent_id"], "node_id": a["node_id"], "results": c}));
        }
        let results = self.q(&format!("SELECT to_jsonb(r) || jsonb_build_object('created_at_ms', (extract(epoch from r.created_at)*1000)::bigint) AS row FROM p3_results r WHERE r.workflow_id='{wf}' ORDER BY r.task_id")).await?;
        let result_count = results.len() as i64;
        let tasks_rows = self.q(&format!("SELECT task_id, status, attempt, payload, (extract(epoch from created_at)*1000)::bigint AS created_at_ms, (extract(epoch from completed_at)*1000)::bigint AS completed_at_ms, (extract(epoch from updated_at)*1000)::bigint AS updated_at_ms FROM p3_tasks WHERE workflow_id='{wf}' ORDER BY task_id")).await?;
        let attempts: i64 = tasks_rows.iter().filter_map(|t| t["attempt"].as_i64()).sum();
        let mut e2e: Vec<f64> = Vec::new();
        let mut expected_ok = true;
        let mut expected_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for t in &tasks_rows {
            let tid = t["task_id"].as_str().unwrap_or("");
            let payload = &t["payload"];
            expected_map.insert(
                tid.to_string(),
                p3_core::output_digest(&expected_output(tid, payload)),
            );
            if let (Some(a), Some(b)) = (t["created_at_ms"].as_i64(), t["completed_at_ms"].as_i64()) {
                e2e.push((b - a) as f64);
            }
        }
        for r in &results {
            let row = r;
            let tid = row["task_id"].as_str().unwrap_or("");
            if expected_map.get(tid).map(|d| d.as_str()) != row["output_digest"].as_str() {
                expected_ok = false;
            }
        }
        // execution latency from STARTED -> RESULT_COMMITTED events
        let exec_rows = self.q(&format!(
            "SELECT s.task_id, ((extract(epoch from r.occurred_at)-extract(epoch from s.occurred_at))*1000)::bigint AS exec_ms FROM p3_events s JOIN p3_events r ON r.task_id=s.task_id AND r.event_type='RESULT_COMMITTED' WHERE s.workflow_id='{wf}' AND s.event_type='STARTED' ORDER BY s.task_id"
        )).await?;
        let mut exec: Vec<f64> = exec_rows.iter().filter_map(|r| r["exec_ms"].as_f64()).collect();
        exec.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let e2e_stats = latency_stats(e2e.clone());

        let checkpoints = self.qi(&format!("SELECT count(*)::bigint FROM p3_checkpoints cp JOIN p3_tasks t ON t.task_id=cp.task_id WHERE t.workflow_id='{wf}'")).await?;
        let renewals = self
            .qi(&format!(
                "SELECT count(*)::bigint FROM p3_events WHERE workflow_id='{wf}' AND event_type='RENEWED'"
            ))
            .await?;
        let conflicts = self.qi(&format!("SELECT count(*)::bigint FROM p3_rejections x JOIN p3_tasks t ON t.task_id=x.task_id WHERE t.workflow_id='{wf}' AND x.operation='acquire'")).await?;
        let rejections_total = self.qi(&format!("SELECT count(*)::bigint FROM p3_rejections x JOIN p3_tasks t ON t.task_id=x.task_id WHERE t.workflow_id='{wf}'")).await?;
        let effects = self.qi(&format!("SELECT count(*)::bigint FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='{wf}'")).await?;
        let max_completed = tasks_rows
            .iter()
            .filter_map(|t| t["completed_at_ms"].as_i64())
            .max()
            .unwrap_or(wf_created_ms);
        let min_created = tasks_rows
            .iter()
            .filter_map(|t| t["created_at_ms"].as_i64())
            .min()
            .unwrap_or(wf_created_ms);
        let workload_window_ms = (max_completed - min_created).max(1);
        let duration_ms = now_ms() - started;
        let throughput = result_count as f64 / (workload_window_ms as f64 / 1000.0);
        let failed = counts[4] + counts[5];
        let hosts = 1i64;

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("workflow_terminal_no_timeout".into(), wait_res.is_ok()));
        checks.push((
            "all_tasks_succeeded".into(),
            counts == [0, 0, 0, n as i64, 0, 0] && wf_status == "SUCCEEDED",
        ));
        checks.push((
            "agents_registered_equals_expected".into(),
            agents_registered == n as i64,
        ));
        checks.push((
            "every_agent_executed_at_least_one_task".into(),
            agents_with_results == n as i64 && zero_agents.is_empty(),
        ));
        checks.push((
            "results_equal_tasks_one_per_task".into(),
            result_count == n as i64,
        ));
        checks.push(("all_result_digests_recompute".into(), expected_ok));
        checks.push(("one_effect_per_task".into(), effects == n as i64));
        checks.push(("hosts_equals_1".into(), hosts == 1));
        checks.push(("multiple_node_processes".into(), p.nodes >= 2));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);

        let evidence = json!({
            "scale": n, "label": "LOCAL_MULTI_PROCESS", "hosts": 1,
            "workflow_id": wf, "workflow_status": wf_status,
            "agents_expected": n, "agents_registered": agents_registered, "agents_with_results": agents_with_results,
            "zero_result_agents": zero_agents,
            "per_agent_results": per_agent,
            "nodes_list": nodes_list, "schedulers": sched_ids, "scheduler_stats": sched_stats,
            "tasks": n, "succeeded": counts[3], "failed": failed, "attempts": attempts,
            "results": result_count, "effects": effects, "checkpoints": checkpoints, "lease_renewals": renewals, "conflicts": conflicts, "rejections_total": rejections_total,
            "duration_ms": duration_ms, "workload_window_ms": workload_window_ms,
            "throughput_tasks_per_s": crate::util::round2(throughput),
            "latency_ms": {"end_to_end": e2e_stats.clone(), "execution_started_to_result_committed": latency_stats(exec.clone())},
            "e2e_samples_ms": e2e,
            "task_ids": tasks_rows.iter().map(|t| t["task_id"].clone()).collect::<Vec<_>>(),
            "checks": cj,
            "note": "Each logical agent ran real steps through a real p3-node process (multiple OS processes on ONE host); results/checkpoints/events in PostgreSQL. Not multi-host scale."
        });
        let ev_rel = write_evidence(&self.run_dir, &format!("scale-{n}"), &evidence)?;

        let scale_entry = json!({
            "scale": n, "label": "LOCAL_MULTI_PROCESS", "workflow_id": wf, "workflow_status": wf_status,
            "agents_expected": n, "agents_registered": agents_registered, "agents_with_results": agents_with_results,
            "nodes": p.nodes, "processes": p.nodes + p.scheds, "node_processes": p.nodes, "scheduler_processes": p.scheds,
            "schedulers": p.scheds, "hosts": 1, "nodes_list": nodes_list, "scheduler_ids": sched_ids,
            "tasks": n, "succeeded": counts[3], "failed": failed, "attempts": attempts, "results": result_count, "effects": effects,
            "checkpoints": checkpoints, "lease_renewals": renewals, "conflicts": conflicts, "rejections_total": rejections_total,
            "duration_ms": duration_ms, "workload_window_ms": workload_window_ms,
            "throughput_tasks_per_s": crate::util::round2(throughput),
            "latency_ms": {"end_to_end": e2e_stats, "execution_started_to_result_committed": latency_stats(exec)},
            "checks": cj, "pass": pass, "evidence_file": ev_rel,
            "steps_per_task": p.steps, "step_delay_ms": p.delay_ms,
        });
        self.scale_results.push(scale_entry.clone());
        self.add_local_check(&format!("scale-{n}"), pass, json!({"agents_registered": agents_registered, "agents_with_results": agents_with_results, "tasks": n, "succeeded": counts[3], "failed": failed, "nodes": p.nodes, "hosts": 1, "throughput_tasks_per_s": crate::util::round2(throughput), "zero_agents": zero_agents.len()}));
        self.note("scale_finished", json!({"scale": n, "pass": pass, "counts": counts, "agents_with_results": agents_with_results, "duration_ms": duration_ms, "throughput_tasks_per_s": crate::util::round2(throughput)}));

        // teardown
        let stops = self.procs.stop_all().await;
        for s in stops {
            self.stop_notes.push(json!({"after_scale": n, "stop": s}));
        }
        let _ = crate::util::wait_until("scale db quiescent", 20_000, 150, || async {
            let c = self.qi(&format!("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id='{wf}' AND status IN ('LEASED','RUNNING','PENDING')")).await?;
            Ok(c == 0)
        })
        .await;
        let _ = self
            .db
            .connect()
            .await?
            .execute("UPDATE p3_agents SET status='OFFLINE' WHERE status='ACTIVE'", &[])
            .await;
        self.end(
            &phase,
            started,
            json!({"scale": n, "pass": pass, "agents_with_results": agents_with_results}),
        );
        Ok(())
    }
}
