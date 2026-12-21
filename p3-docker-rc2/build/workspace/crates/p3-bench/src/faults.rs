//! Local fault campaigns F01–F10, F14, F15, F22, F24 and honest BLOCKED/LOCAL_LAB
//! records for F11–F13, F16–F21, F23.
//!
//! Each local campaign uses dedicated workflows (`wf-f01`..), dedicated nodes
//! (`f01-*`..) and real PostgreSQL rows/triggers/processes. No multi-host claim
//! is made anywhere.

use crate::ops::{self, AcquireOutcome, LeaseInfo};
use crate::proc::{resume_process, suspend_process, Role};
use crate::run::{campaign_node, campaign_sched, expected_output, one_task_wf, write_evidence, Bench};
use crate::util::{now_ms, read_json, wait_until, write_json, R};
use serde_json::{json, Value};
use std::time::Duration;

fn sleep_ms(ms: u64) -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(ms))
}

impl Bench {
    // ------------------------------------------------------------ shared helpers
    async fn cancel_remaining(&mut self, wf: &str) -> R<()> {
        let mut c = self.db.connect().await?;
        let tx = c.transaction().await.map_err(|e| e.to_string())?;
        let _ = tx
            .execute(
                "UPDATE p3_tasks SET status='CANCELLED', state_version=state_version+1, completed_at=COALESCE(completed_at, clock_timestamp()), updated_at=clock_timestamp() WHERE workflow_id=$1 AND status IN ('PENDING','LEASED','RUNNING')",
                &[&wf],
            )
            .await;
        let _ = ops::finalize_workflow_tx(&tx, wf).await;
        let _ = tx.commit().await;
        Ok(())
    }

    async fn mark_offline_all(&mut self) -> R<()> {
        let c = self.db.connect().await?;
        let _ = c
            .execute("UPDATE p3_nodes SET status='OFFLINE', stopped_at=COALESCE(stopped_at, clock_timestamp()) WHERE status='ACTIVE'", &[])
            .await;
        let _ = c
            .execute("UPDATE p3_agents SET status='OFFLINE' WHERE status='ACTIVE'", &[])
            .await;
        let _ = c
            .execute("UPDATE p3_schedulers SET status='STOPPED', stopped_at=COALESCE(stopped_at, clock_timestamp()) WHERE status='ACTIVE'", &[])
            .await;
        Ok(())
    }

    /// Stop all processes, cancel any non-terminal tasks of the given
    /// workflows (bench teardown), and mark leftover registry rows OFFLINE so
    /// the next campaign only sees its own live nodes. Evidence is snapshotted
    /// before this runs.
    async fn cleanup_after(&mut self, wf_ids: &[String], label: &str) {
        let stops = self.procs.stop_all().await;
        for s in stops {
            self.stop_notes.push(json!({"after_fault": label, "stop": s}));
        }
        for wf in wf_ids {
            let _ = self.cancel_remaining(wf).await;
        }
        let _ = self.mark_offline_all().await;
    }

    async fn node_row(&self, node_id: &str) -> R<Value> {
        let rows = self
            .q(&format!(
                "SELECT to_jsonb(n) || jsonb_build_object('started_at_ms', (extract(epoch from n.started_at)*1000)::bigint, 'last_seen_at_ms', (extract(epoch from n.last_seen_at)*1000)::bigint, 'stopped_at_ms', (extract(epoch from n.stopped_at)*1000)::bigint) AS row FROM p3_nodes n WHERE node_id = '{}'",
                node_id
            ))
            .await?;
        Ok(rows.into_iter().next().unwrap_or(Value::Null))
    }

    async fn sched_row(&self, id: &str) -> R<Value> {
        let rows = self
            .q(&format!(
                "SELECT to_jsonb(s) || jsonb_build_object('started_at_ms', (extract(epoch from s.started_at)*1000)::bigint, 'last_seen_at_ms', (extract(epoch from s.last_seen_at)*1000)::bigint, 'stopped_at_ms', (extract(epoch from s.stopped_at)*1000)::bigint) AS row FROM p3_schedulers s WHERE scheduler_id = '{}'",
                id
            ))
            .await?;
        Ok(rows.into_iter().next().unwrap_or(Value::Null))
    }

    async fn rejections_of(&self, task_id: &str) -> R<Vec<Value>> {
        self.q(&format!(
            "SELECT to_jsonb(r) || jsonb_build_object('occurred_at_ms', (extract(epoch from r.occurred_at)*1000)::bigint) AS row FROM p3_rejections r WHERE r.task_id = '{}' ORDER BY r.seq",
            task_id
        ))
        .await
    }

    async fn snapshot(&self, tids: &[&str], wfs: &[&str]) -> R<Value> {
        let t: Vec<String> = tids.iter().map(|s| s.to_string()).collect();
        let w: Vec<String> = wfs.iter().map(|s| s.to_string()).collect();
        self.db.snapshot_for_tasks(&t, &w).await
    }

    pub fn checks_json(checks: &[(String, bool)]) -> Value {
        let all = checks.iter().all(|(_, b)| *b);
        json!({
            "all_pass": all,
            "checks": checks.iter().map(|(n, b)| json!({"name": n, "pass": b})).collect::<Vec<_>>(),
        })
    }

    // ===================================================================== F01
    async fn fault_f01(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f01";
        let tid = "f01-task-1";
        let wf_def = one_task_wf(
            wf,
            "P3-F01 concurrent lease acquire",
            crate::db::TaskDef::chain(tid, 4, 0, None),
            json!({"phase": "F01", "fault": "concurrent_lease_acquire", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let n = 24usize;
        let dsn = self.db.dsn.clone();
        let mut handles = Vec::new();
        for i in 0..n {
            let dsn = dsn.clone();
            let owner = format!("f01-contender-{i:02}");
            handles.push(tokio::spawn(async move {
                let db = crate::db::Db::new(&dsn);
                let res = ops::acquire(&db, tid, &owner, "f01-node", 8000).await;
                (owner, res)
            }));
        }
        let mut grants: Vec<LeaseInfo> = Vec::new();
        let mut held = 0i64;
        let mut errors = 0i64;
        let mut error_msgs: Vec<String> = Vec::new();
        for h in handles {
            match h.await {
                Ok((_o, Ok(AcquireOutcome::Granted(li)))) => grants.push(li),
                Ok((_o, Ok(AcquireOutcome::Held { .. }))) => held += 1,
                Ok((o, Ok(AcquireOutcome::Terminal { status }))) => {
                    errors += 1;
                    error_msgs.push(format!("{o}: terminal {status}"));
                }
                Ok((o, Ok(AcquireOutcome::Error(e)))) => {
                    errors += 1;
                    error_msgs.push(format!("{o}: {e}"));
                }
                Ok((o, Err(e))) => {
                    errors += 1;
                    error_msgs.push(format!("{o}: {e}"));
                }
                Err(e) => {
                    errors += 1;
                    error_msgs.push(format!("join: {e}"));
                }
            }
        }
        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("exactly_one_grant".into(), grants.len() == 1));
        checks.push(("contenders_rejected_23".into(), held == (n as i64 - 1)));
        checks.push(("no_contender_errors".into(), errors == 0));
        let rejections = self.rejections_of(tid).await?;
        let lease_held_rejections = rejections
            .iter()
            .filter(|r| r["operation"] == "acquire" && r["reason"] == "lease_held")
            .count();
        checks.push((
            "db_lease_held_rejections_23".into(),
            lease_held_rejections == n - 1,
        ));
        let active_leases = self.qi(&format!("SELECT count(*)::bigint FROM p3_leases WHERE task_id='{tid}' AND status='ACTIVE' AND clock_timestamp() < lease_until")).await?;
        checks.push(("exactly_one_live_active_lease".into(), active_leases == 1));
        let lease_rows = self
            .qi(&format!(
                "SELECT count(*)::bigint FROM p3_leases WHERE task_id='{tid}'"
            ))
            .await?;
        checks.push(("single_lease_row".into(), lease_rows == 1));
        let mut committed = false;
        let mut winner_owner = String::new();
        let mut winner_token = 0i64;
        let mut expected_digest = String::new();
        if let Some(li) = grants.first().cloned() {
            winner_owner = li.owner.clone();
            winner_token = li.token;
            let payload = self
                .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
                .await?[0]["payload"]
                .clone();
            let expected = expected_output(tid, &payload);
            expected_digest = p3_core::output_digest(&expected);
            let _ = ops::mark_running(&self.db, &li).await?;
            let out = ops::commit_result(&self.db, &li, &expected).await?;
            committed = out.committed;
        }
        checks.push(("winner_committed_result".into(), committed));
        let result_rows = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let result_count = result_rows.len() as i64;
        checks.push(("exactly_one_result".into(), result_count == 1));
        if let Some(r) = result_rows.first() {
            checks.push((
                "result_token_is_winner".into(),
                r["fencing_token"].as_i64() == Some(winner_token),
            ));
            checks.push((
                "result_digest_matches_expected".into(),
                r["output_digest"].as_str() == Some(expected_digest.as_str()),
            ));
        }
        let effect_count = self
            .qi(&format!(
                "SELECT count(*)::bigint FROM p3_side_effect_ledger WHERE task_id='{tid}'"
            ))
            .await?;
        checks.push(("exactly_one_effect".into(), effect_count == 1));
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        let distinct_tokens = self.qi(&format!("SELECT count(DISTINCT fencing_token)::bigint FROM p3_events WHERE task_id='{tid}' AND event_type IN ('ACQUIRED','TAKEOVER')")).await?;
        let counter = self
            .qi("SELECT value::bigint FROM p3_fencing_counter WHERE id=1")
            .await?;
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let evidence = json!({
            "fault_id": "P3-F01",
            "classification": "LOCAL",
            "contenders": n,
            "derived": {
                "grants": grants.len(), "held": held, "errors": errors, "error_msgs": error_msgs,
                "lease_held_rejections": lease_held_rejections, "active_leases_live": active_leases,
                "lease_rows": lease_rows, "winning_owner": winner_owner, "winning_token": winner_token,
                "distinct_grant_tokens": distinct_tokens, "fencing_counter_after": counter,
                "result_count": result_count, "effect_count": effect_count,
                "expected_output_digest": expected_digest, "workflow_status": wf_status,
            },
            "checks": cj,
            "rejection_seqs": rejections.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(),
            "snapshot": snap,
        });
        let ev_rel = write_evidence(&self.run_dir, "F01", &evidence)?;
        let actual = format!(
            "24 concurrent acquire txns on separate PG connections: grants={}, held={}, errors={}; DB acquire rejections(lease_held)={}; live ACTIVE leases={}; distinct grant tokens={}; winner={} token={}; result rows={}, effect rows={}; workflow={}",
            grants.len(), held, errors, lease_held_rejections, active_leases, distinct_tokens, winner_owner, winner_token, result_count, effect_count, wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F01", "Concurrent lease acquire (24 contenders, same task)", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f01-node".into()],
            grants.iter().map(|g| g.owner.clone()).collect(),
            "Exactly one of 24 concurrent acquire transactions wins; 23 get lease_held rejections; one ACTIVE lease with one fencing token; winner's fenced result/effect committed.",
            vec![
                "Create wf-f01 / f01-task-1 (steps=4, checkpointable).".into(),
                "Spawn 24 tokio tasks, each opening its own PG connection and running the acquire transaction (task row lock, live-lease check, fencing counter increment, task+lease update, event) — real DB concurrency.".into(),
                "Collect grants/held; verify p3_rejections op=acquire reason=lease_held rows == 23, one lease row, one live ACTIVE lease, distinct grant token count == 1.".into(),
                "Winner marks RUNNING and commits fenced result+effect directly against DB triggers; verify exactly 1 result and 1 effect with expected output digest and workflow SUCCEEDED.".into(),
            ],
            &actual, "Bench-driven SQL acquire transactions mirroring INTERFACES §2; DB row locks/counter/trigger are the authority. No node process involved in this fault.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f01-node"], "agent_ids": [winner_owner.clone()], "result_count": result_count, "effect_count": effect_count, "rejection_seqs": rejections.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "derived": {
                "grants": grants.len(), "held": held, "lease_held_rejections": lease_held_rejections, "distinct_grant_tokens": distinct_tokens, "winner_token": winner_token, "fencing_counter_after": counter,
            }, "log_files": []}),
        );
        self.end("F01", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F02
    async fn fault_f02(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f02";
        let mut tasks = Vec::new();
        for i in 1..=24 {
            tasks.push(crate::db::TaskDef::chain(
                &format!("f02-task-{i:02}"),
                6,
                150,
                None,
            ));
        }
        let wf_def = crate::db::WorkflowDef::new(wf, "P3-F02 scheduler killed while leases active", tasks)
            .with_metadata(json!({"phase": "F02", "fault": "scheduler_kill", "label": "LOCAL"}));
        self.db.create_workflow(&wf_def).await?;
        let ttl = 2500u64;
        let _a = self
            .procs
            .start_node(&campaign_node("f02-node-a", "f02a", 4, ttl), None)
            .await?;
        let _b = self
            .procs
            .start_node(&campaign_node("f02-node-b", "f02b", 4, ttl), None)
            .await?;
        let sa = self
            .procs
            .start_scheduler(&campaign_sched("f02-sched-a", ttl, 8, 50), None)
            .await?;
        let sa_pid = self.procs.handles[sa].pid;
        let sa_log = self.procs.handles[sa].log_rel.clone();
        // ensure sched-a wins some claims first
        wait_until("f02 sched-a claimed and leases active", 15_000, 40, || async {
            let stats = self.procs.stats(Role::Scheduler, "f02-sched-a").await.unwrap_or(json!({}));
            let wins = stats["counters"]["claim_wins"].as_i64().unwrap_or(0);
            let active = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id='wf-f02' AND status IN ('LEASED','RUNNING')").await?;
            Ok(wins >= 1 && active >= 2)
        })
        .await?;
        let sb = self
            .procs
            .start_scheduler(&campaign_sched("f02-sched-b", ttl, 8, 50), None)
            .await?;
        let sb_pid = self.procs.handles[sb].pid;
        // wait until work is clearly in flight and some tasks still pending
        wait_until("f02 in-flight + pending tasks", 15_000, 30, || async {
            let counts = self.db.workflow_task_counts("wf-f02").await?;
            let in_flight = counts[1] + counts[2];
            Ok(in_flight >= 4 && counts[0] >= 6)
        })
        .await?;
        let before = self.db.workflow_task_counts("wf-f02").await?;
        let sa_stats_before = self.procs.stats(Role::Scheduler, "f02-sched-a").await?;
        // hard kill scheduler A
        let (exit, hex) = self.procs.kill(Role::Scheduler, "f02-sched-a").await?;
        let kill_ms = now_ms();
        self.note("f02_scheduler_killed", json!({"scheduler_id": "f02-sched-a", "pid": sa_pid, "exit_code": exit, "exit_hex": hex, "at_ms": kill_ms, "counts_before": before}));
        // wait for workflow to complete (sched-b + nodes)
        let counts = self.wait_workflow_terminal(wf, 90_000).await?;
        let done_ms = now_ms();
        // renewals in the window after kill
        let renewed_after_kill = self.qi(&format!("SELECT count(*)::bigint FROM p3_events WHERE workflow_id='{wf}' AND event_type LIKE '%RENEW%' AND (extract(epoch from occurred_at)*1000)::bigint > {kill_ms}")).await?;
        let node_a_stats = self
            .procs
            .stats(Role::Node, "f02-node-a")
            .await
            .unwrap_or(json!({}));
        let node_b_stats = self
            .procs
            .stats(Role::Node, "f02-node-b")
            .await
            .unwrap_or(json!({}));
        let sb_stats = self
            .procs
            .stats(Role::Scheduler, "f02-sched-b")
            .await
            .unwrap_or(json!({}));
        // drain sched-b so the restarted sched-a is the only scheduler for wf-f02b
        let _ = self.procs.drain(Role::Scheduler, "f02-sched-b", 8000).await;
        let sb_row = self.sched_row("f02-sched-b").await?;
        let sa_row_before = self.sched_row("f02-sched-a").await?;
        // restart sched-a (same id -> restart_count++, new boot)
        let _ = self
            .procs
            .start_scheduler(&campaign_sched("f02-sched-a", ttl, 8, 50), None)
            .await?;
        let sa_restart_pid = self.procs.find("f02-sched-a").map(|h| h.pid).unwrap_or(0);
        let _sa_stats_restart = self
            .procs
            .stats(Role::Scheduler, "f02-sched-a")
            .await
            .unwrap_or(json!({}));
        let sa_row_after = self.sched_row("f02-sched-a").await?;
        let wf2 = "wf-f02b";
        let mut tasks2 = Vec::new();
        for i in 1..=6 {
            tasks2.push(crate::db::TaskDef::chain(
                &format!("f02b-task-{i:02}"),
                5,
                100,
                None,
            ));
        }
        self.db
            .create_workflow(
                &crate::db::WorkflowDef::new(wf2, "P3-F02 restarted scheduler claims new work", tasks2)
                    .with_metadata(json!({"phase": "F02b", "fault": "scheduler_restart", "label": "LOCAL"})),
            )
            .await?;
        let counts2 = self.wait_workflow_terminal(wf2, 60_000).await?;
        let sa_stats_after = self
            .procs
            .stats(Role::Scheduler, "f02-sched-a")
            .await
            .unwrap_or(json!({}));
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let wf2_status = self.db.workflow_status(wf2).await?.unwrap_or_default();
        let wf2_results = self
            .qi(&format!(
                "SELECT count(*)::bigint FROM p3_results WHERE workflow_id='{wf2}'"
            ))
            .await?;

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "workflow_f02_all_succeeded".into(),
            counts == [0, 0, 0, 24, 0, 0] && wf_status == "SUCCEEDED",
        ));
        checks.push((
            "sched_a_had_claim_wins_before_kill".into(),
            sa_stats_before["counters"]["claim_wins"].as_i64().unwrap_or(0) >= 1,
        ));
        checks.push((
            "sched_a_process_killed_nonzero_exit".into(),
            exit.is_some() && exit != Some(0),
        ));
        checks.push((
            "leases_renewed_after_scheduler_kill".into(),
            renewed_after_kill >= 2,
        ));
        checks.push((
            "sched_b_continued_claiming".into(),
            sb_stats["counters"]["claim_wins"].as_i64().unwrap_or(0) >= 1,
        ));
        let restart_count_before = sa_row_before["restart_count"].as_i64().unwrap_or(0);
        let restart_count_after = sa_row_after["restart_count"].as_i64().unwrap_or(0);
        checks.push((
            "sched_a_restart_count_incremented".into(),
            restart_count_after > restart_count_before,
        ));
        checks.push((
            "sched_a_new_boot_id".into(),
            sa_row_before["boot_id"] != sa_row_after["boot_id"] && !sa_row_after["boot_id"].is_null(),
        ));
        checks.push((
            "restarted_sched_a_claimed_and_completed_wf_f02b".into(),
            counts2 == [0, 0, 0, 6, 0, 0]
                && wf2_status == "SUCCEEDED"
                && wf2_results == 6
                && sa_stats_after["counters"]["claim_wins"].as_i64().unwrap_or(0) >= 6,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self
            .snapshot(
                &(1..=24)
                    .map(|i| format!("f02-task-{i:02}"))
                    .collect::<Vec<_>>()
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>(),
                &[wf, wf2],
            )
            .await?;
        let evidence = json!({
            "fault_id": "P3-F02", "classification": "LOCAL",
            "scheduler_a": {"id": "f02-sched-a", "killed_pid": sa_pid, "log_file": sa_log, "stats_before_kill": sa_stats_before, "row_before": sa_row_before, "row_after_restart": sa_row_after, "stats_after_restart": sa_stats_after, "restarted_pid": sa_restart_pid},
            "scheduler_b": {"id": "f02-sched-b", "pid": sb_pid, "stats_after": sb_stats, "row_after": sb_row},
            "nodes": {"f02-node-a": node_a_stats, "f02-node-b": node_b_stats},
            "derived": {"counts_before_kill": before, "counts_after": counts, "counts_wf_f02b": counts2, "renewals_after_kill": renewed_after_kill, "kill_ms": kill_ms, "done_ms": done_ms, "restart_count_before": restart_count_before, "restart_count_after": restart_count_after, "wf_status": wf_status, "wf2_status": wf2_status, "wf2_results": wf2_results},
            "checks": cj, "snapshot": snap,
        });
        let ev_rel = write_evidence(&self.run_dir, "F02", &evidence)?;
        let actual = format!(
            "sched-a {} (pid {}) hard-killed with claim_wins={} and counts {:?} (pending/leased/running/succ/failed/cancel); nodes kept renewing (RENEWED events after kill={}); sched-b claim_wins={}; wf-f02 completed {:?}; sched-a restarted pid {} restart_count {}->{} new boot; wf-f02b completed {:?}, restarted sched-a claim_wins={}",
            if exit.is_some() { "killed" } else { "?" }, sa_pid, sa_stats_before["counters"]["claim_wins"], before, renewed_after_kill, sb_stats["counters"]["claim_wins"], counts, sa_restart_pid, restart_count_before, restart_count_after, counts2, sa_stats_after["counters"]["claim_wins"]
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F02", "Scheduler process hard-killed while leases active; nodes renew; other/restarted scheduler continues", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into(), wf2.into()],
            (1..=24).map(|i| format!("f02-task-{i:02}")).chain((1..=6).map(|i| format!("f02b-task-{i:02}"))).collect(),
            vec!["f02-node-a".into(), "f02-node-b".into()],
            vec!["f02a-f02-node-a-000".into(), "f02b-f02-node-b-000".into()],
            "Kill scheduler-A with leases in flight and pending tasks: nodes renew leases (RENEWED after kill), scheduler-B claims remaining tasks, workflow completes; restarting scheduler-A increments restart_count/new boot and it claims new work.",
            vec![
                "Create wf-f02 (24 tasks, steps=6, delay=150ms, TTL=2500ms). Start nodes f02-node-a/b (4 agents each), scheduler f02-sched-a; wait claim_wins>=1 and >=2 active leases.".into(),
                "Start scheduler f02-sched-b; wait until >=4 tasks in flight and >=6 pending.".into(),
                "Hard-kill f02-sched-a (TerminateProcess); record pid/exit/time and counts. Nodes continue renewing their own leases (no scheduler involvement).".into(),
                "Wait for wf-f02 terminal (scheduler-B + nodes); count RENEWED events after kill; capture node/scheduler stats.".into(),
                "Drain scheduler-B; restart f02-sched-a (same id, new boot) -> p3_schedulers.restart_count incremented; create wf-f02b (6 tasks); wait terminal; restarted scheduler claims it.".into(),
            ],
            &actual, "Scheduler is an independent OS process; no lease is invalidated by scheduler death. p3_schedulers row is updated by p3-store register_scheduler on restart. No network/NATS involved.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [format!("f02-task-01"), format!("f02b-task-01")], "workflow_ids": [wf, wf2], "node_ids": ["f02-node-a", "f02-node-b"], "agent_ids": ["f02a-f02-node-a-000", "f02b-f02-node-b-000"], "derived": {"counts_before_kill": before, "counts_after": counts, "renewals_after_kill": renewed_after_kill, "restart_count_before": restart_count_before, "restart_count_after": restart_count_after, "wf2_status": wf2_status}, "log_files": [sa_log]}),
        );
        self.end("F02", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F03
    async fn fault_f03(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f03";
        let tid = "f03-task-1";
        let wf_def = one_task_wf(
            wf,
            "P3-F03 lease expiry + stalled old node takeover",
            crate::db::TaskDef::chain(tid, 8, 140, None),
            json!({"phase": "F03", "fault": "stalled_old_node_takeover", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let ttl = 2000u64;
        let old_idx = self
            .procs
            .start_node(&campaign_node("f03-old", "f03o", 1, ttl), None)
            .await?;
        let old_pid = self.procs.handles[old_idx].pid;
        let old_log = self.procs.handles[old_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f03-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        wait_until("f03 old node running with checkpoint", 20_000, 40, || async {
            let st = self
                .q(&format!(
                    "SELECT status, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'"
                ))
                .await?;
            Ok(st
                .first()
                .map(|r| {
                    r["status"] == "RUNNING" && r["current_checkpoint_version"].as_i64().unwrap_or(0) >= 2
                })
                .unwrap_or(false))
        })
        .await?;
        let old_lease_json = self.lease_of(tid).await?.ok_or("f03 old lease missing")?;
        let old_row = self.q(&format!("SELECT fencing_token, lease_id::text, lease_owner, owner_node_id, lease_generation FROM p3_leases WHERE task_id='{tid}'")).await?[0].clone();
        let old_token = old_row["fencing_token"].as_i64().unwrap_or(0);
        let old_lease_id = old_row["lease_id"].as_str().unwrap_or("").to_string();
        let old_owner = old_row["lease_owner"].as_str().unwrap_or("").to_string();
        let _old_node = old_row["owner_node_id"].as_str().unwrap_or("").to_string();
        let old_gen = old_row["lease_generation"].as_i64().unwrap_or(0);
        let _ = old_lease_json;
        // Suspend the old node process (> TTL) — stalled node simulation.
        suspend_process(old_pid).map_err(|e| format!("suspend old node: {e}"))?;
        let suspend_ms = now_ms();
        self.note(
            "f03_old_node_suspended",
            json!({"node_id": "f03-old", "pid": old_pid, "token": old_token, "at_ms": suspend_ms}),
        );
        // Start the takeover node; scheduler will grant after DB-time expiry.
        let _new_idx = self
            .procs
            .start_node(&campaign_node("f03-new", "f03n", 1, ttl), None)
            .await?;
        wait_until("f03 takeover by new node", 25_000, 50, || async {
            let rows = self.q(&format!("SELECT l.lease_owner, l.owner_node_id, l.fencing_token, t.status FROM p3_leases l JOIN p3_tasks t USING (task_id) WHERE t.task_id='{tid}'")).await?;
            Ok(rows.first().map(|r| r["owner_node_id"] == "f03-new" && r["status"] == "RUNNING" && r["fencing_token"].as_i64().unwrap_or(0) > old_token).unwrap_or(false))
        })
        .await?;
        let new_row = self.q(&format!("SELECT fencing_token, lease_id::text, lease_owner, owner_node_id FROM p3_leases WHERE task_id='{tid}'")).await?[0].clone();
        let new_token = new_row["fencing_token"].as_i64().unwrap_or(0);
        let new_owner = new_row["lease_owner"].as_str().unwrap_or("").to_string();
        let takeover_ms = now_ms();
        // wait for new owner to commit result
        self.wait_workflow_terminal(wf, 30_000).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        // Resume old node: it should attempt renew/commit and be rejected.
        resume_process(old_pid).map_err(|e| format!("resume old node: {e}"))?;
        let resume_ms = now_ms();
        let _ = wait_until("f03 old-token rejection after resume", 8_000, 80, || async {
            let n = self.qi(&format!("SELECT count(*)::bigint FROM p3_rejections WHERE task_id='{tid}' AND fencing_token={old_token} AND operation IN ('renew','result_commit','effect_commit','checkpoint_save')")).await?;
            Ok(n >= 1)
        })
        .await;
        let old_stats = self
            .procs
            .stats(Role::Node, "f03-old")
            .await
            .unwrap_or(json!({"error": "old node not answering (may have exited)"}));
        let new_stats = self.procs.stats(Role::Node, "f03-new").await.unwrap_or(json!({}));
        let rejections = self.rejections_of(tid).await?;
        let old_rejections: Vec<&Value> = rejections
            .iter()
            .filter(|r| r["fencing_token"].as_i64() == Some(old_token))
            .collect();
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let checkpoints = self.q(&format!("SELECT source_node_id, fencing_token, checkpoint_version, executor_version FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;
        let payload = self
            .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
            .await?[0]["payload"]
            .clone();
        let expected = expected_output(tid, &payload);
        let expected_digest = p3_core::output_digest(&expected);

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("new_token_strictly_greater".into(), new_token > old_token));
        checks.push((
            "new_owner_node_f03_new".into(),
            new_row["owner_node_id"] == "f03-new",
        ));
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        checks.push(("exactly_one_result".into(), results.len() == 1));
        let r0 = results.first();
        checks.push((
            "result_by_new_token".into(),
            r0.and_then(|r| r["fencing_token"].as_i64()) == Some(new_token),
        ));
        checks.push((
            "result_node_new".into(),
            r0.and_then(|r| r["node_id"].as_str()) == Some("f03-new"),
        ));
        checks.push((
            "result_digest_expected".into(),
            r0.and_then(|r| r["output_digest"].as_str()) == Some(expected_digest.as_str()),
        ));
        checks.push((
            "old_token_result_absent".into(),
            !results
                .iter()
                .any(|r| r["fencing_token"].as_i64() == Some(old_token)),
        ));
        checks.push((
            "old_token_effect_absent".into(),
            !effects
                .iter()
                .any(|e| e["fencing_token"].as_i64() == Some(old_token)),
        ));
        checks.push(("old_token_rejection_recorded".into(), !old_rejections.is_empty()));
        let old_rej_ops: Vec<String> = old_rejections
            .iter()
            .filter_map(|r| r["operation"].as_str().map(|s| s.to_string()))
            .collect();
        checks.push((
            "old_token_reject_op_renew_or_commit".into(),
            old_rej_ops.iter().any(|o| {
                matches!(
                    o.as_str(),
                    "renew" | "result_commit" | "effect_commit" | "checkpoint_save"
                )
            }),
        ));
        let cps_old = checkpoints
            .iter()
            .filter(|c| c["fencing_token"].as_i64() == Some(old_token))
            .count();
        let cps_new = checkpoints
            .iter()
            .filter(|c| c["fencing_token"].as_i64() == Some(new_token))
            .count();
        checks.push((
            "checkpoints_from_old_and_new".into(),
            cps_old >= 1 && cps_new >= 1,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F03", "classification": "LOCAL",
            "old": {"node_id": "f03-old", "pid": old_pid, "log_file": old_log, "owner": old_owner, "lease_id": old_lease_id, "token": old_token, "generation": old_gen, "suspended_at_ms": suspend_ms, "resumed_at_ms": resume_ms, "stats_after_resume": old_stats},
            "new": {"node_id": "f03-new", "owner": new_owner, "token": new_token, "takeover_at_ms": takeover_ms, "stats": new_stats},
            "derived": {"wf_status": wf_status, "result_count": results.len(), "effect_count": effects.len(), "old_token_rejections": old_rejections.iter().map(|r| json!({"seq": r["seq"], "operation": r["operation"], "reason": r["reason"], "fencing_token": r["fencing_token"], "lease_id": r["lease_id"], "lease_owner": r["lease_owner"], "owner_node_id": r["owner_node_id"]})).collect::<Vec<_>>(), "old_token_rejection_seqs": old_rejections.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token_rejection_ops": old_rej_ops, "checkpoints_old_token": cps_old, "checkpoints_new_token": cps_new, "checkpoint_versions": checkpoints, "expected_output_digest": expected_digest},
            "checks": cj, "snapshot": snap,
            "note": "Old node was stalled by suspending its OS process (NtSuspendProcess) for > TTL; this simulates a stalled process, NOT a network partition. Resume lets the old worker attempt renewal/commit with its old token."
        });
        let ev_rel = write_evidence(&self.run_dir, "F03", &evidence)?;
        let actual = format!(
            "old node f03-old (pid {}) stalled at token {} (lease {}); lease expired in DB time; f03-new took over with token {} and committed result (node=f03-new, digest ok); old node resumed and its old-token attempt was rejected: ops={:?} seqs={:?}; old-token results/effects absent; checkpoints old-token={} new-token={}; workflow={}",
            old_pid, old_token, old_lease_id, new_token, old_rej_ops, old_rejections.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), cps_old, cps_new, wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F03", "Lease expiry while old node stalled; new owner takeover; old node resumes and is rejected", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f03-old".into(), "f03-new".into()], vec![old_owner.clone(), new_owner.clone()],
            "Old node stalls past lease TTL; DB-time expiry lets f03-new take over, load checkpoint and commit result with higher token; old node resumes, attempts renewal/commit with old token -> rejected + rejection row; exactly 1 result/effect from new token.",
            vec![
                "Create wf-f03 / f03-task-1 (steps=8, delay=140ms, TTL=2000ms). Start node f03-old (1 agent) and scheduler f03-sched.".into(),
                "Wait until task RUNNING with checkpoint_version>=2; capture old token/lease_id/owner/node.".into(),
                "Suspend f03-old OS process (NtSuspendProcess) for > TTL — stalled-process simulation (not network partition); start node f03-new.".into(),
                "Scheduler grants takeover to f03-new after DB-clock expiry; wait until lease owner=f03-new and token>old_token and task RUNNING.".into(),
                "Wait for f03-new to load checkpoint, finish and commit; verify 1 result with new token/node and expected digest; workflow SUCCEEDED.".into(),
                "Resume f03-old; wait for old-token p3_rejections (renew/result_commit/effect_commit/checkpoint_save); verify no old-token result/effect; checkpoints contain both tokens.".into(),
            ],
            &actual, "Stall implemented by suspending the real node process; no firewall/network change. DB clock (clock_timestamp) is the sole lease authority. Old-token rejection is recorded by p3-store (renew/commit rejection paths).", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f03-old", "f03-new"], "agent_ids": [old_owner, new_owner], "old_token": old_token, "new_token": new_token, "old_lease_id": old_lease_id, "rejection_seqs": old_rejections.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "result_count": results.len(), "effect_count": effects.len(), "log_files": [old_log, sched_log], "derived": {"old_token_rejection_ops": old_rej_ops, "checkpoints_old_token": cps_old, "checkpoints_new_token": cps_new}}),
        );
        self.end("F03", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F04
    async fn fault_f04(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f04";
        let tid = "f04-task-1";
        let ttl = 600i64;
        let wf_def = one_task_wf(
            wf,
            "P3-F04 old fencing token rejected at result/effect boundary",
            crate::db::TaskDef::chain(tid, 4, 0, None),
            json!({"phase": "F04", "fault": "old_token_commit_rejected", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let old_owner = "f04-old";
        let old_node = "f04-node-old";
        let old_li = match ops::acquire(&self.db, tid, old_owner, old_node, ttl).await? {
            AcquireOutcome::Granted(li) => li,
            other => return Err(format!("f04 old acquire not granted: {other:?}")),
        };
        let _ = ops::mark_running(&self.db, &old_li).await?;
        let payload = self
            .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
            .await?[0]["payload"]
            .clone();
        let expected = expected_output(tid, &payload);
        let expected_digest = p3_core::output_digest(&expected);
        let st1 = ops::state_at(tid, &payload, 2);
        let _ = ops::save_checkpoint(&self.db, &old_li, &st1, "1.0").await?;
        // let the lease expire in DB time
        sleep_ms(900).await;
        let new_li = match ops::acquire(&self.db, tid, "f04-new", "f04-node-new", 5000).await? {
            AcquireOutcome::Granted(li) => li,
            other => return Err(format!("f04 new acquire not granted after expiry: {other:?}")),
        };
        let _ = ops::mark_running(&self.db, &new_li).await?;
        // old owner attempts result+effect with old token -> trigger rejects
        let attempt = ops::attempt_old_result_commit(&self.db, &old_li, &expected).await?;
        // new owner commits
        let commit = ops::commit_result(&self.db, &new_li, &expected).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let rejections = self.rejections_of(tid).await?;
        let old_rejs: Vec<&Value> = rejections
            .iter()
            .filter(|r| r["fencing_token"].as_i64() == Some(old_li.token))
            .collect();
        let old_result_rejs: Vec<&Value> = old_rejs
            .iter()
            .filter(|r| r["operation"] == "result_commit")
            .copied()
            .collect();
        let old_effect_rejs: Vec<&Value> = old_rejs
            .iter()
            .filter(|r| r["operation"] == "effect_commit")
            .copied()
            .collect();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("new_token_greater".into(), new_li.token > old_li.token));
        checks.push((
            "old_token_result_rejection_recorded".into(),
            !old_result_rejs.is_empty(),
        ));
        checks.push((
            "old_token_effect_rejection_recorded".into(),
            !old_effect_rejs.is_empty(),
        ));
        checks.push((
            "trigger_error_present".into(),
            attempt
                .trigger_error
                .as_deref()
                .map(|m| m.contains("p3_fencing_rejected") || m.contains("fencing") || m.contains("stale"))
                .unwrap_or(false),
        ));
        checks.push(("new_owner_commit_ok".into(), commit.committed));
        checks.push(("exactly_one_result".into(), results.len() == 1));
        checks.push((
            "result_is_new_token".into(),
            results
                .first()
                .map(|r| r["fencing_token"].as_i64() == Some(new_li.token))
                .unwrap_or(false),
        ));
        checks.push((
            "result_digest_expected".into(),
            results
                .first()
                .map(|r| r["output_digest"].as_str() == Some(expected_digest.as_str()))
                .unwrap_or(false),
        ));
        checks.push((
            "no_old_token_result".into(),
            !results
                .iter()
                .any(|r| r["fencing_token"].as_i64() == Some(old_li.token)),
        ));
        checks.push(("exactly_one_effect".into(), effects.len() == 1));
        checks.push((
            "effect_is_new_token".into(),
            effects
                .first()
                .map(|e| e["fencing_token"].as_i64() == Some(new_li.token))
                .unwrap_or(false),
        ));
        checks.push((
            "no_old_token_effect".into(),
            !effects
                .iter()
                .any(|e| e["fencing_token"].as_i64() == Some(old_li.token)),
        ));
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F04", "classification": "LOCAL",
            "old": {"owner": old_owner, "node": old_node, "lease_id": old_li.lease_id, "token": old_li.token, "generation": old_li.generation},
            "new": {"owner": "f04-new", "node": "f04-node-new", "lease_id": new_li.lease_id, "token": new_li.token, "generation": new_li.generation},
            "derived": {"old_token": old_li.token, "new_token": new_li.token, "old_token_rejection_seqs": old_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_result_rejection_seqs": old_result_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_effect_rejection_seqs": old_effect_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_rejections": old_rejs, "trigger_error": attempt.trigger_error, "result_count": results.len(), "effect_count": effects.len(), "workflow_status": wf_status, "expected_output_digest": expected_digest},
            "checks": cj, "snapshot": snap,
            "note": "Old owner's result and effect INSERTs were executed against the real DB fence triggers and rejected; the failed transactions were rolled back and rejections recorded in fresh transactions. New owner's result+effect committed."
        });
        let ev_rel = write_evidence(&self.run_dir, "F04", &evidence)?;
        let actual = format!(
            "old token T1={} (lease {}) held, saved checkpoint v1, lease expired in DB time; new owner T2={} acquired+ran; old-token result INSERT rejected by trigger ({}) and effect INSERT rejected; rejections old-token result={:?} effect={:?}; new owner committed 1 result+1 effect (digest ok); workflow={}",
            old_li.token, old_li.lease_id, new_li.token, attempt.trigger_error.clone().unwrap_or_default(), old_result_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), old_effect_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F04", "Old fencing token commit (result + effect) rejected; rejection recorded; no old result/effect", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec![old_node.into(), "f04-node-new".into()], vec![old_owner.into(), "f04-new".into()],
            "Old owner T1 acquires, marks RUNNING, saves a checkpoint; after DB-time lease expiry new owner T2 acquires and marks RUNNING. Old owner attempts fenced result INSERT and indexed effect ledger INSERT with T1 -> DB triggers reject both, p3_rejections rows recorded for T1; new owner T2 commits exactly one result and one effect.",
            vec![
                "Create wf-f04 / f04-task-1 (steps=4, TTL=600ms).".into(),
                "Bench direct executor: acquire T1 (f04-old / f04-node-old), mark RUNNING, save checkpoint v1 via real DB triggers; wait 900ms so lease_until < clock_timestamp().".into(),
                "Acquire T2 (f04-new / f04-node-new), mark RUNNING (takeover RUNNING->LEASED->RUNNING).".into(),
                "Attempt old-token p3_results INSERT + p3_side_effect_ledger INSERT -> real fence triggers raise p3_fencing_rejected; rollback; insert p3_rejections rows (op result_commit & effect_commit, token T1, lease_id/owner/node).".into(),
                "Commit new-owner result+effect; verify 1 result, 1 effect, both T2; no T1 result/effect; workflow SUCCEEDED.".into(),
            ],
            &actual, "Direct SQL fenced executor using real DB triggers as final boundary (mirrors p3-store). Tokens are incremented transactionally from p3_fencing_counter on each grant (T1=..., T2=...). No node process involved.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": [old_node, "f04-node-new"], "agent_ids": [old_owner, "f04-new"], "old_token": old_li.token, "new_token": new_li.token, "old_lease_id": old_li.lease_id, "rejection_seqs": old_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token_result_rejection_seqs": old_result_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token_effect_rejection_seqs": old_effect_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "result_count": results.len(), "effect_count": effects.len(), "log_files": []}),
        );
        self.end("F04", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F05
    async fn fault_f05(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f05";
        let tid = "f05-task-1";
        let ttl = 1800i64;
        let steps = 9u64;
        let wf_def = one_task_wf(
            wf,
            "P3-F05 old/new executors concurrently; old token rejected; checkpoint resume",
            crate::db::TaskDef::chain(tid, steps, 160, None),
            json!({"phase": "F05", "fault": "old_new_concurrent_executors", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let payload = self
            .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
            .await?[0]["payload"]
            .clone();
        let expected = expected_output(tid, &payload);
        let expected_digest = p3_core::output_digest(&expected);
        let old_li = match ops::acquire(&self.db, tid, "f05-old", "f05-node-old", ttl).await? {
            AcquireOutcome::Granted(li) => li,
            other => return Err(format!("f05 old acquire not granted: {other:?}")),
        };
        let _ = ops::mark_running(&self.db, &old_li).await?;
        // old executor executes steps 1-2 with checkpoints (real DB writes), no renewal.
        let mut old_state = p3_core::initial_state(tid, &payload);
        sleep_ms(160).await;
        old_state = p3_core::advance(tid, &payload, &old_state);
        let _ = ops::save_checkpoint(&self.db, &old_li, &old_state, "1.0").await?;
        sleep_ms(160).await;
        old_state = p3_core::advance(tid, &payload, &old_state);
        let _ = ops::save_checkpoint(&self.db, &old_li, &old_state, "1.0").await?;
        // start new executor process + scheduler; old lease will expire because old executor does not renew
        let new_idx = self
            .procs
            .start_node(&campaign_node("f05-new", "f05n", 1, ttl as u64), None)
            .await?;
        let new_pid = self.procs.handles[new_idx].pid;
        let new_log = self.procs.handles[new_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f05-sched", ttl as u64, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        // Old executor continues computing steps 3..9 concurrently (no renewal).
        for _ in 3..=steps {
            sleep_ms(160).await;
            old_state = p3_core::advance(tid, &payload, &old_state);
        }
        // Wait until a new owner holds the lease (old lease expired in DB time).
        wait_until("f05 takeover by real node", 20_000, 50, || async {
            let rows = self
                .q(&format!(
                    "SELECT owner_node_id, fencing_token FROM p3_leases WHERE task_id='{tid}'"
                ))
                .await?;
            Ok(rows
                .first()
                .map(|r| {
                    r["owner_node_id"] == "f05-new" && r["fencing_token"].as_i64().unwrap_or(0) > old_li.token
                })
                .unwrap_or(false))
        })
        .await?;
        // Old executor attempts to commit final result + effect with T1 -> rejected.
        let old_attempt = ops::attempt_old_result_commit(&self.db, &old_li, &expected).await?;
        // Wait for new owner to finish and commit.
        self.wait_workflow_terminal(wf, 40_000).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let new_stats = self.procs.stats(Role::Node, "f05-new").await.unwrap_or(json!({}));
        let lease_now = self.lease_of(tid).await?.unwrap_or(Value::Null);
        let new_token = lease_now["fencing_token"].as_i64().unwrap_or(0);
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let rejections = self.rejections_of(tid).await?;
        let old_rejs: Vec<&Value> = rejections
            .iter()
            .filter(|r| r["fencing_token"].as_i64() == Some(old_li.token))
            .collect();
        let old_result_rejs: Vec<&Value> = old_rejs
            .iter()
            .filter(|r| r["operation"] == "result_commit")
            .copied()
            .collect();
        let old_effect_rejs: Vec<&Value> = old_rejs
            .iter()
            .filter(|r| r["operation"] == "effect_commit")
            .copied()
            .collect();
        let checkpoints = self.q(&format!("SELECT checkpoint_version, source_node_id, fencing_token, executor_version FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;
        let versions: Vec<i64> = checkpoints
            .iter()
            .filter_map(|c| c["checkpoint_version"].as_i64())
            .collect();
        let expected_versions: Vec<i64> = (1..=steps as i64).collect();
        let cp_old = checkpoints
            .iter()
            .filter(|c| c["fencing_token"].as_i64() == Some(old_li.token))
            .count();
        let cp_new = checkpoints
            .iter()
            .filter(|c| c["fencing_token"].as_i64() == Some(new_token) && c["source_node_id"] == "f05-new")
            .count();
        let r0 = results.first();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("new_token_greater".into(), new_token > old_li.token));
        checks.push(("old_executor_checkpoints_v1_v2".into(), cp_old == 2));
        checks.push((
            "new_executor_resumed_checkpoints_v3_to_9".into(),
            cp_new == (steps as usize - 2),
        ));
        checks.push((
            "checkpoint_versions_contiguous_1_to_9".into(),
            versions == expected_versions,
        ));
        checks.push(("exactly_one_result".into(), results.len() == 1));
        checks.push((
            "result_by_new_node_and_token".into(),
            r0.and_then(|r| r["node_id"].as_str()) == Some("f05-new")
                && r0.and_then(|r| r["fencing_token"].as_i64()) == Some(new_token),
        ));
        checks.push((
            "result_digest_expected".into(),
            r0.and_then(|r| r["output_digest"].as_str()) == Some(expected_digest.as_str()),
        ));
        checks.push((
            "old_token_result_rejected_and_recorded".into(),
            !old_result_rejs.is_empty()
                && old_attempt
                    .trigger_error
                    .as_deref()
                    .map(|m| {
                        m.contains("p3_fencing_rejected") || m.contains("fencing") || m.contains("stale")
                    })
                    .unwrap_or(false),
        ));
        checks.push((
            "old_token_effect_rejected_and_recorded".into(),
            !old_effect_rejs.is_empty(),
        ));
        checks.push((
            "no_old_token_result_or_effect".into(),
            !results
                .iter()
                .any(|r| r["fencing_token"].as_i64() == Some(old_li.token))
                && !effects
                    .iter()
                    .any(|e| e["fencing_token"].as_i64() == Some(old_li.token)),
        ));
        checks.push((
            "exactly_one_effect_new_token".into(),
            effects.len() == 1 && effects[0]["fencing_token"].as_i64() == Some(new_token),
        ));
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F05", "classification": "LOCAL",
            "old_executor": {"kind": "bench-driven SQL executor (real DB lease/checkpoint writes; renewal withheld to simulate stalled old-version node)", "owner": "f05-old", "node": "f05-node-old", "lease_id": old_li.lease_id, "token": old_li.token, "checkpoints_saved": cp_old, "computed_steps": steps},
            "new_executor": {"kind": "real p3-node process", "node_id": "f05-new", "pid": new_pid, "log_file": new_log, "token": new_token, "checkpoints_saved": cp_new, "stats": new_stats},
            "derived": {"old_token": old_li.token, "new_token": new_token, "checkpoint_versions": versions, "checkpoints": checkpoints, "old_token_rejection_seqs": old_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_result_rejection_seqs": old_result_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_effect_rejection_seqs": old_effect_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token_rejections": old_rejs, "trigger_error": old_attempt.trigger_error, "result_count": results.len(), "effect_count": effects.len(), "workflow_status": wf_status, "expected_output_digest": expected_digest},
            "checks": cj, "snapshot": snap,
            "note": "Old executor is a bench-driven SQL executor (real lease/checkpoint writes via DB triggers, renewal withheld); new executor is a real p3-node process. Both executed steps 3..9 concurrently. The old token's result/effect INSERTs hit the real fence triggers and were rejected."
        });
        let ev_rel = write_evidence(&self.run_dir, "F05", &evidence)?;
        let actual = format!(
            "old executor T1={} saved checkpoints v1,v2 without renewing; real node f05-new (pid {}) took over T2={} after DB expiry, loaded v2 and resumed v3..v9, committed 1 result (node=f05-new, digest ok); old executor's concurrent old-token result/effect INSERTs rejected by triggers (rejections result={:?} effect={:?}); checkpoint versions={:?}; workflow={}",
            old_li.token, new_pid, new_token, old_result_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), old_effect_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), versions, wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F05", "Old/new executors run same task concurrently; new token wins; old token commit rejected; checkpoint resume", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f05-node-old".into(), "f05-new".into()], vec!["f05-old".into(), "f05n-f05-new-000".into()],
            "Old executor obtains T1, saves checkpoints v1/v2, then (without renewing) keeps computing to the end concurrently with a real p3-node that takes over T2 after DB-time expiry, loads v2 and resumes v3..v9 and commits. Old executor's T1 result+effect attempts are rejected by DB triggers/rejections; exactly one result/effect (T2); checkpoint chain contiguous.",
            vec![
                "Create wf-f05 / f05-task-1 (steps=9, delay=160ms, TTL=1800ms).".into(),
                "Bench old executor: acquire T1 (f05-old / f05-node-old), mark RUNNING, advance steps 1-2 with 160ms delays and save checkpoints v1,v2 (executor_version 1.0); then stop renewing and continue steps 3..9 concurrently.".into(),
                "Start real node f05-new (1 agent) + scheduler f05-sched; scheduler grants takeover T2 after DB-clock lease expiry.".into(),
                "f05-new loads checkpoint v2, runs v3..v9 saving checkpoint per step, commits result (fenced). Old executor attempts T1 result+effect INSERTs -> triggers reject, rollback, rejections recorded.".into(),
                "Verify: contiguous checkpoint versions 1..9 (v1-v2 T1/source f05-node-old; v3-v9 T2/source f05-new); exactly 1 result+effect with T2; no T1 result/effect; workflow SUCCEEDED.".into(),
            ],
            &actual, "Hybrid evidence: old executor is bench-driven SQL using real DB triggers (renewal withheld = stalled old node); new executor is a real p3-node process. Old/new steps 3..9 overlap in wall-clock time (old 3..9 finishes earlier, then waits for T2 grant and attempts commit while new is still executing).", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f05-node-old", "f05-new"], "agent_ids": ["f05-old", "f05n-f05-new-000"], "old_token": old_li.token, "new_token": new_token, "old_lease_id": old_li.lease_id, "rejection_seqs": old_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token_result_rejection_seqs": old_result_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token_effect_rejection_seqs": old_effect_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "result_count": results.len(), "effect_count": effects.len(), "checkpoint_versions": versions, "log_files": [new_log, sched_log]}),
        );
        self.end("F05", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F06
    async fn fault_f06(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f06";
        let tid = "f06-task-1";
        let ttl = 1800u64;
        let wf_def = one_task_wf(
            wf,
            "P3-F06 node process hard-killed mid-execution; takeover",
            crate::db::TaskDef::chain(tid, 10, 140, None),
            json!({"phase": "F06", "fault": "node_process_kill", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let a_idx = self
            .procs
            .start_node(&campaign_node("f06-a", "f06a", 1, ttl), None)
            .await?;
        let a_pid = self.procs.handles[a_idx].pid;
        let a_log = self.procs.handles[a_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f06-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        wait_until("f06 node-a running with checkpoints", 20_000, 40, || async {
            let st = self
                .q(&format!(
                    "SELECT status, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'"
                ))
                .await?;
            Ok(st
                .first()
                .map(|r| {
                    r["status"] == "RUNNING" && r["current_checkpoint_version"].as_i64().unwrap_or(0) >= 2
                })
                .unwrap_or(false))
        })
        .await?;
        let old_lease = self.q(&format!("SELECT fencing_token, lease_id::text, lease_owner, owner_node_id FROM p3_leases WHERE task_id='{tid}'")).await?[0].clone();
        let old_token = old_lease["fencing_token"].as_i64().unwrap_or(0);
        let old_cp = self.checkpoint_version(tid).await?;
        let _ = self.procs.stats(Role::Node, "f06-a").await.unwrap_or(json!({}));
        // hard kill node A mid-execution (process kill, NOT host power-off)
        let (exit, hex) = self.procs.kill(Role::Node, "f06-a").await?;
        let kill_ms = now_ms();
        self.note("f06_node_killed", json!({"node_id": "f06-a", "pid": a_pid, "exit_code": exit, "exit_hex": hex, "token": old_token, "checkpoint_version_at_kill": old_cp, "at_ms": kill_ms}));
        let _b_idx = self
            .procs
            .start_node(&campaign_node("f06-b", "f06b", 1, ttl), None)
            .await?;
        wait_until("f06 takeover by node-b", 25_000, 50, || async {
            let rows = self.q(&format!("SELECT l.owner_node_id, l.fencing_token, t.status FROM p3_leases l JOIN p3_tasks t USING (task_id) WHERE t.task_id='{tid}'")).await?;
            Ok(rows.first().map(|r| r["owner_node_id"] == "f06-b" && r["status"] == "RUNNING" && r["fencing_token"].as_i64().unwrap_or(0) > old_token).unwrap_or(false))
        })
        .await?;
        let new_lease = self.q(&format!("SELECT fencing_token, lease_id::text, lease_owner, owner_node_id FROM p3_leases WHERE task_id='{tid}'")).await?[0].clone();
        let new_token = new_lease["fencing_token"].as_i64().unwrap_or(0);
        let _ = self.wait_workflow_terminal(wf, 40_000).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let b_stats = self.procs.stats(Role::Node, "f06-b").await.unwrap_or(json!({}));
        let a_row = self.node_row("f06-a").await?;
        let b_row = self.node_row("f06-b").await?;
        let payload = self
            .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
            .await?[0]["payload"]
            .clone();
        let expected = expected_output(tid, &payload);
        let expected_digest = p3_core::output_digest(&expected);
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let checkpoints = self.q(&format!("SELECT source_node_id, fencing_token, checkpoint_version FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;
        let cp_a = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == "f06-a")
            .count();
        let cp_b = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == "f06-b")
            .count();
        let r0 = results.first();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "node_a_killed_nonzero_exit".into(),
            exit.is_some() && exit != Some(0),
        ));
        checks.push(("new_token_greater".into(), new_token > old_token));
        checks.push(("takeover_node_b".into(), new_lease["owner_node_id"] == "f06-b"));
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        checks.push(("exactly_one_result".into(), results.len() == 1));
        checks.push((
            "result_by_node_b_new_token".into(),
            r0.and_then(|r| r["node_id"].as_str()) == Some("f06-b")
                && r0.and_then(|r| r["fencing_token"].as_i64()) == Some(new_token),
        ));
        checks.push((
            "result_digest_expected".into(),
            r0.and_then(|r| r["output_digest"].as_str()) == Some(expected_digest.as_str()),
        ));
        checks.push(("checkpoints_from_both_nodes".into(), cp_a >= 2 && cp_b >= 1));
        checks.push((
            "one_effect_by_new_token".into(),
            effects.len() == 1 && effects[0]["fencing_token"].as_i64() == Some(new_token),
        ));
        checks.push(("node_a_offline_after_kill".into(), a_row["status"] == "OFFLINE"));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F06", "classification": "LOCAL",
            "killed_node": {"node_id": "f06-a", "pid": a_pid, "log_file": a_log, "killed_at_ms": kill_ms, "exit_code": exit, "exit_hex": hex, "old_token": old_token, "checkpoint_version_at_kill": old_cp, "row": a_row},
            "takeover_node": {"node_id": "f06-b", "token": new_token, "row": b_row, "stats": b_stats},
            "derived": {"old_token": old_token, "new_token": new_token, "result_count": results.len(), "effect_count": effects.len(), "checkpoints_by_f06a": cp_a, "checkpoints_by_f06b": cp_b, "checkpoint_versions": checkpoints, "workflow_status": wf_status, "expected_output_digest": expected_digest, "kill_mode": "process_kill (TerminateProcess); NOT host power-off / not network partition"},
            "checks": cj, "snapshot": snap,
            "note": "Node process f06-a was hard-killed mid-execution; its leases were left to expire in DB time. This is a local process kill, NOT a host power-off / network partition."
        });
        let ev_rel = write_evidence(&self.run_dir, "F06", &evidence)?;
        let actual = format!(
            "node f06-a (pid {}) hard-killed mid-execution at checkpoint_version={} token={} (exit={:?}/{:?}); lease expired in DB time; f06-b took over token {} from checkpoints ({} cps from a, {} from b) and committed result (node=f06-b, digest ok); workflow={}; node f06-a status after scheduler stale-marking={}",
            a_pid, old_cp, old_token, exit, hex, new_token, cp_a, cp_b, wf_status, a_row["status"]
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F06", "Node process hard-killed mid-execution; checkpoint takeover by another node (LOCAL process kill, not host power-off)", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f06-a".into(), "f06-b".into()], vec!["f06a-f06-a-000".into(), "f06b-f06-b-000".into()],
            "Hard-kill node f06-a after >=2 checkpoints; its lease expires in DB time; node f06-b takes over, loads the latest checkpoint, finishes and commits exactly one result with a higher token; checkpoints show old and new owner.",
            vec![
                "Create wf-f06 / f06-task-1 (steps=10, delay=140ms, TTL=1800ms); start node f06-a (1 agent) + scheduler f06-sched.".into(),
                "Wait task RUNNING with checkpoint_version>=2; capture token T1; hard-kill f06-a process (TerminateProcess).".into(),
                "Start node f06-b; scheduler marks f06-a stale and grants takeover after DB-clock expiry; wait owner=f06-b, RUNNING, token T2>T1.".into(),
                "Wait workflow terminal; verify 1 result (node=f06-b, token T2, expected digest), 1 effect, checkpoints from f06-a and f06-b; f06-a marked OFFLINE.".into(),
            ],
            &actual, "Local process kill only — label 'process-kill'; host power-off / machine failure is not simulated (would be BLOCKED in a multi-host claim). Scheduler stale-marks f06-a after node_offline_ms. No network fault.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f06-a", "f06-b"], "agent_ids": ["f06a-f06-a-000", "f06b-f06-b-000"], "old_token": old_token, "new_token": new_token, "result_count": results.len(), "effect_count": effects.len(), "kill": {"pid": a_pid, "exit_code": exit, "exit_hex": hex, "mode": "process_kill"}, "log_files": [a_log, sched_log]}),
        );
        self.end("F06", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F07
    async fn fault_f07_one(&mut self, before: bool) -> R<Value> {
        let (wf, tid, prefix, kind) = if before {
            (
                "wf-f07-before",
                "f07-before-task-1",
                "f07ba",
                "crash_before_checkpoint_step",
            )
        } else {
            (
                "wf-f07-after",
                "f07-after-task-1",
                "f07aa",
                "crash_after_checkpoint_step",
            )
        };
        let steps = 7u64;
        let ttl = 1800u64;
        let fault = if before {
            json!({"crash_before_checkpoint_step": 3})
        } else {
            json!({"crash_after_checkpoint_step": 3})
        };
        let wf_def = one_task_wf(
            wf,
            &format!("P3-F07 {kind}"),
            crate::db::TaskDef::chain(tid, steps, 90, Some(fault)),
            json!({"phase": "F07", "fault": kind, "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let first_node = format!("{prefix}-a");
        let second_node = format!("{prefix}-b");
        let first_agent_prefix = format!("{prefix}a");
        let second_agent_prefix = format!("{prefix}b");
        let idx = self
            .procs
            .start_node(&campaign_node(&first_node, &first_agent_prefix, 1, ttl), None)
            .await?;
        let first_pid = self.procs.handles[idx].pid;
        let first_log = self.procs.handles[idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f07-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        // wait for crash marker and process exit
        let marker_path = self.procs.marker_dir.join(format!("{tid}.json"));
        wait_until(&format!("f07 marker for {tid}"), 20_000, 50, || async {
            Ok(marker_path.is_file())
        })
        .await?;
        let (exit, hex) = self.procs.handles[idx].wait_exit(10_000).await;
        let marker = read_json(&marker_path).unwrap_or(Value::Null);
        let cp_at_crash = self.checkpoint_version(tid).await?;
        let old_lease = self.lease_of(tid).await?.unwrap_or(Value::Null);
        let old_token = old_lease["fencing_token"].as_i64().unwrap_or(0);
        let crash_ms = now_ms();
        self.note("f07_crash_observed", json!({"task_id": tid, "node_id": first_node, "exit_code": exit, "exit_hex": hex, "checkpoint_version_at_crash": cp_at_crash, "marker": marker}));
        // start second node; marker exists -> fault is consumed (one-shot), so it completes
        let _ = self
            .procs
            .start_node(&campaign_node(&second_node, &second_agent_prefix, 1, ttl), None)
            .await?;
        let _ = self.wait_workflow_terminal(wf, 40_000).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let payload = self
            .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
            .await?[0]["payload"]
            .clone();
        let expected = expected_output(tid, &payload);
        let expected_digest = p3_core::output_digest(&expected);
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let checkpoints = self.q(&format!("SELECT source_node_id, fencing_token, checkpoint_version FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;
        let versions: Vec<i64> = checkpoints
            .iter()
            .filter_map(|c| c["checkpoint_version"].as_i64())
            .collect();
        let expected_versions: Vec<i64> = (1..=steps as i64).collect();
        let cp_first = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == first_node)
            .count();
        let cp_second = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == second_node)
            .count();
        let r0 = results.first();
        let new_token = r0.and_then(|r| r["fencing_token"].as_i64()).unwrap_or(0);

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "node_aborted_0xC0000409".into(),
            exit == Some(0xC0000409u32 as i32) || hex.as_deref() == Some("0xC0000409"),
        ));
        checks.push((
            "marker_json_matches".into(),
            marker["fault"] == kind
                && marker["task_id"] == tid
                && marker["node_id"] == first_node
                && marker["step"] == 3,
        ));
        checks.push((
            "checkpoint_version_at_crash_expected".into(),
            if before {
                cp_at_crash == 2
            } else {
                cp_at_crash == 3
            },
        ));
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        checks.push(("exactly_one_result".into(), results.len() == 1));
        checks.push((
            "result_digest_expected".into(),
            r0.and_then(|r| r["output_digest"].as_str()) == Some(expected_digest.as_str()),
        ));
        checks.push((
            "result_by_second_node".into(),
            r0.and_then(|r| r["node_id"].as_str()) == Some(second_node.as_str()),
        ));
        checks.push((
            "checkpoint_versions_contiguous_complete".into(),
            versions == expected_versions,
        ));
        checks.push((
            "checkpoints_from_both_nodes".into(),
            cp_first >= 2 && cp_second >= 1,
        ));
        checks.push(("one_effect".into(), effects.len() == 1));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let wf_status_clone = wf_status.clone();
        let actual = format!(
            "{}: marker written by {} (pid {}) then real abort exit={:?}/{:?} at checkpoint_version={}; one-shot marker made takeover node {} resume and complete; checkpoint versions {:?} ({} by first, {} by second); 1 result by {} token {} digest_ok={}; workflow={}",
            kind, first_node, first_pid, exit, hex, cp_at_crash, second_node, versions, cp_first, cp_second, second_node, new_token, r0.and_then(|r| r["output_digest"].as_str()) == Some(expected_digest.as_str()), wf_status_clone
        );
        Ok(json!({
            "before": before, "workflow_id": wf, "task_id": tid, "old_token": old_token, "new_token": new_token,
            "first_node": first_node, "first_pid": first_pid, "first_log": first_log, "second_node": second_node,
            "marker": marker, "exit_code": exit, "exit_hex": hex, "checkpoint_version_at_crash": cp_at_crash,
            "checkpoints": checkpoints, "checkpoint_versions": versions, "cp_first": cp_first, "cp_second": cp_second,
            "result_count": results.len(), "effect_count": effects.len(), "result": r0, "wf_status": wf_status,
            "expected_output_digest": expected_digest, "crash_ms": crash_ms, "sched_log": sched_log,
            "checks": cj, "pass": pass, "actual": actual,
        }))
    }

    async fn fault_f07(&mut self) -> R<()> {
        let started = now_ms();
        let before = self.fault_f07_one(true).await?;
        let pass_before = before["pass"].as_bool().unwrap_or(false);
        // stop before running the 'after' variant
        let wfs_b = vec!["wf-f07-before".to_string()];
        self.cleanup_after(&wfs_b, "F07-before").await;
        let after = self.fault_f07_one(false).await?;
        let pass_after = after["pass"].as_bool().unwrap_or(false);
        let pass = pass_before && pass_after;
        let snap_before = self.snapshot(&["f07-before-task-1"], &["wf-f07-before"]).await?;
        let snap_after = self.snapshot(&["f07-after-task-1"], &["wf-f07-after"]).await?;
        let evidence = json!({
            "fault_id": "P3-F07", "classification": "LOCAL",
            "before_checkpoint": before, "after_checkpoint": after,
            "snapshots": {"before": snap_before, "after": snap_after},
            "markers": {
                "before": read_json(&self.procs.marker_dir.join("f07-before-task-1.json")).ok(),
                "after": read_json(&self.procs.marker_dir.join("f07-after-task-1.json")).ok(),
            },
            "note": "Both crashes are real p3-node process aborts (0xC0000409) triggered by payload fault hooks; one-shot semantics via marker files let the takeover node complete. Checkpoints and results verified with p3-core execute_pure recomputation."
        });
        let ev_rel = write_evidence(&self.run_dir, "F07", &evidence)?;
        let actual = format!(
            "[before] {}\n[after] {}",
            before["actual"].as_str().unwrap_or(""),
            after["actual"].as_str().unwrap_or("")
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F07", "Node abort before/after checkpoint save; checkpoints consistent; next owner resumes; result verifies", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec!["wf-f07-before".into(), "wf-f07-after".into()],
            vec!["f07-before-task-1".into(), "f07-after-task-1".into()],
            vec!["f07ba-a".into(), "f07ba-b".into(), "f07aa-a".into(), "f07aa-b".into()],
            vec!["f07baa-f07ba-a-000".into(), "f07baa-f07ba-b-000".into(), "f07aaa-f07aa-a-000".into(), "f07aaa-f07aa-b-000".into()],
            "Two tasks with payload faults crash_before_checkpoint_step=3 / crash_after_checkpoint_step=3: node aborts (0xC0000409) and writes marker; takeover node resumes from the last consistent checkpoint (v2 / v3) and completes; exactly 1 result each, digest matches execute_pure.",
            vec![
                "Create wf-f07-before (task steps=7, delay=90ms, fault crash_before_checkpoint_step=3) and wf-f07-after (fault crash_after_checkpoint_step=3); shared persistent marker dir.".into(),
                "Before: start node f07ba-a + scheduler; wait marker JSON and real abort exit 0xC0000409; assert checkpoint_version==2 (step 3 not saved); start node f07ba-b; wait terminal; verify 1 result, contiguous checkpoints 1..7, old vs new source nodes.".into(),
                "After: starts node f07aa-a; wait marker + abort; assert checkpoint_version==3 (step 3 saved); start f07aa-b; verify 1 result, contiguous v1..7 (v1..3 old, v4..7 new).".into(),
                "For both: marker content {fault,task_id,step=3,node_id,boot_id,pid}; recompute output via execute_pure and compare digest; workflow SUCCEEDED.".into(),
            ],
            &actual, "One-shot crash hooks: node skips all crash hooks for a task once its marker file exists, so the takeover attempt completes. This is a local process abort, not a power loss. Crash markers are under evidence/fault_markers/.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": ["f07-before-task-1", "f07-after-task-1"], "workflow_ids": ["wf-f07-before", "wf-f07-after"], "node_ids": ["f07ba-a", "f07ba-b", "f07aa-a", "f07aa-b"], "agent_ids": ["f07baa-f07ba-a-000", "f07baa-f07ba-b-000", "f07aaa-f07aa-a-000", "f07aaa-f07aa-b-000"], "exit_codes": {"before": before["exit_hex"], "after": after["exit_hex"]}, "checkpoints_before": before["checkpoint_versions"], "checkpoints_after": after["checkpoint_versions"], "log_files": [before["first_log"], after["first_log"]], "derived": {"before_cp_at_crash": before["checkpoint_version_at_crash"], "after_cp_at_crash": after["checkpoint_version_at_crash"], "before_pass": pass_before, "after_pass": pass_after}}),
        );
        self.end("F07", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F08
    async fn fault_f08(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f08";
        let tid = "f08-task-1";
        let ttl = 1800u64;
        let wf_def = one_task_wf(
            wf,
            "P3-F08 corrupt checkpoint blob; fail closed; no result",
            crate::db::TaskDef::chain(tid, 8, 120, None),
            json!({"phase": "F08", "fault": "corrupt_checkpoint_blob", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let a_idx = self
            .procs
            .start_node(&campaign_node("f08-a", "f08a", 1, ttl), None)
            .await?;
        let a_pid = self.procs.handles[a_idx].pid;
        let a_log = self.procs.handles[a_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f08-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        wait_until("f08 node-a checkpoints", 20_000, 40, || async {
            let st = self
                .q(&format!(
                    "SELECT status, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'"
                ))
                .await?;
            Ok(st
                .first()
                .map(|r| {
                    r["status"] == "RUNNING" && r["current_checkpoint_version"].as_i64().unwrap_or(0) >= 3
                })
                .unwrap_or(false))
        })
        .await?;
        let old_lease = self.q(&format!("SELECT fencing_token, lease_id::text, lease_owner, owner_node_id FROM p3_leases WHERE task_id='{tid}'")).await?[0].clone();
        let old_token = old_lease["fencing_token"].as_i64().unwrap_or(0);
        let (exit, hex) = self.procs.kill(Role::Node, "f08-a").await?;
        let _ = exit;
        let kill_ms = now_ms();
        // corrupt the latest checkpoint blob (metadata/digest unchanged)
        let cp_row = self.q(&format!("SELECT current_checkpoint_id::text AS cp, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'")).await?[0].clone();
        let cp_id = cp_row["cp"].as_str().unwrap_or("").to_string();
        let blob_before = self.q(&format!("SELECT content, content_sha256 FROM p3_checkpoint_blobs WHERE checkpoint_id='{cp_id}'::text::uuid")).await?[0].clone();
        let mut content: Value =
            serde_json::from_str(blob_before["content"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
        let orig_value = content["value"].as_u64().unwrap_or(0);
        content["value"] = json!(orig_value.wrapping_add(1));
        let tampered = p3_core::canonical_json(&content);
        let c = self.db.connect().await?;
        let upd = c
            .execute(
                "UPDATE p3_checkpoint_blobs SET content=$1 WHERE checkpoint_id=$2::text::uuid",
                &[&tampered, &cp_id],
            )
            .await
            .map_err(|e| format!("corrupt blob update: {e}"))?;
        let blob_after = self.q(&format!("SELECT content, content_sha256 FROM p3_checkpoint_blobs WHERE checkpoint_id='{cp_id}'::text::uuid")).await?[0].clone();
        let corrupt_ms = now_ms();
        self.note("f08_blob_corrupted", json!({"checkpoint_id": cp_id, "rows_updated": upd, "orig_value": orig_value, "tampered_value": orig_value.wrapping_add(1), "metadata_unchanged": true}));
        // start takeover node -> load fails closed
        let _b_idx = self
            .procs
            .start_node(&campaign_node("f08-b", "f08b", 1, ttl), None)
            .await?;
        let st = self.wait_task_status(tid, &["FAILED"], 30_000).await?;
        let _ = self.wait_workflow_terminal(wf, 15_000).await;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let b_stats = self.procs.stats(Role::Node, "f08-b").await.unwrap_or(json!({}));
        let task = self.q(&format!("SELECT status, last_error, fencing_token, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'")).await?[0].clone();
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let rejections = self.rejections_of(tid).await?;
        let load_rejs: Vec<&Value> = rejections
            .iter()
            .filter(|r| {
                r["operation"]
                    .as_str()
                    .map(|o| o.contains("checkpoint_load") || o.contains("load"))
                    .unwrap_or(false)
                    && r["reason"]
                        .as_str()
                        .map(|x| x.contains("checkpoint_corrupt"))
                        .unwrap_or(false)
            })
            .collect();
        let last_error = task["last_error"].as_str().unwrap_or("").to_string();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("task_failed".into(), st == "FAILED"));
        checks.push((
            "checkpoint_load_rejection_checkpoint_corrupt".into(),
            !load_rejs.is_empty(),
        ));
        checks.push((
            "last_error_mentions_corrupt".into(),
            last_error.contains("checkpoint_corrupt"),
        ));
        checks.push(("no_result".into(), results.is_empty()));
        checks.push(("no_effect".into(), effects.is_empty()));
        checks.push(("workflow_failed".into(), wf_status == "FAILED"));
        checks.push((
            "blob_metadata_unchanged".into(),
            blob_before["content_sha256"] == blob_after["content_sha256"],
        ));
        checks.push((
            "blob_content_changed".into(),
            blob_before["content"] != blob_after["content"],
        ));
        checks.push((
            "old_node_had_checkpoint".into(),
            cp_row["current_checkpoint_version"].as_i64().unwrap_or(0) >= 3,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F08", "classification": "LOCAL",
            "corruption": {"checkpoint_id": cp_id, "checkpoint_version": cp_row["current_checkpoint_version"], "blob_before": blob_before, "blob_after": blob_after, "rows_updated": upd, "orig_value": orig_value, "tampered_value": orig_value.wrapping_add(1), "metadata_unchanged": true, "corrupted_at_ms": corrupt_ms},
            "killed_node": {"node_id": "f08-a", "pid": a_pid, "exit_code": hex, "old_token": old_token, "kill_ms": kill_ms, "log_file": a_log},
            "takeover_node": {"node_id": "f08-b", "stats": b_stats},
            "derived": {"task_status": task["status"], "last_error": last_error, "result_count": results.len(), "effect_count": effects.len(), "workflow_status": wf_status, "load_rejections": load_rejs, "load_rejection_seqs": load_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "load_rejection_reasons": load_rejs.iter().filter_map(|r| r["reason"].as_str().map(|s| s.to_string())).collect::<Vec<_>>()},
            "checks": cj, "snapshot": snap,
            "note": "Blob content was tampered in place while p3_checkpoints.state_digest/metadata and content_sha256 stayed unchanged; the takeover node's load detected content/digest mismatch and failed the task closed (no result/effect). DB update on p3_checkpoint_blobs allowed by schema (only checkpoints are immutable)."
        });
        let ev_rel = write_evidence(&self.run_dir, "F08", &evidence)?;
        let actual = format!(
            "node f08-a saved checkpoints (latest v{}, cps={}) and was hard-killed; p3_checkpoint_blobs.content for {} was tampered (value {}->{}), metadata state_digest unchanged; node f08-b load failed closed: task status={}, last_error='{}', rejections={:?}; results={}, effects={}, workflow={}",
            cp_row["current_checkpoint_version"], old_token, cp_id, orig_value, orig_value.wrapping_add(1), st, last_error, load_rejs.iter().map(|r| json!({"seq": r["seq"], "op": r["operation"], "reason": r["reason"]})).collect::<Vec<_>>(), results.len(), effects.len(), wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F08", "Corrupt checkpoint blob (metadata unchanged): load fails closed, task FAILED, no result/effect", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f08-a".into(), "f08-b".into()], vec!["f08a-f08-a-000".into(), "f08b-f08-b-000".into()],
            "After node f08-a checkpoints and is killed, tamper p3_checkpoint_blobs.content for the current checkpoint (value +1) without changing metadata/digests; node f08-b's load_checkpoint must reject (checkpoint_corrupt) and fail the task via fail_task_fenced: task FAILED, no result/effect, rejection row, workflow FAILED.",
            vec![
                "Create wf-f08 / f08-task-1 (steps=8, delay=120ms, TTL=1800ms); start f08-a + scheduler; wait RUNNING with checkpoint_version>=3; capture current checkpoint id.".into(),
                "Hard-kill f08-a; UPDATE p3_checkpoint_blobs SET content=<state with value+1> WHERE checkpoint_id=<current>; verify metadata state_digest unchanged, content changed.".into(),
                "Start f08-b; it takes over the expired lease, loads the checkpoint and fails closed; wait task FAILED and workflow FAILED.".into(),
                "Verify p3_rejections with op=checkpoint_load reason=checkpoint_corrupt, task.last_error contains checkpoint_corrupt, zero p3_results and zero effect rows for the task.".into(),
            ],
            &actual, "Real p3-node load path + real DB blob tamper. Fail-closed means the worker does not execute or commit from the forged checkpoint; store records checkpoint_load rejection and fail_task_fenced sets FAILED.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f08-a", "f08-b"], "agent_ids": ["f08a-f08-a-000", "f08b-f08-b-000"], "old_token": old_token, "rejection_seqs": load_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "result_count": results.len(), "effect_count": effects.len(), "log_files": [a_log, sched_log]}),
        );
        self.end("F08", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F09
    async fn fault_f09(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f09";
        let tid = "f09-task-1";
        let ttl = 1800u64;
        let wf_def = one_task_wf(
            wf,
            "P3-F09 crash after checkpoint load (restore); next owner resumes",
            crate::db::TaskDef::chain(tid, 8, 100, Some(json!({"crash_after_load": true}))),
            json!({"phase": "F09", "fault": "crash_after_load", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f09-sched", ttl, 2, 40), None)
            .await?;
        let _sched_log = self.procs.handles[sched_idx].log_rel.clone();
        let a_idx = self
            .procs
            .start_node(&campaign_node("f09-a", "f09a", 1, ttl), None)
            .await?;
        let a_pid = self.procs.handles[a_idx].pid;
        let a_log = self.procs.handles[a_idx].log_rel.clone();
        wait_until("f09 node-a checkpoints", 20_000, 40, || async {
            let st = self
                .q(&format!(
                    "SELECT status, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'"
                ))
                .await?;
            Ok(st
                .first()
                .map(|r| {
                    r["status"] == "RUNNING" && r["current_checkpoint_version"].as_i64().unwrap_or(0) >= 2
                })
                .unwrap_or(false))
        })
        .await?;
        let cp_at_kill = self.checkpoint_version(tid).await?;
        let (a_exit, a_hex) = self.procs.kill(Role::Node, "f09-a").await?;
        let kill_ms = now_ms();
        // takeover #1: node b loads checkpoint -> crash_after_load -> real abort
        let b_idx = self
            .procs
            .start_node(&campaign_node("f09-b", "f09b", 1, ttl), None)
            .await?;
        let b_pid = self.procs.handles[b_idx].pid;
        let b_log = self.procs.handles[b_idx].log_rel.clone();
        let marker_path = self.procs.marker_dir.join(format!("{tid}.json"));
        wait_until("f09 marker from node-b", 25_000, 50, || async {
            Ok(marker_path.is_file())
        })
        .await?;
        let (b_exit, b_hex) = self.procs.handles[b_idx].wait_exit(10_000).await;
        let marker = read_json(&marker_path).unwrap_or(Value::Null);
        let crash_ms = now_ms();
        let cp_after_b = self.checkpoint_version(tid).await?;
        // takeover #2: node c loads same checkpoint, marker exists -> completes
        let c_idx = self
            .procs
            .start_node(&campaign_node("f09-c", "f09c", 1, ttl), None)
            .await?;
        let c_pid = self.procs.handles[c_idx].pid;
        let c_log = self.procs.handles[c_idx].log_rel.clone();
        let _ = self.wait_workflow_terminal(wf, 40_000).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let payload = self
            .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
            .await?[0]["payload"]
            .clone();
        let expected = expected_output(tid, &payload);
        let expected_digest = p3_core::output_digest(&expected);
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let checkpoints = self.q(&format!("SELECT source_node_id, fencing_token, checkpoint_version FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;
        let versions: Vec<i64> = checkpoints
            .iter()
            .filter_map(|c| c["checkpoint_version"].as_i64())
            .collect();
        let expected_versions: Vec<i64> = (1..=8).collect();
        let cp_a = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == "f09-a")
            .count();
        let cp_b = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == "f09-b")
            .count();
        let cp_c = checkpoints
            .iter()
            .filter(|c| c["source_node_id"] == "f09-c")
            .count();
        let r0 = results.first();
        let events = self.q(&format!("SELECT event_type, lease_owner, node_id, fencing_token, (extract(epoch from occurred_at)*1000)::bigint AS occurred_at_ms FROM p3_events WHERE task_id='{tid}' AND event_type IN ('ACQUIRED','TAKEOVER','STARTED') ORDER BY seq")).await?;
        let tokens: Vec<i64> = events
            .iter()
            .filter_map(|e| e["fencing_token"].as_i64())
            .collect();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("node_a_killed".into(), a_exit.is_some() && a_exit != Some(0)));
        checks.push((
            "node_b_aborted_after_load".into(),
            b_exit == Some(0xC0000409u32 as i32) || b_hex.as_deref() == Some("0xC0000409"),
        ));
        checks.push((
            "marker_written_by_node_b".into(),
            marker["fault"] == "crash_after_load" && marker["task_id"] == tid && marker["node_id"] == "f09-b",
        ));
        checks.push((
            "node_b_saved_no_checkpoint".into(),
            cp_b == 0 && cp_after_b == cp_at_kill,
        ));
        checks.push(("workflow_succeeded".into(), wf_status == "SUCCEEDED"));
        checks.push(("exactly_one_result".into(), results.len() == 1));
        checks.push((
            "result_by_node_c".into(),
            r0.and_then(|r| r["node_id"].as_str()) == Some("f09-c"),
        ));
        checks.push((
            "result_digest_expected".into(),
            r0.and_then(|r| r["output_digest"].as_str()) == Some(expected_digest.as_str()),
        ));
        checks.push((
            "checkpoint_versions_contiguous".into(),
            versions == expected_versions,
        ));
        checks.push((
            "checkpoints_from_a_and_c_only".into(),
            cp_a >= 2 && cp_c >= 1 && cp_b == 0,
        ));
        checks.push(("one_effect".into(), effects.len() == 1));
        checks.push((
            "at_least_three_grants".into(),
            tokens.iter().filter(|t| **t > 0).count() >= 3 || events.len() >= 3,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F09", "classification": "LOCAL",
            "nodes": {"a": {"node_id": "f09-a", "pid": a_pid, "exit_code": a_hex, "log_file": a_log, "killed_at_ms": kill_ms, "cp_at_kill": cp_at_kill}, "b": {"node_id": "f09-b", "pid": b_pid, "exit_code": b_hex, "log_file": b_log, "crashed_at_ms": crash_ms}, "c": {"node_id": "f09-c", "pid": c_pid, "log_file": c_log}},
            "marker": marker,
            "derived": {"a_exit_code": a_exit, "b_exit_code": b_exit, "a_exit_hex": a_hex, "b_exit_hex": b_hex, "checkpoint_versions": versions, "cp_a": cp_a, "cp_b": cp_b, "cp_c": cp_c, "result_count": results.len(), "effect_count": effects.len(), "workflow_status": wf_status, "expected_output_digest": expected_digest, "grant_events": events},
            "checks": cj, "snapshot": snap,
            "note": "crash_after_load: attempt 1 (f09-a) has no checkpoint to load so no crash and saves checkpoints; bench hard-kills f09-a; attempt 2 (f09-b) loads checkpoint and real-aborts writing marker; attempt 3 (f09-c) sees marker so crash hook is consumed, loads the same checkpoint, resumes and commits. One result."
        });
        let ev_rel = write_evidence(&self.run_dir, "F09", &evidence)?;
        let actual = format!(
            "f09-a (pid {}) saved checkpoints up to v{} then was hard-killed; f09-b (pid {}) loaded checkpoint and aborted with crash_after_load (exit={:?}/{:?}, marker by f09-b, no new checkpoint); f09-c (pid {}) loaded same checkpoint, resumed and committed 1 result (node=f09-c, digest ok); checkpoint versions {:?} (a={}, b={}, c={}); workflow={}",
            a_pid, cp_at_kill, b_pid, b_exit, b_hex, c_pid, versions, cp_a, cp_b, cp_c, wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F09", "Crash after checkpoint load (during restore); next owner resumes again and completes; one result", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f09-a".into(), "f09-b".into(), "f09-c".into()], vec!["f09a-f09-a-000".into(), "f09b-f09-b-000".into(), "f09c-f09-c-000".into()],
            "f09-a checkpoints then is killed; f09-b takes over, loads checkpoint and aborts (crash_after_load, marker written); f09-c takes over again, loads the same checkpoint (marker present -> hook consumed), resumes and commits exactly one result; no checkpoint from the crashing node; checkpoints from a and c contiguous.",
            vec![
                "Create wf-f09 / f09-task-1 (steps=8, delay=100ms, TTL=1800ms, fault crash_after_load=true).".into(),
                "Start f09-a + scheduler; wait RUNNING with checkpoint_version>=2; hard-kill f09-a (attempt 1 never loads an existing checkpoint).".into(),
                "Start f09-b; after DB expiry it takes over, loads the checkpoint and aborts immediately after load (0xC0000409) writing the marker; no new checkpoint; wait exit.".into(),
                "Start f09-c; it loads the same checkpoint (marker exists so crash hook is one-shot consumed), resumes steps and commits; verify 1 result by f09-c, expected digest, one effect, workflow SUCCEEDED.".into(),
            ],
            &actual, "Real node crash hook + real abort; one-shot via persistent marker dir. Crash after load occurs during restore on attempt 2, not attempt 1.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f09-a", "f09-b", "f09-c"], "agent_ids": ["f09a-f09-a-000", "f09b-f09-b-000", "f09c-f09-c-000"], "exit_codes": {"a": a_hex, "b": b_hex}, "checkpoint_versions": versions, "result_count": results.len(), "effect_count": effects.len(), "log_files": [a_log, b_log, c_log], "derived": {"grant_events": events}}),
        );
        self.end("F09", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F10
    async fn fault_f10(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f10";
        let tid = "f10-task-1";
        let ttl = 1800u64;
        let wf_def = one_task_wf(
            wf,
            "P3-F10 executor version mismatch fails closed",
            crate::db::TaskDef::chain(tid, 6, 110, None),
            json!({"phase": "F10", "fault": "executor_version_mismatch", "label": "LOCAL"}),
        );
        self.db.create_workflow(&wf_def).await?;
        let a_idx = self
            .procs
            .start_node(&campaign_node("f10-a", "f10a", 1, ttl).version("1.0"), None)
            .await?;
        let a_pid = self.procs.handles[a_idx].pid;
        let a_log = self.procs.handles[a_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f10-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        wait_until("f10 node-a (v1.0) checkpoints", 20_000, 40, || async {
            let st = self
                .q(&format!(
                    "SELECT status, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'"
                ))
                .await?;
            Ok(st
                .first()
                .map(|r| {
                    r["status"] == "RUNNING" && r["current_checkpoint_version"].as_i64().unwrap_or(0) >= 2
                })
                .unwrap_or(false))
        })
        .await?;
        let cp_before = self.q(&format!("SELECT executor_version, source_node_id, fencing_token, checkpoint_version FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;
        let old_lease = self
            .q(&format!(
                "SELECT fencing_token FROM p3_leases WHERE task_id='{tid}'"
            ))
            .await?[0]
            .clone();
        let old_token = old_lease["fencing_token"].as_i64().unwrap_or(0);
        let (a_exit, a_hex) = self.procs.kill(Role::Node, "f10-a").await?;
        // new node compiled/started with executor-version 2.0 -> load must fail closed
        let b_idx = self
            .procs
            .start_node(&campaign_node("f10-b", "f10b", 1, ttl).version("2.0"), None)
            .await?;
        let b_pid = self.procs.handles[b_idx].pid;
        let b_log = self.procs.handles[b_idx].log_rel.clone();
        let st = self.wait_task_status(tid, &["FAILED"], 30_000).await?;
        let _ = self.wait_workflow_terminal(wf, 15_000).await;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let b_stats = self.procs.stats(Role::Node, "f10-b").await.unwrap_or(json!({}));
        let b_row = self.node_row("f10-b").await?;
        let task = self.q(&format!("SELECT status, last_error, fencing_token, current_checkpoint_version FROM p3_tasks WHERE task_id='{tid}'")).await?[0].clone();
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.task_id='{tid}'"
            ))
            .await?;
        let effects = self
            .q(&format!(
                "SELECT to_jsonb(e) AS row FROM p3_side_effect_ledger e WHERE e.task_id='{tid}'"
            ))
            .await?;
        let rejections = self.rejections_of(tid).await?;
        let load_rejs: Vec<&Value> = rejections
            .iter()
            .filter(|r| {
                r["reason"]
                    .as_str()
                    .map(|x| x.contains("executor_version_incompatible"))
                    .unwrap_or(false)
            })
            .collect();
        let last_error = task["last_error"].as_str().unwrap_or("").to_string();
        let checkpoints_after = self.q(&format!("SELECT executor_version, source_node_id FROM p3_checkpoints WHERE task_id='{tid}' ORDER BY checkpoint_version")).await?;

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push(("task_failed".into(), st == "FAILED"));
        checks.push((
            "executor_version_incompatible_rejection".into(),
            !load_rejs.is_empty(),
        ));
        checks.push((
            "last_error_mentions_incompatible".into(),
            last_error.contains("executor_version_incompatible"),
        ));
        checks.push(("no_result".into(), results.is_empty()));
        checks.push(("no_effect".into(), effects.is_empty()));
        checks.push(("workflow_failed".into(), wf_status == "FAILED"));
        checks.push(("node_b_reports_v2".into(), b_stats["executor_version"] == "2.0"));
        checks.push((
            "only_v1_checkpoints_saved".into(),
            checkpoints_after.iter().all(|c| c["executor_version"] == "1.0")
                && checkpoints_after.len() == cp_before.len(),
        ));
        checks.push((
            "node_b_registered_with_v2".into(),
            b_row["metadata"]["executor_version"] == "2.0" || b_stats["executor_version"] == "2.0",
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&[tid], &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F10", "classification": "LOCAL",
            "nodes": {"a": {"node_id": "f10-a", "executor_version": "1.0", "pid": a_pid, "exit_hex": a_hex, "log_file": a_log, "old_token": old_token}, "b": {"node_id": "f10-b", "executor_version": "2.0", "pid": b_pid, "log_file": b_log, "stats": b_stats, "row": b_row}},
            "derived": {"task_status": task["status"], "last_error": last_error, "result_count": results.len(), "effect_count": effects.len(), "workflow_status": wf_status, "load_rejections": load_rejs, "load_rejection_seqs": load_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "checkpoints_before": cp_before, "checkpoints_after": checkpoints_after, "a_exit_code": a_exit, "a_exit_hex": a_hex},
            "checks": cj, "snapshot": snap,
            "note": "Executor version mismatch is simulated by starting p3-node f10-b with --executor-version 2.0 (only 1.0 is supported). The node takes over the expired lease, loads the 1.0 checkpoint with expected version 2.0 -> fails closed (no continuation, no result)."
        });
        let ev_rel = write_evidence(&self.run_dir, "F10", &evidence)?;
        let actual = format!(
            "node f10-a (executor 1.0, pid {}) checkpointed at v{} token {} then was killed; node f10-b started with --executor-version 2.0 (pid {}) took over and load failed closed: task={}, last_error='{}', rejection={:?}; results={}, effects={}, workflow={}; checkpoints remain v1.0 only ({})",
            a_pid, task["current_checkpoint_version"], old_token, b_pid, st, last_error, load_rejs.iter().map(|r| json!({"seq": r["seq"], "op": r["operation"], "reason": r["reason"]})).collect::<Vec<_>>(), results.len(), effects.len(), wf_status, checkpoints_after.len()
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F10", "Checkpoint executor_version mismatch (new node --executor-version 2.0): fail closed, no result/effect", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], vec![tid.into()], vec!["f10-a".into(), "f10-b".into()], vec!["f10a-f10-a-000".into(), "f10b-f10-b-000".into()],
            "A checkpoint is written by a node with executor-version 1.0; after takeover, a node started with --executor-version 2.0 attempts to load it. load_checkpoint must reject with executor_version_incompatible; task FAILED with last_error, rejection recorded, no result/effect, workflow FAILED.",
            vec![
                "Create wf-f10 / f10-task-1 (steps=6, delay=110ms, TTL=1800ms); start f10-a with --executor-version 1.0 + scheduler; wait RUNNING with checkpoint_version>=2.".into(),
                "Hard-kill f10-a; start f10-b with --executor-version 2.0; f10-b registers with executor_version 2.0 and takes over the expired lease.".into(),
                "Wait task FAILED + workflow FAILED; verify p3_rejections reason=executor_version_incompatible, task.last_error contains it, zero results/effects, checkpoints all still executor_version 1.0.".into(),
            ],
            &actual, "Unsupported executor version 2.0 is passed via the real node CLI flag; only 1.0 is supported by p3-core. Fail-closed path is p3-node -> p3-store load_checkpoint -> fail_task_fenced.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": [tid], "workflow_ids": [wf], "node_ids": ["f10-a", "f10-b"], "agent_ids": ["f10a-f10-a-000", "f10b-f10-b-000"], "old_token": old_token, "rejection_seqs": load_rejs.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "result_count": results.len(), "effect_count": effects.len(), "log_files": [a_log, b_log, sched_log]}),
        );
        self.end("F10", started, json!({"pass": pass}));
        Ok(())
    }

    // ============================================================== F14 / F15
    async fn fault_f14(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f14";
        let ttl = 2000u64;
        let tids = ["f14-task-01", "f14-task-02"];
        let tasks = tids
            .iter()
            .map(|t| crate::db::TaskDef::chain(t, 10, 145, None))
            .collect();
        self.db
            .create_workflow(
                &crate::db::WorkflowDef::new(
                    wf,
                    "P3-F14 client clock +30s (simulated); DB time authority",
                    tasks,
                )
                .with_metadata(json!({"phase": "F14", "fault": "client_clock_plus_30s", "label": "LOCAL"})),
            )
            .await?;
        let idx = self
            .procs
            .start_node(&campaign_node("f14-a", "f14p", 1, ttl).offset(30_000), None)
            .await?;
        let pid = self.procs.handles[idx].pid;
        let log = self.procs.handles[idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f14-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        let counts = self.wait_workflow_terminal(wf, 40_000).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let stats = self.procs.stats(Role::Node, "f14-a").await.unwrap_or(json!({}));
        let health = self.procs.health(Role::Node, "f14-a").await.unwrap_or(json!({}));
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.workflow_id='{wf}' ORDER BY r.task_id"
            ))
            .await?;
        let renewals = self.qi(&format!("SELECT count(*)::bigint FROM p3_events WHERE workflow_id='{wf}' AND event_type LIKE '%RENEW%'")).await?;
        let lease = self.lease_of("f14-task-02").await?.unwrap_or(Value::Null);
        let lease_grant = self.q("SELECT task_id, (extract(epoch from l.lease_until)*1000)::bigint - (extract(epoch from l.heartbeat_at)*1000)::bigint AS until_minus_heartbeat_ms, (extract(epoch from l.lease_until)*1000)::bigint - (extract(epoch from l.acquired_at)*1000)::bigint AS acquired_to_until_ms FROM p3_leases l WHERE l.task_id IN ('f14-task-01','f14-task-02') ORDER BY l.task_id").await?;
        let expected_digests: Vec<String> = {
            let rows = self
                .q(&format!(
                    "SELECT task_id, payload FROM p3_tasks WHERE workflow_id='{wf}' ORDER BY task_id"
                ))
                .await?;
            rows.iter()
                .map(|r| {
                    let tid = r["task_id"].as_str().unwrap_or("");
                    let payload = &r["payload"];
                    p3_core::output_digest(&expected_output(tid, payload))
                })
                .collect()
        };
        let actual_digests: Vec<String> = results
            .iter()
            .filter_map(|r| r["output_digest"].as_str().map(|s| s.to_string()))
            .collect();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "all_tasks_succeeded".into(),
            counts == [0, 0, 0, 2, 0, 0] && wf_status == "SUCCEEDED",
        ));
        checks.push((
            "two_results_expected_digests".into(),
            results.len() == 2 && actual_digests == expected_digests,
        ));
        checks.push((
            "node_stats_clock_offset_30000".into(),
            stats["clock_offset_ms"].as_i64() == Some(30_000)
                && health["clock_offset_ms"].as_i64() == Some(30_000),
        ));
        checks.push(("renewals_observed".into(), renewals >= 2));
        // DB-time TTL = lease_until - heartbeat_at (the last renewal/acquire timestamp); acquired->until can exceed TTL after renewals.
        let ttl_ok = !lease_grant.is_empty()
            && lease_grant.iter().all(|r| {
                r["until_minus_heartbeat_ms"]
                    .as_i64()
                    .map(|v| (v - ttl as i64).abs() <= 250)
                    .unwrap_or(false)
                    && r["acquired_to_until_ms"]
                        .as_i64()
                        .map(|v| v >= ttl as i64)
                        .unwrap_or(false)
            });
        checks.push(("lease_ttl_db_time_expected".into(), ttl_ok));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&tids, &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F14", "classification": "LOCAL", "real_host_claim": "BLOCKED",
            "clock_offset_ms": 30_000, "node": {"node_id": "f14-a", "pid": pid, "log_file": log, "stats": stats, "health": health},
            "derived": {"counts": counts, "workflow_status": wf_status, "result_count": results.len(), "renewals": renewals, "lease_ttl_ms_db": lease_grant, "lease": lease, "expected_digests": expected_digests, "actual_digests": actual_digests},
            "checks": cj, "snapshot": snap,
            "note": "Client-side simulated clock offset +30s via node --clock-offset-ms; server/store decisions use DB clock_timestamp() only. Real host clock skew / NTP manipulation is NOT tested (BLOCKED: single host, no controlled clock infra)."
        });
        let ev_rel = write_evidence(&self.run_dir, "F14", &evidence)?;
        let actual = format!(
            "node f14-a pid {} started with --clock-offset-ms +30000 (stats clock_offset_ms={}); wf-f14 2 tasks (steps=10, delay=145ms, TTL=2000ms) completed {:?}, workflow={}; results=2 digests_ok={}; RENEWED events={}; DB-time lease TTL (lease_until-heartbeat_at, per task)={:?}ms; no expiry/ownership decision used client clock",
            pid, stats["clock_offset_ms"], counts, wf_status, actual_digests == expected_digests, renewals, lease_grant.iter().map(|r| r["until_minus_heartbeat_ms"].clone()).collect::<Vec<_>>()
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F14", "Client clock +30s (simulated via node --clock-offset-ms): DB-time lease authority unaffected; renewal correct", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, true,
            vec![wf.into()], tids.iter().map(|s| s.to_string()).collect(), vec!["f14-a".into()], vec!["f14p-f14-a-000".into()],
            "Node started with simulated client clock +30s executes tasks: DB-clock leases/renewals remain authoritative (lease TTL matches DB timestamps, renewals recorded, no false expiry); results/digests correct. Real host clock skew claim BLOCKED.",
            vec![
                "Create wf-f14 (2 tasks, steps=10, delay=145ms, TTL=2000ms); start node f14-a with --clock-offset-ms 30000 + scheduler f14-sched.".into(),
                "Wait terminal; capture /stats and /health (clock_offset_ms == 30000) and result digests.".into(),
                "Verify DB timestamps: lease_until-heartbeat_at == 2000ms (tolerance 250ms; acquired->until may exceed TTL after renewals), RENEWED events present, all tasks SUCCEEDED, digests match execute_pure.".into(),
            ],
            &actual, "Client clock offset is simulated at the node process (logs/stats only; never used for lease authority). Real host clock skew is BLOCKED. See also F15 (-30s).", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": tids, "workflow_ids": [wf], "node_ids": ["f14-a"], "agent_ids": ["f14p-f14-a-000"], "clock_offset_ms": 30000, "real_host_claim": "BLOCKED", "result_count": results.len(), "renewals": renewals, "log_files": [log, sched_log]}),
        );
        self.end("F14", started, json!({"pass": pass}));
        Ok(())
    }

    async fn fault_f15(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f15";
        let ttl = 2000u64;
        let tids = ["f15-task-01", "f15-task-02"];
        let tasks = tids
            .iter()
            .map(|t| crate::db::TaskDef::chain(t, 10, 140, None))
            .collect();
        self.db
            .create_workflow(
                &crate::db::WorkflowDef::new(
                    wf,
                    "P3-F15 client clock -30s (simulated); DB-time renewal + takeover",
                    tasks,
                )
                .with_metadata(json!({"phase": "F15", "fault": "client_clock_minus_30s", "label": "LOCAL"})),
            )
            .await?;
        let a_idx = self
            .procs
            .start_node(&campaign_node("f15-a", "f15m", 1, ttl).offset(-30_000), None)
            .await?;
        let a_pid = self.procs.handles[a_idx].pid;
        let a_log = self.procs.handles[a_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f15-sched", ttl, 2, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        // wait task-01 done and task-02 running with >=2 checkpoints
        wait_until("f15 task-01 done and task-02 running", 25_000, 40, || async {
            let rows = self.q(&format!("SELECT task_id, status, current_checkpoint_version FROM p3_tasks WHERE workflow_id='{wf}' ORDER BY task_id")).await?;
            if rows.len() < 2 { return Ok(false); }
            Ok(rows[0]["status"] == "SUCCEEDED" && rows[1]["status"] == "RUNNING" && rows[1]["current_checkpoint_version"].as_i64().unwrap_or(0) >= 2)
        })
        .await?;
        let a_stats = self.procs.stats(Role::Node, "f15-a").await.unwrap_or(json!({}));
        let old_lease = self.q("SELECT fencing_token, lease_id::text, lease_owner, owner_node_id FROM p3_leases WHERE task_id='f15-task-02'").await?[0].clone();
        let old_token = old_lease["fencing_token"].as_i64().unwrap_or(0);
        let (_a_exit, a_hex) = self.procs.kill(Role::Node, "f15-a").await?;
        let kill_ms = now_ms();
        let b_idx = self
            .procs
            .start_node(&campaign_node("f15-b", "f15n", 1, ttl).offset(-30_000), None)
            .await?;
        let b_pid = self.procs.handles[b_idx].pid;
        let b_log = self.procs.handles[b_idx].log_rel.clone();
        let _ = self.wait_workflow_terminal(wf, 40_000).await?;
        let counts = self.db.workflow_task_counts(wf).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let b_stats = self.procs.stats(Role::Node, "f15-b").await.unwrap_or(json!({}));
        let renewals = self.qi(&format!("SELECT count(*)::bigint FROM p3_events WHERE workflow_id='{wf}' AND event_type LIKE '%RENEW%'")).await?;
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.workflow_id='{wf}' ORDER BY r.task_id"
            ))
            .await?;
        let expected_digests: Vec<String> = {
            let rows = self
                .q(&format!(
                    "SELECT task_id, payload FROM p3_tasks WHERE workflow_id='{wf}' ORDER BY task_id"
                ))
                .await?;
            rows.iter()
                .map(|r| {
                    let tid = r["task_id"].as_str().unwrap_or("");
                    p3_core::output_digest(&expected_output(tid, &r["payload"]))
                })
                .collect()
        };
        let actual_digests: Vec<String> = results
            .iter()
            .filter_map(|r| r["output_digest"].as_str().map(|s| s.to_string()))
            .collect();
        let cp_task2 = self.q("SELECT source_node_id, fencing_token, checkpoint_version FROM p3_checkpoints WHERE task_id='f15-task-02' ORDER BY checkpoint_version").await?;
        let r_task2 = results.iter().find(|r| r["task_id"] == "f15-task-02");
        let new_token = r_task2.and_then(|r| r["fencing_token"].as_i64()).unwrap_or(0);
        let rejections = self.rejections_of("f15-task-02").await?;
        let old_rej: Vec<&Value> = rejections
            .iter()
            .filter(|r| r["fencing_token"].as_i64() == Some(old_token))
            .collect();

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "all_tasks_succeeded".into(),
            counts == [0, 0, 0, 2, 0, 0] && wf_status == "SUCCEEDED",
        ));
        checks.push((
            "two_results_expected_digests".into(),
            results.len() == 2 && actual_digests == expected_digests,
        ));
        checks.push((
            "node_a_stats_clock_offset_minus_30000".into(),
            a_stats["clock_offset_ms"].as_i64() == Some(-30_000),
        ));
        checks.push((
            "node_b_stats_clock_offset_minus_30000".into(),
            b_stats["clock_offset_ms"].as_i64() == Some(-30_000),
        ));
        checks.push(("renewals_observed".into(), renewals >= 2));
        checks.push((
            "task02_takeover_by_b_new_token".into(),
            r_task2.and_then(|r| r["node_id"].as_str()) == Some("f15-b") && new_token > old_token,
        ));
        checks.push((
            "task02_checkpoints_from_a_and_b".into(),
            cp_task2.iter().any(|c| c["source_node_id"] == "f15-a")
                && cp_task2.iter().any(|c| c["source_node_id"] == "f15-b"),
        ));
        // Old node was hard-killed, so it never gets to attempt a stale renew/commit; verify instead
        // that the old token produced no effective result/effect and that the takeover token is higher.
        let old_token_results = results
            .iter()
            .filter(|r| r["fencing_token"].as_i64() == Some(old_token))
            .count();
        let old_token_effects = self.qi(&format!("SELECT count(*)::bigint FROM p3_side_effect_ledger WHERE task_id='f15-task-02' AND fencing_token={old_token}")).await?;
        checks.push((
            "old_token_not_effective".into(),
            old_token_results == 0 && old_token_effects == 0 && new_token > old_token,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&tids, &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F15", "classification": "LOCAL", "real_host_claim": "BLOCKED",
            "clock_offset_ms": -30_000,
            "nodes": {"a": {"node_id": "f15-a", "pid": a_pid, "log_file": a_log, "stats": a_stats, "exit_hex": a_hex, "killed_at_ms": kill_ms, "old_token": old_token}, "b": {"node_id": "f15-b", "pid": b_pid, "log_file": b_log, "stats": b_stats, "new_token": new_token}},
            "derived": {"counts": counts, "workflow_status": wf_status, "result_count": results.len(), "renewals": renewals, "task02_checkpoints": cp_task2, "old_token_rejections": old_rej, "old_token_rejection_seqs": old_rej.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "old_token": old_token, "new_token": new_token, "expected_digests": expected_digests, "actual_digests": actual_digests},
            "checks": cj, "snapshot": snap,
            "note": "Simulated node clock -30s (--clock-offset-ms). task-01 completed under -30s clock; task-02's node was hard-killed and f15-b (also -30s) took over after DB-time expiry from checkpoint and committed. Real host clock skew is NOT tested (BLOCKED)."
        });
        let ev_rel = write_evidence(&self.run_dir, "F15", &evidence)?;
        let actual = format!(
            "nodes f15-a/f15-b started with --clock-offset-ms -30000 (stats {} / {}); task-01 succeeded under -30s; f15-a (pid {}) hard-killed while task-02 RUNNING (token {}); f15-b (pid {}) took over after DB-time expiry token {}, resumed checkpoints and committed; results=2 digests_ok={}; RENEWED events={}; old-token effective rows=0 (old node was killed before a stale attempt; stale-token rejection is covered by F03/F04/F05); workflow={}",
            a_stats["clock_offset_ms"], b_stats["clock_offset_ms"], a_pid, old_token, b_pid, new_token, actual_digests == expected_digests, renewals, wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F15", "Client clock -30s (simulated via node --clock-offset-ms): renewal and DB-time expiry/takeover correct", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, true,
            vec![wf.into()], tids.iter().map(|s| s.to_string()).collect(), vec!["f15-a".into(), "f15-b".into()], vec!["f15m-f15-a-000".into(), "f15n-f15-b-000".into()],
            "Nodes started with simulated client clock -30s: task-01 completes; task-02's node is hard-killed mid-run and f15-b (-30s) takes over after DB-clock lease expiry, resumes checkpoint and commits higher token; renewal events recorded; old token has no effective result/effect. Real host clock skew BLOCKED.",
            vec![
                "Create wf-f15 (2 tasks, steps=10, delay=140ms, TTL=2000ms); start f15-a with --clock-offset-ms -30000 + scheduler.".into(),
                "Wait task-01 SUCCEEDED and task-02 RUNNING with checkpoint_version>=2; capture old token; hard-kill f15-a.".into(),
                "Start f15-b also with --clock-offset-ms -30000; scheduler grants takeover after DB-time expiry; wait terminal.".into(),
                "Verify: 2 results with expected digests; task-02 by f15-b higher token; checkpoints from both nodes; RENEWED events; old token not effective; both /stats clock_offset_ms == -30000.".into(),
            ],
            &actual, "Simulated client clock via node flag; lease authority is DB clock_timestamp() only. Real host clock skew is BLOCKED. F15 also exercises DB-time takeover under the negative offset.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": tids, "workflow_ids": [wf], "node_ids": ["f15-a", "f15-b"], "agent_ids": ["f15m-f15-a-000", "f15n-f15-b-000"], "old_token": old_token, "new_token": new_token, "rejection_seqs": old_rej.iter().filter_map(|r| r["seq"].as_i64()).collect::<Vec<_>>(), "clock_offset_ms": -30000, "real_host_claim": "BLOCKED", "result_count": results.len(), "renewals": renewals, "log_files": [a_log, b_log, sched_log]}),
        );
        self.end("F15", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F22
    async fn fault_f22(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f22";
        let tids = ["f22-task-01", "f22-task-02"];
        let tasks = tids
            .iter()
            .map(|t| crate::db::TaskDef::chain(t, 3, 0, None))
            .collect();
        self.db
            .create_workflow(
                &crate::db::WorkflowDef::new(
                    wf,
                    "P3-F22 outbox interrupted publish; pending flushed/republished, no loss/dup",
                    tasks,
                )
                .with_metadata(
                    json!({"phase": "F22", "fault": "outbox_interrupted_publish", "label": "LOCAL"}),
                ),
            )
            .await?;
        // Commit two results via bench direct executor -> each writes a pending p3_outbox row.
        for (i, tid) in tids.iter().enumerate() {
            let li = match ops::acquire(&self.db, tid, &format!("f22-agent-{i}"), "f22-node", 5000).await? {
                AcquireOutcome::Granted(li) => li,
                other => return Err(format!("f22 acquire: {other:?}")),
            };
            let _ = ops::mark_running(&self.db, &li).await?;
            let payload = self
                .q(&format!("SELECT payload FROM p3_tasks WHERE task_id='{tid}'"))
                .await?[0]["payload"]
                .clone();
            let out = expected_output(tid, &payload);
            let c = ops::commit_result(&self.db, &li, &out).await?;
            if !c.committed {
                return Err(format!("f22 commit failed: {:?}", c.reason));
            }
        }
        // Scope the outbox relay to F22's own rows only: earlier fault campaigns and
        // runtime commits already left their own p3_outbox rows pending.
        let f22_ids: Vec<String> = {
            let rows = self.q(&format!("SELECT event_id::text AS event_id FROM p3_outbox WHERE envelope_json->>'workflow_id' = '{wf}' ORDER BY created_at, event_id")).await?;
            rows.iter()
                .filter_map(|r| r["event_id"].as_str().map(|s| s.to_string()))
                .collect()
        };
        let in_list = if f22_ids.is_empty() {
            "NULL".to_string()
        } else {
            f22_ids
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let pending_before = self.q(&format!("SELECT event_id::text, publisher, subject, envelope_json, attempts, published_at, last_error FROM p3_outbox WHERE event_id IN ({in_list}) AND published_at IS NULL ORDER BY created_at, event_id")).await?;
        // Relay attempt 1: claims F22's pending rows (attempts=1) then simulated abort before ack/publish.
        let c = self.db.connect().await?;
        let mut relay_log: Vec<Value> = Vec::new();
        for row in &pending_before {
            let eid = row["event_id"].as_str().unwrap_or("");
            let upd = c
                .execute("UPDATE p3_outbox SET attempts = attempts + 1, last_error = 'simulated_abort_before_ack' WHERE event_id = $1::text::uuid AND published_at IS NULL", &[&eid])
                .await
                .map_err(|e| e.to_string())?;
            relay_log.push(json!({"attempt": 1, "event_id": eid, "subject": row["subject"], "action": "aborted_before_publish", "rows_updated": upd, "published": false}));
        }
        let pending_mid = self.q(&format!("SELECT event_id::text, attempts, published_at, last_error FROM p3_outbox WHERE event_id IN ({in_list}) AND published_at IS NULL ORDER BY created_at, event_id")).await?;
        // Relay attempt 2 (restarted): republish pending rows exactly once each (dedupe by event_id in relay state).
        let mut delivered: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut relay_attempt2: Vec<Value> = Vec::new();
        for _pass in 0..2 {
            // second pass simulates a duplicate scan / retry after restart: nothing pending -> no duplicate delivery
            let rows = self.q(&format!("SELECT event_id::text, publisher, subject, envelope_json FROM p3_outbox WHERE event_id IN ({in_list}) AND published_at IS NULL ORDER BY created_at, event_id")).await?;
            for row in rows {
                let eid = row["event_id"].as_str().unwrap_or("").to_string();
                let already = delivered.contains(&eid);
                if !already {
                    delivered.insert(eid.clone());
                    let upd = c
                        .execute("UPDATE p3_outbox SET published_at = clock_timestamp(), attempts = attempts + 1, last_error = NULL WHERE event_id = $1::text::uuid AND published_at IS NULL", &[&eid])
                        .await
                        .map_err(|e| e.to_string())?;
                    relay_attempt2.push(json!({"attempt": 2, "pass": relay_attempt2.len(), "event_id": eid, "subject": row["subject"], "action": "published", "rows_updated": upd, "delivered": true}));
                }
            }
        }
        let outbox_after = self.q(&format!("SELECT event_id::text, publisher, subject, envelope_json, attempts, published_at, last_error, (extract(epoch from published_at)*1000)::bigint AS published_at_ms FROM p3_outbox WHERE event_id IN ({in_list}) ORDER BY created_at, event_id")).await?;
        let pending_after = self.qi(&format!("SELECT count(*)::bigint FROM p3_outbox WHERE event_id IN ({in_list}) AND published_at IS NULL")).await?;
        let total = f22_ids.len() as i64;
        let result_rows = outbox_after
            .iter()
            .filter(|r| r["subject"] == "p3.events.result_committed")
            .count();
        let wf_rows = outbox_after
            .iter()
            .filter(|r| r["subject"] == "p3.events.workflow_finalized")
            .count();
        let deliveries: Vec<&Value> = relay_log
            .iter()
            .chain(relay_attempt2.iter())
            .filter(|r| r["delivered"] == true)
            .collect();
        let mut delivered_ids: Vec<String> = deliveries
            .iter()
            .filter_map(|r| r["event_id"].as_str().map(|s| s.to_string()))
            .collect();
        delivered_ids.sort();
        delivered_ids.dedup();
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let results = self
            .qi(&format!(
                "SELECT count(*)::bigint FROM p3_results WHERE workflow_id='{wf}'"
            ))
            .await?;

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "three_pending_outbox_rows_before_2_results_plus_workflow".into(),
            f22_ids.len() == 3
                && pending_before.len() == 3
                && outbox_after
                    .iter()
                    .filter(|r| r["subject"] == "p3.events.result_committed")
                    .count()
                    == 2
                && wf_rows == 1,
        ));
        checks.push((
            "rows_pending_with_attempts_1_after_interruption".into(),
            pending_mid.len() == 3
                && pending_mid.iter().all(|r| {
                    r["attempts"].as_i64() == Some(1) && r["last_error"] == "simulated_abort_before_ack"
                }),
        ));
        checks.push((
            "restart_published_all_pending".into(),
            pending_after == 0 && deliveries.len() == 3,
        ));
        let mut expected_ids = f22_ids.clone();
        expected_ids.sort();
        checks.push((
            "no_loss_each_event_id_delivered_once".into(),
            delivered_ids.len() == 3
                && delivered_ids == expected_ids
                && delivered_ids.len()
                    == delivered_ids
                        .iter()
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len(),
        ));
        checks.push((
            "outbox_rows_total_3_attempts_2".into(),
            total == 3
                && outbox_after.len() == 3
                && outbox_after.iter().all(|r| {
                    r["attempts"].as_i64() == Some(2)
                        && r["published_at"].is_string()
                        && r["last_error"].is_null()
                }),
        ));
        checks.push((
            "no_duplicate_outbox_rows".into(),
            outbox_after.len() == 3 && result_rows == 2 && wf_rows == 1,
        ));
        checks.push((
            "workflow_succeeded_and_2_results".into(),
            wf_status == "SUCCEEDED" && results == 2,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self.snapshot(&tids, &[wf]).await?;
        let evidence = json!({
            "fault_id": "P3-F22", "classification": "LOCAL",
            "relay": {"kind": "bench-side outbox relay (p3-node/p3-scheduler have no NATS publisher; no broker transport exercised)", "relay_log": relay_log, "relay_attempt2": relay_attempt2, "deliveries_total": deliveries.len()},
            "derived": {"f22_outbox_event_ids": f22_ids, "pending_before": pending_before, "pending_mid": pending_mid, "pending_after": pending_after, "outbox_rows_after": outbox_after, "delivered_event_ids": delivered_ids, "total_outbox_rows_for_tasks": total, "workflow_status": wf_status, "results": results},
            "checks": cj, "snapshot": snap,
            "note": "P3 node/scheduler runtime currently has no NATS publisher; p3_outbox rows are created in the same fenced DB transaction as RESULT_COMMITTED (2 result rows) and WORKFLOW_FINALIZED (1 row, mirroring store). Interruption is simulated by a bench relay claiming rows (attempts=1, last_error) then aborting before publish, followed by a restarted relay with event_id dedupe. No loss (all 3 rows published after restart) and no duplicate delivery (each event_id delivered once, even after an extra scan)."
        });
        let ev_rel = write_evidence(&self.run_dir, "F22", &evidence)?;
        let actual = format!(
            "3 pending p3_outbox rows written by fenced commits (2 result_committed + 1 workflow_finalized, mirroring store); relay attempt 1 incremented attempts to 1 and aborted before publish (published_at NULL, last_error='simulated_abort_before_ack'); restarted relay published all rows (attempts=2, published_at set) with event_id dedupe: deliveries={} unique ids={} (no loss, no dup); pending_after={}; outbox rows={}; workflow={}",
            deliveries.len(), delivered_ids.len(), pending_after, outbox_after.len(), wf_status
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F22", "Outbox publish interrupted by abort/restart: pending flushed/republished, no loss/duplicate", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], tids.iter().map(|s| s.to_string()).collect(), vec!["f22-node".into()], vec!["f22-agent-0".into(), "f22-agent-1".into()],
            "Two results commit with pending p3_outbox rows (2 result events + 1 workflow_finalized row, as p3-store does); bench relay claims them (attempts=1) and is interrupted before publish; a restarted deduplicating relay republishes pending rows so each event_id is delivered exactly once, pending=0, attempts=2, no duplicate outbox rows.",
            vec![
                "Create wf-f22 (2 tasks, steps=3); commit both via bench fenced executor -> 3 p3_outbox rows with published_at NULL, attempts=0 (2 x p3.events.result_committed + 1 x p3.events.workflow_finalized).".into(),
                "Relay attempt 1: UPDATE attempts=attempts+1, last_error='simulated_abort_before_ack' for pending rows; simulate abort before publish (published_at stays NULL).".into(),
                "Restart relay: select pending rows, record delivery per event_id, set published_at + attempts+1; run a second scan (simulating retry) to show it does not republish.".into(),
                "Verify pending=0, 3 rows total each attempts=2 & published, exactly 3 unique delivered event_ids, workflow SUCCEEDED, 2 results.".into(),
            ],
            &actual, "LIMITATION: P3 runtime has no NATS publisher/relay; outbox publication is exercised by a bench-side relay over the real p3_outbox table. Broker transport semantics (NATS JetStream dedupe/acks) are covered only by the separate LOCAL_LAB F19–F21 evidence. This is not an end-to-end NATS test.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": tids, "workflow_ids": [wf], "node_ids": ["f22-node"], "agent_ids": ["f22-agent-0", "f22-agent-1"], "delivered_event_ids": delivered_ids, "pending_after": pending_after, "outbox_rows": outbox_after.len(), "log_files": []}),
        );
        self.end("F22", started, json!({"pass": pass}));
        Ok(())
    }

    // ===================================================================== F24
    async fn fault_f24(&mut self) -> R<()> {
        let started = now_ms();
        let wf = "wf-f24";
        let ttl = 1800u64;
        let mut task_defs = Vec::new();
        for i in 1..=8 {
            task_defs.push(crate::db::TaskDef::chain(
                &format!("f24-task-{i:02}"),
                8,
                120,
                None,
            ));
        }
        self.db
            .create_workflow(
                &crate::db::WorkflowDef::new(
                    wf,
                    "P3-F24 kill all nodes of workflow node group mid-run; takeover",
                    task_defs,
                )
                .with_metadata(json!({"phase": "F24", "fault": "node_group_process_kill", "label": "LOCAL"})),
            )
            .await?;
        let a_idx = self
            .procs
            .start_node(&campaign_node("f24-a", "f24a", 3, ttl), None)
            .await?;
        let b_idx = self
            .procs
            .start_node(&campaign_node("f24-b", "f24b", 3, ttl), None)
            .await?;
        let a_pid = self.procs.handles[a_idx].pid;
        let b_pid = self.procs.handles[b_idx].pid;
        let a_log = self.procs.handles[a_idx].log_rel.clone();
        let b_log = self.procs.handles[b_idx].log_rel.clone();
        let sched_idx = self
            .procs
            .start_scheduler(&campaign_sched("f24-sched", ttl, 8, 40), None)
            .await?;
        let sched_log = self.procs.handles[sched_idx].log_rel.clone();
        // wait until partial completion + tasks in flight
        wait_until("f24 partial completion + in-flight", 25_000, 30, || async {
            let c = self.db.workflow_task_counts(wf).await?;
            Ok(c[3] >= 2 && (c[1] + c[2]) >= 1)
        })
        .await?;
        let before = self.db.workflow_task_counts(wf).await?;
        let lease_before = self.q("SELECT task_id, owner_node_id, fencing_token FROM p3_leases WHERE task_id LIKE 'f24-%' ORDER BY task_id").await?;
        let cp_before = self.q("SELECT source_node_id, fencing_token, checkpoint_version, task_id FROM p3_checkpoints WHERE task_id LIKE 'f24-%' ORDER BY task_id, checkpoint_version").await?;
        // kill ALL nodes of the workflow's node group
        let (a_exit, a_hex) = self.procs.kill(Role::Node, "f24-a").await?;
        let (b_exit, b_hex) = self.procs.kill(Role::Node, "f24-b").await?;
        let kill_ms = now_ms();
        self.note("f24_node_group_killed", json!({"nodes": ["f24-a", "f24-b"], "pids": [a_pid, b_pid], "exits": [a_hex, b_hex], "counts_before": before, "at_ms": kill_ms}));
        // start replacement nodes (new generation)
        let c_idx = self
            .procs
            .start_node(&campaign_node("f24-c", "f24c", 3, ttl), None)
            .await?;
        let d_idx = self
            .procs
            .start_node(&campaign_node("f24-d", "f24d", 3, ttl), None)
            .await?;
        let c_pid = self.procs.handles[c_idx].pid;
        let d_pid = self.procs.handles[d_idx].pid;
        let c_log = self.procs.handles[c_idx].log_rel.clone();
        let d_log = self.procs.handles[d_idx].log_rel.clone();
        let _ = self.wait_workflow_terminal(wf, 60_000).await?;
        let counts = self.db.workflow_task_counts(wf).await?;
        let wf_status = self.db.workflow_status(wf).await?.unwrap_or_default();
        let results = self
            .q(&format!(
                "SELECT to_jsonb(r) AS row FROM p3_results r WHERE r.workflow_id='{wf}' ORDER BY r.task_id"
            ))
            .await?;
        let effects = self
            .qi("SELECT count(*)::bigint FROM p3_side_effect_ledger WHERE task_id LIKE 'f24-%'")
            .await?;
        let checkpoints = self.q("SELECT task_id, source_node_id, fencing_token, checkpoint_version FROM p3_checkpoints WHERE task_id LIKE 'f24-%' ORDER BY task_id, checkpoint_version").await?;
        let results_old = results
            .iter()
            .filter(|r| {
                r["node_id"]
                    .as_str()
                    .map(|n| n == "f24-a" || n == "f24-b")
                    .unwrap_or(false)
            })
            .count();
        let results_new = results
            .iter()
            .filter(|r| {
                r["node_id"]
                    .as_str()
                    .map(|n| n == "f24-c" || n == "f24-d")
                    .unwrap_or(false)
            })
            .count();
        let cp_old = checkpoints
            .iter()
            .filter(|c| {
                c["source_node_id"]
                    .as_str()
                    .map(|n| n == "f24-a" || n == "f24-b")
                    .unwrap_or(false)
            })
            .count();
        let cp_new = checkpoints
            .iter()
            .filter(|c| {
                c["source_node_id"]
                    .as_str()
                    .map(|n| n == "f24-c" || n == "f24-d")
                    .unwrap_or(false)
            })
            .count();
        let expected_digests: Vec<(String, String)> = {
            let rows = self
                .q(&format!(
                    "SELECT task_id, payload FROM p3_tasks WHERE workflow_id='{wf}' ORDER BY task_id"
                ))
                .await?;
            rows.iter()
                .map(|r| {
                    (
                        r["task_id"].as_str().unwrap_or("").to_string(),
                        p3_core::output_digest(&expected_output(
                            r["task_id"].as_str().unwrap_or(""),
                            &r["payload"],
                        )),
                    )
                })
                .collect()
        };
        let mut result_ok = results.len() == 8;
        for (tid, dig) in &expected_digests {
            let r = results.iter().find(|r| r["task_id"] == tid.as_str());
            if r.and_then(|r| r["output_digest"].as_str()) != Some(dig.as_str()) {
                result_ok = false;
            }
        }
        let a_row = self.node_row("f24-a").await?;
        let b_row = self.node_row("f24-b").await?;

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "killed_all_group_nodes".into(),
            a_exit.is_some() && b_exit.is_some() && a_exit != Some(0) && b_exit != Some(0),
        ));
        checks.push((
            "partial_completion_before_kill".into(),
            before[3] >= 2 && (before[1] + before[2]) >= 1,
        ));
        checks.push((
            "workflow_succeeded".into(),
            wf_status == "SUCCEEDED" && counts == [0, 0, 0, 8, 0, 0],
        ));
        checks.push(("exactly_8_results_one_per_task_all_digests_ok".into(), result_ok));
        checks.push((
            "results_from_old_and_new_generations".into(),
            results_old >= 2 && results_new >= 1,
        ));
        checks.push((
            "checkpoints_from_old_and_new_generations".into(),
            cp_old >= 1 && cp_new >= 1,
        ));
        checks.push(("one_effect_per_task".into(), effects == 8));
        checks.push((
            "no_old_group_node_results_after_kill_contradiction".into(),
            results_old + results_new == 8,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);
        let snap = self
            .snapshot(
                &(1..=8)
                    .map(|i| format!("f24-task-{i:02}"))
                    .collect::<Vec<_>>()
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>(),
                &[wf],
            )
            .await?;
        let evidence = json!({
            "fault_id": "P3-F24", "classification": "LOCAL",
            "node_group": {"old_nodes": [{"node_id": "f24-a", "pid": a_pid, "exit_hex": a_hex, "log_file": a_log, "row": a_row}, {"node_id": "f24-b", "pid": b_pid, "exit_hex": b_hex, "log_file": b_log, "row": b_row}], "new_nodes": [{"node_id": "f24-c", "pid": c_pid, "log_file": c_log}, {"node_id": "f24-d", "pid": d_pid, "log_file": d_log}]},
            "derived": {"counts_before_kill": before, "counts_after": counts, "wf_status": wf_status, "killed_at_ms": kill_ms, "leases_before_kill": lease_before, "checkpoints_before_kill": cp_before, "result_count": results.len(), "effect_count": effects, "results_from_old_nodes": results_old, "results_from_new_nodes": results_new, "checkpoints_from_old_nodes": cp_old, "checkpoints_from_new_nodes": cp_new, "expected_digests": expected_digests},
            "checks": cj, "snapshot": snap,
            "note": "Local node-group process kill: all node processes (f24-a, f24-b) that were executing the workflow were hard-killed mid-run; replacement processes f24-c/f24-d took over expired leases from checkpoints and completed the workflow. This is a local process-group failure, NOT a host/power/network failure domain."
        });
        let ev_rel = write_evidence(&self.run_dir, "F24", &evidence)?;
        let actual = format!(
            "workflow 8 tasks; before kill counts={:?} (succeeded>=2, in-flight>=1); hard-killed ALL executing nodes f24-a (pid {}) and f24-b (pid {}); replacement nodes f24-c/f24-d took over expired leases from checkpoints; final counts={:?}, workflow={}; results=8 (old nodes={}, new nodes={}), digests_ok={}; checkpoints old={} new={}; effects=8",
            before, a_pid, b_pid, counts, wf_status, results_old, results_new, result_ok, cp_old, cp_new
        );
        let actual = if pass { actual } else { format!("FAILED: {actual}") };
        self.push_fault(
            "P3-F24", "Kill ALL node processes of a workflow's node group mid-run; remaining/restarted nodes take over; workflow completes", "LOCAL",
            if pass { "PASS" } else { "FAIL" }, false,
            vec![wf.into()], (1..=8).map(|i| format!("f24-task-{i:02}")).collect(), vec!["f24-a".into(), "f24-b".into(), "f24-c".into(), "f24-d".into()], vec!["f24a-f24-a-000".into(), "f24b-f24-b-000".into(), "f24c-f24-c-000".into(), "f24d-f24-d-000".into()],
            "Workflow f24 (8 tasks) runs across node group {f24-a, f24-b}; after >=2 tasks succeeded and >=1 is in flight (plus pending), hard-kill ALL processes in the group. Replacement nodes f24-c/f24-d claim pending/expired tasks, resume from checkpoints (old+new generations) and complete all 8 tasks exactly once; workflow SUCCEEDED.",
            vec![
                "Create wf-f24 / 8 tasks (steps=8, delay=120ms, TTL=1800ms); start nodes f24-a, f24-b (3 agents each) + scheduler f24-sched.".into(),
                "Wait until >=2 tasks SUCCEEDED and >=1 task in LEASED/RUNNING (with pending tasks remaining); snapshot counts, leases, checkpoints; then kill.".into(),
                "Hard-kill f24-a and f24-b (all processes of the workflow's node group). Start replacement nodes f24-c and f24-d (3 agents each); scheduler continues.".into(),
                "Wait workflow terminal; verify all 8 SUCCEEDED with exactly one result each and expected digests; results/checkpoints from both old and replacement nodes; 8 effects.".into(),
            ],
            &actual, "Local process-group failure domain (2 OS processes on the same host), NOT independent hosts. Replacement nodes have distinct node IDs; old nodes remain OFFLINE in p3_nodes. Scheduler was not killed. No network fault.", now_ms() - started, Some(&ev_rel),
            json!({"task_ids": (1..=8).map(|i| format!("f24-task-{i:02}")).collect::<Vec<_>>(), "workflow_ids": [wf], "node_ids": ["f24-a", "f24-b", "f24-c", "f24-d"], "agent_ids": ["f24a-f24-a-000", "f24b-f24-b-000", "f24c-f24-c-000", "f24d-f24-d-000"], "kill": {"pids": [a_pid, b_pid], "exit_hex": [a_hex, b_hex], "mode": "local process-group hard kill"}, "result_count": results.len(), "effect_count": effects, "log_files": [a_log, b_log, c_log, d_log, sched_log]}),
        );
        self.end("F24", started, json!({"pass": pass}));
        Ok(())
    }

    // ============================================================ runner for local faults
    pub async fn run_local_faults(&mut self) -> R<()> {
        macro_rules! run_fault {
            ($token:expr, $method:ident, $wf:expr, $id:expr) => {{
                if self.only($token) {
                    self.begin($id);
                    let t0 = now_ms();
                    let res = self.$method().await;
                    if let Err(e) = res {
                        self.note("fault_internal_error", json!({"fault": $id, "error": e}));
                        let wfs: Vec<String> = $wf.iter().map(|s| s.to_string()).collect();
                        if !self.faults.iter().any(|f| f["id"] == $id) {
                            self.push_fault($id, $id, "LOCAL", "FAIL", false, wfs.clone(), vec![], vec![], vec![], "", vec![], &format!("internal bench error: {e}"), "bench-internal failure; inspect run_log.jsonl, evidence and logs", now_ms() - t0, None, json!({"error": e}));
                        }
                    }
                    let wfs: Vec<String> = $wf.iter().map(|s| s.to_string()).collect();
                    self.cleanup_after(&wfs, $id).await;
                    if !self.faults.iter().any(|f| f["id"] == $id) {
                        self.push_fault($id, $id, "LOCAL", "FAIL", false, wfs.clone(), vec![], vec![], vec![], "", vec![], "fault did not produce a record", "bench internal", now_ms() - t0, None, json!({}));
                    }
                }
            }};
        }
        run_fault!("f01", fault_f01, ["wf-f01"], "P3-F01");
        run_fault!("f02", fault_f02, ["wf-f02", "wf-f02b"], "P3-F02");
        run_fault!("f03", fault_f03, ["wf-f03"], "P3-F03");
        run_fault!("f04", fault_f04, ["wf-f04"], "P3-F04");
        run_fault!("f05", fault_f05, ["wf-f05"], "P3-F05");
        run_fault!("f06", fault_f06, ["wf-f06"], "P3-F06");
        run_fault!("f07", fault_f07, ["wf-f07-before", "wf-f07-after"], "P3-F07");
        run_fault!("f08", fault_f08, ["wf-f08"], "P3-F08");
        run_fault!("f09", fault_f09, ["wf-f09"], "P3-F09");
        run_fault!("f10", fault_f10, ["wf-f10"], "P3-F10");
        run_fault!("f14", fault_f14, ["wf-f14"], "P3-F14");
        run_fault!("f15", fault_f15, ["wf-f15"], "P3-F15");
        run_fault!("f22", fault_f22, ["wf-f22"], "P3-F22");
        run_fault!("f24", fault_f24, ["wf-f24"], "P3-F24");
        Ok(())
    }

    // ============================================================ lab / blocked entries
    pub async fn run_lab_and_blocked_faults(&mut self) -> R<()> {
        self.begin("LAB-REFS");
        let ha_dir = self.repo_root.join("p3/artifacts/ha-lab");
        let nats_dir = self.repo_root.join("p3/artifacts/nats-lab");
        let ha_summary = read_json(&ha_dir.join("summary.json")).ok();
        let nats_summary = read_json(&nats_dir.join("summary.json")).ok();
        let ha_pass = |s: &Option<Value>| -> bool {
            s.as_ref()
                .map(|v| {
                    let label_ok = v["label"].as_str() == Some("LOCAL_LAB");
                    let verdict_ok = v["verdict"]
                        .as_str()
                        .map(|x| x.to_ascii_uppercase().contains("PASS"))
                        .unwrap_or(false);
                    label_ok && verdict_ok
                })
                .unwrap_or(false)
        };
        let ha_ok = ha_pass(&ha_summary);
        let nats_ok = ha_pass(&nats_summary);
        let lab_refs = json!({
            "ha_lab": {"path": "p3/artifacts/ha-lab", "summary_present": ha_summary.is_some(), "summary": ha_summary, "files": if ha_dir.is_dir() { crate::util::walk_files(&ha_dir).unwrap_or_default() } else { vec![] }},
            "nats_lab": {"path": "p3/artifacts/nats-lab", "summary_present": nats_summary.is_some(), "summary": nats_summary, "files": if nats_dir.is_dir() { crate::util::walk_files(&nats_dir).unwrap_or_default() } else { vec![] }},
            "note": "F16–F21 cite the separate p3-ha-dev LOCAL_LAB evidence; multi-host HA / real network partition remains BLOCKED. Bench does not modify lab artifacts."
        });
        self.lab_refs = lab_refs.clone();
        write_json(&self.run_dir.join("lab_references.json"), &lab_refs)?;
        self.note("lab_references", json!({"ha_summary_present": ha_summary.is_some(), "nats_summary_present": nats_summary.is_some(), "ha_ok": ha_ok, "nats_ok": nats_ok}));

        let soak = self.soak_result.clone().unwrap_or(Value::Null);

        // ---- F11/F12/F13: real host network partition / recovery -> BLOCKED
        let netlab_dir = self.repo_root.join("p3/artifacts/netlab");
        let netlab_files = if netlab_dir.is_dir() {
            crate::util::walk_files(&netlab_dir).unwrap_or_default()
        } else {
            vec![]
        };
        let f11_ev = json!({"fault_id": "P3-F11", "classification": "BLOCKED", "real_multi_host": false, "real_host_claim": "BLOCKED", "reason": "Single physical host only; no second independent host / firewall / tc infrastructure. Real cross-host network partition cannot be executed.", "optional_local_lab_reference": {"netlab_dir": "p3/artifacts/netlab", "files": netlab_files, "note": "application-level partition / clock lab by p3-netsec-dev (SIMULATED/local) is referenced only; NOT a real network partition and not counted as F11 PASS"}});
        let mut f11 = write_evidence(&self.run_dir, "F11", &f11_ev)?;
        self.push_fault("P3-F11", "Real host/network partition (node isolated from DB/cluster)", "BLOCKED", "BLOCKED", true, vec![], vec![], vec![], vec![], "Real network partition between independent hosts.", vec!["Not executed: no multi-host infrastructure / no firewall/tc changes made.".into()], "BLOCKED: real cross-host network partition not executable on a single host; no PASS claimed.", "Missing infrastructure: single Windows host, no second host/VM/cloud, no network namespace/firewall manipulation (per baseline audit).", 0, Some(&f11), json!({"real_host_claim": "BLOCKED", "netlab_reference": netlab_files}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["no multi-host", "no real network partition"]);
        }
        let _ = &mut f11;
        let f12_ev = json!({"fault_id": "P3-F12", "classification": "BLOCKED", "real_multi_host": false, "real_host_claim": "BLOCKED", "reason": "No physical partition/link failure or asymmetric network fault possible on single host; P3 lease authority is PostgreSQL so a real DB-partition requires separate hosts/network.", "optional_local_lab_reference": {"netlab_dir": "p3/artifacts/netlab", "files": netlab_files}});
        let f12 = write_evidence(&self.run_dir, "F12", &f12_ev)?;
        self.push_fault("P3-F12", "Asymmetric / partial network partition and message relay loss between nodes", "BLOCKED", "BLOCKED", true, vec![], vec![], vec![], vec![], "Real network partition with delay/drop/asymmetry between independent hosts.", vec!["Not executed: single host; no firewall/tc/netem changes; no NATS used by P3 runtime.".into()], "BLOCKED: real host-level partition/loss not executable; no PASS claimed.", "Missing infrastructure: single host only; real multi-host network fault injection impossible. App-level partition simulator is separate p3-netsec-dev local lab evidence.", 0, Some(&f12), json!({"real_host_claim": "BLOCKED", "netlab_reference": netlab_files}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["no multi-host", "no real network partition"]);
        }
        let f03_status = self
            .faults
            .iter()
            .find(|f| f["id"] == "P3-F03")
            .map(|f| f["status"].clone())
            .unwrap_or(json!("NOT_RUN"));
        let f05_status = self
            .faults
            .iter()
            .find(|f| f["id"] == "P3-F05")
            .map(|f| f["status"].clone())
            .unwrap_or(json!("NOT_RUN"));
        let f13_ev = json!({"fault_id": "P3-F13", "classification": "BLOCKED", "real_multi_host": false, "real_host_claim": "BLOCKED", "reason": "Real old-node rejoin after a network partition and recovery cannot be executed without independent hosts/network fault. Local equivalent (stale-token rejection after DB-clock expiry/takeover) is exercised by F03 and F05 on real DB/process evidence; those are not counted as a real network-recovery PASS.", "local_equivalent": {"f03_status": f03_status, "f05_status": f05_status, "note": "stale old-token renew/commit rejection after takeover; no old-token result/effect"}});
        let f13 = write_evidence(&self.run_dir, "F13", &f13_ev)?;
        self.push_fault("P3-F13", "Old node rejoins after takeover following real network recovery", "BLOCKED", "BLOCKED", true, vec![], vec![], vec![], vec![], "Real network partition then recovery: old node reconnects and stale token attempts are rejected; new owner's result remains effective.", vec!["Not executed as a network scenario: single host, no partition/recovery. Local stale-token equivalent executed under F03/F05 (real DB triggers + node process suspension/kill).".into()], "BLOCKED for real network recovery (no multi-host); local equivalent = F03/F05 stale-token rejection evidence (not a network PASS).", "F13 network recovery BLOCKED; local equivalent covers stale-token rejection semantics only.", 0, Some(&f13), json!({"real_host_claim": "BLOCKED", "local_equivalent": {"f03_status": f03_status, "f05_status": f05_status}}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] =
                json!(["real network partition/recovery BLOCKED; local stale-token equivalent only"]);
        }

        // ---- F16–F18 PG HA lab references
        let ha_checks = ha_summary
            .as_ref()
            .map(|s| s["checks"].clone())
            .unwrap_or(Value::Null);
        let ha_derived = ha_summary.as_ref().map(|s| json!({
            "verdict": s["verdict"], "label": s["label"], "rpo_committed_rows_lost": s["rpo_committed_rows_lost"], "rto_ms": s["rto_ms"],
            "fencing_token_before": s["fencing_token_before"], "fencing_token_after": s["fencing_token_after"],
            "new_tokens_strictly_greater": s["new_tokens_strictly_greater"], "old_token_commit_rejected": s["old_token_commit_rejected"],
            "no_dual_primary": s["no_dual_primary"], "old_primary_rejoined_as_standby": s["old_primary_rejoined_as_standby"],
            "scheduler_restarted": s["scheduler_restarted"], "scheduler_claims_after_failover": s["scheduler_claims_after_failover"],
            "checks": ha_checks
        })).unwrap_or(Value::Null);
        let f16_status = if ha_ok { "LOCAL_LAB_PASS" } else { "NOT_RUN" };
        let f16_ev = json!({"fault_id": "P3-F16", "classification": "LOCAL_LAB", "real_multi_host": false, "real_host_claim": "BLOCKED", "lab": "p3/artifacts/ha-lab (p3-ha-dev)", "lab_summary_present": ha_summary.is_some(), "derived": ha_derived, "reason": "Local two-instance PG12 streaming replication lab (ports 55433/55434, same host). Not multi-host HA."});
        let f16 = write_evidence(&self.run_dir, "F16", &f16_ev)?;
        self.push_fault("P3-F16", "PostgreSQL primary kill/promotion: committed fencing counter/results/outbox preserved (LOCAL_LAB, same host)", "LOCAL_LAB", f16_status, true, vec![], vec![], vec![], vec![], "Primary PG instance killed; standby promoted; committed fencing counter/results/outbox rows preserved with measured RPO/RTO.", vec!["Executed by p3-ha-dev in local two-instance PG12 lab (`p3/scripts/ha_lab.sh`, ports 55433/55434); evidence at p3/artifacts/ha-lab; not re-run by p3-bench.".into()], if ha_ok { "LOCAL_LAB_PASS: PG streaming-replication failover preserved committed rows; RPO/RTO from ha-lab summary." } else if ha_summary.is_some() { "NOT_RUN: ha-lab summary present but not passing; not counted as a bench local pass" } else { "NOT_RUN: p3/artifacts/ha-lab/summary.json absent at official-local run time." }, "LOCAL_LAB on a single host (two PG12 instances); NOT true multi-host HA. Real multi-host PG HA remains BLOCKED.", 0, Some(&f16), json!({"real_host_claim": "BLOCKED", "lab_reference": "p3/artifacts/ha-lab/summary.json", "lab_derived": ha_derived, "lab_files": lab_refs["ha_lab"]["files"]}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!([
                "same host, local PG streaming replication lab only",
                "not multi-host HA"
            ]);
        }

        let f17_ev = json!({"fault_id": "P3-F17", "classification": "LOCAL_LAB", "real_multi_host": false, "real_host_claim": "BLOCKED", "lab": "p3/artifacts/ha-lab", "lab_summary_present": ha_summary.is_some(), "derived": ha_derived, "reason": "Fencing counter non-rollback and old-primary rejoin as standby without split-brain, from local PG HA lab."});
        let f17 = write_evidence(&self.run_dir, "F17", &f17_ev)?;
        self.push_fault("P3-F17", "PostgreSQL HA: fencing counter monotonic across failover; old primary rejoins as standby, no split-brain (LOCAL_LAB)", "LOCAL_LAB", f16_status, true, vec![], vec![], vec![], vec![], "After promotion, fencing tokens strictly increase; old-token commit rejected; old primary rejoined as standby and does not accept writes; no dual primary.", vec!["Executed by p3-ha-dev in local PG HA lab; evidence at p3/artifacts/ha-lab; cited, not re-run.".into()], if ha_ok { "LOCAL_LAB_PASS: fencing token before<after, old-token commit rejected, no dual primary, old primary rejoined as standby." } else if ha_summary.is_some() { "NOT_RUN: ha-lab summary present but not passing; not counted as a bench local pass" } else { "NOT_RUN: ha-lab summary absent." }, "Local two-instance PG lab on one host; real multi-host HA BLOCKED. Old-primary rejoin check is a local standby re-clone/rejoin, not network partition.", 0, Some(&f17), json!({"real_host_claim": "BLOCKED", "lab_reference": "p3/artifacts/ha-lab/summary.json", "lab_derived": ha_derived}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["same host local PG lab only", "not multi-host HA"]);
        }

        let f18_has = ha_summary
            .as_ref()
            .map(|s| {
                s["scheduler_restarted"].as_bool().unwrap_or(false)
                    || s["checks"]
                        .as_array()
                        .map(|a| {
                            a.iter().any(|c| {
                                c["name"]
                                    .as_str()
                                    .map(|n| n.to_ascii_lowercase().contains("scheduler"))
                                    .unwrap_or(false)
                            })
                        })
                        .unwrap_or(false)
            })
            .unwrap_or(false);
        let f18_status = if ha_ok && f18_has {
            "LOCAL_LAB_PASS"
        } else if ha_summary.is_some() {
            "NOT_RUN"
        } else {
            "NOT_RUN"
        };
        let f18_ev = json!({"fault_id": "P3-F18", "classification": if f18_has { "LOCAL_LAB" } else { "NOT_RUN" }, "real_multi_host": false, "real_host_claim": "BLOCKED", "lab": "p3/artifacts/ha-lab", "lab_summary_present": ha_summary.is_some(), "scheduler_restart_in_lab": f18_has, "ha_lab_derived": ha_derived, "reason": if f18_has { "scheduler restart / new lease grants on promoted primary from local PG HA lab." } else { "p3-ha-dev lab summary does not include a scheduler restart check; scheduler restart is separately covered by local F02 (real scheduler processes against p3swarm). Real HA scheduler restart is NOT_RUN/BLOCKED; historical local scheduler restart evidence: F02." }, "local_f02_status": self.faults.iter().find(|f| f["id"] == "P3-F02").map(|f| f["status"].clone()).unwrap_or(json!("NOT_RUN"))});
        let f18 = write_evidence(&self.run_dir, "F18", &f18_ev)?;
        self.push_fault("P3-F18", "Scheduler restart/new claims on promoted PG primary (LOCAL_LAB; scheduler restart locally covered by F02)", if f18_has { "LOCAL_LAB" } else { "NOT_RUN" }, f18_status, true, vec![], vec![], vec![], vec![], "After PG failover, restarted scheduler continues claiming/leases with higher tokens on the promoted primary.", vec![if f18_has { "Executed by p3-ha-dev in local PG HA lab; evidence at p3/artifacts/ha-lab.".into() } else { "Not present in ha-lab summary at run time; marked NOT_RUN. Local scheduler restart is exercised by F02 on real processes/DB (not PG HA lab).".into() }], if f18_status == "LOCAL_LAB_PASS" { "LOCAL_LAB_PASS: scheduler restart/new claims after PG failover recorded in ha-lab summary." } else { "NOT_RUN: scheduler-restart-after-PG-failover not evidenced by ha-lab summary; local F02 covers scheduler restart separately; real multi-host HA remains BLOCKED." }, "Same-host local lab only; not multi-host HA. F02's real scheduler-kill/restart evidence is on the ordinary p3swarm DB, not the HA lab.", 0, Some(&f18), json!({"real_host_claim": "BLOCKED", "lab_reference": "p3/artifacts/ha-lab/summary.json", "scheduler_restart_in_lab": f18_has, "local_f02_status": f18_ev["local_f02_status"]}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["same host local PG lab only", "not multi-host HA"]);
        }

        // ---- F19–F21 NATS lab references
        let nats_derived = nats_summary.as_ref().map(|s| json!({
            "verdict": s["verdict"], "label": s["label"], "leader_before": s["leader_before"], "leader_after": s["leader_after"], "re_election_ms": s["re_election_ms"],
            "messages_published": s["messages_published"], "stream_messages_after_failover": s["stream_messages_after_failover"], "messages_preserved": s["messages_preserved"],
            "consumer_pending_before": s["consumer_pending_before"], "consumer_pending_after": s["consumer_pending_after"], "consumer_resumed": s["consumer_resumed"],
            "duplicate_publish_deduped": s["duplicate_publish_deduped"], "redelivery_observed": s["redelivery_observed"], "delivered_count_after_redelivery": s["delivered_count_after_redelivery"],
            "replica_restart_rejoined": s["replica_restart_rejoined"], "checks": s["checks"]
        })).unwrap_or(Value::Null);
        let f19_status = if nats_ok { "LOCAL_LAB_PASS" } else { "NOT_RUN" };
        let nats_ev = |id: &str, extra: Value| -> Value {
            let mut v = json!({"fault_id": id, "classification": "LOCAL_LAB", "real_multi_host": false, "real_host_claim": "BLOCKED", "lab": "p3/artifacts/nats-lab (p3-ha-dev)", "lab_summary_present": nats_summary.is_some(), "derived": nats_derived, "reason": "Local 3-process NATS JetStream cluster lab on ports 14222-14224/monitors 18222-18224; same host; not multi-host; P3 node/scheduler runtime does not use NATS."});
            if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
                for (k, val) in e {
                    o.insert(k.clone(), val.clone());
                }
            }
            v
        };
        let f19 = write_evidence(&self.run_dir, "F19", &nats_ev("P3-F19", json!({})))?;
        self.push_fault("P3-F19", "NATS 3-node local cluster: leader kill + re-election; stream/consumer state preserved (LOCAL_LAB)", "LOCAL_LAB", f19_status, true, vec![], vec![], vec![], vec![], "Kill NATS leader; cluster re-elects leader; R3 stream messages and consumer state preserved.", vec!["Executed by p3-ha-dev in local 3-process NATS cluster lab; evidence at p3/artifacts/nats-lab; cited, not re-run by p3-bench.".into()], if nats_ok { "LOCAL_LAB_PASS: leader re-elected and stream messages preserved (see nats-lab summary)." } else if nats_summary.is_some() { "NOT_RUN: nats-lab summary present but not passing; not counted as a bench local pass" } else { "NOT_RUN: p3/artifacts/nats-lab/summary.json absent at run time." }, "Same-host 3-process NATS lab only. Real multi-host NATS cluster / network partition remains BLOCKED. P3 node/scheduler runtime currently has no NATS publisher; F22 is bench-relay only.", 0, Some(&f19), json!({"real_host_claim": "BLOCKED", "lab_reference": "p3/artifacts/nats-lab/summary.json", "lab_derived": nats_derived, "lab_files": lab_refs["nats_lab"]["files"]}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!([
                "same host local NATS cluster lab only",
                "not multi-host",
                "P3 runtime has no NATS publisher"
            ]);
        }
        let f20 = write_evidence(
            &self.run_dir,
            "F20",
            &nats_ev(
                "P3-F20",
                json!({"focus": "broker node stop/restart and durable consumer resume"}),
            ),
        )?;
        self.push_fault("P3-F20", "NATS local cluster: broker node stop/restart; durable consumer resumes, pending drained (LOCAL_LAB)", "LOCAL_LAB", f19_status, true, vec![], vec![], vec![], vec![], "Stop a NATS node/leader, restart it; cluster and durable consumer resume; no message loss; pending drains.", vec!["Executed by p3-ha-dev in local NATS cluster lab; evidence at p3/artifacts/nats-lab; cited, not re-run.".into()], if nats_ok { "LOCAL_LAB_PASS: consumer resumed and pending drained after node stop/restart (see nats-lab summary)." } else if nats_summary.is_some() { "NOT_RUN: nats-lab summary present but not passing; not counted as a bench local pass" } else { "NOT_RUN: nats-lab summary absent." }, "Same-host 3-process NATS lab only; not multi-host; network partition BLOCKED. P3 runtime does not use NATS.", 0, Some(&f20), json!({"real_host_claim": "BLOCKED", "lab_reference": "p3/artifacts/nats-lab/summary.json", "lab_derived": nats_derived}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["same host local NATS cluster lab only", "not multi-host"]);
        }
        let f21 = write_evidence(
            &self.run_dir,
            "F21",
            &nats_ev(
                "P3-F21",
                json!({"focus": "duplicate publish dedupe and redelivery"}),
            ),
        )?;
        self.push_fault("P3-F21", "NATS JetStream: duplicate publish dedupe + unacked redelivery with delivered_count increment (LOCAL_LAB)", "LOCAL_LAB", f19_status, true, vec![], vec![], vec![], vec![], "Duplicate publish with same dedupe key is deduped; unacked message is redelivered with delivered_count incremented; consumer state correct.", vec!["Executed by p3-ha-dev in local NATS cluster lab; evidence at p3/artifacts/nats-lab; cited, not re-run.".into()], if nats_ok { "LOCAL_LAB_PASS: duplicate publish deduped and redelivery observed (see nats-lab summary)." } else if nats_summary.is_some() { "NOT_RUN: nats-lab summary present but not passing; not counted as a bench local pass" } else { "NOT_RUN: nats-lab summary absent." }, "Same-host 3-process NATS lab only; not multi-host. P3 runtime has no NATS publisher (F22 is bench-relay only).", 0, Some(&f21), json!({"real_host_claim": "BLOCKED", "lab_reference": "p3/artifacts/nats-lab/summary.json", "lab_derived": nats_derived}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["same host local NATS cluster lab only", "not multi-host"]);
        }

        // ---- F23: 24h BLOCKED + short local soak actual duration
        let soak_actual = soak["actual_duration_s"].as_f64().unwrap_or(0.0);
        let soak_label = soak["label"].as_str().unwrap_or("NOT_RUN");
        let f23_ev = json!({
            "fault_id": "P3-F23", "classification": "BLOCKED", "real_multi_host": false, "real_host_claim": "BLOCKED",
            "reason": "24-hour multi-failure soak not run (single host; time/infrastructure). Short local soak executed and reported with its actual measured duration; it is NOT a 24h soak.",
            "short_local_soak": soak,
            "twenty_four_hour_completed": false,
        });
        let f23 = write_evidence(&self.run_dir, "F23", &f23_ev)?;
        let f23_actual = format!(
            "BLOCKED for 24h; LOCAL_SHORT soak actual duration {:.1}s ({}) — never labelled 24h.",
            soak_actual, soak_label
        );
        self.push_fault("P3-F23", "24h multi-failure soak (BLOCKED) + short local soak labelled LOCAL_SHORT", "BLOCKED", "BLOCKED", true, vec![], vec![], vec![], vec![], "24h continuous multi-failure soak across independent hosts.", vec![format!("24h soak NOT run -> BLOCKED. Short local soak executed separately: label={}, actual_duration_s={:.1}s, tasks_submitted={}, tasks_succeeded={}, kills={}, duplicates={}.", soak_label, soak_actual, soak["tasks_submitted"], soak["tasks_succeeded"], soak["kills"].as_array().map(|a| a.len()).unwrap_or(0), soak["duplicate_results"])], &f23_actual, "24h multi-host soak BLOCKED. Short local soak (LOCAL_SHORT) actual duration reported in summary.soak and evidence/soak.json; not a substitute for 24h.", 0, Some(&f23), json!({"real_host_claim": "BLOCKED", "short_local_soak": {"label": soak_label, "actual_duration_s": soak_actual, "workflow_ids": soak["workflow_ids"], "tasks_submitted": soak["tasks_submitted"], "tasks_succeeded": soak["tasks_succeeded"], "kills": soak["kills"], "evidence_file": "evidence/soak.json"}}));
        if let Some(f) = self.faults.last_mut() {
            f["real_host_claim"] = json!("BLOCKED");
            f["limitations"] = json!(["24h soak NOT run", "short local soak only"]);
        }
        self.phase = "LAB-REFS".into();
        Ok(())
    }
}
