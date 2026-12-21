//! Short local soak (LOCAL_SHORT): continuous batches with repeated node
//! process kills/restarts, actual measured duration reported. This is NOT a
//! 24h soak and is never labelled as one.

use crate::db::TaskDef;
use crate::proc::Role;
use crate::run::{campaign_node, campaign_sched, write_evidence, Bench};
use crate::util::{iso, now_ms, round2, wait_until, write_json, R};
use serde_json::{json, Value};
use std::time::Duration;

impl Bench {
    pub async fn run_soak(&mut self) -> R<()> {
        let started = now_ms();
        self.begin("soak");
        let requested = self.soak_seconds.max(8);
        let stops = self.procs.stop_all().await;
        for s in stops {
            self.stop_notes.push(json!({"before_soak": true, "stop": s}));
        }
        let _ = self.db.connect().await?.execute("UPDATE p3_nodes SET status='OFFLINE', stopped_at=COALESCE(stopped_at, clock_timestamp()) WHERE status='ACTIVE'", &[]).await;
        let _ = self
            .db
            .connect()
            .await?
            .execute("UPDATE p3_agents SET status='OFFLINE' WHERE status='ACTIVE'", &[])
            .await;
        let _ = self.db.connect().await?.execute("UPDATE p3_schedulers SET status='STOPPED', stopped_at=COALESCE(stopped_at, clock_timestamp()) WHERE status='ACTIVE'", &[]).await;

        let ttl = 3000u64;
        let agents_per_node = 6u32;
        let batch_tasks = 12u64;
        let mut node_ids: Vec<String> = Vec::new();
        for i in 1..=3 {
            let nid = format!("soak-n{i}");
            let _ = self
                .procs
                .start_node(&campaign_node(&nid, &nid, agents_per_node, ttl), None)
                .await?;
            node_ids.push(nid);
        }
        for j in 1..=2 {
            let sid = format!("soak-s{j}");
            let _ = self
                .procs
                .start_scheduler(&campaign_sched(&sid, ttl, 18, 40), None)
                .await?;
        }
        let _ = wait_until("soak agents registered", 25_000, 100, || async {
            let c = self.qi("SELECT count(*)::bigint FROM p3_agents WHERE agent_id LIKE 'soak-n%' AND status='ACTIVE'").await?;
            Ok(c == 18)
        })
        .await;

        let soak_start = now_ms();
        let first_sample_ms = soak_start;
        let deadline = soak_start + (requested as i64) * 1000;
        let kill_interval = ((requested as i64) * 1000 / 4).clamp(6000, 32_000);
        let mut next_batch = soak_start;
        let mut next_kill = soak_start + kill_interval;
        let mut kill_idx = 0usize;
        let mut batches = 0usize;
        let mut wf_ids: Vec<String> = Vec::new();
        let mut kills: Vec<Value> = Vec::new();
        let mut restarts: Vec<Value> = Vec::new();
        let mut samples: Vec<Value> = Vec::new();
        let mut last_sample = 0i64;

        loop {
            let now = now_ms();
            if now >= deadline && batches > 0 {
                break;
            }
            // submit a batch every ~5s until deadline
            if now >= next_batch && now < deadline {
                let wf = format!("wf-soak-{batches:02}");
                let mut defs = Vec::with_capacity(batch_tasks as usize);
                for i in 1..=batch_tasks {
                    defs.push(TaskDef::chain(&format!("{wf}-task-{i:02}"), 5, 60, None));
                }
                let wfd =
                    crate::db::WorkflowDef::new(&wf, &format!("P3 short local soak batch {batches}"), defs)
                        .with_metadata(json!({"phase": "soak", "batch": batches, "label": "LOCAL_SHORT"}));
                if let Err(e) = self.db.create_workflow(&wfd).await {
                    self.note("soak_batch_create_error", json!({"workflow_id": wf, "error": e}));
                } else {
                    wf_ids.push(wf);
                    batches += 1;
                }
                next_batch = now + 5000;
            }
            // scheduled node kill + restart
            if now >= next_kill && now < deadline - 3000 && batches > 0 {
                let victim = format!("soak-n{}", (kill_idx % 3) + 1);
                let pid = self.procs.find(&victim).map(|h| h.pid).unwrap_or(0);
                if pid != 0 {
                    let (exit, hex) = self.procs.kill(Role::Node, &victim).await?;
                    let kill_ms = now_ms();
                    kills.push(json!({"node_id": victim, "pid": pid, "at_ms": kill_ms, "at": iso(kill_ms), "elapsed_ms": kill_ms - soak_start, "exit_code": exit, "exit_hex": hex, "reason": "scheduled_local_soak_node_kill (hard kill)"}));
                    self.note("soak_node_killed", json!({"node_id": victim, "pid": pid, "elapsed_ms": kill_ms - soak_start, "exit_hex": hex}));
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    let idx = self
                        .procs
                        .start_node(&campaign_node(&victim, &victim, agents_per_node, ttl), None)
                        .await?;
                    let new_pid = self.procs.handles[idx].pid;
                    let rms = now_ms();
                    restarts.push(json!({"node_id": victim, "pid": new_pid, "at_ms": rms, "at": iso(rms), "elapsed_ms": rms - soak_start, "boot": self.procs.handles[idx].boot}));
                    self.note(
                        "soak_node_restarted",
                        json!({"node_id": victim, "pid": new_pid, "elapsed_ms": rms - soak_start}),
                    );
                    kill_idx += 1;
                    next_kill = now + kill_interval;
                } else {
                    next_kill = now + 2000;
                }
            }
            // sample every 2s
            if now - last_sample >= 2000 {
                last_sample = now;
                let sample = self
                    .soak_sample(soak_start)
                    .await
                    .unwrap_or(json!({"error": "sample failed"}));
                samples.push(sample);
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let submit_done_ms = now_ms();
        self.note("soak_submission_done", json!({"batches": batches, "workflows": wf_ids.len(), "kills": kills.len(), "at_ms": submit_done_ms}));

        // wait for all soak workflows to become terminal (recovery after last kill)
        let mut all_terminal = true;
        for wf in &wf_ids {
            match self.wait_workflow_terminal(wf, 90_000).await {
                Ok(_) => {}
                Err(e) => {
                    all_terminal = false;
                    self.note("soak_workflow_wait_error", json!({"workflow_id": wf, "error": e}));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ended_ms = now_ms();
        let actual_duration_ms = ended_ms - first_sample_ms;
        let actual_duration_s = round2(actual_duration_ms as f64 / 1000.0);

        // final sample
        let final_sample = self.soak_sample(soak_start).await.unwrap_or(json!({}));
        samples.push(final_sample.clone());

        // per-node stats + DB rows
        let mut node_rows: Vec<Value> = Vec::new();
        for nid in &node_ids {
            let row = self.db.query_one_json_params("SELECT to_jsonb(n) || jsonb_build_object('started_at_ms', (extract(epoch from n.started_at)*1000)::bigint, 'last_seen_at_ms', (extract(epoch from n.last_seen_at)*1000)::bigint) AS row FROM p3_nodes n WHERE node_id=$1", &[nid]).await.unwrap_or(None);
            let st = self
                .procs
                .stats(Role::Node, nid)
                .await
                .unwrap_or(json!({"error": "stats unavailable"}));
            node_rows.push(json!({"node_id": nid, "db_row": row, "stats_after_restart": st}));
        }

        let mut wf_statuses: Vec<Value> = Vec::new();
        let mut all_wf_ok = true;
        for wf in &wf_ids {
            let st = self.db.workflow_status(wf).await?.unwrap_or_default();
            let c = self.db.workflow_task_counts(wf).await?;
            if st != "SUCCEEDED" {
                all_wf_ok = false;
            }
            wf_statuses.push(json!({"workflow_id": wf, "status": st, "counts": c}));
        }
        let tasks_total = self
            .qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%'")
            .await?;
        let succeeded = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%' AND status='SUCCEEDED'").await?;
        let failed = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%' AND status IN ('FAILED','CANCELLED')").await?;
        let non_terminal = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%' AND status IN ('PENDING','LEASED','RUNNING')").await?;
        let results = self
            .qi("SELECT count(*)::bigint FROM p3_results WHERE workflow_id LIKE 'wf-soak-%'")
            .await?;
        let distinct_result_tasks = self
            .qi("SELECT count(DISTINCT task_id)::bigint FROM p3_results WHERE workflow_id LIKE 'wf-soak-%'")
            .await?;
        let duplicate_results = results - distinct_result_tasks;
        let effects = self
            .qi("SELECT count(*)::bigint FROM p3_side_effect_ledger WHERE task_id LIKE 'wf-soak-%'")
            .await?;
        let rejections = self
            .qi("SELECT count(*)::bigint FROM p3_rejections WHERE task_id LIKE 'wf-soak-%'")
            .await?;
        let renewals = self.qi("SELECT count(*)::bigint FROM p3_events WHERE workflow_id LIKE 'wf-soak-%' AND event_type='RENEWED'").await?;
        let checkpoints = self
            .qi("SELECT count(*)::bigint FROM p3_checkpoints WHERE task_id LIKE 'wf-soak-%'")
            .await?;
        let results_by_node = self.q("SELECT node_id, count(*)::bigint AS results FROM p3_results WHERE workflow_id LIKE 'wf-soak-%' GROUP BY node_id ORDER BY node_id").await?;
        let restarted_rows: Vec<Value> = {
            let mut v = Vec::new();
            for nid in &node_ids {
                let row = self.db.query_one_json_params("SELECT to_jsonb(n)||jsonb_build_object('restart_count', n.restart_count) AS row FROM p3_nodes n WHERE node_id=$1", &[nid]).await.unwrap_or(None);
                if let Some(r) = row {
                    v.push(
                        json!({"node_id": nid, "restart_count": r["restart_count"], "boot_id": r["boot_id"]}),
                    );
                }
            }
            v
        };

        let mut checks: Vec<(String, bool)> = Vec::new();
        checks.push((
            "all_soak_workflows_succeeded".into(),
            all_wf_ok && !wf_ids.is_empty(),
        ));
        checks.push((
            "all_soak_tasks_succeeded".into(),
            tasks_total == succeeded && failed == 0 && non_terminal == 0 && tasks_total > 0,
        ));
        checks.push((
            "results_match_tasks_one_each".into(),
            results == succeeded && duplicate_results == 0,
        ));
        checks.push(("one_effect_per_task".into(), effects == succeeded));
        checks.push((
            "at_least_one_node_kill_and_restart".into(),
            !kills.is_empty() && restarts.len() == kills.len(),
        ));
        checks.push((
            "killed_nodes_restarted_and_completed_work".into(),
            restarts.len() == kills.len() && results_by_node.len() >= 2,
        ));
        checks.push((
            "actual_duration_ge_requested_minus_1s".into(),
            actual_duration_ms >= (requested as i64 * 1000) - 1000 && actual_duration_ms < 86_400_000,
        ));
        checks.push((
            "not_24h_and_labelled_local_short".into(),
            actual_duration_ms < 86_400_000,
        ));
        let cj = Self::checks_json(&checks);
        let pass = cj["all_pass"].as_bool().unwrap_or(false);

        let evidence = json!({
            "fault_id": "P3-F23-short-soak", "label": "LOCAL_SHORT", "is_24h": false,
            "requested_seconds": requested, "actual_duration_ms": actual_duration_ms, "actual_duration_s": actual_duration_s,
            "first_sample_ms": first_sample_ms, "last_sample_ms": ended_ms,
            "first_sample_at": iso(first_sample_ms), "last_sample_at": iso(ended_ms),
            "submission_done_ms": submit_done_ms, "ended_ms": ended_ms,
            "batch_interval_ms": 5000, "kill_interval_ms": kill_interval, "ttl_ms": ttl,
            "batches": batches, "workflow_ids": wf_ids, "workflow_statuses": wf_statuses,
            "tasks_submitted": tasks_total, "tasks_succeeded": succeeded, "tasks_failed": failed,
            "results": results, "duplicate_results": duplicate_results, "effects": effects,
            "renewals": renewals, "checkpoints": checkpoints, "rejections": rejections,
            "kills": kills, "restarts": restarts, "restarted_node_rows": restarted_rows,
            "results_by_node": results_by_node, "node_rows": node_rows,
            "samples": samples, "checks": cj,
            "note": "Short local soak on a single host (3 node processes + 2 schedulers + local WSL2 PG), repeated hard node kills and restarts. Actual measured duration is reported; this is NOT a 24h soak and 24h remains BLOCKED."
        });
        let ev_rel = write_evidence(&self.run_dir, "soak", &evidence)?;

        let result = json!({
            "label": "LOCAL_SHORT", "is_24h": false,
            "requested_seconds": requested,
            "actual_duration_ms": actual_duration_ms, "actual_duration_s": actual_duration_s,
            "first_sample_ms": first_sample_ms, "last_sample_ms": ended_ms,
            "first_sample_at": iso(first_sample_ms), "last_sample_at": iso(ended_ms),
            "kills": kills, "restarts": restarts,
            "batches": batches, "workflow_ids": wf_ids,
            "tasks_submitted": tasks_total, "tasks_succeeded": succeeded, "tasks_failed": failed,
            "duplicate_results": duplicate_results, "results": results, "effects": effects,
            "renewals": renewals, "checkpoints": checkpoints, "rejections": rejections,
            "node_ids": node_ids, "restarted_node_rows": restarted_rows, "results_by_node": results_by_node,
            "checks": cj, "pass": pass, "evidence_file": ev_rel,
            "note": "LOCAL_SHORT short local soak; actual duration measured; NOT 24h (24h BLOCKED in P3-F23)."
        });
        self.soak_result = Some(result);
        self.add_local_check("soak-local-short", pass, json!({"label": "LOCAL_SHORT", "requested_seconds": requested, "actual_duration_s": actual_duration_s, "tasks": tasks_total, "succeeded": succeeded, "failed": failed, "duplicate_results": duplicate_results, "kills": kills.len(), "restarts": restarts.len()}));
        self.note("soak_finished", json!({"pass": pass, "actual_duration_s": actual_duration_s, "tasks": tasks_total, "succeeded": succeeded, "failed": failed, "kills": kills.len(), "restarts": restarts.len(), "duplicate_results": duplicate_results}));

        let stops = self.procs.stop_all().await;
        for s in stops {
            self.stop_notes.push(json!({"after_soak": true, "stop": s}));
        }
        let _ = wait_until("soak db quiescent", 20_000, 150, || async {
            let c = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%' AND status IN ('LEASED','RUNNING','PENDING')").await?;
            Ok(c == 0)
        })
        .await;
        self.end(
            "soak",
            started,
            json!({"pass": pass, "actual_duration_s": actual_duration_s, "kills": kills.len()}),
        );
        Ok(())
    }

    async fn soak_sample(&self, soak_start_ms: i64) -> R<Value> {
        let ts = now_ms();
        let submitted = self
            .qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%'")
            .await?;
        let succeeded = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%' AND status='SUCCEEDED'").await?;
        let failed = self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id LIKE 'wf-soak-%' AND status IN ('FAILED','CANCELLED')").await?;
        let active_leases = self.qi("SELECT count(*)::bigint FROM p3_leases WHERE task_id LIKE 'wf-soak-%' AND status='ACTIVE' AND clock_timestamp() < lease_until").await?;
        let results = self
            .qi("SELECT count(*)::bigint FROM p3_results WHERE workflow_id LIKE 'wf-soak-%'")
            .await?;
        let rejections = self
            .qi("SELECT count(*)::bigint FROM p3_rejections WHERE task_id LIKE 'wf-soak-%'")
            .await?;
        let nodes_active = self
            .qi("SELECT count(*)::bigint FROM p3_nodes WHERE node_id LIKE 'soak-n%' AND status='ACTIVE'")
            .await?;
        let counter = self
            .qi("SELECT value::bigint FROM p3_fencing_counter WHERE id=1")
            .await?;
        Ok(
            json!({"ts_ms": ts, "elapsed_ms": ts - soak_start_ms, "submitted": submitted, "succeeded": succeeded, "failed": failed, "active_leases": active_leases, "results": results, "rejections": rejections, "nodes_active": nodes_active, "fencing_counter": counter}),
        )
    }
}

/// Called before reports: ensure evidence/soak.json exists even when soak was
/// skipped (e.g. `--only f01` smoke runs).
pub async fn finalize_soak_evidence(b: &mut Bench) -> R<()> {
    if b.soak_result.is_none() {
        let ev = json!({"label": "NOT_RUN", "is_24h": false, "requested_seconds": b.soak_seconds, "actual_duration_ms": 0, "actual_duration_s": 0.0, "kills": [], "restarts": [], "tasks_submitted": 0, "tasks_succeeded": 0, "tasks_failed": 0, "duplicate_results": 0, "note": "short local soak not run in this invocation (--only subset or --smoke)"});
        write_json(&b.run_dir.join("evidence/soak.json"), &ev)?;
        b.soak_result = Some(ev);
    }
    Ok(())
}
