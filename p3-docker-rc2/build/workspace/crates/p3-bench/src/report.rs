//! Final reports: outbox flush, global consistency checks, summary.json/.md,
//! fault_injection.json/.md, baseline re-verification.

use crate::run::Bench;
use crate::util::{iso, now_ms, round2, walk_files, write_json, write_text, R};
use p3_core::sha256_value;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

const LOCAL_FAULT_IDS: [&str; 14] = [
    "P3-F01", "P3-F02", "P3-F03", "P3-F04", "P3-F05", "P3-F06", "P3-F07", "P3-F08", "P3-F09", "P3-F10",
    "P3-F14", "P3-F15", "P3-F22", "P3-F24",
];
const ALL_FAULT_IDS: [&str; 24] = [
    "P3-F01", "P3-F02", "P3-F03", "P3-F04", "P3-F05", "P3-F06", "P3-F07", "P3-F08", "P3-F09", "P3-F10",
    "P3-F11", "P3-F12", "P3-F13", "P3-F14", "P3-F15", "P3-F16", "P3-F17", "P3-F18", "P3-F19", "P3-F20",
    "P3-F21", "P3-F22", "P3-F23", "P3-F24",
];

fn fault_num(id: &str) -> u32 {
    id.trim_start_matches("P3-F").parse::<u32>().unwrap_or(99)
}

/// Bench-side outbox relay over the real p3_outbox table: flush every pending
/// row after all writers are stopped (P3 runtime has no NATS publisher). Marks
/// published_at/attempts; no broker transport is exercised.
pub async fn flush_pending_outbox(b: &Bench) -> R<Value> {
    let c = b.db.connect().await?;
    let rows = b.q("SELECT event_id::text, subject FROM p3_outbox WHERE published_at IS NULL ORDER BY created_at, event_id").await?;
    let mut delivered: Vec<String> = Vec::new();
    let mut by_subject: HashMap<String, i64> = HashMap::new();
    for r in &rows {
        let eid = r["event_id"].as_str().unwrap_or("");
        let subj = r["subject"].as_str().unwrap_or("").to_string();
        let upd = c
            .execute("UPDATE p3_outbox SET published_at=clock_timestamp(), attempts=attempts+1, last_error=NULL WHERE event_id=$1::text::uuid AND published_at IS NULL", &[&eid])
            .await
            .map_err(|e| format!("outbox flush: {e}"))?;
        if upd > 0 {
            delivered.push(eid.to_string());
            *by_subject.entry(subj).or_insert(0) += 1;
        }
    }
    // second scan: idempotent retry must find nothing pending / deliver nothing twice
    let rows2 = b
        .q("SELECT event_id::text FROM p3_outbox WHERE published_at IS NULL ORDER BY created_at, event_id")
        .await?;
    let remaining = b
        .qi("SELECT count(*)::bigint FROM p3_outbox WHERE published_at IS NULL")
        .await?;
    let total = b.qi("SELECT count(*)::bigint FROM p3_outbox").await?;
    Ok(json!({
        "mode": "bench-side outbox relay after all writers stopped (p3-node/p3-scheduler have no NATS publisher; no broker transport exercised)",
        "flushed": delivered.len(),
        "by_subject": by_subject,
        "second_pass_pending": rows2.len(),
        "remaining_pending": remaining,
        "outbox_total": total,
        "delivered_event_ids": delivered,
    }))
}

impl Bench {
    pub async fn finalize_reports(&mut self) -> R<()> {
        let generated_ms = now_ms();
        let baseline_path = self.repo_root.join("p3/audit/p0-p2-baseline-sha256.txt");
        let baseline = crate::export::verify_baseline(&self.repo_root, &baseline_path)
            .await
            .unwrap_or_else(|e| json!({"error": e, "all_ok": false}));
        write_json(&self.run_dir.join("baseline.json"), &baseline)?;

        // ---------- fault matrix: sort, fill missing as NOT_RUN
        let mut faults = std::mem::take(&mut self.faults);
        faults.sort_by_key(|f| fault_num(f["id"].as_str().unwrap_or("")));
        for id in ALL_FAULT_IDS {
            if !faults.iter().any(|f| f["id"] == id) {
                let ev_rel = format!("evidence/{}.json", id.replace("P3-", ""));
                let ev = json!({"fault_id": id, "status": "NOT_RUN", "reason": "not executed in this invocation (e.g. --only subset)"});
                let _ = write_json(&self.run_dir.join(&ev_rel), &ev);
                faults.push(json!({
                    "id": id, "name": id, "classification": "NOT_RUN", "status": "NOT_RUN",
                    "local_equivalent_only": false, "real_multi_host": false,
                    "workflow_ids": [], "task_ids": [], "node_ids": [], "agent_ids": [],
                    "expected": "", "steps": [], "actual": "NOT_RUN: not executed in this invocation", "notes": "not executed (subset/smoke run)",
                    "duration_ms": 0, "evidence_file": ev_rel, "evidence": {"reason": "not executed"},
                }));
            }
        }
        faults.sort_by_key(|f| fault_num(f["id"].as_str().unwrap_or("")));

        // ---------- local kernel checks + global checks
        let mut checks: Vec<Value> = Vec::new();
        for id in LOCAL_FAULT_IDS {
            if let Some(f) = faults.iter().find(|f| f["id"] == id) {
                let st = f["status"].as_str().unwrap_or("NOT_RUN");
                let status = match st {
                    "PASS" => "PASS",
                    "FAIL" => "FAIL",
                    "NOT_RUN" => "NOT_RUN",
                    _ => "FAIL",
                };
                checks.push(json!({"id": id, "kind": "fault_local", "status": status, "detail": f["actual"].as_str().unwrap_or(""), "evidence_file": f["evidence_file"]}));
            }
        }
        // scale checks
        for s in &self.scale_results {
            checks.push(json!({"id": format!("scale-{}", s["scale"].as_i64().unwrap_or(0)), "kind": "scale", "status": if s["pass"].as_bool().unwrap_or(false) { "PASS" } else { "FAIL" }, "detail": json!({"agents_expected": s["agents_expected"], "agents_registered": s["agents_registered"], "agents_with_results": s["agents_with_results"], "tasks": s["tasks"], "succeeded": s["succeeded"], "failed": s["failed"], "nodes": s["nodes"], "hosts": s["hosts"], "throughput_tasks_per_s": s["throughput_tasks_per_s"], "latency_ms": s["latency_ms"]}), "evidence_file": s["evidence_file"]}));
        }
        // soak check
        if let Some(soak) = &self.soak_result {
            let label = soak["label"].as_str().unwrap_or("NOT_RUN");
            let status = if label == "NOT_RUN" {
                "NOT_RUN"
            } else if soak["pass"].as_bool().unwrap_or(false) {
                "PASS"
            } else {
                "FAIL"
            };
            checks.push(json!({"id": "soak-local-short", "kind": "soak", "status": status, "detail": json!({"label": label, "actual_duration_s": soak["actual_duration_s"], "requested_seconds": soak["requested_seconds"], "tasks_submitted": soak["tasks_submitted"], "tasks_succeeded": soak["tasks_succeeded"], "tasks_failed": soak["tasks_failed"], "duplicate_results": soak["duplicate_results"], "kills": soak["kills"].as_array().map(|a| a.len()).unwrap_or(0), "restarts": soak["restarts"].as_array().map(|a| a.len()).unwrap_or(0), "is_24h": false}), "evidence_file": "evidence/soak.json"}));
        }

        // ---------- global consistency checks recomputed from DB
        let mut global: Vec<(String, bool, Value)> = Vec::new();
        global.push(("baseline_p0_p2_unchanged".into(), baseline["all_ok"].as_bool().unwrap_or(false), json!({"entries": baseline["entries"], "verified": baseline["verified"], "mismatches": baseline["mismatches"].as_array().map(|a| a.len()).unwrap_or(0), "manifest_sha256": baseline["manifest_sha256"]})));

        let counter = self
            .qi("SELECT value::bigint FROM p3_fencing_counter WHERE id=1")
            .await
            .unwrap_or(-1);
        let max_lease_token = self
            .qi("SELECT COALESCE(max(fencing_token),0)::bigint FROM p3_leases")
            .await
            .unwrap_or(-1);
        let max_task_token = self
            .qi("SELECT COALESCE(max(fencing_token),0)::bigint FROM p3_tasks")
            .await
            .unwrap_or(-1);
        let max_event_token = self.qi("SELECT COALESCE(max(fencing_token),0)::bigint FROM p3_events WHERE fencing_token IS NOT NULL").await.unwrap_or(-1);
        let max_result_token = self
            .qi("SELECT COALESCE(max(fencing_token),0)::bigint FROM p3_results")
            .await
            .unwrap_or(-1);
        let max_effect_token = self
            .qi("SELECT COALESCE(max(fencing_token),0)::bigint FROM p3_side_effect_ledger")
            .await
            .unwrap_or(-1);
        let max_cp_token = self
            .qi("SELECT COALESCE(max(fencing_token),0)::bigint FROM p3_checkpoints")
            .await
            .unwrap_or(-1);
        let mono_ok = counter == max_lease_token
            && counter == max_task_token
            && counter >= max_event_token
            && counter >= max_result_token
            && counter >= max_effect_token
            && counter >= max_cp_token
            && counter > 0;
        global.push(("fencing_counter_equals_max_tokens_no_regression".into(), mono_ok, json!({"counter": counter, "max_lease_token": max_lease_token, "max_task_token": max_task_token, "max_event_token": max_event_token, "max_result_token": max_result_token, "max_effect_token": max_effect_token, "max_checkpoint_token": max_cp_token})));

        let succ_tasks = self
            .qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='SUCCEEDED'")
            .await
            .unwrap_or(-1);
        let result_count = self
            .qi("SELECT count(*)::bigint FROM p3_results")
            .await
            .unwrap_or(-1);
        let distinct_result_tasks = self
            .qi("SELECT count(DISTINCT task_id)::bigint FROM p3_results")
            .await
            .unwrap_or(-1);
        let results_join_succeeded = self.qi("SELECT count(*)::bigint FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.status='SUCCEEDED' AND r.fencing_token=t.fencing_token AND r.input_digest=t.input_digest AND r.idempotency_key=t.idempotency_key").await.unwrap_or(-1);
        let succeeded_without_result = self.qi("SELECT count(*)::bigint FROM p3_tasks t WHERE t.status='SUCCEEDED' AND NOT EXISTS (SELECT 1 FROM p3_results r WHERE r.task_id=t.task_id)").await.unwrap_or(-1);
        let result_without_success = self.qi("SELECT count(*)::bigint FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.status <> 'SUCCEEDED'").await.unwrap_or(-1);
        let one_result_ok = result_count == distinct_result_tasks
            && succ_tasks == result_count
            && results_join_succeeded == result_count
            && succeeded_without_result == 0
            && result_without_success == 0;
        global.push(("exactly_one_fenced_result_per_succeeded_task".into(), one_result_ok, json!({"succeeded_tasks": succ_tasks, "results": result_count, "distinct_result_tasks": distinct_result_tasks, "results_join_succeeded": results_join_succeeded, "succeeded_without_result": succeeded_without_result, "result_without_success": result_without_success})));

        let effects = self
            .qi("SELECT count(*)::bigint FROM p3_side_effect_ledger")
            .await
            .unwrap_or(-1);
        let final_effects = self.qi("SELECT count(*)::bigint FROM p3_side_effect_ledger WHERE idempotency_key LIKE '%:effect:final'").await.unwrap_or(-1);
        let effects_join_results = self.qi("SELECT count(*)::bigint FROM p3_side_effect_ledger e JOIN p3_results r ON r.task_id=e.task_id AND r.fencing_token=e.fencing_token AND r.lease_id=e.lease_id WHERE e.idempotency_key = r.task_id || ':effect:final'").await.unwrap_or(-1);
        let effect_ok =
            effects == result_count && final_effects == result_count && effects_join_results == result_count;
        global.push(("one_fenced_effect_per_result".into(), effect_ok, json!({"effects": effects, "final_effects": final_effects, "effects_join_results": effects_join_results, "results": result_count})));

        // old-token rejections must never correspond to an effective result/effect
        let old_rej_total = self.qi("SELECT count(*)::bigint FROM p3_rejections WHERE operation IN ('result_commit','effect_commit') AND reason IN ('stale_fencing_token','lease_expired')").await.unwrap_or(-1);
        let old_token_effective = self.qi("SELECT count(*)::bigint FROM p3_rejections x WHERE x.operation IN ('result_commit','effect_commit') AND x.reason IN ('stale_fencing_token','lease_expired') AND (EXISTS (SELECT 1 FROM p3_results r WHERE r.task_id=x.task_id AND r.fencing_token=x.fencing_token) OR EXISTS (SELECT 1 FROM p3_side_effect_ledger e WHERE e.task_id=x.task_id AND e.fencing_token=x.fencing_token))").await.unwrap_or(-1);
        let old_token_ok = old_token_effective == 0 && old_rej_total >= 4;
        global.push(("old_token_never_produced_effective_result_or_effect".into(), old_token_ok, json!({"old_token_result_or_effect_rejections": old_rej_total, "old_token_effective_rows": old_token_effective})));

        // workflow aggregate recomputation (store formula)
        let wfs = self.q("SELECT to_jsonb(w) AS row FROM p3_workflows w WHERE w.status <> 'RUNNING' ORDER BY w.workflow_id").await.unwrap_or_default();
        let wfrs = self
            .q("SELECT to_jsonb(r) AS row FROM p3_workflow_results r ORDER BY r.workflow_id")
            .await
            .unwrap_or_default();
        let tasks = self
            .q("SELECT to_jsonb(t) AS row FROM p3_tasks t ORDER BY t.workflow_id, t.task_id")
            .await
            .unwrap_or_default();
        let results_all = self
            .q("SELECT to_jsonb(r) AS row FROM p3_results r ORDER BY r.task_id")
            .await
            .unwrap_or_default();
        let out_digest: HashMap<String, String> = results_all
            .iter()
            .filter_map(|r| {
                Some((
                    r["task_id"].as_str()?.to_string(),
                    r["output_digest"].as_str()?.to_string(),
                ))
            })
            .collect();
        let mut tasks_by_wf: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for t in &tasks {
            tasks_by_wf
                .entry(t["workflow_id"].as_str().unwrap_or("").to_string())
                .or_default()
                .push((
                    t["task_id"].as_str().unwrap_or("").to_string(),
                    t["status"].as_str().unwrap_or("").to_string(),
                ));
        }
        let wfr_by: HashMap<String, &Value> = wfrs
            .iter()
            .filter_map(|r| Some((r["workflow_id"].as_str()?.to_string(), r)))
            .collect();
        let mut agg_mismatches: Vec<Value> = Vec::new();
        for w in &wfs {
            let wid = w["workflow_id"].as_str().unwrap_or("");
            let status = w["status"].as_str().unwrap_or("");
            let ts = tasks_by_wf.get(wid).cloned().unwrap_or_default();
            let total = ts.len() as i64;
            let succ = ts.iter().filter(|(_, s)| s == "SUCCEEDED").count() as i64;
            let failed = ts.iter().filter(|(_, s)| s == "FAILED").count() as i64;
            let cancelled = ts.iter().filter(|(_, s)| s == "CANCELLED").count() as i64;
            let expected_status = if total > 0 && succ == total {
                "SUCCEEDED"
            } else if failed > 0 {
                "FAILED"
            } else {
                "CANCELLED"
            };
            let agg_input = if expected_status == "SUCCEEDED" {
                Value::Array(ts.iter().map(|(tid, _)| json!({"task_id": tid, "output_digest": out_digest.get(tid).cloned().unwrap_or_default()})).collect())
            } else {
                json!({"workflow_id": wid, "status": expected_status, "task_count": total, "succeeded_count": succ, "failed_count": failed, "cancelled_count": cancelled})
            };
            let expected_agg = sha256_value(&agg_input);
            match wfr_by.get(wid) {
                Some(r) => {
                    let ok = r["status"] == expected_status
                        && r["task_count"].as_i64() == Some(total)
                        && r["succeeded_count"].as_i64() == Some(succ)
                        && r["failed_count"].as_i64() == Some(failed)
                        && r["cancelled_count"].as_i64() == Some(cancelled)
                        && r["aggregate_digest"] == expected_agg
                        && status == expected_status;
                    if !ok {
                        agg_mismatches.push(json!({"workflow_id": wid, "db_status": status, "expected_status": expected_status, "expected_agg": expected_agg, "db_agg": r["aggregate_digest"]}));
                    }
                }
                None => agg_mismatches.push(
                    json!({"workflow_id": wid, "error": "terminal workflow missing p3_workflow_results"}),
                ),
            }
        }
        let wf_agg_ok = agg_mismatches.is_empty() && wfs.len() == wfrs.len();
        global.push(("workflow_status_and_aggregate_recomputed".into(), wf_agg_ok, json!({"terminal_workflows": wfs.len(), "workflow_results": wfrs.len(), "mismatches": agg_mismatches.iter().take(10).collect::<Vec<_>>(), "mismatch_count": agg_mismatches.len()})));

        let outbox_pending = self
            .qi("SELECT count(*)::bigint FROM p3_outbox WHERE published_at IS NULL")
            .await
            .unwrap_or(-1);
        let outbox_total = self
            .qi("SELECT count(*)::bigint FROM p3_outbox")
            .await
            .unwrap_or(-1);
        global.push(("outbox_pending_zero_after_relay".into(), outbox_pending == 0, json!({"pending": outbox_pending, "total": outbox_total, "note": "bench-side relay flushed pending rows after all writers stopped; p3 runtime has no NATS publisher"})));

        let non_terminal_tasks = self
            .qi("SELECT count(*)::bigint FROM p3_tasks WHERE status IN ('PENDING','LEASED','RUNNING')")
            .await
            .unwrap_or(-1);
        let wf_running = self
            .qi("SELECT count(*)::bigint FROM p3_workflows WHERE status='RUNNING'")
            .await
            .unwrap_or(-1);
        global.push((
            "all_tasks_and_workflows_terminal_at_export".into(),
            non_terminal_tasks == 0 && wf_running == 0,
            json!({"non_terminal_tasks": non_terminal_tasks, "running_workflows": wf_running}),
        ));

        let active_live_leases = self.qi("SELECT count(*)::bigint FROM p3_leases WHERE status='ACTIVE' AND clock_timestamp() < lease_until").await.unwrap_or(-1);
        let bad_lease_ttl = self
            .qi("SELECT count(*)::bigint FROM p3_leases WHERE lease_until <= acquired_at")
            .await
            .unwrap_or(-1);
        global.push((
            "no_live_leases_at_quiescence_and_positive_ttls".into(),
            active_live_leases == 0 && bad_lease_ttl == 0,
            json!({"active_live_leases": active_live_leases, "leases_with_nonpositive_ttl": bad_lease_ttl}),
        ));

        for (id, ok, detail) in &global {
            checks.push(json!({"id": id, "kind": "global", "status": if *ok { "PASS" } else { "FAIL" }, "detail": detail, "evidence_file": "db_export/"}));
        }
        // sort checks: faults first (in order), then scale, soak, global — keep insertion order (already grouped)

        let any_fail = checks.iter().any(|c| c["status"] == "FAIL");
        let any_not_run = checks.iter().any(|c| c["status"] == "NOT_RUN");
        let local_verdict = if any_fail {
            "FAIL"
        } else if any_not_run {
            "INCOMPLETE"
        } else {
            "PASS"
        };

        // ---------- db stats
        let db_stats = json!({
            "tasks_by_status": {"PENDING": self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='PENDING'").await.unwrap_or(-1), "LEASED": self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='LEASED'").await.unwrap_or(-1), "RUNNING": self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='RUNNING'").await.unwrap_or(-1), "SUCCEEDED": self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='SUCCEEDED'").await.unwrap_or(-1), "FAILED": self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='FAILED'").await.unwrap_or(-1), "CANCELLED": self.qi("SELECT count(*)::bigint FROM p3_tasks WHERE status='CANCELLED'").await.unwrap_or(-1)},
            "workflows": {"total": self.qi("SELECT count(*)::bigint FROM p3_workflows").await.unwrap_or(-1), "succeeded": self.qi("SELECT count(*)::bigint FROM p3_workflows WHERE status='SUCCEEDED'").await.unwrap_or(-1), "failed": self.qi("SELECT count(*)::bigint FROM p3_workflows WHERE status='FAILED'").await.unwrap_or(-1), "cancelled": self.qi("SELECT count(*)::bigint FROM p3_workflows WHERE status='CANCELLED'").await.unwrap_or(-1), "running": wf_running},
            "results": result_count, "effects": effects, "checkpoints": self.qi("SELECT count(*)::bigint FROM p3_checkpoints").await.unwrap_or(-1), "checkpoint_blobs": self.qi("SELECT count(*)::bigint FROM p3_checkpoint_blobs").await.unwrap_or(-1),
            "events": self.qi("SELECT count(*)::bigint FROM p3_events").await.unwrap_or(-1), "rejections": self.qi("SELECT count(*)::bigint FROM p3_rejections").await.unwrap_or(-1),
            "outbox_total": outbox_total, "outbox_pending": outbox_pending,
            "nodes": self.qi("SELECT count(*)::bigint FROM p3_nodes").await.unwrap_or(-1), "agents": self.qi("SELECT count(*)::bigint FROM p3_agents").await.unwrap_or(-1), "schedulers": self.qi("SELECT count(*)::bigint FROM p3_schedulers").await.unwrap_or(-1),
            "fencing_counter": counter,
        });

        // ---------- fault counts
        let count_status = |st: &str| faults.iter().filter(|f| f["status"] == st).count() as i64;
        let fault_counts = json!({
            "local_pass": count_status("PASS"),
            "local_lab": count_status("LOCAL_LAB_PASS"),
            "simulated": count_status("SIMULATED"),
            "blocked": count_status("BLOCKED"),
            "not_run": count_status("NOT_RUN"),
            "failed": count_status("FAIL"),
            "total": faults.len(),
        });
        let by_id: serde_json::Map<String, Value> = faults
            .iter()
            .map(|f| (f["id"].as_str().unwrap_or("").to_string(), f["status"].clone()))
            .collect();

        let blocked_reasons = json!([
            "Real 3-independent-host deployment is unavailable: only one physical Windows host (no remote hosts/VMs/cloud/NAT); all local evidence is LOCAL_MULTI_PROCESS / LOCAL_LAB, never multi-host PASS.",
            "Real cross-host network partition / asymmetric loss (F11, F12) and real old-node rejoin after network recovery (F13) were not executed -> BLOCKED.",
            "Real host clock skew / NTP manipulation (F14, F15 host-level claim) was not executed; only client-side simulated --clock-offset-ms (+30s/-30s) locally -> host-level claim BLOCKED.",
            "True multi-host PostgreSQL HA and NATS cluster HA are BLOCKED; F16-F21 cite only same-host local labs (two local PG12 instances; 3-process local NATS cluster).",
            "24-hour multi-failure soak (F23) was not run; a short local soak (LOCAL_SHORT) with measured actual duration is reported separately and is NOT a 24h soak.",
            "P3 runtime (p3-node/p3-scheduler) has no NATS publisher/relay; F22 outbox publication is exercised by a bench-side relay over the real p3_outbox table (no broker transport in the P3 runtime path).",
        ]);

        let known_limits = json!([
            "Single host only: hosts=1; all nodes/schedulers are local OS processes sharing one PostgreSQL instance (WSL2 PG 55432, p3swarm). Not multi-host, no independent fault domains.",
            "F06/F24 are local process (group) kills, NOT host power-off / machine failure / network partition.",
            "F03 stalls the old node by OS process suspension (NtSuspendProcess), not a network partition.",
            "F04/F05 old executor is a bench-driven SQL executor using real DB triggers; F05 new executor is a real p3-node process. F01/F04/F22 use bench-driven SQL transactions mirroring p3-store semantics (ACQUIRED/TAKEOVER/RENEWED/STARTED event names aligned with p3-store).",
            "F07/F09 crash hooks are one-shot per task via marker files (required for takeover to make progress).",
            "F16-F21 are LOCAL_LAB evidence produced by p3-ha-dev on the same host; not re-run by p3-bench; not multi-host HA.",
            "F23 is BLOCKED for 24h; LOCAL_SHORT soak actual duration is far below 24h.",
            "Outbox publication uses a bench-side relay; NATS JetStream transport is only exercised by the separate local NATS lab (F19-F21), not by p3-node/p3-scheduler.",
            "No multi-host security/TLS, real network fault, or real clock-skew verification is claimed by this run.",
        ]);

        let scale_out = self.scale_results.clone();
        let soak_out = self.soak_result.clone().unwrap_or(Value::Null);
        let duration_ms = now_ms() - self.started_ms;
        let finished_ms = now_ms();
        let env = self.env.clone();
        let topology = json!({
            "hosts": 1,
            "label": "LOCAL_MULTI_PROCESS",
            "processes_total": self.procs.handles.len(),
            "nodes": self.procs.handles.iter().filter(|h| h.role == crate::proc::Role::Node).map(|h| json!({"node_id": h.id, "boot": h.boot, "pid": h.pid, "admin_port": h.admin_port, "log_file": h.log_rel, "started_ms": h.started_ms, "exit_code": h.exit_code, "exit_hex": h.exit_hex})).collect::<Vec<_>>(),
            "schedulers": self.procs.handles.iter().filter(|h| h.role == crate::proc::Role::Scheduler).map(|h| json!({"scheduler_id": h.id, "boot": h.boot, "pid": h.pid, "admin_port": h.admin_port, "log_file": h.log_rel, "started_ms": h.started_ms, "exit_code": h.exit_code, "exit_hex": h.exit_hex})).collect::<Vec<_>>(),
            "db": {"dsn_sanitized": self.db.sanitized_dsn(), "database": self.db.db_name},
        });
        let artifacts: Vec<String> = {
            let mut v = walk_files(&self.run_dir).unwrap_or_default();
            if !v.iter().any(|x| x == "checksums.sha256") {
                v.push("checksums.sha256".into());
            }
            v.sort();
            v
        };
        let summary = json!({
            "run_id": self.run_id,
            "mode": "local",
            "label": "LOCAL_MULTI_PROCESS",
            "scope": "single Windows host, multiple OS processes, local WSL2 PostgreSQL (p3swarm)",
            "started_at": iso(self.started_ms), "started_at_ms": self.started_ms,
            "finished_at": iso(finished_ms), "finished_at_ms": finished_ms,
            "generated_at": iso(generated_ms),
            "duration_ms": duration_ms,
            "verdict": "BLOCKED",
            "overall_verdict": "BLOCKED",
            "overall_verdict_reason": "Final P3 acceptance requires real multi-host infrastructure and a 24h multi-host soak, which are unavailable; local successes cannot upgrade the overall verdict to PASS.",
            "local_verdict": local_verdict,
            "local_verdict_scope": "LOCAL_MULTI_PROCESS on a single host: local fault campaigns F01-F10/F14/F15/F22/F24, scale 100/300/1000 on real p3-node processes, short LOCAL_SHORT soak, DB-trigger/DB-row consistency. NOT the overall P3 verdict.",
            "blocked_reasons": blocked_reasons,
            "local_kernel_checks": checks,
            "faults": {"counts": fault_counts, "by_id": by_id, "matrix_file": "fault_injection.json"},
            "scale": scale_out,
            "soak": soak_out,
            "environment": env,
            "topology": topology,
            "timings": self.timings,
            "db_stats": db_stats,
            "artifacts": artifacts,
            "known_limits": known_limits,
            "baseline": {"manifest": "p3/audit/p0-p2-baseline-sha256.txt", "file": "baseline.json", "manifest_sha256": baseline["manifest_sha256"], "entries": baseline["entries"], "verified": baseline["verified"], "all_ok": baseline["all_ok"]},
            "global_checks": global.iter().map(|(id, ok, d)| json!({"id": id, "pass": ok, "detail": d})).collect::<Vec<_>>(),
            "fault_artifact_notes": "F11/F12/F13/F23 real-host/24h claims BLOCKED; F16-F21 LOCAL_LAB from p3/artifacts/{ha-lab,nats-lab}; F14/F15 real host clock skew BLOCKED (local simulated PASS); F06/F24 local process kills only.",
            "reads_for_verifier": "p3swarm was NOT reset after the official run; all bench-spawned writers were stopped before DB export and checksums. Read-only verification against live DB is safe. Checksums cover every file in this run dir except checksums.sha256.",
        });
        write_json(&self.run_dir.join("summary.json"), &summary)?;

        let fault_doc = json!({
            "run_id": self.run_id,
            "generated_at": iso(generated_ms),
            "overall_verdict": "BLOCKED",
            "local_coverage": "LOCAL_MULTI_PROCESS on a single Windows host (multiple OS processes) + local WSL2 PostgreSQL p3swarm; LOCAL_LAB references for F16-F21",
            "summary": fault_counts,
            "faults": faults,
            "status_rules": "PASS = locally executed real DB/process evidence; LOCAL_LAB_PASS = separate same-host lab summary (p3-ha-dev); SIMULATED = simulated only; BLOCKED = real-host/24h claim not executable; NOT_RUN = not executed/absent lab; FAIL = local check failed. No fault is multi-host PASS.",
            "mapping_notes": "Dedicated workflows wf-f01..wf-f24, nodes f01-*..; old/new token and rejection_seqs are in each fault.evidence and evidence/Fxx.json. See LAYOUT.md §2 for per-fault evidence mapping.",
        });
        write_json(&self.run_dir.join("fault_injection.json"), &fault_doc)?;

        // ---------- markdown reports
        let mut md = String::new();
        md.push_str("# P3 local benchmark / fault suite summary (official-local)\n\n");
        md.push_str(&format!("- run_id: `{}`\n- scope: **LOCAL_MULTI_PROCESS** — single host, multiple real OS processes, local WSL2 PostgreSQL `p3swarm`\n", self.run_id));
        md.push_str(&format!("- overall verdict: **BLOCKED** (missing real multi-host infrastructure and 24h soak; local successes cannot upgrade)\n- local verdict: **{}** (local self-check only)\n", local_verdict));
        md.push_str(&format!("- started: {} / finished: {} / duration: {:.1}s\n- hosts used: 1; process launches: {}; db: `{}` at 127.0.0.1:55432\n\n", iso(self.started_ms), iso(finished_ms), duration_ms as f64 / 1000.0, self.procs.handles.len(), self.db.db_name));
        md.push_str("## Blocked reasons (overall P3 verdict)\n\n");
        for r in blocked_reasons.as_array().unwrap_or(&vec![]) {
            md.push_str(&format!("- {}\n", r.as_str().unwrap_or("")));
        }
        md.push_str("\n## Local kernel checks\n\n| id | kind | status | detail |\n|---|---|---|---|\n");
        for c in &checks {
            let detail = match &c["detail"] {
                Value::String(s) => s.replace('|', "/").replace('\n', " "),
                v => v.to_string().replace('|', "/").replace('\n', " "),
            };
            let short: String = detail.chars().take(260).collect();
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                c["id"].as_str().unwrap_or(""),
                c["kind"].as_str().unwrap_or(""),
                c["status"].as_str().unwrap_or(""),
                short
            ));
        }
        md.push_str("\n## Fault matrix (P3-F01..F24)\n\n| id | name | classification | status | evidence |\n|---|---|---|---|---|\n");
        for f in &faults {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                f["id"].as_str().unwrap_or(""),
                f["name"].as_str().unwrap_or("").replace('|', "/"),
                f["classification"].as_str().unwrap_or(""),
                f["status"].as_str().unwrap_or(""),
                f["evidence_file"].as_str().unwrap_or("")
            ));
        }
        md.push_str(&format!("\nCounts: `{}`\n\n", fault_counts));
        md.push_str("## Scale (LOCAL_MULTI_PROCESS, hosts=1)\n\n| scale | agents registered | agents with results | nodes | schedulers | tasks | succeeded | failed | checkpoints | lease renewals | conflicts | window ms | tasks/s | e2e p50/p95/p99 ms | evidence |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
        for s in &scale_out {
            let lat = &s["latency_ms"]["end_to_end"];
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} / {} / {} | {} |\n",
                s["scale"],
                s["agents_registered"],
                s["agents_with_results"],
                s["nodes"],
                s["schedulers"],
                s["tasks"],
                s["succeeded"],
                s["failed"],
                s["checkpoints"],
                s["lease_renewals"],
                s["conflicts"],
                s["workload_window_ms"],
                s["throughput_tasks_per_s"],
                lat["p50"],
                lat["p95"],
                lat["p99"],
                s["evidence_file"]
            ));
        }
        md.push_str("\n## Short local soak (NOT 24h; 24h F23 BLOCKED)\n\n");
        md.push_str(&format!("- label: `{}`, is_24h: `{}`\n- requested: {}s; **actual measured duration: {}s** ({} ms), first sample {} -> last sample {}\n- batches/workflows: {}; tasks submitted: {}, succeeded: {}, failed: {}, duplicate effective results: {}\n- node kills: {}; node restarts: {}\n- renewals: {}, checkpoints: {}, rejections: {}\n- evidence: `engine` -> `evidence/soak.json`\n\n", soak_out["label"], soak_out["is_24h"], soak_out["requested_seconds"], soak_out["actual_duration_s"], soak_out["actual_duration_ms"], soak_out["first_sample_at"], soak_out["last_sample_at"], soak_out["batches"], soak_out["tasks_submitted"], soak_out["tasks_succeeded"], soak_out["tasks_failed"], soak_out["duplicate_results"], soak_out["kills"].as_array().map(|a| a.len()).unwrap_or(0), soak_out["restarts"].as_array().map(|a| a.len()).unwrap_or(0), soak_out["renewals"], soak_out["checkpoints"], soak_out["rejections"]));
        md.push_str("## Global DB consistency checks (recomputed by bench)\n\n| check | pass | detail |\n|---|---|---|\n");
        for (id, ok, d) in &global {
            let ds = d.to_string().replace('|', "/").replace('\n', " ");
            let short: String = ds.chars().take(320).collect();
            md.push_str(&format!("| {} | {} | {} |\n", id, ok, short));
        }
        md.push_str(&format!("\nDB stats: `{}`\n\n", db_stats));
        md.push_str("## Known limits\n\n");
        for l in known_limits.as_array().unwrap_or(&vec![]) {
            md.push_str(&format!("- {}\n", l.as_str().unwrap_or("")));
        }
        md.push_str("\n## Artifacts\n\n- `summary.json`, `fault_injection.json` / `.md`, `environment.json`, `baseline.json`, `lab_references.json`, `run_log.jsonl`, `LAYOUT.md`\n- `evidence/F01.json`..`evidence/F24.json`, `evidence/scale-*.json`, `evidence/soak.json`, `evidence/fault_markers/`\n- `db_export/p3_*.jsonl` (+ top-level aliases `leases.jsonl`, `tasks.jsonl`, ...), `logs/*.log`, `checksums.sha256` (last)\n- verifier: read-only; does not modify this dir\n");
        write_text(&self.run_dir.join("summary.md"), &md)?;

        let mut fmd = String::new();
        fmd.push_str("# P3 fault injection matrix (F01–F24) — official-local\n\n");
        fmd.push_str(&format!("run_id: `{}`; overall verdict: **BLOCKED**; local coverage: LOCAL_MULTI_PROCESS (single host). Counts: `{}`\n\n", self.run_id, fault_counts));
        fmd.push_str("| id | name | classification | status | real multi-host | summary | evidence |\n|---|---|---|---|---|---|---|\n");
        for f in &faults {
            let actual = f["actual"]
                .as_str()
                .unwrap_or("")
                .replace('|', "/")
                .replace('\n', " ");
            let short: String = actual.chars().take(420).collect();
            fmd.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                f["id"].as_str().unwrap_or(""),
                f["name"].as_str().unwrap_or("").replace('|', "/"),
                f["classification"].as_str().unwrap_or(""),
                f["status"].as_str().unwrap_or(""),
                f["real_multi_host"],
                short,
                f["evidence_file"].as_str().unwrap_or("")
            ));
        }
        fmd.push_str("\n## Notes / honesty boundaries\n\n- **Overall P3 verdict is BLOCKED.** No fault is a multi-host PASS.\n- F01–F10, F14, F15, F22, F24: locally executed real DB/process evidence (LOCAL), details and caveats in each fault's `notes` and `evidence`.\n- F11/F12/F13/F23: BLOCKED (real host network partition / recovery, 24h soak). F13 local equivalent = F03/F05; F23 local equivalent = short LOCAL_SHORT soak (actual duration in `summary.soak`).\n- F14/F15: simulated client clock offsets only; real host clock skew BLOCKED.\n- F16–F21: LOCAL_LAB only if `p3/artifacts/ha-lab` / `p3/artifacts/nats-lab` summaries exist with label LOCAL_LAB and passing verdict; otherwise NOT_RUN. Same-host local labs, not multi-host HA.\n- F06/F24 are local process kills, not host power-off. F22 uses a bench-side outbox relay because p3-node/p3-scheduler have no NATS publisher; broker transport is not exercised in the P3 runtime path.\n");
        write_text(&self.run_dir.join("fault_injection.md"), &fmd)?;

        // summary.md mentions "engine" placeholder fix not needed; keep simple.
        eprintln!("p3-bench: reports written; overall_verdict=BLOCKED local_verdict={local_verdict}");
        Ok(())
    }
}

pub fn unused() {
    let _ = round2(1.0);
    let _ = HashSet::<String>::new();
}
