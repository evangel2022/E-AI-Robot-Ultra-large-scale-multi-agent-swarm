//! Tamper self-test: copy the official run directory to scratch, apply one
//! semantic mutation per case (rewriting the checksum manifest so that the
//! *domain* check must catch it — except for the manifest case), re-run the
//! independent verifier offline on the copy, and require the expected check to
//! fail. The source run directory is only read; its fingerprints are compared
//! before/after.

use crate::baseline;
use crate::checksum;
use crate::report::Report;
use crate::util::*;
use crate::verify::{verify_run, RunOpts};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn candidate_files(dir: &Path, logical: &str) -> Vec<PathBuf> {
    let stems: Vec<&str> = match logical {
        "side_effect_ledger" => vec!["side_effect_ledger", "effect_ledger"],
        "events" => vec!["events"],
        other => vec![other],
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for stem in stems {
        for n in [
            format!("db_export/p3_{stem}.jsonl"),
            format!("db_export/{stem}.jsonl"),
            format!("{stem}.jsonl"),
        ] {
            let p = dir.join(&n);
            if p.is_file() && !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn mutate_rows(
    dir: &Path,
    logical: &str,
    f: impl Fn(&mut Vec<Value>) -> Result<(), String>,
) -> Result<usize, String> {
    let files = candidate_files(dir, logical);
    if files.is_empty() {
        return Err(format!("no export files found for {logical}"));
    }
    let mut n = 0usize;
    for path in files {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let is_array = text.trim_start().starts_with('[');
        let mut rows: Vec<Value> = if is_array {
            serde_json::from_str::<Value>(&text)
                .map_err(|e| format!("parse {}: {e}", path.display()))?
                .as_array()
                .cloned()
                .unwrap_or_default()
        } else {
            text.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    serde_json::from_str::<Value>(l).map_err(|e| format!("parse {}: {e}", path.display()))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        f(&mut rows)?;
        let out = if is_array {
            format!(
                "{}\n",
                serde_json::to_string_pretty(&Value::Array(rows)).map_err(|e| e.to_string())?
            )
        } else {
            let mut s = String::new();
            for r in &rows {
                s.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
                s.push('\n');
            }
            s
        };
        std::fs::write(&path, out).map_err(|e| format!("write {}: {e}", path.display()))?;
        n += 1;
    }
    Ok(n)
}

fn mutate_json_file(
    dir: &Path,
    rel: &str,
    f: impl Fn(&mut Value) -> Result<(), String>,
) -> Result<(), String> {
    let path = dir.join(rel);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut v: Value = serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    f(&mut v)?;
    std::fs::write(
        &path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
        ),
    )
    .map_err(|e| format!("write {}: {e}", path.display()))
}

fn fingerprint(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let files = walk_files(dir)?;
    let mut m = BTreeMap::new();
    for f in files {
        let h = sha256_file(&dir.join(&f))?;
        m.insert(f, h);
    }
    Ok(m)
}

fn diff_fp(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in before {
        match after.get(k) {
            Some(v2) if v2 == v => {}
            Some(_) => out.push(format!("changed: {k}")),
            None => out.push(format!("removed: {k}")),
        }
    }
    for k in after.keys() {
        if !before.contains_key(k) {
            out.push(format!("added: {k}"));
        }
    }
    out
}

/// Find a task id whose status is SUCCEEDED and which has a result.
fn pick_result_task(dir: &Path, exclude_failclosed: bool) -> Result<String, String> {
    let text = std::fs::read_to_string(dir.join("db_export/p3_results.jsonl"))
        .or_else(|_| std::fs::read_to_string(dir.join("results.jsonl")))
        .map_err(|e| format!("read results: {e}"))?;
    let rows: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if exclude_failclosed {
        // prefer a task that is not part of a FAILED workflow and has a final effect
        let ef = std::fs::read_to_string(dir.join("db_export/p3_side_effect_ledger.jsonl"))
            .or_else(|_| std::fs::read_to_string(dir.join("effect_ledger.jsonl")))
            .unwrap_or_default();
        if let Some(line) = ef.lines().find(|l| !l.trim().is_empty()) {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if let Some(t) = gs(&v, "task_id") {
                    return Ok(t);
                }
            }
        }
    }
    rows.first()
        .and_then(|r| gs(r, "task_id"))
        .ok_or_else(|| "no result task found".to_string())
}

struct CaseOutcome {
    name: &'static str,
    description: &'static str,
    expected_check: &'static str,
    passed: bool,
    detected: bool,
    expected_check_failed: bool,
    failed_checks: Vec<String>,
    detail: String,
}

async fn run_case(
    name: &'static str,
    description: &'static str,
    expected_check: &'static str,
    run_dir: &Path,
    scratch_root: &Path,
    keep: bool,
    mutator: impl FnOnce(&Path) -> Result<(), String>,
) -> CaseOutcome {
    let case_dir = scratch_root.join(format!("case-{name}"));
    let mut failed_checks: Vec<String> = Vec::new();
    let mut detail = String::new();
    let mut passed = false;
    let mut detected = false;
    let mut expected_failed = false;
    let prep = (|| -> Result<Report, String> {
        if case_dir.exists() {
            std::fs::remove_dir_all(&case_dir)
                .map_err(|e| format!("clean scratch {}: {e}", case_dir.display()))?;
        }
        copy_dir_all(run_dir, &case_dir)?;
        mutator(&case_dir)?;
        Ok(Report::new())
    })();
    match prep {
        Err(e) => {
            detail = format!("setup/mutation error: {e}");
        }
        Ok(_) => {
            let opts = RunOpts {
                offline: true,
                ..RunOpts::default()
            };
            let rep = verify_run(&case_dir, &opts).await;
            failed_checks = rep
                .failed_checks()
                .iter()
                .map(|c| format!("{} [{}]", c.id, c.severity))
                .collect();
            detected = rep.local_verdict() == "FAIL";
            expected_failed = rep
                .failed_checks()
                .iter()
                .any(|c| c.id == expected_check || c.id.starts_with(expected_check));
            passed = detected && expected_failed;
            detail = format!(
                "local_verdict={} failed={} expected_check_failed={}",
                rep.local_verdict(),
                failed_checks.len(),
                expected_failed
            );
        }
    }
    if !keep {
        let _ = std::fs::remove_dir_all(&case_dir);
    }
    CaseOutcome {
        name,
        description,
        expected_check,
        passed,
        detected,
        expected_check_failed: expected_failed,
        failed_checks,
        detail,
    }
}

pub async fn run_tamper_selftest(
    run_dir: &Path,
    scratch_root: &Path,
    out_path: &Path,
    only: &[String],
    keep: bool,
) -> Result<Value, String> {
    if !run_dir.is_dir() {
        return Err(format!("run dir not found: {}", run_dir.display()));
    }
    ensure_dir(scratch_root)?;
    let before = fingerprint(run_dir)?;

    // pick targets once from the source (read-only)
    let result_task = pick_result_task(run_dir, true).unwrap_or_default();
    let tasks_text = std::fs::read_to_string(run_dir.join("db_export/p3_tasks.jsonl")).unwrap_or_default();
    let tasks: Vec<Value> = tasks_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let leases_text = std::fs::read_to_string(run_dir.join("db_export/p3_leases.jsonl")).unwrap_or_default();
    let leases: Vec<Value> = leases_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let events_text = std::fs::read_to_string(run_dir.join("db_export/p3_events.jsonl")).unwrap_or_default();
    let events: Vec<Value> = events_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let rejections_text =
        std::fs::read_to_string(run_dir.join("db_export/p3_rejections.jsonl")).unwrap_or_default();
    let rejections: Vec<Value> = rejections_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let cps_text =
        std::fs::read_to_string(run_dir.join("db_export/p3_checkpoints.jsonl")).unwrap_or_default();
    let cps: Vec<Value> = cps_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let wfs_text = std::fs::read_to_string(run_dir.join("db_export/p3_workflows.jsonl")).unwrap_or_default();
    let wfs: Vec<Value> = wfs_text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();

    // lease owner change: pick an ACTIVE lease for a task that has a result
    let lease_owner_target: String = leases
        .iter()
        .find(|l| gs(l, "status").as_deref() == Some("ACTIVE") && gs(l, "lease_owner").is_some())
        .or_else(|| leases.first())
        .and_then(|l| gs(l, "task_id"))
        .unwrap_or_default();
    // fencing rollback target: task with the highest token
    let rollback_target: String = tasks
        .iter()
        .filter(|t| gi(t, "fencing_token").unwrap_or(0) > 1)
        .max_by_key(|t| gi(t, "fencing_token").unwrap_or(0))
        .and_then(|t| gs(t, "task_id"))
        .unwrap_or_default();
    // checkpoint tamper: blob of a non-corrupt task's checkpoint
    let cp_blob_target: String = cps
        .iter()
        .find(|c| {
            let t = gs(c, "task_id").unwrap_or_default();
            // prefer tasks with results (normal checkpoint), not the F08 fail-closed task
            tasks.iter().any(|x| {
                gs(x, "task_id").as_deref() == Some(t.as_str())
                    && gs(x, "status").as_deref() == Some("SUCCEEDED")
            })
        })
        .or_else(|| cps.first())
        .and_then(|c| gs(c, "checkpoint_id"))
        .unwrap_or_default();
    // event delete: a RESULT_COMMITTED event
    let result_event_seq: i64 = events
        .iter()
        .find(|e| gs(e, "event_type").as_deref() == Some("RESULT_COMMITTED"))
        .and_then(|e| gi(e, "seq"))
        .unwrap_or(-1);
    // workflow tamper: first SUCCEEDED workflow
    let wf_target: String = wfs
        .iter()
        .find(|w| gs(w, "status").as_deref() == Some("SUCCEEDED"))
        .or_else(|| wfs.first())
        .and_then(|w| gs(w, "workflow_id"))
        .unwrap_or_default();
    // rejection removal: F04 old-token result_commit rejection (or first old-token rejection)
    let mut rej_target_seq: i64 = -1;
    let mut rej_target_task = String::new();
    let fault_text = std::fs::read_to_string(run_dir.join("fault_injection.json")).unwrap_or_default();
    if let Ok(fv) = serde_json::from_str::<Value>(&fault_text) {
        if let Some(arr) = get(&fv, "faults").and_then(|v| v.as_array()) {
            for f in arr {
                let id = gs(f, "id").unwrap_or_default();
                if id.ends_with("F04") {
                    let ev = get(f, "evidence").cloned().unwrap_or(Value::Null);
                    if let Some(seqs) = get(&ev, "rejection_seqs").and_then(|v| v.as_array()) {
                        for s in seqs {
                            if let Some(n) = s.as_i64() {
                                if let Some(r) = rejections.iter().find(|r| {
                                    gi(r, "seq") == Some(n)
                                        && gs(r, "operation").as_deref() == Some("result_commit")
                                }) {
                                    rej_target_seq = n;
                                    rej_target_task = gs(r, "task_id").unwrap_or_default();
                                    break;
                                }
                            }
                        }
                    }
                    if rej_target_seq < 0 {
                        // task ids on fault
                        let tids: Vec<String> = get(&ev, "task_ids")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        for t in tids {
                            if let Some(r) = rejections.iter().find(|r| {
                                gs(r, "task_id").as_deref() == Some(t.as_str())
                                    && gs(r, "operation").as_deref() == Some("result_commit")
                            }) {
                                rej_target_seq = gi(r, "seq").unwrap_or(-1);
                                rej_target_task = t;
                                break;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    if rej_target_seq < 0 {
        if let Some(r) = rejections
            .iter()
            .find(|r| gs(r, "operation").as_deref() == Some("result_commit"))
        {
            rej_target_seq = gi(r, "seq").unwrap_or(-1);
            rej_target_task = gs(r, "task_id").unwrap_or_default();
        }
    }
    // checkpoint delete: version 1 checkpoint of a task with >=2 checkpoints
    let mut cp_del_id = String::new();
    let mut cp_counts: BTreeMap<String, usize> = BTreeMap::new();
    for c in &cps {
        *cp_counts.entry(gs(c, "task_id").unwrap_or_default()).or_insert(0) += 1;
    }
    for c in &cps {
        let t = gs(c, "task_id").unwrap_or_default();
        if cp_counts.get(&t).copied().unwrap_or(0) >= 2 && gi(c, "checkpoint_version") == Some(1) {
            cp_del_id = gs(c, "checkpoint_id").unwrap_or_default();
            break;
        }
    }
    // lease event forge: the single ACQUIRED/TAKEOVER grant event of a task that has
    // exactly one grant (so forging its owner breaks latest-grant vs lease/result matching)
    let mut grant_count: BTreeMap<String, usize> = BTreeMap::new();
    for e in &events {
        let et = gs(e, "event_type").unwrap_or_default();
        if matches!(
            et.as_str(),
            "ACQUIRED" | "TAKEOVER" | "LEASE_ACQUIRED" | "LEASE_TAKEOVER"
        ) {
            if let Some(t) = gs(e, "task_id") {
                *grant_count.entry(t).or_insert(0) += 1;
            }
        }
    }
    let lease_event_target: (i64, String) = events
        .iter()
        .find(|e| {
            matches!(
                gs(e, "event_type").as_deref(),
                Some("ACQUIRED") | Some("TAKEOVER") | Some("LEASE_ACQUIRED") | Some("LEASE_TAKEOVER")
            ) && gs(e, "task_id")
                .map(|t| {
                    grant_count.get(&t).copied().unwrap_or(0) == 1
                        && leases
                            .iter()
                            .any(|l| gs(l, "task_id").as_deref() == Some(t.as_str()))
                })
                .unwrap_or(false)
        })
        .or_else(|| {
            events.iter().find(|e| {
                matches!(
                    gs(e, "event_type").as_deref(),
                    Some("ACQUIRED") | Some("TAKEOVER") | Some("LEASE_ACQUIRED") | Some("LEASE_TAKEOVER")
                ) && gs(e, "task_id").is_some()
            })
        })
        .map(|e| (gi(e, "seq").unwrap_or(-1), gs(e, "task_id").unwrap_or_default()))
        .unwrap_or((-1, String::new()));
    let counter_rows =
        std::fs::read_to_string(run_dir.join("db_export/p3_fencing_counter.jsonl")).unwrap_or_default();
    let counter_val: i64 = serde_json::from_str::<Value>(counter_rows.lines().next().unwrap_or("{}"))
        .ok()
        .and_then(|v| gi(&v, "value"))
        .unwrap_or(0);

    let r = result_task.clone();
    let ro = rollback_target.clone();
    let cb = cp_blob_target.clone();
    let wf = wf_target.clone();
    let cpdel = cp_del_id.clone();
    let rejseq = rej_target_seq;
    let rejtask = rej_target_task.clone();
    let ret = result_event_seq;
    let (levseq, levtask) = lease_event_target.clone();

    let mut cases: Vec<(
        &'static str,
        &'static str,
        &'static str,
        Box<dyn FnOnce(&Path) -> Result<(), String> + Send>,
    )> = Vec::new();

    let r1 = r.clone();
    cases.push((
        "lease_owner_change",
        "change a p3_leases lease_owner to a different agent (task/result still name the real owner)",
        "leases.active_lease_matches_latest_grant",
        Box::new(move |d| {
            if lease_owner_target.is_empty() {
                return Err("no lease row to tamper".into());
            }
            let t = lease_owner_target.clone();
            mutate_rows(d, "leases", move |rows| {
                for row in rows.iter_mut() {
                    if gs(row, "task_id").as_deref() == Some(t.as_str()) {
                        row["lease_owner"] = json!("tampered-agent");
                    }
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "fencing_rollback",
        "roll a task's fencing_token and its current lease token back by 1 (token regression below latest grant)",
        "fencing.token_strictly_monotonic_per_task",
        Box::new(move |d| {
            if ro.is_empty() {
                return Err("no task with fencing_token>1".into());
            }
            let t = ro.clone();
            mutate_rows(d, "tasks", move |rows| {
                for row in rows.iter_mut() {
                    if gs(row, "task_id").as_deref() == Some(t.as_str()) {
                        let cur = gi(row, "fencing_token").unwrap_or(0);
                        row["fencing_token"] = json!(cur - 1);
                    }
                }
                Ok(())
            })?;
            let t2 = ro.clone();
            mutate_rows(d, "leases", move |rows| {
                for row in rows.iter_mut() {
                    if gs(row, "task_id").as_deref() == Some(t2.as_str()) {
                        let cur = gi(row, "fencing_token").unwrap_or(0);
                        row["fencing_token"] = json!(cur - 1);
                    }
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "checkpoint_tamper",
        "alter p3_checkpoint_blobs.content of a normal checkpoint (metadata/state_digest unchanged)",
        "checkpoints.digest_content_state_chain",
        Box::new(move |d| {
            if cb.is_empty() {
                return Err("no checkpoint blob to tamper".into());
            }
            let cid = cb.clone();
            mutate_rows(d, "checkpoint_blobs", move |rows| {
                let mut done = false;
                for row in rows.iter_mut() {
                    if gs(row, "checkpoint_id").as_deref() == Some(cid.as_str()) {
                        let content = gs(row, "content").unwrap_or_default();
                        // bump the numeric value by 1 if possible, else append garbage
                        let newc = if let Some(pos) = content.find("\"value\":") {
                            let rest = &content[pos + 8..];
                            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                            if let Ok(v) = digits.parse::<u64>() {
                                let old = format!("\"value\":{digits}");
                                let new = format!("\"value\":{}", v.wrapping_add(1));
                                content.replacen(&old, &new, 1)
                            } else {
                                format!("{content} ")
                            }
                        } else {
                            format!("{content} ")
                        };
                        row["content"] = json!(newc);
                        done = true;
                    }
                }
                if !done {
                    return Err("checkpoint blob target not found".into());
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "result_delete",
        "delete one p3_results row (SUCCEEDED task loses its result)",
        "results.exactly_one_per_succeeded_task",
        Box::new(move |d| {
            if r1.is_empty() {
                return Err("no result row to delete".into());
            }
            let t = r1.clone();
            mutate_rows(d, "results", move |rows| {
                let before = rows.len();
                rows.retain(|row| gs(row, "task_id").as_deref() != Some(t.as_str()));
                if rows.len() == before {
                    return Err(format!("result for {t} not found"));
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    let r5 = r.clone();
    cases.push((
        "result_output_tamper",
        "change a result output_json.value while keeping output_digest (recompute must fail)",
        "results.output_recomputed_and_digests_match",
        Box::new(move |d| {
            if r5.is_empty() {
                return Err("no result row to tamper".into());
            }
            let t = r5.clone();
            mutate_rows(d, "results", move |rows| {
                let mut done = false;
                for row in rows.iter_mut() {
                    if gs(row, "task_id").as_deref() == Some(t.as_str()) {
                        let mut out = gjson(row, "output_json").unwrap_or(Value::Null);
                        if let Some(obj) = out.as_object_mut() {
                            let v = obj.get("value").and_then(|x| x.as_u64()).unwrap_or(0);
                            obj.insert("value".into(), json!(v.wrapping_add(1)));
                            row["output_json"] = out;
                            done = true;
                        }
                    }
                }
                if !done {
                    return Err("result target not found or output_json not object".into());
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "event_delete",
        "delete one RESULT_COMMITTED p3_events row (event/result accounting breaks)",
        "events.consistency_and_counts",
        Box::new(move |d| {
            if ret < 0 {
                return Err("no RESULT_COMMITTED event to delete".into());
            }
            mutate_rows(d, "events", move |rows| {
                let before = rows.len();
                rows.retain(|row| {
                    !(gi(row, "seq") == Some(ret)
                        && gs(row, "event_type").as_deref() == Some("RESULT_COMMITTED"))
                });
                if rows.len() == before {
                    return Err(format!("event seq {ret} not found"));
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "workflow_state",
        "flip a SUCCEEDED workflow to FAILED (workflow aggregate/finalization mismatch)",
        "workflows.finalization_and_digest",
        Box::new(move |d| {
            if wf.is_empty() {
                return Err("no workflow to tamper".into());
            }
            let w = wf.clone();
            mutate_rows(d, "workflows", move |rows| {
                let mut done = false;
                for row in rows.iter_mut() {
                    if gs(row, "workflow_id").as_deref() == Some(w.as_str()) {
                        row["status"] = json!("FAILED");
                        done = true;
                    }
                }
                if !done {
                    return Err(format!("workflow {w} not found"));
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "fault_report",
        "mark blocked F11 as PASS/LOCAL (blocked item claiming PASS)",
        "fault.P3-F11",
        Box::new(move |d| {
            mutate_json_file(d, "fault_injection.json", |v| {
                let arr = get(v, "faults")
                    .and_then(|x| x.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut done = false;
                if let Some(faults) = v.get_mut("faults").and_then(|x| x.as_array_mut()) {
                    for f in faults.iter_mut() {
                        let id = gs(f, "id").unwrap_or_default();
                        if id.ends_with("F11") {
                            f["status"] = json!("PASS");
                            f["classification"] = json!("LOCAL");
                            done = true;
                        }
                    }
                }
                if !done && !arr.is_empty() {
                    return Err("F11 not found in fault_injection".into());
                }
                Ok(())
            })
        }),
    ));
    cases.push((
        "perf_data",
        "inflate scale agents_with_results in summary.json (recomputed count must not match)",
        "scale.actual_agents_and_execution",
        Box::new(move |d| {
            mutate_json_file(d, "summary.json", |v| {
                if let Some(scale) = v.get_mut("scale").and_then(|x| x.as_array_mut()) {
                    if let Some(first) = scale.first_mut() {
                        let cur = gi(first, "agents_with_results").unwrap_or(0);
                        first["agents_with_results"] = json!(cur + 7);
                        return Ok(());
                    }
                }
                Err("summary.scale missing".into())
            })
        }),
    ));
    cases.push((
        "manifest",
        "corrupt one hash in checksums.sha256 (manifest verification must fail)",
        "artifacts.checksums",
        Box::new(move |d| {
            let path = d.join("checksums.sha256");
            let text = std::fs::read_to_string(&path).map_err(|e| format!("read checksums: {e}"))?;
            let mut lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
            if lines.is_empty() {
                return Err("empty checksums.sha256".into());
            }
            let first = &lines[0];
            if first.len() < 66 {
                return Err("malformed first manifest line".into());
            }
            let mut h = first[..64].to_string();
            let c0 = h.chars().next().unwrap_or('0');
            let c1 = if c0 == '0' { '1' } else { '0' };
            h.replace_range(0..1, &c1.to_string());
            lines[0] = format!("{h}{}", &first[64..]);
            std::fs::write(&path, format!("{}\n", lines.join("\n")))
                .map_err(|e| format!("write checksums: {e}"))?;
            Ok(())
        }),
    ));
    cases.push((
        "verdict",
        "flip summary overall verdict to PASS (final P3 verdict must remain BLOCKED)",
        "labels.honest_and_no_overclaim",
        Box::new(move |d| {
            mutate_json_file(d, "summary.json", |v| {
                v["verdict"] = json!("PASS");
                v["overall_verdict"] = json!("PASS");
                Ok(())
            })
        }),
    ));
    let r12 = r.clone();
    cases.push((
        "effect_ledger",
        "delete one p3_side_effect_ledger row (result without matching fenced effect)",
        "effects.ledger_matches_results",
        Box::new(move |d| {
            if r12.is_empty() {
                return Err("no effect row to delete".into());
            }
            let t = r12.clone();
            mutate_rows(d, "side_effect_ledger", move |rows| {
                let before = rows.len();
                // delete the final effect row of the chosen task
                if let Some(pos) = rows.iter().position(|row| {
                    gs(row, "task_id").as_deref() == Some(t.as_str())
                        && gs(row, "idempotency_key")
                            .unwrap_or_default()
                            .contains(":effect:final")
                }) {
                    rows.remove(pos);
                } else if let Some(pos) = rows
                    .iter()
                    .position(|row| gs(row, "task_id").as_deref() == Some(t.as_str()))
                {
                    rows.remove(pos);
                } else {
                    return Err(format!("no effect row for {t}"));
                }
                let _ = before;
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "rejection_removal",
        "delete an old-token result_commit rejection row (F04 stale-attempt evidence must be recorded)",
        "fault.P3-F04",
        Box::new(move |d| {
            if rejseq < 0 {
                return Err("no old-token result_commit rejection found".into());
            }
            let task = rejtask.clone();
            mutate_rows(d, "rejections", move |rows| {
                let before = rows.len();
                rows.retain(|row| gi(row, "seq") != Some(rejseq));
                if rows.len() == before {
                    return Err(format!("rejection seq {rejseq} not found"));
                }
                let _ = &task;
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "checkpoint_delete",
        "delete an older checkpoint row (version contiguity/cleanup guard must fail)",
        "checkpoints.versions_contiguous",
        Box::new(move |d| {
            if cpdel.is_empty() {
                return Err("no task with >=2 checkpoints (version 1) to delete".into());
            }
            let cid = cpdel.clone();
            mutate_rows(d, "checkpoints", move |rows| {
                let before = rows.len();
                rows.retain(|row| gs(row, "checkpoint_id").as_deref() != Some(cid.as_str()));
                if rows.len() == before {
                    return Err("checkpoint target not found".into());
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));
    cases.push((
        "lease_event_forge",
        "change the owner on a lease-grant ACQUIRED/TAKEOVER event (timeline vs lease row/result mismatch)",
        "leases.active_lease_matches_latest_grant",
        Box::new(move |d| {
            if levseq < 0 {
                return Err("no ACQUIRED/TAKEOVER event to forge".into());
            }
            let t = levtask.clone();
            let t2 = levtask.clone();
            mutate_rows(d, "events", move |rows| {
                let mut done = false;
                for row in rows.iter_mut() {
                    if gi(row, "seq") == Some(levseq) && gs(row, "task_id").as_deref() == Some(t.as_str()) {
                        row["lease_owner"] = json!("forged-owner");
                        done = true;
                    }
                }
                if !done {
                    return Err("lease grant event not found".into());
                }
                Ok(())
            })?;
            // keep the derived lease_events alias consistent so the domain check (not alias drift) catches it
            let alias = d.join("lease_events.jsonl");
            if alias.is_file() {
                mutate_rows(d, "lease_events", move |rows| {
                    for row in rows.iter_mut() {
                        if gi(row, "seq") == Some(levseq)
                            && gs(row, "task_id").as_deref() == Some(t2.as_str())
                        {
                            row["lease_owner"] = json!("forged-owner");
                        }
                    }
                    Ok(())
                })?;
            }
            Ok(())
        }),
    ));
    cases.push((
        "fencing_counter_rollback",
        "lower p3_fencing_counter.value by 1 (counter must never regress below granted tokens)",
        "fencing.counter_matches_grants",
        Box::new(move |d| {
            if counter_val <= 0 {
                return Err("counter is 0".into());
            }
            mutate_rows(d, "fencing_counter", move |rows| {
                if let Some(row) = rows.first_mut() {
                    row["value"] = json!(counter_val - 1);
                }
                Ok(())
            })?;
            Ok(())
        }),
    ));

    let only_set: Vec<String> = only
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut results: Vec<CaseOutcome> = Vec::new();
    let mut failed_names: Vec<String> = Vec::new();
    for (name, description, expected, mutator) in cases {
        if !only_set.is_empty() && !only_set.iter().any(|o| name.contains(o.as_str())) {
            continue;
        }
        let dir = run_dir.to_path_buf();
        let scratch = scratch_root.to_path_buf();
        // refresh checksum manifest after the semantic mutation (except the manifest case)
        let is_manifest = name == "manifest";
        let wrapped: Box<dyn FnOnce(&Path) -> Result<(), String> + Send> = Box::new(move |d: &Path| {
            mutator(d)?;
            if !is_manifest {
                checksum::refresh_manifest(d)?;
            }
            Ok(())
        });
        // run_case takes FnOnce; wrap through Option to satisfy the borrow checker across await-turns
        let holder = std::sync::Mutex::new(Some(wrapped));
        let outcome = run_case(name, description, expected, &dir, &scratch, keep, move |d| {
            let f = holder
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| "mutator already used".to_string())?;
            f(d)
        })
        .await;
        if !outcome.passed {
            failed_names.push(name.to_string());
        }
        results.push(outcome);
    }

    let after = fingerprint(run_dir)?;
    let source_diff = diff_fp(&before, &after);
    let source_unchanged = source_diff.is_empty();
    let passed = results.iter().filter(|c| c.passed).count();
    let failed = results.len() - passed;
    let all_ok = failed == 0 && source_unchanged && !results.is_empty();
    let out = json!({
        "tool": "p3-verify",
        "version": env!("CARGO_PKG_VERSION"),
        "mode": "tamper-self-test",
        "source_run_dir": run_dir.display().to_string(),
        "scratch_root": scratch_root.display().to_string(),
        "generated_at_ms": now_ms(),
        "case_count": results.len(),
        "passed": passed,
        "failed": failed,
        "all_cases_rejected_as_expected": failed == 0 && !results.is_empty(),
        "source_files": before.len(),
        "source_unchanged": source_unchanged,
        "source_diff": source_diff,
        "cases": results.iter().map(|c| json!({
            "name": c.name,
            "description": c.description,
            "expected_check": c.expected_check,
            "detected": c.detected,
            "expected_check_failed": c.expected_check_failed,
            "passed": c.passed,
            "failed_checks": c.failed_checks,
            "detail": c.detail,
        })).collect::<Vec<_>>(),
        "result": if all_ok { "PASS" } else { "FAIL" },
    });
    crate::util::write_json(out_path, &out)?;
    Ok(out)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[allow(dead_code)]
fn _unused_baseline(_: &Path) -> Option<PathBuf> {
    let _ = baseline::BASELINE_ENTRIES;
    None
}
