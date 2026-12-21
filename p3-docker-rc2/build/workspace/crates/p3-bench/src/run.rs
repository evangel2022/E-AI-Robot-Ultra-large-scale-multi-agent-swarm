//! p3-bench orchestration: run setup, phase helpers, fault/scale/soak dispatch.

use crate::db::{Db, TaskDef, WorkflowDef};
use crate::ops;
use crate::proc::{NodeOpts, ProcManager, Role, SchedulerOpts};
use crate::util::{
    ensure_dir, find_repo_root, iso, now_ms, percentile, read_json, round2, sha256_file, sha256_hex,
    wait_until, write_json, write_jsonl, write_text, R,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RunArgs {
    pub out: String,
    pub mode: String,
    pub dsn: String,
    pub scale: String,
    pub soak_seconds: u64,
    pub quick: bool,
    pub only: Option<String>,
    pub bin_dir: Option<String>,
}

pub struct Bench {
    pub run_id: String,
    pub run_dir: PathBuf,
    pub repo_root: PathBuf,
    pub db: Db,
    pub procs: ProcManager,
    pub started_ms: i64,
    pub timings: Vec<Value>,
    pub faults: Vec<Value>,
    pub run_log: Vec<Value>,
    pub phase: String,
    pub scale_results: Vec<Value>,
    pub soak_result: Option<Value>,
    pub env: Value,
    pub only: Option<Vec<String>>,
    pub scale_list: Vec<usize>,
    pub soak_seconds: u64,
    pub quick: bool,
    pub local_checks: Vec<Value>,
    pub stop_notes: Vec<Value>,
    pub lab_refs: Value,
}

pub fn parse_only(only: &Option<String>) -> Option<Vec<String>> {
    only.as_ref().map(|s| {
        s.split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .filter(|x| !x.is_empty())
            .collect()
    })
}

impl Bench {
    pub async fn new(args: &RunArgs) -> R<Self> {
        let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
        let out_abs = if Path::new(&args.out).is_absolute() {
            PathBuf::from(&args.out)
        } else {
            cwd.join(&args.out)
        };
        // fresh-dir guard: must not exist or be empty
        if out_abs.exists() {
            let mut rd = std::fs::read_dir(&out_abs).map_err(|e| e.to_string())?;
            if rd.next().is_some() {
                return Err(format!(
                    "output directory is not fresh/non-empty: {} (refusing to overwrite evidence)",
                    out_abs.display()
                ));
            }
        }
        ensure_dir(&out_abs)?;
        for sub in ["logs", "evidence", "db_export", "baseline"] {
            ensure_dir(&out_abs.join(sub))?;
        }
        let repo_root = find_repo_root(&out_abs)
            .or_else(|| find_repo_root(&cwd))
            .ok_or_else(|| "cannot locate repo root (p3/audit/p0-p2-baseline-sha256.txt)".to_string())?;
        let db = Db::new(&args.dsn);
        if args.mode != "local" {
            return Err(format!(
                "unsupported --mode '{}': only 'local' is implemented (honest local-only)",
                args.mode
            ));
        }
        if db.db_name != "p3swarm" {
            return Err(format!(
                "--mode local requires the official-local DB 'p3swarm', got '{}' (refusing; use p3test only for tests)",
                db.db_name
            ));
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let bin_dir = match &args.bin_dir {
            Some(b) => PathBuf::from(b),
            None => exe
                .parent()
                .map(|p| p.to_path_buf())
                .ok_or("cannot determine bin dir")?,
        };
        let procs = ProcManager::new(&out_abs, &bin_dir, &args.dsn)?;
        let now = now_ms();
        let run_id = format!(
            "p3-local-{}",
            iso(now)
                .replace(['-', ':', '.'], "")
                .replace('T', "-")
                .replace('Z', "")
        );
        let mut b = Bench {
            run_id,
            run_dir: out_abs,
            repo_root,
            db,
            procs,
            started_ms: now,
            timings: Vec::new(),
            faults: Vec::new(),
            run_log: Vec::new(),
            phase: "init".into(),
            scale_results: Vec::new(),
            soak_result: None,
            env: json!({}),
            only: parse_only(&args.only),
            scale_list: args
                .scale
                .split(',')
                .filter_map(|s| s.trim().parse::<usize>().ok())
                .collect(),
            soak_seconds: args.soak_seconds,
            quick: args.quick,
            local_checks: Vec::new(),
            stop_notes: Vec::new(),
            lab_refs: json!({}),
        };
        if b.quick {
            b.scale_list = b.scale_list.into_iter().take(1).collect();
            b.soak_seconds = b.soak_seconds.min(20);
        }
        let layout_src = b.repo_root.join("p3/artifacts/runs/LAYOUT.md");
        if layout_src.is_file() {
            let _ = std::fs::copy(&layout_src, b.run_dir.join("LAYOUT.md"));
        }
        b.note(
            "run_start",
            json!({"run_id": b.run_id, "out": b.run_dir.to_string_lossy(), "mode": "local", "label": "LOCAL_MULTI_PROCESS", "scale_list": b.scale_list, "soak_seconds": b.soak_seconds, "quick": b.quick}),
        );
        Ok(b)
    }

    pub fn only(&self, token: &str) -> bool {
        match &self.only {
            None => true,
            Some(v) => v.iter().any(|x| x == &token.to_ascii_lowercase()),
        }
    }
    pub fn includes_any(&self, tokens: &[&str]) -> bool {
        match &self.only {
            None => true,
            Some(v) => v.iter().any(|x| tokens.iter().any(|t| t == x)),
        }
    }

    pub fn note(&mut self, event: &str, detail: Value) {
        let ts = now_ms();
        let v = json!({"ts_ms": ts, "iso": iso(ts), "phase": self.phase, "event": event, "detail": detail});
        if let Ok(line) = serde_json::to_string(&v) {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.run_dir.join("run_log.jsonl"))
            {
                let _ = writeln!(f, "{line}");
            }
        }
        self.run_log.push(v);
    }

    pub fn begin(&mut self, phase: &str) {
        self.phase = phase.to_string();
        self.note("phase_begin", json!({"phase": phase}));
    }
    pub fn end(&mut self, phase: &str, started_ms: i64, extra: Value) {
        let dur = now_ms() - started_ms;
        let mut v = json!({"phase": phase, "started_ms": started_ms, "duration_ms": dur});
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) {
            for (k, val) in e {
                o.insert(k.clone(), val.clone());
            }
        }
        self.timings.push(v);
        self.note(
            "phase_end",
            json!({"phase": phase, "duration_ms": dur, "extra": extra}),
        );
    }

    // ---------------------------------------------------------------- DB helpers
    pub async fn q(&self, sql: &str) -> R<Vec<Value>> {
        self.db.query_values(sql).await
    }
    pub async fn qi(&self, sql: &str) -> R<i64> {
        self.db.scalar_i64(sql).await
    }

    /// Wait until all tasks of a workflow are terminal; returns [pending, leased, running, succeeded, failed, cancelled].
    pub async fn wait_workflow_terminal(&self, workflow_id: &str, timeout_ms: u64) -> R<[i64; 6]> {
        let mut last = [0i64; 6];
        let wf = workflow_id.to_string();
        let res = wait_until(
            &format!("workflow {workflow_id} terminal"),
            timeout_ms,
            100,
            || {
                let wf = wf.clone();
                async move {
                    let c = self.db.workflow_task_counts(&wf).await?;
                    Ok(c[0] == 0 && c[1] == 0 && c[2] == 0)
                }
            },
        )
        .await;
        last = self.db.workflow_task_counts(workflow_id).await?;
        match res {
            Ok(()) => Ok(last),
            Err(e) => Err(format!("{e}; counts={last:?}")),
        }
    }

    pub async fn wait_workflow_status(&self, workflow_id: &str, status: &str, timeout_ms: u64) -> R<()> {
        let wf = workflow_id.to_string();
        let st = status.to_string();
        wait_until(
            &format!("workflow {workflow_id} status {status}"),
            timeout_ms,
            100,
            || {
                let wf = wf.clone();
                let st = st.clone();
                async move { Ok(self.db.workflow_status(&wf).await?.as_deref() == Some(st.as_str())) }
            },
        )
        .await
    }

    pub async fn wait_task_status(&self, task_id: &str, wanted: &[&str], timeout_ms: u64) -> R<String> {
        let tid = task_id.to_string();
        let wanted: Vec<String> = wanted.iter().map(|s| s.to_string()).collect();
        wait_until(
            &format!("task {task_id} status in {wanted:?}"),
            timeout_ms,
            80,
            || {
                let tid = tid.clone();
                let wanted = wanted.clone();
                async move {
                    let rows = self
                        .q(&format!("SELECT status FROM p3_tasks WHERE task_id = '{}'", tid))
                        .await?;
                    let st = rows
                        .first()
                        .and_then(|r| r.get("status"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Ok(wanted.iter().any(|w| w == &st))
                }
            },
        )
        .await?;
        let rows = self
            .q(&format!(
                "SELECT status FROM p3_tasks WHERE task_id = '{}'",
                task_id
            ))
            .await?;
        Ok(rows
            .first()
            .and_then(|r| r.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    pub async fn lease_of(&self, task_id: &str) -> R<Option<Value>> {
        let rows = self
            .q(&format!(
                "SELECT to_jsonb(l) || jsonb_build_object('lease_until_ms', (extract(epoch from l.lease_until)*1000)::bigint, 'acquired_at_ms', (extract(epoch from l.acquired_at)*1000)::bigint) AS row FROM p3_leases l WHERE l.task_id = '{}'",
                task_id
            ))
            .await?;
        Ok(rows.into_iter().next())
    }

    pub async fn checkpoint_version(&self, task_id: &str) -> R<i64> {
        self.qi(&format!(
            "SELECT current_checkpoint_version::bigint FROM p3_tasks WHERE task_id = '{}'",
            task_id
        ))
        .await
    }

    pub async fn events_of_type(&self, event_type: &str, workflow_id: &str) -> R<i64> {
        self.qi(&format!(
            "SELECT count(*)::bigint FROM p3_events WHERE event_type = '{}' AND workflow_id = '{}'",
            event_type, workflow_id
        ))
        .await
    }

    pub async fn add_local_check(&mut self, id: &str, pass: bool, detail: Value) {
        let status = if pass { "PASS" } else { "FAIL" };
        self.local_checks
            .push(json!({"id": id, "status": status, "detail": detail}));
        self.note(
            "local_check",
            json!({"id": id, "status": status, "detail": detail}),
        );
    }

    /// Register a fault report (writes evidence file and adds to self.faults).
    #[allow(clippy::too_many_arguments)]
    pub fn push_fault(
        &mut self,
        id: &str,
        name: &str,
        classification: &str,
        status: &str,
        local_equivalent_only: bool,
        workflow_ids: Vec<String>,
        task_ids: Vec<String>,
        node_ids: Vec<String>,
        agent_ids: Vec<String>,
        expected: &str,
        steps: Vec<String>,
        actual: &str,
        notes: &str,
        duration_ms: i64,
        evidence_file: Option<&str>,
        evidence: Value,
    ) {
        let ev_default = format!("evidence/{}.json", id.replace("P3-", ""));
        let ev_file = evidence_file.unwrap_or(&ev_default);
        self.faults.push(json!({
            "id": id,
            "name": name,
            "classification": classification,
            "status": status,
            "local_equivalent_only": local_equivalent_only,
            "real_multi_host": false,
            "workflow_ids": workflow_ids,
            "task_ids": task_ids,
            "node_ids": node_ids,
            "agent_ids": agent_ids,
            "expected": expected,
            "steps": steps,
            "actual": actual,
            "notes": notes,
            "duration_ms": duration_ms,
            "evidence_file": ev_file,
            "evidence": evidence,
        }));
        self.note(
            "fault_recorded",
            json!({"id": id, "status": status, "classification": classification, "actual": actual}),
        );
    }

    // ---------------------------------------------------------------- environment / baseline
    pub async fn collect_environment(&mut self) -> R<()> {
        let pg_version = self
            .db
            .server_version()
            .await
            .unwrap_or_else(|e| format!("unavailable: {e}"));
        let schema_tables = self.db.ensure_schema().await.unwrap_or(0);
        let mut bins = Vec::new();
        for p in [&self.procs.node_bin, &self.procs.sched_bin] {
            let (hash, size) = if p.is_file() {
                (sha256_file(p).ok(), crate::util::file_size(p))
            } else {
                (None, 0)
            };
            bins.push(json!({"name": p.file_name().map(|s| s.to_string_lossy().to_string()), "path": p.to_string_lossy(), "sha256": hash, "size": size}));
        }
        let manifest_path = self.repo_root.join("p3/audit/p0-p2-baseline-sha256.txt");
        let baseline = if manifest_path.is_file() {
            crate::export::verify_baseline(&self.repo_root, &manifest_path)
                .await
                .unwrap_or_else(|e| json!({"error": e}))
        } else {
            json!({"error": "manifest missing"})
        };
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown".into());
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let cpu = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
        self.env = json!({
            "run_id": self.run_id,
            "label": "LOCAL_MULTI_PROCESS",
            "scope": "single Windows host, multiple OS processes, local WSL2 PostgreSQL",
            "generated_at": iso(now_ms()),
            "hostname": hostname,
            "host_label": "local-host",
            "os": os,
            "os_version": os_version(),
            "arch": arch,
            "cpu_logical": cpu,
            "hosts_used": 1,
            "wsl_pg": {"host": "127.0.0.1", "port": 55432, "database": self.db.db_name, "server_version": pg_version, "schema_tables": schema_tables, "dsn_sanitized": self.db.sanitized_dsn()},
            "p3_binaries": bins,
            "rustc": env!("CARGO_PKG_VERSION"),
            "bench_binary": std::env::current_exe().ok().map(|p| p.to_string_lossy().to_string()),
            "admin_ports": {"nodes": "19201-19299", "schedulers": "19301-19399"},
            "network": "loopback only; no NATS broker used by p3-node/p3-scheduler; P3 NATS lab on 14222-14224 (separate evidence)",
            "p1_p2_ports_touched": false,
            "p1_p2_dbs_touched": false,
        });
        write_json(&self.run_dir.join("environment.json"), &self.env)?;
        write_json(&self.run_dir.join("baseline.json"), &baseline)?;
        let baseline_dir = self.run_dir.join("baseline");
        ensure_dir(&baseline_dir)?;
        if manifest_path.is_file() {
            let _ = std::fs::copy(&manifest_path, baseline_dir.join("p0-p2-baseline-sha256.txt"));
        }
        self.note("environment_collected", self.env.clone());
        Ok(())
    }

    // ---------------------------------------------------------------- main run
    pub async fn run(mut self) -> R<()> {
        self.collect_environment().await?;
        self.procs.check_binaries()?;
        self.procs.check_binaries().map_err(|e| {
            format!(
                "{e} (build p3-node/p3-scheduler first: cargo build -p p3-bench -p p3-node -p p3-scheduler)"
            )
        })?;
        self.begin("setup");
        let t0 = now_ms();
        self.db.ensure_schema().await?;
        self.db.reset_for_benchmark(&self.run_id).await?;
        self.db.set_meta("label", "LOCAL_MULTI_PROCESS").await?;
        self.db.set_meta("hosts", "1").await?;
        self.end("setup", t0, json!({"db": self.db.db_name, "reset": true}));
        self.note("db_reset", json!({"db": self.db.db_name, "run_id": self.run_id, "fencing_counter": 0, "note": "fencing counter reset only at fresh run start; never reset between campaigns"}));

        if self.only.is_none()
            || self.includes_any(&["local", "faults", "all"])
            || self
                .only
                .as_ref()
                .map(|v| v.iter().any(|x| x.starts_with('f')))
                .unwrap_or(false)
        {
            self.run_local_faults().await?;
        }

        // scale
        if self.only.is_none()
            || self
                .only
                .as_ref()
                .map(|v| v.iter().any(|x| x.starts_with("scale")))
                .unwrap_or(false)
        {
            let list = self.scale_list.clone();
            for n in list {
                if self.only.is_some() && !self.only("scale{n}".replace("{n}", &n.to_string()).as_str()) {
                    continue;
                }
                self.run_scale(n).await?;
            }
        }

        // soak
        if self.only.is_none() || self.only("soak") {
            self.run_soak().await?;
        }

        // stop any remaining writers before export
        self.begin("teardown");
        let t0 = now_ms();
        let stops = self.procs.stop_all().await;
        self.stop_notes.extend(stops);
        // wait until DB has no active leases / running tasks (writers stopped)
        let _ = wait_until("db quiescent", 25_000, 200, || async {
            let leased = self
                .qi("SELECT count(*)::bigint FROM p3_tasks WHERE status IN ('LEASED','RUNNING')")
                .await?;
            Ok(leased == 0)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        self.end(
            "teardown",
            t0,
            json!({"processes_stopped": self.procs.handles.len()}),
        );
        self.note(
            "all_writers_stopped",
            json!({"handles": self.procs.handles.iter().map(|h| h.snapshot()).collect::<Vec<_>>()}),
        );
        // Bench-side outbox relay: flush every remaining pending p3_outbox row
        // (runtime has no NATS publisher) so the exported state has pending=0.
        match crate::report::flush_pending_outbox(&self).await {
            Ok(v) => self.note("outbox_global_flush", v),
            Err(e) => self.note("outbox_global_flush_error", json!({"error": e})),
        }
        self.run_lab_and_blocked_faults().await?;
        self.phase = "export".into();

        // export DB + write evidence & reports
        crate::export::export_database(&self).await?;
        crate::soak::finalize_soak_evidence(&mut self).await?;
        self.finalize_reports().await?;
        crate::export::write_checksums(&self.run_dir)?;
        Ok(())
    }
}

fn os_version() -> String {
    #[cfg(windows)]
    {
        // best-effort via `cmd /c ver` (fast, no extra deps)
        if let Ok(out) = std::process::Command::new("cmd").args(["/C", "ver"]).output() {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout).trim().to_string();
            }
        }
    }
    std::env::consts::OS.to_string()
}

/// Convenience for scale/soak: node options for a fresh campaign.
pub fn campaign_node(node_id: &str, prefix: &str, agents: u32, ttl_ms: u64) -> NodeOpts {
    NodeOpts::new(node_id, prefix, agents).ttl(ttl_ms)
}
pub fn campaign_sched(id: &str, ttl_ms: u64, batch: u32, tick_ms: u64) -> SchedulerOpts {
    let mut s = SchedulerOpts::new(id).fast(ttl_ms);
    s.claim_batch = batch;
    s.tick_ms = tick_ms;
    s
}

/// Re-exported helper for fault modules: compute expected chain output.
pub fn expected_output(task_id: &str, payload: &Value) -> Value {
    p3_core::execute_pure(task_id, payload)
}

/// Write a pretty JSON evidence file for a fault and return its relative path.
pub fn write_evidence(run_dir: &Path, name: &str, value: &Value) -> R<String> {
    let rel = format!("evidence/{name}.json");
    write_json(&run_dir.join(&rel), value)?;
    Ok(rel)
}

/// Read a JSONL file into Values.
pub fn read_jsonl(path: &Path) -> R<Vec<Value>> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(line).map_err(|e| format!("{}:{}: {e}", path.display(), i + 1))?);
    }
    Ok(out)
}

/// Stats helpers shared by scale/soak/report.
pub fn latency_stats(mut samples: Vec<f64>) -> Value {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if samples.is_empty() {
        return json!({"p50": 0.0, "p95": 0.0, "p99": 0.0, "min": 0.0, "max": 0.0, "count": 0});
    }
    let min = samples[0];
    let max = samples[samples.len() - 1];
    json!({
        "count": samples.len(),
        "p50": round2(percentile(&samples, 50.0)),
        "p95": round2(percentile(&samples, 95.0)),
        "p99": round2(percentile(&samples, 99.0)),
        "min": round2(min),
        "max": round2(max),
        "mean": round2(samples.iter().sum::<f64>() / samples.len() as f64),
    })
}

/// A small helper to build one-task workflows for faults.
pub fn one_task_wf(wf_id: &str, title: &str, task: TaskDef, meta: Value) -> WorkflowDef {
    WorkflowDef::new(wf_id, title, vec![task]).with_metadata(meta)
}

/// Hash convenience re-exports used in reports.
pub fn sha256_str(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

/// Read lab summary JSON if present.
pub fn try_read_json(path: &Path) -> Option<Value> {
    read_json(path).ok()
}

#[allow(dead_code)]
pub fn unused_imports_guard() {
    let _ = write_jsonl::<Value>;
    let _ = write_text;
    let _ = Role::Node;
    let _ = ops::ms_now;
}
