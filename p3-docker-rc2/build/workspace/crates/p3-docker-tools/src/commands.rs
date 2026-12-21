//! seed / wait / counts / export / get-task / list commands.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use p3_core::TaskStatus;
use p3_store::tokio_postgres::IsolationLevel;
use p3_store::{PgStore, StoreError, TaskCounts, TaskSpec};
use serde_json::{json, Value};

use crate::util::{db_stats, ToolError, ToolResult};
use crate::{CountsArgs, ExportArgs, GetTaskArgs, ListArgs, SeedArgs, WaitArgs};

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// seed
// ---------------------------------------------------------------------------

fn seed_task_ids(args: &SeedArgs) -> Result<Vec<String>, ToolError> {
    if args.tasks == 0 {
        return Err(ToolError::new("--tasks must be >= 1"));
    }
    if let Some(single) = &args.task_id {
        if single.trim().is_empty() {
            return Err(ToolError::new("--task-id must be non-empty"));
        }
        if args.tasks > 1 {
            return Err(ToolError::new(
                "--task-id selects a single task; do not combine with --tasks > 1",
            ));
        }
        return Ok(vec![single.clone()]);
    }
    let prefix = args
        .prefix
        .clone()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| args.workflow.clone());
    Ok((1..=args.tasks)
        .map(|i| format!("{prefix}-task-{i:03}"))
        .collect())
}

pub async fn cmd_seed(store: &PgStore, args: &SeedArgs) -> ToolResult {
    if args.workflow.trim().is_empty() {
        return Err(ToolError::new("--workflow must be non-empty"));
    }
    if args.max_attempts < 1 {
        return Err(ToolError::new("--max-attempts must be >= 1"));
    }
    if args.steps > 10_000 {
        return Err(ToolError::new("--steps must be <= 10000"));
    }
    let task_ids = seed_task_ids(args)?;
    let mut payload = json!({
        "steps": args.steps,
        "step_delay_ms": args.delay_ms,
    });
    if let Some(base) = args.base {
        payload["base"] = json!(base);
    }
    if let Some(raw) = &args.fault_json {
        let fault: Value = serde_json::from_str(raw)
            .map_err(|e| ToolError::new(format!("--fault-json is not valid JSON: {e}")))?;
        payload["fault"] = fault;
    }
    let title = args
        .title
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| format!("P3 docker workload {wf}", wf = args.workflow));

    let specs: Vec<TaskSpec> = task_ids
        .iter()
        .map(|id| {
            let mut spec = TaskSpec::new(id.clone(), payload.clone());
            spec.checkpointable = args.checkpointable;
            spec.max_attempts = args.max_attempts;
            spec.steps = args.steps;
            spec.idempotency_key = Some(format!("{id}:idem"));
            spec
        })
        .collect();

    // Idempotent re-seed: existing workflow with exactly the requested tasks.
    let existing_response = |existing_ids: Vec<String>| -> Value {
        json!({
            "ok": true,
            "command": "seed",
            "workflow_id": args.workflow,
            "title": title,
            "task_ids": task_ids,
            "existing_task_ids": existing_ids,
            "task_count": task_ids.len(),
            "created": false,
            "already_existed": true,
            "idempotent": true,
            "payload_template": payload,
            "idempotency_key_pattern": "{task_id}:idem",
        })
    };

    if let Some(wf) = store.get_workflow(&args.workflow).await? {
        let existing: Vec<String> = store
            .list_tasks_for_workflow(&args.workflow)
            .await?
            .into_iter()
            .map(|t| t.task_id)
            .collect();
        let requested: BTreeSet<&String> = task_ids.iter().collect();
        let have: BTreeSet<&String> = existing.iter().collect();
        if requested == have {
            let mut resp = existing_response(existing);
            resp["existing_workflow_status"] = json!(wf.status);
            return Ok(resp);
        }
        return Err(ToolError::new(format!(
            "workflow {} already exists with a different task set (existing=[{}], requested=[{}]); use a new --workflow/--task-id",
            args.workflow,
            existing.join(","),
            task_ids.join(",")
        )));
    }

    let created = store.create_workflow(&args.workflow, &title, &specs).await;
    match created {
        Ok(wf) => Ok(json!({
            "ok": true,
            "command": "seed",
            "workflow_id": wf.workflow_id,
            "title": wf.title,
            "status": wf.status,
            "state_version": wf.state_version,
            "task_ids": task_ids,
            "task_count": task_ids.len(),
            "created": true,
            "already_existed": false,
            "idempotent": false,
            "payload_template": payload,
            "idempotency_key_pattern": "{task_id}:idem",
            "task_ids_sample": task_ids.iter().take(5).collect::<Vec<_>>(),
        })),
        Err(StoreError::AlreadyExists(msg)) => {
            // Lost a creation race: re-read and treat as idempotent only if identical.
            let existing: Vec<String> = store
                .list_tasks_for_workflow(&args.workflow)
                .await
                .map_err(ToolError::from)?
                .into_iter()
                .map(|t| t.task_id)
                .collect();
            let requested: BTreeSet<&String> = task_ids.iter().collect();
            let have: BTreeSet<&String> = existing.iter().collect();
            if requested == have {
                Ok(existing_response(existing))
            } else {
                Err(ToolError::new(format!(
                    "workflow {} already exists ({msg}) with a different task set; use new ids",
                    args.workflow
                )))
            }
        }
        Err(e) => Err(ToolError::from(e)),
    }
}

// ---------------------------------------------------------------------------
// wait
// ---------------------------------------------------------------------------

fn counts_from_tasks(tasks: &[p3_store::TaskRecord]) -> Value {
    let mut c = TaskCounts::default();
    c.total = tasks.len() as i64;
    for t in tasks {
        match t.status {
            TaskStatus::Pending => c.pending += 1,
            TaskStatus::Leased => c.leased += 1,
            TaskStatus::Running => c.running += 1,
            TaskStatus::Succeeded => c.succeeded += 1,
            TaskStatus::Failed => c.failed += 1,
            TaskStatus::Cancelled => c.cancelled += 1,
        }
    }
    serde_json::to_value(c).unwrap_or(Value::Null)
}

pub async fn cmd_wait(store: &PgStore, args: &WaitArgs) -> ToolResult {
    if args.workflow.trim().is_empty() {
        return Err(ToolError::new("--workflow must be non-empty"));
    }
    let poll_ms = args.poll_ms.max(20);
    let started = std::time::Instant::now();
    let (tasks, wf, all_terminal) = loop {
        let Some(workflow) = store.get_workflow(&args.workflow).await? else {
            return Err(ToolError::new(format!("workflow {} not found", args.workflow)));
        };
        let tasks = store.list_tasks_for_workflow(&args.workflow).await?;
        let all_terminal =
            !tasks.is_empty() && tasks.iter().all(|t| t.status.is_terminal()) && workflow.status != "RUNNING";
        let elapsed = started.elapsed().as_millis() as i64;
        if all_terminal || elapsed >= args.timeout_ms as i64 {
            break (tasks, Some(workflow), all_terminal);
        }
        tokio::time::sleep(std::time::Duration::from_millis(poll_ms)).await;
    };
    let elapsed_ms = started.elapsed().as_millis() as i64;
    let workflow = serde_json::to_value(&wf).unwrap_or(Value::Null);
    let counts = counts_from_tasks(&tasks);
    let workflow_result = store.get_workflow_result(&args.workflow).await?;
    let status = wf
        .as_ref()
        .map(|w| w.status.clone())
        .unwrap_or_else(|| "UNKNOWN".to_string());
    if !all_terminal {
        return Ok(json!({
            "ok": false,
            "command": "wait",
            "error": format!("timed out after {} ms waiting for workflow {} (status={}, counts={})", elapsed_ms, args.workflow, status, counts),
            "workflow_id": args.workflow,
            "status": status,
            "timed_out": true,
            "elapsed_ms": elapsed_ms,
            "timeout_ms": args.timeout_ms,
            "counts": counts,
            "workflow": workflow,
            "workflow_result": workflow_result,
            "tasks": tasks,
        }));
    }
    Ok(json!({
        "ok": true,
        "command": "wait",
        "workflow_id": args.workflow,
        "status": status,
        "timed_out": false,
        "elapsed_ms": elapsed_ms,
        "timeout_ms": args.timeout_ms,
        "counts": counts,
        "workflow": workflow,
        "workflow_result": workflow_result,
        "tasks": tasks,
    }))
}

// ---------------------------------------------------------------------------
// counts
// ---------------------------------------------------------------------------

pub async fn cmd_counts(store: &PgStore, args: &CountsArgs) -> ToolResult {
    let stats = db_stats(store).await?;
    let mut out = json!({
        "ok": true,
        "command": "counts",
        "counts": stats.get("counts").cloned().unwrap_or(Value::Null),
        "tables": stats.get("tables").cloned().unwrap_or(Value::Null),
        "counter_max_token": stats.get("counter_max_token").cloned().unwrap_or(Value::Null),
        "outbox_pending": stats.get("outbox_pending").cloned().unwrap_or(Value::Null),
        "quiescent": stats.get("quiescent").cloned().unwrap_or(Value::Null),
        "stats": stats,
    });
    if let Some(wf_id) = args.workflow.as_deref().filter(|w| !w.trim().is_empty()) {
        let Some(wf) = store.get_workflow(wf_id).await? else {
            out["ok"] = json!(false);
            out["error"] = json!(format!("workflow {wf_id} not found"));
            out["workflow_id"] = json!(wf_id);
            return Ok(out);
        };
        let tasks = store.list_tasks_for_workflow(wf_id).await?;
        let wf_counts = counts_from_tasks(&tasks);
        let wf_result = store.get_workflow_result(wf_id).await?;
        out["workflow_id"] = json!(wf_id);
        out["workflow"] = serde_json::to_value(&wf).unwrap_or(Value::Null);
        out["workflow_counts"] = wf_counts;
        out["workflow_result"] = serde_json::to_value(&wf_result).unwrap_or(Value::Null);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
pub async fn cmd_export(store: &PgStore, args: &ExportArgs) -> ToolResult {
    let out_dir = Path::new(&args.out);
    let run_meta: Option<Value> = match &args.run_meta {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| ToolError::new(format!("cannot read --run-meta file {}: {e}", path)))?;
            let v: Value = serde_json::from_str(&text)
                .map_err(|e| ToolError::new(format!("--run-meta file {} is not JSON: {e}", path)))?;
            Some(v)
        }
        None => None,
    };
    std::fs::create_dir_all(out_dir)
        .map_err(|e| ToolError::new(format!("cannot create export dir {}: {e}", args.out)))?;

    let mut client = store
        .pool()
        .get()
        .await
        .map_err(|e| ToolError::new(format!("pool: {e}")))?;
    let tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(|e| ToolError::new(format!("begin read-only snapshot: {e}")))?;

    let mut files: Vec<String> = Vec::new();
    let mut table_counts = serde_json::Map::new();
    let mut total_rows: i64 = 0;
    for table in p3_store::P3_TABLES {
        // Fixed constant table names only; no user input is interpolated.
        let rows = tx
            .query(&format!("SELECT row_to_json(t)::text FROM {table} t"), &[])
            .await
            .map_err(|e| ToolError::new(format!("export {table} failed: {e}")))?;
        let mut body = String::new();
        let mut n: i64 = 0;
        for row in &rows {
            let text: String = row
                .try_get(0)
                .map_err(|e| ToolError::new(format!("export {table} row decode: {e}")))?;
            body.push_str(&text);
            body.push('\n');
            n += 1;
        }
        let file_name = format!("{table}.jsonl");
        std::fs::write(out_dir.join(&file_name), body)
            .map_err(|e| ToolError::new(format!("write {file_name} failed: {e}")))?;
        files.push(file_name);
        table_counts.insert(table.to_string(), json!(n));
        total_rows += n;
    }

    // ---- stats computed on the same snapshot --------------------------------
    let now_ms: i64 = tx
        .query_one(
            "SELECT (extract(epoch from clock_timestamp()) * 1000)::bigint",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("db clock: {e}")))?
        .try_get(0)
        .unwrap_or(0);
    let db_name: String = tx
        .query_one("SELECT current_database()", &[])
        .await
        .map_err(|e| ToolError::new(format!("current_database: {e}")))?
        .try_get(0)
        .unwrap_or_default();
    let token_row = tx
        .query_one(
            "SELECT (SELECT value FROM p3_fencing_counter WHERE id = 1) AS counter, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_tasks)::bigint AS max_task, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_leases)::bigint AS max_lease, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_results)::bigint AS max_result, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_checkpoints)::bigint AS max_checkpoint, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_side_effect_ledger)::bigint AS max_effect, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_events WHERE fencing_token IS NOT NULL)::bigint AS max_event, \
             (SELECT count(*) FROM p3_tasks)::bigint AS task_total, \
             (SELECT count(*) FROM p3_tasks WHERE status = 'PENDING')::bigint AS task_pending, \
             (SELECT count(*) FROM p3_tasks WHERE status = 'LEASED')::bigint AS task_leased, \
             (SELECT count(*) FROM p3_tasks WHERE status = 'RUNNING')::bigint AS task_running, \
             (SELECT count(*) FROM p3_tasks WHERE status = 'SUCCEEDED')::bigint AS task_succeeded, \
             (SELECT count(*) FROM p3_tasks WHERE status = 'FAILED')::bigint AS task_failed, \
             (SELECT count(*) FROM p3_tasks WHERE status = 'CANCELLED')::bigint AS task_cancelled, \
             (SELECT count(*) FROM p3_workflows)::bigint AS wf_total, \
             (SELECT count(*) FROM p3_workflows WHERE status = 'RUNNING')::bigint AS wf_running, \
             (SELECT count(*) FROM p3_workflows WHERE status = 'SUCCEEDED')::bigint AS wf_succeeded, \
             (SELECT count(*) FROM p3_workflows WHERE status = 'FAILED')::bigint AS wf_failed, \
             (SELECT count(*) FROM p3_workflows WHERE status = 'CANCELLED')::bigint AS wf_cancelled, \
             (SELECT count(*) FROM p3_outbox)::bigint AS outbox_total, \
             (SELECT count(*) FROM p3_outbox WHERE published_at IS NULL)::bigint AS outbox_pending, \
             (SELECT count(*) FROM p3_outbox WHERE published_at IS NOT NULL)::bigint AS outbox_published, \
             (SELECT count(*) FROM p3_leases WHERE status = 'ACTIVE')::bigint AS active_leases, \
             (SELECT count(*) FROM p3_tasks WHERE status IN ('LEASED','RUNNING'))::bigint AS active_tasks, \
             (SELECT count(*) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER'))::bigint AS grant_events",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("export stats: {e}")))?;
    let g = |name: &str| -> i64 { token_row.try_get(name).unwrap_or(0) };
    let counter = g("counter");
    let max_all = [
        g("max_task"),
        g("max_lease"),
        g("max_result"),
        g("max_checkpoint"),
        g("max_effect"),
        g("max_event"),
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    let schema_version: Option<String> = tx
        .query_opt("SELECT value FROM p3_run_meta WHERE key = 'schema_version'", &[])
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<_, String>(0).ok());

    let stats = json!({
        "tool": "p3-docker-tools",
        "tool_version": TOOL_VERSION,
        "format": "p3-docker-db-export-v1",
        "conventions": {
            "files": "<real_table_name>.jsonl (one JSON object per line, all columns)",
            "timestamps": "ISO-8601 UTC strings (PostgreSQL row_to_json default)",
            "jsonb": "nested JSON objects (not strings)",
            "bigint": "JSON numbers",
            "nulls": "null",
            "snapshot": "single REPEATABLE READ READ ONLY transaction"
        },
        "generated_at_ms": now_ms,
        "database": db_name,
        "schema_version": schema_version,
        "tables": Value::Object(table_counts),
        "total_rows": total_rows,
        "counts": {
            "tasks": {
                "total": g("task_total"), "pending": g("task_pending"), "leased": g("task_leased"),
                "running": g("task_running"), "succeeded": g("task_succeeded"),
                "failed": g("task_failed"), "cancelled": g("task_cancelled")
            },
            "workflows": {
                "total": g("wf_total"), "running": g("wf_running"),
                "succeeded": g("wf_succeeded"), "failed": g("wf_failed"),
                "cancelled": g("wf_cancelled")
            },
            "outbox": {
                "total": g("outbox_total"), "pending": g("outbox_pending"),
                "published": g("outbox_published")
            }
        },
        "counter_max_token": counter,
        "max_task_fencing_token": g("max_task"),
        "max_lease_fencing_token": g("max_lease"),
        "max_result_fencing_token": g("max_result"),
        "max_checkpoint_fencing_token": g("max_checkpoint"),
        "max_effect_fencing_token": g("max_effect"),
        "max_event_fencing_token": g("max_event"),
        "max_token_any": max_all,
        "counter_ge_all_tokens": counter >= max_all,
        "counter_eq_max_token": counter == max_all,
        "grant_event_count": g("grant_events"),
        "active_tasks": g("active_tasks"),
        "active_leases": g("active_leases"),
        "outbox_pending": g("outbox_pending"),
        "quiescent": g("active_tasks") == 0 && g("active_leases") == 0,
        "exported_tables": p3_store::P3_TABLES,
    });
    let stats_text =
        serde_json::to_string_pretty(&stats).map_err(|e| ToolError::new(format!("serialize stats: {e}")))?;
    std::fs::write(out_dir.join("stats.json"), &stats_text)
        .map_err(|e| ToolError::new(format!("write stats.json: {e}")))?;
    std::fs::write(out_dir.join("db_stats.json"), &stats_text)
        .map_err(|e| ToolError::new(format!("write db_stats.json: {e}")))?;
    files.push("stats.json".into());
    files.push("db_stats.json".into());

    // ---- schema hashes ------------------------------------------------------
    let cols = tx
        .query(
            "SELECT table_name, column_name, data_type, is_nullable, COALESCE(column_default, '') AS column_default \
             FROM information_schema.columns \
             WHERE table_schema = 'public' AND table_name LIKE 'p3\\_%' \
             ORDER BY table_name, ordinal_position",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("schema columns: {e}")))?;
    let mut col_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for row in &cols {
        let table: String = row.try_get("table_name").unwrap_or_default();
        let col = json!({
            "name": row.try_get::<_, String>("column_name").unwrap_or_default(),
            "data_type": row.try_get::<_, String>("data_type").unwrap_or_default(),
            "nullable": row.try_get::<_, String>("is_nullable").unwrap_or_default() == "YES",
            "default": row.try_get::<_, String>("column_default").unwrap_or_default(),
        });
        col_map.entry(table).or_default().push(col);
    }
    let mut table_hashes = serde_json::Map::new();
    let mut hash_basis = serde_json::Map::new();
    for (table, columns) in &col_map {
        let hash = p3_core::sha256_value(&Value::Array(columns.clone()));
        table_hashes.insert(table.clone(), json!({"columns": columns, "columns_sha256": hash}));
        hash_basis.insert(table.clone(), json!(hash));
    }
    let schema_sha256 = p3_core::sha256_value(&Value::Object(hash_basis));
    let trigs = tx
        .query(
            "SELECT c.relname AS table_name, t.tgname AS trigger_name, p.proname AS function_name \
             FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid \
             WHERE NOT t.tgisinternal AND c.relname LIKE 'p3\\_%' \
             ORDER BY c.relname, t.tgname",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("schema triggers: {e}")))?;
    let mut triggers: Vec<Value> = Vec::new();
    for row in &trigs {
        triggers.push(json!({
            "table": row.try_get::<_, String>("table_name").unwrap_or_default(),
            "trigger": row.try_get::<_, String>("trigger_name").unwrap_or_default(),
            "function": row.try_get::<_, String>("function_name").unwrap_or_default(),
        }));
    }
    let schema_hashes = json!({
        "schema_sha256": schema_sha256,
        "tables": Value::Object(table_hashes),
        "triggers": triggers,
        "trigger_count": triggers.len(),
    });
    std::fs::write(
        out_dir.join("schema_hashes.json"),
        serde_json::to_string_pretty(&schema_hashes).unwrap_or_default(),
    )
    .map_err(|e| ToolError::new(format!("write schema_hashes.json: {e}")))?;
    files.push("schema_hashes.json".into());

    if let Some(meta) = &run_meta {
        std::fs::write(
            out_dir.join("run_meta.json"),
            serde_json::to_string_pretty(meta).unwrap_or_default(),
        )
        .map_err(|e| ToolError::new(format!("write run_meta.json: {e}")))?;
        files.push("run_meta.json".into());
    }
    // End the read-only transaction; nothing was modified.
    tx.commit()
        .await
        .map_err(|e| ToolError::new(format!("end read-only snapshot: {e}")))?;

    let canonical_dir = std::fs::canonicalize(out_dir)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| args.out.clone());
    Ok(json!({
        "ok": true,
        "command": "export",
        "out": args.out,
        "dir": canonical_dir,
        "read_only": true,
        "tables": stats.get("tables").cloned().unwrap_or(Value::Null),
        "files": files,
        "stats": stats,
        "schema_sha256": schema_sha256,
        "run_meta": run_meta,
        "database": db_name,
    }))
}

// ---------------------------------------------------------------------------
// get-task
// ---------------------------------------------------------------------------

pub async fn cmd_get_task(store: &PgStore, args: &GetTaskArgs) -> ToolResult {
    let Some(task) = store.get_task(&args.task_id).await? else {
        return Ok(json!({
            "ok": false,
            "command": "get-task",
            "task_id": args.task_id,
            "error": format!("task {} not found", args.task_id),
        }));
    };
    let lease = store.get_lease(&args.task_id).await?;
    let result = store.get_result(&args.task_id).await?;
    let effects = store.list_effects_for_task(&args.task_id).await?;
    let checkpoints = store.list_checkpoints_for_task(&args.task_id).await?;
    let blobs: BTreeMap<String, Value> = store
        .list_checkpoint_blobs()
        .await?
        .into_iter()
        .map(|b| {
            let actual = p3_core::sha256_hex(b.content.as_bytes());
            (
                b.checkpoint_id.to_string(),
                json!({
                    "content_sha256": b.content_sha256,
                    "actual_content_sha256": actual,
                    "content_len": b.content.len(),
                    "digest_matches_metadata": actual == b.content_sha256,
                    "created_at_ms": b.created_at_ms,
                }),
            )
        })
        .collect();
    let events: Vec<Value> = store
        .list_events_for_task(&args.task_id)
        .await?
        .into_iter()
        .filter(|e| {
            e.workflow_id.as_deref() == Some(task.workflow_id.as_str())
                || e.task_id.as_deref() == Some(args.task_id.as_str())
        })
        .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
        .collect();
    let rejections: Vec<Value> = store
        .list_rejections_for_task(&args.task_id)
        .await?
        .into_iter()
        .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
        .collect();
    let workflow = store.get_workflow(&task.workflow_id).await?;
    let workflow_result = store.get_workflow_result(&task.workflow_id).await?;
    Ok(json!({
        "ok": true,
        "command": "get-task",
        "task_id": args.task_id,
        "task": serde_json::to_value(&task).unwrap_or(Value::Null),
        "workflow": serde_json::to_value(&workflow).unwrap_or(Value::Null),
        "workflow_result": serde_json::to_value(&workflow_result).unwrap_or(Value::Null),
        "lease": serde_json::to_value(&lease).unwrap_or(Value::Null),
        "result": serde_json::to_value(&result).unwrap_or(Value::Null),
        "effects": serde_json::to_value(&effects).unwrap_or(Value::Null),
        "checkpoints": serde_json::to_value(&checkpoints).unwrap_or(Value::Null),
        "checkpoint_blobs": blobs,
        "events": events,
        "rejections": rejections,
    }))
}

// ---------------------------------------------------------------------------
// list
// ---------------------------------------------------------------------------

pub async fn cmd_list(store: &PgStore, args: &ListArgs) -> ToolResult {
    if let Some(wf_id) = args.workflow.as_deref().filter(|w| !w.trim().is_empty()) {
        let Some(wf) = store.get_workflow(wf_id).await? else {
            return Ok(json!({
                "ok": false,
                "command": "list",
                "workflow_id": wf_id,
                "error": format!("workflow {wf_id} not found"),
            }));
        };
        let tasks = store.list_tasks_for_workflow(wf_id).await?;
        let task_ids: BTreeSet<&str> = tasks.iter().map(|t| t.task_id.as_str()).collect();
        let results: Vec<Value> = store
            .list_results_for_workflow(wf_id)
            .await?
            .into_iter()
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
            .collect();
        let effects: Vec<Value> = store
            .list_effects()
            .await?
            .into_iter()
            .filter(|e| task_ids.contains(e.task_id.as_str()))
            .map(|e| serde_json::to_value(e).unwrap_or(Value::Null))
            .collect();
        let checkpoints: Vec<Value> = store
            .list_checkpoints()
            .await?
            .into_iter()
            .filter(|c| task_ids.contains(c.task_id.as_str()))
            .map(|c| serde_json::to_value(c).unwrap_or(Value::Null))
            .collect();
        let wf_result = store.get_workflow_result(wf_id).await?;
        return Ok(json!({
            "ok": true,
            "command": "list",
            "workflow_id": wf_id,
            "workflow": serde_json::to_value(&wf).unwrap_or(Value::Null),
            "workflow_result": serde_json::to_value(&wf_result).unwrap_or(Value::Null),
            "counts": counts_from_tasks(&tasks),
            "tasks": serde_json::to_value(&tasks).unwrap_or(Value::Null),
            "results": results,
            "effects": effects,
            "checkpoints": checkpoints,
        }));
    }
    let workflows = store.list_workflows().await?;
    let tasks = store.list_tasks().await?;
    Ok(json!({
        "ok": true,
        "command": "list",
        "workflow_count": workflows.len(),
        "task_count": tasks.len(),
        "workflows": serde_json::to_value(&workflows).unwrap_or(Value::Null),
        "tasks": serde_json::to_value(&tasks).unwrap_or(Value::Null),
    }))
}
