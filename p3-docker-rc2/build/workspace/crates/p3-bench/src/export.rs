//! DB export, baseline verification and checksums.

use crate::run::Bench;
use crate::util::{iso, now_ms, sha256_file, sha256_hex, walk_files, write_json, write_text, R};
use serde_json::{json, Value};
use std::path::Path;

fn extras(_tbl: &str, cols: &[&str]) -> String {
    if cols.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = cols
        .iter()
        .map(|c| format!("'{c}_ms', (extract(epoch from t.{c})*1000)::bigint"))
        .collect();
    format!(" || jsonb_build_object({})", parts.join(", "))
}

fn table_sql(table: &str, time_cols: &[&str], order: &str) -> String {
    format!(
        "SELECT to_jsonb(t){}{} AS row FROM {table} t ORDER BY {order}",
        if time_cols.is_empty() { "" } else { "" },
        extras(table, time_cols)
    )
}

fn table_specs() -> Vec<(
    &'static str,
    Vec<&'static str>,
    &'static str,
    Option<&'static str>,
)> {
    // (table, time_cols, order_by, top-level alias)
    vec![
        ("p3_run_meta", vec!["updated_at"], "t.key", Some("run_meta.jsonl")),
        (
            "p3_fencing_counter",
            vec![],
            "t.id",
            Some("fencing_counter.jsonl"),
        ),
        (
            "p3_nodes",
            vec!["started_at", "last_seen_at", "stopped_at"],
            "t.node_id",
            Some("nodes.jsonl"),
        ),
        (
            "p3_agents",
            vec!["registered_at", "last_seen_at"],
            "t.agent_id",
            Some("agents.jsonl"),
        ),
        (
            "p3_schedulers",
            vec!["started_at", "last_seen_at", "stopped_at"],
            "t.scheduler_id",
            Some("schedulers.jsonl"),
        ),
        (
            "p3_workflows",
            vec!["created_at", "updated_at", "finished_at"],
            "t.workflow_id",
            Some("workflows.jsonl"),
        ),
        (
            "p3_tasks",
            vec!["available_at", "created_at", "updated_at", "completed_at"],
            "t.task_id",
            Some("tasks.jsonl"),
        ),
        (
            "p3_leases",
            vec!["lease_until", "acquired_at", "heartbeat_at", "updated_at"],
            "t.task_id",
            Some("leases.jsonl"),
        ),
        (
            "p3_checkpoints",
            vec!["created_at"],
            "t.task_id, t.checkpoint_version",
            Some("checkpoints.jsonl"),
        ),
        (
            "p3_checkpoint_blobs",
            vec!["created_at"],
            "t.checkpoint_id",
            Some("checkpoint_blobs.jsonl"),
        ),
        (
            "p3_results",
            vec!["created_at"],
            "t.task_id",
            Some("results.jsonl"),
        ),
        (
            "p3_side_effect_ledger",
            vec!["committed_at"],
            "t.committed_at, t.effect_id",
            Some("effect_ledger.jsonl"),
        ),
        ("p3_events", vec!["occurred_at"], "t.seq", Some("events.jsonl")),
        (
            "p3_rejections",
            vec!["occurred_at"],
            "t.seq",
            Some("rejections.jsonl"),
        ),
        (
            "p3_outbox",
            vec!["created_at", "published_at"],
            "t.created_at, t.event_id",
            Some("outbox.jsonl"),
        ),
        (
            "p3_workflow_results",
            vec!["created_at"],
            "t.workflow_id",
            Some("workflow_results.jsonl"),
        ),
    ]
}

pub async fn export_database(b: &Bench) -> R<()> {
    let db_dir = b.run_dir.join("db_export");
    let mut meta: Vec<Value> = Vec::new();
    let mut all_events: Vec<Value> = Vec::new();
    for (table, tcols, order, alias) in table_specs() {
        let sql = table_sql(table, &tcols, order);
        let rows =
            b.db.query_values(&sql)
                .await
                .map_err(|e| format!("export {table}: {e}"))?;
        let mut text = String::new();
        for r in &rows {
            text.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
            text.push('\n');
        }
        write_text(&db_dir.join(format!("{table}.jsonl")), &text)?;
        if let Some(a) = alias {
            write_text(&b.run_dir.join(a), &text)?;
        }
        if table == "p3_events" {
            all_events = rows.clone();
        }
        meta.push(json!({"table": table, "rows": rows.len(), "file": format!("db_export/{table}.jsonl"), "alias": alias, "order_by": order, "time_cols_ms": tcols.iter().map(|c| format!("{c}_ms")).collect::<Vec<_>>()}));
    }
    // lease lifecycle event subset
    let lease_events: Vec<Value> = all_events
        .iter()
        .filter(|e| {
            let t = e["event_type"].as_str().unwrap_or("");
            t.contains("ACQUIR")
                || t.contains("TAKEOVER")
                || t.contains("RENEW")
                || t.contains("EXPIR")
                || t.contains("RELEAS")
                || t == "STARTED"
        })
        .cloned()
        .collect();
    let mut text = String::new();
    for r in &lease_events {
        text.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
        text.push('\n');
    }
    write_text(&b.run_dir.join("lease_events.jsonl"), &text)?;
    write_json(
        &db_dir.join("_export_meta.json"),
        &json!({
            "exported_at_ms": now_ms(),
            "exported_at": iso(now_ms()),
            "database": b.db.db_name,
            "run_id": b.run_id,
            "format": "one JSON object per row; keys = exact SQL column names + *_ms epoch-ms extras for timestamptz columns",
            "writers_stopped_before_export": true,
            "tables": meta,
            "lease_events_rows": lease_events.len(),
            "lease_events_filter": "event_type contains ACQUIR|TAKEOVER|RENEW|EXPIR|RELEAS or == STARTED",
            "note": "p3_fencing_counter is exported as-is; reset happened only at fresh run start (value 0), never between campaigns.",
        }),
    )?;
    Ok(())
}

/// Verify P0–P2 baseline manifest (686 entries) without modifying any P0–P2 file.
pub async fn verify_baseline(repo_root: &Path, manifest: &Path) -> R<Value> {
    let text = std::fs::read_to_string(manifest).map_err(|e| format!("read manifest: {e}"))?;
    let manifest_sha = sha256_file(manifest)?;
    let mut entries = 0i64;
    let mut verified = 0i64;
    let mut mismatches: Vec<Value> = Vec::new();
    let mut missing = 0i64;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, "  ");
        let (Some(hash), Some(rel)) = (parts.next(), parts.next()) else {
            mismatches.push(json!({"line": i + 1, "error": "malformed line"}));
            continue;
        };
        entries += 1;
        let p = repo_root.join(rel);
        if !p.is_file() {
            missing += 1;
            mismatches.push(json!({"path": rel, "error": "missing"}));
            continue;
        }
        match sha256_file(&p) {
            Ok(h) if h == hash => verified += 1,
            Ok(h) => mismatches.push(json!({"path": rel, "expected": hash, "actual": h})),
            Err(e) => mismatches.push(json!({"path": rel, "error": e})),
        }
    }
    Ok(json!({
        "manifest": "p3/audit/p0-p2-baseline-sha256.txt",
        "manifest_sha256": manifest_sha,
        "entries": entries,
        "verified": verified,
        "missing": missing,
        "mismatches": mismatches,
        "all_ok": entries > 0 && mismatches.is_empty() && verified == entries,
        "snapshot_path": "baseline/p0-p2-baseline-sha256.txt",
        "checked_at_ms": now_ms(),
        "note": "P3 bench read-only verification of the P0-P2 baseline manifest; no P0-P2 file was written by p3-bench.",
    }))
}

/// Write `checksums.sha256` LAST: every regular file under run dir except itself.
pub fn write_checksums(run_dir: &Path) -> R<()> {
    let files = walk_files(run_dir)?;
    let mut lines = String::new();
    let mut n = 0usize;
    for rel in files {
        if rel == "checksums.sha256" {
            continue;
        }
        let hash = sha256_file(&run_dir.join(&rel))?;
        lines.push_str(&format!("{hash}  {rel}\n"));
        n += 1;
    }
    write_text(&run_dir.join("checksums.sha256"), &lines)?;
    eprintln!("p3-bench: checksums.sha256 written for {n} files");
    Ok(())
}

pub fn unused_guard() {
    let _ = sha256_hex(b"");
}
