//! Shared helpers: DSN handling / redaction, JSON checks, DB scalar helpers.

use p3_store::PgStore;
use serde_json::{json, Value};

/// Error that is printed as `{"ok":false,"error":...}` on stderr and exits 2.
#[derive(Debug)]
pub struct ToolError {
    pub message: String,
    pub code: i32,
}

impl ToolError {
    pub fn new(message: impl Into<String>) -> Self {
        ToolError {
            message: message.into(),
            code: 2,
        }
    }
}

impl From<p3_store::StoreError> for ToolError {
    fn from(e: p3_store::StoreError) -> Self {
        ToolError::new(e.to_string())
    }
}

pub type ToolResult = Result<Value, ToolError>;

/// Parse a DSN and redact the password (if any) for safe logging.
pub fn redact_dsn(dsn: &str) -> String {
    if let Some(pos) = dsn.find("://") {
        let start = pos + 3;
        if let Some(at_rel) = dsn[start..].find('@') {
            let seg = &dsn[start..start + at_rel];
            if let Some(colon) = seg.find(':') {
                return format!("{}{}:***{}", &dsn[..start], &seg[..colon], &dsn[start + at_rel..]);
            }
        }
    }
    dsn.to_string()
}

/// Best-effort redaction of DSN passwords / full DSN in any output text.
pub fn redact(text: &str, dsn: &str) -> String {
    let mut out = text.to_string();
    if !dsn.is_empty() {
        let safe = redact_dsn(dsn);
        if safe != dsn {
            out = out.replace(dsn, &safe);
        }
    }
    // Sweep any remaining `scheme://user:password@` patterns (e.g. a DSN
    // embedded in an error from a different source).
    let mut res = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find("://") {
        let (before, after_scheme) = rest.split_at(pos + 3);
        res.push_str(before);
        match after_scheme.find('@') {
            Some(at) => {
                let seg = &after_scheme[..at];
                let clean = !seg.is_empty()
                    && !seg.contains('/')
                    && !seg.contains('"')
                    && !seg.contains('\'')
                    && !seg.contains(' ')
                    && !seg.contains('\n')
                    && !seg.contains('\t');
                if clean {
                    if let Some(colon) = seg.find(':') {
                        res.push_str(&seg[..colon]);
                        res.push_str(":***");
                        rest = &after_scheme[at..];
                        continue;
                    }
                }
                let ch = after_scheme.chars().next().unwrap_or(' ');
                res.push(ch);
                rest = &after_scheme[ch.len_utf8()..];
            }
            None => {
                res.push_str(after_scheme);
                rest = "";
            }
        }
    }
    res.push_str(rest);
    res
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub pass: bool,
    pub detail: String,
}

pub fn push_check(checks: &mut Vec<Check>, name: &str, pass: bool, detail: impl Into<String>) {
    checks.push(Check {
        name: name.to_string(),
        pass,
        detail: detail.into(),
    });
}

pub fn checks_json(checks: &[Check]) -> Value {
    Value::Array(
        checks
            .iter()
            .map(|c| json!({"name": c.name, "pass": c.pass, "detail": c.detail}))
            .collect(),
    )
}

pub fn all_pass(checks: &[Check]) -> bool {
    checks.iter().all(|c| c.pass)
}

/// A compact summary of failing checks for the `error` field.
pub fn failure_summary(checks: &[Check]) -> String {
    let failed: Vec<String> = checks
        .iter()
        .filter(|c| !c.pass)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    if failed.is_empty() {
        "no failing checks".to_string()
    } else {
        failed.join("; ")
    }
}

/// Basic DB-wide stats shared by `counts`, `export` and `validate`.
pub async fn db_stats(store: &PgStore) -> Result<Value, ToolError> {
    let tasks = store.task_counts().await?;
    let workflows = store.workflow_counts().await?;
    let outbox = store.outbox_counts().await?;
    let client = store
        .pool()
        .get()
        .await
        .map_err(|e| ToolError::new(format!("pool: {e}")))?;
    let database: String = client
        .query_one("SELECT current_database()", &[])
        .await
        .map_err(|e| ToolError::new(format!("current_database failed: {e}")))?
        .try_get(0)
        .unwrap_or_default();
    let now_ms: i64 = client
        .query_one(
            "SELECT (extract(epoch from clock_timestamp()) * 1000)::bigint",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("db clock failed: {e}")))?
        .try_get(0)
        .unwrap_or(0);
    let mut tables = serde_json::Map::new();
    for table in p3_store::P3_TABLES {
        // Table names come from the fixed P3_TABLES constant, never user input.
        let n: i64 = client
            .query_one(&format!("SELECT count(*)::bigint FROM {table}"), &[])
            .await
            .map_err(|e| ToolError::new(format!("count {table} failed: {e}")))?
            .try_get(0)
            .unwrap_or(0);
        tables.insert(table.to_string(), json!(n));
    }
    let token_row = client
        .query_one(
            "SELECT (SELECT value FROM p3_fencing_counter WHERE id = 1) AS counter, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_tasks)::bigint AS max_task, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_leases)::bigint AS max_lease, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_results)::bigint AS max_result, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_checkpoints)::bigint AS max_checkpoint, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_side_effect_ledger)::bigint AS max_effect, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_events WHERE fencing_token IS NOT NULL)::bigint AS max_event, \
             (SELECT count(*) FROM p3_tasks WHERE status IN ('LEASED','RUNNING'))::bigint AS active_tasks, \
             (SELECT count(*) FROM p3_leases WHERE status = 'ACTIVE')::bigint AS active_leases, \
             (SELECT count(*) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER'))::bigint AS grant_events",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("token stats failed: {e}")))?;
    let g = |name: &str| -> i64 { token_row.try_get(name).unwrap_or(0) };
    let counter = g("counter");
    let max_task = g("max_task");
    let max_lease = g("max_lease");
    let max_result = g("max_result");
    let max_checkpoint = g("max_checkpoint");
    let max_effect = g("max_effect");
    let max_event = g("max_event");
    let max_all = [
        max_task,
        max_lease,
        max_result,
        max_checkpoint,
        max_effect,
        max_event,
    ]
    .into_iter()
    .max()
    .unwrap_or(0);
    let schema_version = store.get_meta("schema_version").await.ok().flatten();
    Ok(json!({
        "database": database,
        "generated_at_ms": now_ms,
        "schema_version": schema_version,
        "tables": Value::Object(tables),
        "counts": {
            "tasks": tasks,
            "workflows": workflows,
            "outbox": outbox,
        },
        "counter_max_token": counter,
        "max_task_fencing_token": max_task,
        "max_lease_fencing_token": max_lease,
        "max_result_fencing_token": max_result,
        "max_checkpoint_fencing_token": max_checkpoint,
        "max_effect_fencing_token": max_effect,
        "max_event_fencing_token": max_event,
        "max_token_any": max_all,
        "counter_ge_all_tokens": counter >= max_all,
        "counter_eq_max_token": counter == max_all,
        "grant_event_count": g("grant_events"),
        "active_tasks": g("active_tasks"),
        "active_leases": g("active_leases"),
        "outbox_pending": outbox.pending,
        "quiescent": g("active_tasks") == 0 && g("active_leases") == 0,
    }))
}

/// Global fencing-counter authority snapshot: `{counter, max_token_any,
/// quiescent, ...}`. Read-only.
pub async fn token_authority(store: &PgStore) -> Result<Value, ToolError> {
    let client = store
        .pool()
        .get()
        .await
        .map_err(|e| ToolError::new(format!("pool: {e}")))?;
    let row = client
        .query_one(
            "SELECT (SELECT value FROM p3_fencing_counter WHERE id = 1)::bigint AS counter, \
             (SELECT count(*) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER'))::bigint AS grants, \
             (SELECT count(DISTINCT fencing_token) FROM p3_events WHERE event_type IN ('ACQUIRED','TAKEOVER') AND fencing_token IS NOT NULL)::bigint AS distinct_grant_tokens, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_tasks)::bigint AS max_task, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_leases)::bigint AS max_lease, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_results)::bigint AS max_result, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_checkpoints)::bigint AS max_checkpoint, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_side_effect_ledger)::bigint AS max_effect, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_events WHERE fencing_token IS NOT NULL)::bigint AS max_event, \
             (SELECT COALESCE(max(fencing_token), 0) FROM p3_rejections WHERE fencing_token IS NOT NULL)::bigint AS max_rejection, \
             (SELECT count(*) FROM p3_tasks WHERE status IN ('LEASED','RUNNING'))::bigint AS active_tasks, \
             (SELECT count(*) FROM p3_leases WHERE status = 'ACTIVE')::bigint AS active_leases",
            &[],
        )
        .await
        .map_err(|e| ToolError::new(format!("token authority query: {e}")))?;
    let g = |name: &str| -> i64 { row.try_get(name).unwrap_or(0) };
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
    let quiescent = g("active_tasks") == 0 && g("active_leases") == 0;
    Ok(json!({
        "counter": counter,
        "max_task_fencing_token": g("max_task"),
        "max_lease_fencing_token": g("max_lease"),
        "max_result_fencing_token": g("max_result"),
        "max_checkpoint_fencing_token": g("max_checkpoint"),
        "max_effect_fencing_token": g("max_effect"),
        "max_event_fencing_token": g("max_event"),
        "max_rejection_fencing_token": g("max_rejection"),
        "max_token_any": max_all,
        "grant_events": g("grants"),
        "distinct_grant_tokens": g("distinct_grant_tokens"),
        "active_tasks": g("active_tasks"),
        "active_leases": g("active_leases"),
        "quiescent": quiescent,
        "counter_ge_all": counter >= max_all,
        "counter_eq_max": counter == max_all,
    }))
}
