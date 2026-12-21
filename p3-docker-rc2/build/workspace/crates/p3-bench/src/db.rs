//! Direct PostgreSQL access for p3-bench.
//!
//! The bench talks SQL directly (schema/triggers are the authority) and spawns
//! real `p3-node` / `p3-scheduler` processes. This keeps the harness independent
//! of store/runtime internal API details while the DB triggers enforce the
//! real fencing/lease/checkpoint invariants.

use crate::util::{now_ms, R};
use p3_core::{input_digest, task_steps, EXECUTOR_TYPE};
use serde_json::{json, Value};
use tokio_postgres::{Client, NoTls};

const SCHEMA_SQL: &str = include_str!("../../../sql/001_init.sql");

#[derive(Clone)]
pub struct Db {
    pub dsn: String,
    pub db_name: String,
}

#[derive(Clone, Debug)]
pub struct TaskDef {
    pub task_id: String,
    pub payload: Value,
    pub max_attempts: i32,
    pub checkpointable: bool,
    pub task_type: String,
}

impl TaskDef {
    /// Checkpointable chain task payload: `{steps, step_delay_ms, base?, fault?}`.
    pub fn chain(task_id: &str, steps: u64, step_delay_ms: u64, fault: Option<Value>) -> Self {
        let mut payload = json!({
            "steps": steps,
            "step_delay_ms": step_delay_ms,
        });
        if let Some(f) = fault {
            payload["fault"] = f;
        }
        TaskDef {
            task_id: task_id.to_string(),
            payload,
            max_attempts: 3,
            checkpointable: true,
            task_type: EXECUTOR_TYPE.to_string(),
        }
    }
    pub fn with_max_attempts(mut self, n: i32) -> Self {
        self.max_attempts = n;
        self
    }
    pub fn with_checkpointable(mut self, c: bool) -> Self {
        self.checkpointable = c;
        self
    }
}

#[derive(Clone, Debug)]
pub struct WorkflowDef {
    pub workflow_id: String,
    pub title: String,
    pub metadata: Value,
    pub tasks: Vec<TaskDef>,
}

impl WorkflowDef {
    pub fn new(workflow_id: &str, title: &str, tasks: Vec<TaskDef>) -> Self {
        WorkflowDef {
            workflow_id: workflow_id.to_string(),
            title: title.to_string(),
            metadata: json!({}),
            tasks,
        }
    }
    pub fn with_metadata(mut self, m: Value) -> Self {
        self.metadata = m;
        self
    }
}

pub fn parse_db_name(dsn: &str) -> String {
    let without_query = dsn.split('?').next().unwrap_or(dsn);
    let after_scheme = without_query.split("://").nth(1).unwrap_or(without_query);
    let path = after_scheme.split('/').nth(1).unwrap_or("");
    path.to_string()
}

pub async fn connect(dsn: &str) -> R<Client> {
    let (client, connection) = tokio_postgres::connect(dsn, NoTls)
        .await
        .map_err(|e| format!("pg connect failed: {e}"))?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("p3-bench pg connection closed: {e}");
        }
    });
    Ok(client)
}

impl Db {
    pub fn new(dsn: &str) -> Self {
        Db {
            dsn: dsn.to_string(),
            db_name: parse_db_name(dsn),
        }
    }

    pub fn sanitized_dsn(&self) -> String {
        // strip any password from userinfo if present
        if let Some(pos) = self.dsn.find("://") {
            let (scheme, rest) = self.dsn.split_at(pos + 3);
            let (userinfo, hostpart) = match rest.find('@') {
                Some(at) => (&rest[..at], &rest[at + 1..]),
                None => ("", rest),
            };
            let user = userinfo.split(':').next().unwrap_or(userinfo);
            if userinfo.is_empty() {
                return self.dsn.clone();
            }
            return format!("{scheme}{user}@{hostpart}");
        }
        self.dsn.clone()
    }

    pub async fn connect(&self) -> R<Client> {
        connect(&self.dsn).await
    }

    /// Reset p3 tables for a benchmark run. Strict guard: only p3swarm / p3ha.
    /// Never p3test/p1swarm/p2swarm/p2control. Resets the fencing counter to 0
    /// only at the very start of a fresh benchmark run (never between campaigns).
    pub async fn reset_for_benchmark(&self, run_id: &str) -> R<()> {
        if !matches!(self.db_name.as_str(), "p3swarm" | "p3ha") {
            return Err(format!(
                "REFUSING benchmark reset: database '{}' is not p3swarm/p3ha (guard)",
                self.db_name
            ));
        }
        let c = self.connect().await?;
        let actual: String = c
            .query_one("SELECT current_database()", &[])
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        if !matches!(actual.as_str(), "p3swarm" | "p3ha") {
            return Err(format!("REFUSING reset: connected database '{actual}'"));
        }
        c.batch_execute(
            "TRUNCATE p3_checkpoint_blobs, p3_checkpoints, p3_results, p3_side_effect_ledger, \
             p3_outbox, p3_workflow_results, p3_rejections, p3_events, p3_leases, p3_tasks, \
             p3_workflows, p3_schedulers, p3_agents, p3_nodes, p3_run_meta, p3_fencing_counter \
             RESTART IDENTITY CASCADE; \
             INSERT INTO p3_fencing_counter(id, value) VALUES (1, 0);",
        )
        .await
        .map_err(|e| format!("reset truncate failed: {e}"))?;
        let now = now_ms();
        for (k, v) in [
            ("run_id", run_id.to_string()),
            ("mode", "local".to_string()),
            ("label", "LOCAL_MULTI_PROCESS".to_string()),
            ("bench", "p3-bench".to_string()),
            ("run_started_ms", now.to_string()),
            ("run_started_at", crate::util::iso(now)),
            ("fencing_counter_reset_at_start", "0".to_string()),
        ] {
            c.execute(
                "INSERT INTO p3_run_meta(key, value, updated_at) VALUES ($1, $2, clock_timestamp()) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = clock_timestamp()",
                &[&k, &v],
            )
            .await
            .map_err(|e| format!("set meta {k}: {e}"))?;
        }
        Ok(())
    }

    pub async fn ensure_schema(&self) -> R<usize> {
        let c = self.connect().await?;
        let count: i64 = c
            .query_one(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3_%'",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        if count < 16 {
            c.batch_execute(SCHEMA_SQL)
                .await
                .map_err(|e| format!("apply schema failed: {e}"))?;
        }
        let count2: i64 = c
            .query_one(
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3_%'",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        Ok(count2 as usize)
    }

    pub async fn set_meta(&self, key: &str, value: &str) -> R<()> {
        let c = self.connect().await?;
        c.execute(
            "INSERT INTO p3_run_meta(key, value, updated_at) VALUES ($1, $2, clock_timestamp()) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = clock_timestamp()",
            &[&key, &value],
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Create a workflow and its tasks (idempotency_key = `{task_id}:idem`).
    pub async fn create_workflow(&self, wf: &WorkflowDef) -> R<()> {
        let mut c = self.connect().await?;
        let tx = c.transaction().await.map_err(|e| e.to_string())?;
        // cleanup in case of retried campaign with same ids (fresh reset means absent)
        tx.execute(
            "DELETE FROM p3_workflows WHERE workflow_id = $1 AND NOT EXISTS (SELECT 1 FROM p3_tasks WHERE workflow_id = $1)",
            &[&wf.workflow_id],
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO p3_workflows(workflow_id, title, status, metadata) VALUES ($1, $2, 'RUNNING', $3)",
            &[&wf.workflow_id, &wf.title, &wf.metadata],
        )
        .await
        .map_err(|e| format!("insert workflow {}: {e}", wf.workflow_id))?;
        for t in &wf.tasks {
            let digest = input_digest(&t.payload);
            let steps = task_steps(&t.payload) as i32;
            let idem = format!("{}:idem", t.task_id);
            tx.execute(
                "INSERT INTO p3_tasks(task_id, workflow_id, task_type, status, payload, input_digest, \
                 checkpointable, steps, max_attempts, idempotency_key, state_version) \
                 VALUES ($1, $2, $3, 'PENDING', $4, $5, $6, $7, $8, $9, 1)",
                &[
                    &t.task_id,
                    &wf.workflow_id,
                    &t.task_type,
                    &t.payload,
                    &digest,
                    &t.checkpointable,
                    &steps,
                    &t.max_attempts,
                    &idem,
                ],
            )
            .await
            .map_err(|e| format!("insert task {}: {e}", t.task_id))?;
        }
        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Run an arbitrary single-statement SELECT and return each row as a JSON
    /// object keyed by the query's column names. The SQL is wrapped as
    /// `SELECT to_jsonb(q)::text FROM (<sql>) q` so any column types are
    /// serialized by PostgreSQL. A single `AS row` JSON/JSONB column is
    /// unwrapped for convenience.
    fn normalize_row(v: Value) -> Value {
        if let Value::Object(map) = &v {
            if map.len() == 1 {
                if let Some(inner) = map.get("row") {
                    if inner.is_object() || inner.is_array() {
                        return inner.clone();
                    }
                }
            }
        }
        v
    }

    fn wrap_sql(sql: &str) -> String {
        format!("SELECT to_jsonb(q)::text FROM ({sql}) AS q")
    }

    pub async fn query_values(&self, sql: &str) -> R<Vec<Value>> {
        let c = self.connect().await?;
        let wrapped = Self::wrap_sql(sql);
        let rows = c.query(wrapped.as_str(), &[]).await.map_err(|e| {
            format!(
                "query failed: {e} (sql: {})",
                sql.chars().take(180).collect::<String>()
            )
        })?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let s: String = r.get(0);
            let v: Value = serde_json::from_str(&s).map_err(|e| format!("decode row: {e}"))?;
            out.push(Self::normalize_row(v));
        }
        Ok(out)
    }

    pub async fn query_values_params(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> R<Vec<Value>> {
        let c = self.connect().await?;
        let wrapped = Self::wrap_sql(sql);
        let rows = c
            .query(wrapped.as_str(), params)
            .await
            .map_err(|e| format!("query failed: {e}"))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let s: String = r.get(0);
            let v: Value = serde_json::from_str(&s).map_err(|e| format!("decode row: {e}"))?;
            out.push(Self::normalize_row(v));
        }
        Ok(out)
    }

    pub async fn scalar_i64(&self, sql: &str) -> R<i64> {
        let c = self.connect().await?;
        let row = c
            .query_one(sql, &[])
            .await
            .map_err(|e| format!("scalar failed: {e}"))?;
        Ok(row.get::<_, i64>(0))
    }

    pub async fn scalar_i64_params(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> R<i64> {
        let c = self.connect().await?;
        let row = c
            .query_one(sql, params)
            .await
            .map_err(|e| format!("scalar failed: {e}"))?;
        Ok(row.get::<_, i64>(0))
    }

    pub async fn query_one_json_params(
        &self,
        sql: &str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> R<Option<Value>> {
        let c = self.connect().await?;
        let wrapped = Self::wrap_sql(sql);
        let row = c
            .query_opt(wrapped.as_str(), params)
            .await
            .map_err(|e| format!("query failed: {e}"))?;
        match row {
            None => Ok(None),
            Some(r) => {
                let s: String = r.get(0);
                let v: Value = serde_json::from_str(&s).map_err(|e| format!("decode row: {e}"))?;
                Ok(Some(Self::normalize_row(v)))
            }
        }
    }

    pub async fn server_version(&self) -> R<String> {
        let c = self.connect().await?;
        let row = c
            .query_one("SELECT version()", &[])
            .await
            .map_err(|e| e.to_string())?;
        Ok(row.get::<_, String>(0))
    }

    pub async fn task_ids_for_workflow(&self, workflow_id: &str) -> R<Vec<String>> {
        let c = self.connect().await?;
        let rows = c
            .query(
                "SELECT task_id FROM p3_tasks WHERE workflow_id = $1 ORDER BY task_id",
                &[&workflow_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(rows.iter().map(|r| r.get::<_, String>(0)).collect())
    }

    pub async fn workflow_status(&self, workflow_id: &str) -> R<Option<String>> {
        let c = self.connect().await?;
        let row = c
            .query_opt(
                "SELECT status FROM p3_workflows WHERE workflow_id = $1",
                &[&workflow_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(row.map(|r| r.get::<_, String>(0)))
    }

    /// Counts of tasks in a workflow by status: (pending, leased, running, succeeded, failed, cancelled).
    pub async fn workflow_task_counts(&self, workflow_id: &str) -> R<[i64; 6]> {
        let c = self.connect().await?;
        let rows = c
            .query(
                "SELECT status, count(*)::bigint FROM p3_tasks WHERE workflow_id = $1 GROUP BY status",
                &[&workflow_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut out = [0i64; 6];
        for r in rows {
            let s: String = r.get(0);
            let n: i64 = r.get(1);
            match s.as_str() {
                "PENDING" => out[0] = n,
                "LEASED" => out[1] = n,
                "RUNNING" => out[2] = n,
                "SUCCEEDED" => out[3] = n,
                "FAILED" => out[4] = n,
                "CANCELLED" => out[5] = n,
                _ => {}
            }
        }
        Ok(out)
    }

    /// Full row snapshot for a set of tasks / workflows, used by fault evidence files.
    pub async fn snapshot_for_tasks(&self, task_ids: &[String], wf_ids: &[String]) -> R<Value> {
        let c = self.connect().await?;
        async fn rows(c: &Client, sql: &str, param: &Vec<String>) -> R<Vec<Value>> {
            if param.is_empty() {
                return Ok(Vec::new());
            }
            let r = c.query(sql, &[param]).await.map_err(|e| e.to_string())?;
            Ok(r.iter().map(|x| x.get::<_, Value>(0)).collect())
        }
        let tasks = rows(
            &c,
            "SELECT to_jsonb(t) || jsonb_build_object('created_at_ms', (extract(epoch from t.created_at)*1000)::bigint, 'updated_at_ms', (extract(epoch from t.updated_at)*1000)::bigint, 'completed_at_ms', (extract(epoch from t.completed_at)*1000)::bigint, 'available_at_ms', (extract(epoch from t.available_at)*1000)::bigint) FROM p3_tasks t WHERE t.task_id = ANY($1) ORDER BY t.task_id",
            &task_ids.to_vec(),
        )
        .await?;
        let leases = rows(
            &c,
            "SELECT to_jsonb(l) || jsonb_build_object('lease_until_ms', (extract(epoch from l.lease_until)*1000)::bigint, 'acquired_at_ms', (extract(epoch from l.acquired_at)*1000)::bigint, 'heartbeat_at_ms', (extract(epoch from l.heartbeat_at)*1000)::bigint, 'updated_at_ms', (extract(epoch from l.updated_at)*1000)::bigint) FROM p3_leases l WHERE l.task_id = ANY($1) ORDER BY l.task_id",
            &task_ids.to_vec(),
        )
        .await?;
        let results = rows(
            &c,
            "SELECT to_jsonb(r) || jsonb_build_object('created_at_ms', (extract(epoch from r.created_at)*1000)::bigint) FROM p3_results r WHERE r.task_id = ANY($1) ORDER BY r.task_id",
            &task_ids.to_vec(),
        )
        .await?;
        let effects = rows(
            &c,
            "SELECT to_jsonb(e) || jsonb_build_object('committed_at_ms', (extract(epoch from e.committed_at)*1000)::bigint) FROM p3_side_effect_ledger e WHERE e.task_id = ANY($1) ORDER BY e.committed_at, e.effect_id",
            &task_ids.to_vec(),
        )
        .await?;
        let checkpoints = rows(
            &c,
            "SELECT to_jsonb(cp) || jsonb_build_object('created_at_ms', (extract(epoch from cp.created_at)*1000)::bigint) FROM p3_checkpoints cp WHERE cp.task_id = ANY($1) ORDER BY cp.task_id, cp.checkpoint_version",
            &task_ids.to_vec(),
        )
        .await?;
        let blobs = rows(
            &c,
            "SELECT to_jsonb(b) || jsonb_build_object('created_at_ms', (extract(epoch from b.created_at)*1000)::bigint, 'task_id', cp.task_id, 'checkpoint_version', cp.checkpoint_version) FROM p3_checkpoint_blobs b JOIN p3_checkpoints cp USING (checkpoint_id) WHERE cp.task_id = ANY($1) ORDER BY cp.task_id, cp.checkpoint_version",
            &task_ids.to_vec(),
        )
        .await?;
        let rejections = rows(
            &c,
            "SELECT to_jsonb(x) || jsonb_build_object('occurred_at_ms', (extract(epoch from x.occurred_at)*1000)::bigint) FROM p3_rejections x WHERE x.task_id = ANY($1) ORDER BY x.seq",
            &task_ids.to_vec(),
        )
        .await?;
        let events = rows(
            &c,
            "SELECT to_jsonb(x) || jsonb_build_object('occurred_at_ms', (extract(epoch from x.occurred_at)*1000)::bigint) FROM p3_events x WHERE x.task_id = ANY($1) ORDER BY x.seq",
            &task_ids.to_vec(),
        )
        .await?;
        let workflows = rows(
            &c,
            "SELECT to_jsonb(w) || jsonb_build_object('created_at_ms', (extract(epoch from w.created_at)*1000)::bigint, 'updated_at_ms', (extract(epoch from w.updated_at)*1000)::bigint, 'finished_at_ms', (extract(epoch from w.finished_at)*1000)::bigint) FROM p3_workflows w WHERE w.workflow_id = ANY($1) ORDER BY w.workflow_id",
            &wf_ids.to_vec(),
        )
        .await?;
        let workflow_results = rows(
            &c,
            "SELECT to_jsonb(w) || jsonb_build_object('created_at_ms', (extract(epoch from w.created_at)*1000)::bigint) FROM p3_workflow_results w WHERE w.workflow_id = ANY($1) ORDER BY w.workflow_id",
            &wf_ids.to_vec(),
        )
        .await?;
        let outbox = {
            let mut v = task_ids.to_vec();
            v.extend(wf_ids.to_vec());
            let r = c
                .query(
                    "SELECT to_jsonb(o) || jsonb_build_object('created_at_ms', (extract(epoch from o.created_at)*1000)::bigint, 'published_at_ms', (extract(epoch from o.published_at)*1000)::bigint) FROM p3_outbox o WHERE o.envelope_json->>'task_id' = ANY($1) OR o.envelope_json->>'workflow_id' = ANY($2) ORDER BY o.created_at, o.event_id",
                    &[&v, &v],
                )
                .await
                .map_err(|e| e.to_string())?;
            r.iter().map(|x| x.get::<_, Value>(0)).collect::<Vec<Value>>()
        };
        Ok(json!({
            "captured_at_ms": now_ms(),
            "captured_at": crate::util::iso(now_ms()),
            "task_ids": task_ids,
            "workflow_ids": wf_ids,
            "tasks": tasks,
            "leases": leases,
            "results": results,
            "effects": effects,
            "checkpoints": checkpoints,
            "checkpoint_blobs": blobs,
            "rejections": rejections,
            "events": events,
            "workflows": workflows,
            "workflow_results": workflow_results,
            "outbox": outbox,
        }))
    }
}
