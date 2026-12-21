//! Registry: nodes, agents, schedulers, heartbeats and stale detection.
//!
//! All liveness timestamps are DB `clock_timestamp()`; no client clock input.

use serde_json::json;
use uuid::Uuid;

use crate::types::*;
use crate::{
    db_now_ms, insert_event, EventInput, PgStore, StoreError, AGENT_COLS, NODE_COLS, SCHEDULER_COLS,
};

impl PgStore {
    /// Registers (or re-registers) a node. A new `boot_id` increments
    /// `restart_count`, resets `started_at` and returns the node to `ACTIVE`;
    /// the same `boot_id` (heartbeat-like re-register) only refreshes
    /// `last_seen_at`/`host_label`/`agents_total`.
    pub async fn register_node(
        &self,
        node_id: &str,
        host_label: &str,
        boot_id: Uuid,
        agents_total: i32,
    ) -> Result<NodeRecord, StoreError> {
        if node_id.trim().is_empty() {
            return Err(StoreError::Invalid("node_id must be non-empty".into()));
        }
        if host_label.trim().is_empty() {
            return Err(StoreError::Invalid("host_label must be non-empty".into()));
        }
        if agents_total < 0 {
            return Err(StoreError::Invalid("agents_total must be >= 0".into()));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let before = tx
            .query_opt(
                "SELECT boot_id, restart_count FROM p3_nodes WHERE node_id = $1 FOR UPDATE",
                &[&node_id],
            )
            .await?;
        let is_new_boot = match &before {
            None => true,
            Some(row) => {
                let old_boot: Uuid = row.try_get(0)?;
                old_boot != boot_id
            }
        };
        tx.execute(
            "INSERT INTO p3_nodes (node_id, host_label, boot_id, status, agents_total, restart_count, \
             started_at, last_seen_at, stopped_at) \
             VALUES ($1, $2, $3, 'ACTIVE', $4, 0, clock_timestamp(), clock_timestamp(), NULL) \
             ON CONFLICT (node_id) DO UPDATE SET host_label = EXCLUDED.host_label, \
             boot_id = EXCLUDED.boot_id, status = 'ACTIVE', agents_total = EXCLUDED.agents_total, \
             restart_count = p3_nodes.restart_count + CASE WHEN p3_nodes.boot_id IS DISTINCT FROM EXCLUDED.boot_id THEN 1 ELSE 0 END, \
             started_at = CASE WHEN p3_nodes.boot_id IS DISTINCT FROM EXCLUDED.boot_id THEN clock_timestamp() ELSE p3_nodes.started_at END, \
             last_seen_at = clock_timestamp(), stopped_at = NULL",
            &[&node_id, &host_label, &boot_id, &agents_total],
        )
        .await?;
        let row = tx
            .query_one(
                &format!("SELECT {NODE_COLS} FROM p3_nodes n WHERE n.node_id = $1"),
                &[&node_id],
            )
            .await?;
        let node = node_from_row(&row)?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: None,
                task_id: None,
                event_type: "NODE_REGISTERED",
                lease_id: None,
                lease_owner: None,
                node_id: Some(node_id),
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({
                    "host_label": host_label,
                    "boot_id": boot_id.to_string(),
                    "agents_total": agents_total,
                    "restart_count": node.restart_count,
                    "new_boot": is_new_boot,
                    "pid": null,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(node)
    }

    /// Registers (upserts) logical agents belonging to `node_id`. The node must
    /// already be registered (`NotFound` otherwise). Agents become `ACTIVE`
    /// and re-registration after restart counts as the same agent identity.
    pub async fn register_agents(
        &self,
        node_id: &str,
        agent_specs: &[AgentSpec],
    ) -> Result<Vec<AgentRecord>, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let exists = tx
            .query_opt("SELECT 1 FROM p3_nodes WHERE node_id = $1", &[&node_id])
            .await?
            .is_some();
        if !exists {
            return Err(StoreError::NotFound(format!("node {node_id}")));
        }
        let mut ids: Vec<String> = Vec::with_capacity(agent_specs.len());
        for spec in agent_specs {
            if spec.agent_id.trim().is_empty() {
                return Err(StoreError::Invalid("agent_id must be non-empty".into()));
            }
            if spec.concurrency_limit <= 0 {
                return Err(StoreError::Invalid(format!(
                    "agent {} concurrency_limit must be > 0",
                    spec.agent_id
                )));
            }
            let team = if spec.team.trim().is_empty() {
                "general"
            } else {
                spec.team.as_str()
            };
            let team: &str = team;
            tx.execute(
                "INSERT INTO p3_agents (agent_id, node_id, team, concurrency_limit, status) \
                 VALUES ($1, $2, $3, $4, 'ACTIVE') \
                 ON CONFLICT (agent_id) DO UPDATE SET node_id = EXCLUDED.node_id, \
                 team = EXCLUDED.team, concurrency_limit = EXCLUDED.concurrency_limit, \
                 status = 'ACTIVE', last_seen_at = clock_timestamp()",
                &[&spec.agent_id, &node_id, &team, &spec.concurrency_limit],
            )
            .await?;
            ids.push(spec.agent_id.clone());
        }
        let rows = tx
            .query(
                &format!(
                    "SELECT {AGENT_COLS} FROM p3_agents a WHERE a.agent_id = ANY($1) ORDER BY a.agent_id"
                ),
                &[&ids],
            )
            .await?;
        let agents = rows.iter().map(agent_from_row).collect::<Result<Vec<_>, _>>()?;
        tx.execute(
            "UPDATE p3_nodes SET last_seen_at = clock_timestamp() WHERE node_id = $1",
            &[&node_id],
        )
        .await?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: None,
                task_id: None,
                event_type: "AGENTS_REGISTERED",
                lease_id: None,
                lease_owner: None,
                node_id: Some(node_id),
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({
                    "node_id": node_id,
                    "count": agents.len(),
                    "agent_ids": ids,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(agents)
    }

    /// Refreshes a node heartbeat (`last_seen_at = clock_timestamp()`) and
    /// returns it to `ACTIVE` if it was `OFFLINE`. Returns false when the node
    /// is unknown.
    pub async fn heartbeat_node(&self, node_id: &str) -> Result<bool, StoreError> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE p3_nodes SET last_seen_at = clock_timestamp(), status = 'ACTIVE', \
                 stopped_at = NULL WHERE node_id = $1",
                &[&node_id],
            )
            .await?;
        Ok(n > 0)
    }

    /// Refreshes all agent heartbeats of `node_id` (`last_seen_at =
    /// clock_timestamp()`, status ACTIVE). Returns the number of agents
    /// refreshed.
    pub async fn heartbeat_agents(&self, node_id: &str) -> Result<u64, StoreError> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE p3_agents SET last_seen_at = clock_timestamp(), status = 'ACTIVE' \
                 WHERE node_id = $1",
                &[&node_id],
            )
            .await?;
        Ok(n)
    }

    /// Marks nodes whose `last_seen_at` is older than `offline_ms` (DB clock)
    /// as `OFFLINE` (with `stopped_at = clock_timestamp()`), marks their
    /// agents `OFFLINE`, and emits `NODE_STALE` events. Leases are **not**
    /// touched here: lease expiry/takeover is decided by DB time on
    /// acquire/renew/commit (a stale node's leases expire on their own TTL).
    pub async fn mark_stale_nodes(&self, offline_ms: i64) -> Result<StaleReport, StoreError> {
        if offline_ms <= 0 {
            return Err(StoreError::Invalid("offline_ms must be > 0".into()));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let rows = tx
            .query(
                "UPDATE p3_nodes SET status = 'OFFLINE', stopped_at = clock_timestamp() \
                 WHERE status = 'ACTIVE' AND last_seen_at < clock_timestamp() - ($1::double precision * interval '1 millisecond') \
                 RETURNING node_id",
                &[&(offline_ms as f64)],
            )
            .await?;
        let nodes_marked: Vec<String> = rows
            .iter()
            .map(|r| r.try_get::<_, String>(0))
            .collect::<Result<Vec<_>, _>>()?;
        let mut agents_marked = 0i64;
        if !nodes_marked.is_empty() {
            agents_marked = tx
                .execute(
                    "UPDATE p3_agents SET status = 'OFFLINE' \
                     WHERE status = 'ACTIVE' AND node_id = ANY($1)",
                    &[&nodes_marked],
                )
                .await? as i64;
            for node_id in &nodes_marked {
                let _ = insert_event(
                    &*tx,
                    &EventInput {
                        workflow_id: None,
                        task_id: None,
                        event_type: "NODE_STALE",
                        lease_id: None,
                        lease_owner: None,
                        node_id: Some(node_id),
                        fencing_token: None,
                        lease_generation: None,
                        state_version: None,
                        detail: json!({ "offline_ms": offline_ms, "reason": "heartbeat_timeout" }),
                    },
                )
                .await?;
            }
        }
        tx.commit().await?;
        Ok(StaleReport {
            offline_ms,
            nodes_marked,
            agents_marked,
        })
    }

    /// Gracefully stops a node: node + its agents become `OFFLINE`
    /// (`stopped_at = clock_timestamp()`), event `NODE_STOPPED`. Active leases
    /// owned by the node are not force-released; they expire by DB time and are
    /// taken over normally. Returns false when the node is unknown.
    pub async fn stop_node(&self, node_id: &str) -> Result<bool, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let n = tx
            .execute(
                "UPDATE p3_nodes SET status = 'OFFLINE', stopped_at = clock_timestamp(), \
                 last_seen_at = clock_timestamp() WHERE node_id = $1",
                &[&node_id],
            )
            .await?;
        if n == 0 {
            return Ok(false);
        }
        let agents = tx
            .execute(
                "UPDATE p3_agents SET status = 'OFFLINE' WHERE node_id = $1",
                &[&node_id],
            )
            .await?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: None,
                task_id: None,
                event_type: "NODE_STOPPED",
                lease_id: None,
                lease_owner: None,
                node_id: Some(node_id),
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({ "agents_offline": agents }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Registers (or re-registers) a scheduler. A new `boot_id` increments
    /// `restart_count` and resets `started_at`; the scheduler becomes `ACTIVE`.
    pub async fn register_scheduler(
        &self,
        scheduler_id: &str,
        boot_id: Uuid,
    ) -> Result<SchedulerRecord, StoreError> {
        if scheduler_id.trim().is_empty() {
            return Err(StoreError::Invalid("scheduler_id must be non-empty".into()));
        }
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.execute(
            "INSERT INTO p3_schedulers (scheduler_id, boot_id, status, restart_count, \
             started_at, last_seen_at, stopped_at) \
             VALUES ($1, $2, 'ACTIVE', 0, clock_timestamp(), clock_timestamp(), NULL) \
             ON CONFLICT (scheduler_id) DO UPDATE SET boot_id = EXCLUDED.boot_id, status = 'ACTIVE', \
             restart_count = p3_schedulers.restart_count + CASE WHEN p3_schedulers.boot_id IS DISTINCT FROM EXCLUDED.boot_id THEN 1 ELSE 0 END, \
             started_at = CASE WHEN p3_schedulers.boot_id IS DISTINCT FROM EXCLUDED.boot_id THEN clock_timestamp() ELSE p3_schedulers.started_at END, \
             last_seen_at = clock_timestamp(), stopped_at = NULL",
            &[&scheduler_id, &boot_id],
        )
        .await?;
        let row = tx
            .query_one(
                &format!("SELECT {SCHEDULER_COLS} FROM p3_schedulers s WHERE s.scheduler_id = $1"),
                &[&scheduler_id],
            )
            .await?;
        let sched = scheduler_from_row(&row)?;
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: None,
                task_id: None,
                event_type: "SCHEDULER_REGISTERED",
                lease_id: None,
                lease_owner: None,
                node_id: None,
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({
                    "scheduler_id": scheduler_id,
                    "boot_id": boot_id.to_string(),
                    "restart_count": sched.restart_count,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(sched)
    }

    /// Refreshes a scheduler heartbeat; returns false when unknown.
    pub async fn heartbeat_scheduler(&self, scheduler_id: &str) -> Result<bool, StoreError> {
        let client = self.pool.get().await?;
        let n = client
            .execute(
                "UPDATE p3_schedulers SET last_seen_at = clock_timestamp(), status = 'ACTIVE', \
                 stopped_at = NULL WHERE scheduler_id = $1",
                &[&scheduler_id],
            )
            .await?;
        Ok(n > 0)
    }

    /// Gracefully stops a scheduler (`STOPPED`, `stopped_at` DB now).
    pub async fn stop_scheduler(&self, scheduler_id: &str) -> Result<bool, StoreError> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        let n = tx
            .execute(
                "UPDATE p3_schedulers SET status = 'STOPPED', stopped_at = clock_timestamp(), \
                 last_seen_at = clock_timestamp() WHERE scheduler_id = $1",
                &[&scheduler_id],
            )
            .await?;
        if n == 0 {
            return Ok(false);
        }
        let _ = insert_event(
            &*tx,
            &EventInput {
                workflow_id: None,
                task_id: None,
                event_type: "SCHEDULER_STOPPED",
                lease_id: None,
                lease_owner: None,
                node_id: None,
                fencing_token: None,
                lease_generation: None,
                state_version: None,
                detail: json!({ "scheduler_id": scheduler_id }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Increments `claim_wins` or `claim_rejections` for a scheduler (optional
    /// helper for scheduler `/stats` and bench evidence).
    pub async fn bump_scheduler_claim(&self, scheduler_id: &str, won: bool) -> Result<bool, StoreError> {
        let client = self.pool.get().await?;
        let sql = if won {
            "UPDATE p3_schedulers SET claim_wins = claim_wins + 1 WHERE scheduler_id = $1"
        } else {
            "UPDATE p3_schedulers SET claim_rejections = claim_rejections + 1 WHERE scheduler_id = $1"
        };
        let n = client.execute(sql, &[&scheduler_id]).await?;
        Ok(n > 0)
    }

    /// All nodes ordered by node_id.
    pub async fn list_nodes(&self) -> Result<Vec<NodeRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {NODE_COLS} FROM p3_nodes n ORDER BY n.node_id"),
                &[],
            )
            .await?;
        rows.iter().map(node_from_row).collect()
    }

    /// One node, or `None`.
    pub async fn get_node(&self, node_id: &str) -> Result<Option<NodeRecord>, StoreError> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                &format!("SELECT {NODE_COLS} FROM p3_nodes n WHERE n.node_id = $1"),
                &[&node_id],
            )
            .await?;
        row.as_ref().map(node_from_row).transpose()
    }

    /// All agents (any status) ordered by agent_id.
    pub async fn list_agents(&self) -> Result<Vec<AgentRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {AGENT_COLS} FROM p3_agents a ORDER BY a.agent_id"),
                &[],
            )
            .await?;
        rows.iter().map(agent_from_row).collect()
    }

    /// Agents that are `ACTIVE` **and** belong to an `ACTIVE` node. This is the
    /// scheduler's candidate set.
    pub async fn list_active_agents(&self) -> Result<Vec<AgentRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!(
                    "SELECT {AGENT_COLS} FROM p3_agents a JOIN p3_nodes n ON n.node_id = a.node_id \
                     WHERE a.status = 'ACTIVE' AND n.status = 'ACTIVE' ORDER BY a.agent_id"
                ),
                &[],
            )
            .await?;
        rows.iter().map(agent_from_row).collect()
    }

    /// All schedulers ordered by scheduler_id.
    pub async fn list_schedulers(&self) -> Result<Vec<SchedulerRecord>, StoreError> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                &format!("SELECT {SCHEDULER_COLS} FROM p3_schedulers s ORDER BY s.scheduler_id"),
                &[],
            )
            .await?;
        rows.iter().map(scheduler_from_row).collect()
    }

    /// DB clock in epoch ms (re-exported convenience for bench/logging).
    pub async fn now_ms(&self) -> Result<i64, StoreError> {
        let client = self.pool.get().await?;
        db_now_ms(&**client).await
    }
}
