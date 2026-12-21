//! Application-level clock-skew and partition scenarios.
//!
//! **SIMULATED / LOCAL_LAB only.** No host clock is changed and no network
//! interface/firewall is touched. Client clock offsets are arithmetic
//! (`system_now + offset`) applied locally by the actor; partition is an
//! in-process `PartitionGate` that suppresses an actor's DB call before it
//! reaches PostgreSQL. All ownership/expiry/commit decisions are made by the
//! real PostgreSQL `clock_timestamp()` + schema triggers on `p3test`.
//!
//! Real host network partition (P3-F11/F12/F13) and real host clock skew
//! (P3-F14/F15) are **BLOCKED** (no multi-host infrastructure) and are not
//! claimed here.

use crate::db::{
    client_clock_ms, expected_output, state_at_step, system_now_ms, CheckpointInfo, CommitOutcome, Db,
    EffectOutcome, LeaseView, NetlabError,
};
use crate::limits::{run_bounded, LimitPolicy};
use crate::redact;
use crate::SCOPE;
use p3_core::{output_digest, state_digest, EXECUTOR_TYPE, EXECUTOR_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub pass: bool,
    pub detail: Value,
}

#[derive(Debug, Default)]
pub struct Checks {
    pub items: Vec<Check>,
}

impl Checks {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn check(&mut self, name: &str, pass: bool, detail: Value) {
        self.items.push(Check {
            name: name.to_string(),
            pass,
            detail,
        });
    }
    pub fn all_pass(&self) -> bool {
        !self.items.is_empty() && self.items.iter().all(|c| c.pass)
    }
    pub fn failed(&self) -> Vec<&Check> {
        self.items.iter().filter(|c| !c.pass).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioEvidence {
    pub name: String,
    /// `application-level` = lab simulation in one process, no OS/network changes.
    pub layer: String,
    pub scope: String,
    pub simulated: bool,
    /// `PASS`/`FAIL` are **local lab scenario** statuses, never multi-host PASS.
    pub status: String,
    pub started_at_unix_ms: i64,
    pub duration_ms: u64,
    pub checks: Vec<Check>,
    pub metrics: Value,
    pub notes: Vec<String>,
}

fn finish(
    name: &str,
    started_at_unix_ms: i64,
    t0: Instant,
    checks: Checks,
    metrics: Value,
    notes: Vec<String>,
    log: &mut Vec<String>,
) -> ScenarioEvidence {
    let status = if checks.all_pass() { "PASS" } else { "FAIL" };
    let failed = checks.failed().len();
    log.push(format!(
        "[{}] scenario={} status={} checks={} failed={} duration_ms={}",
        system_now_ms(),
        name,
        status,
        checks.items.len(),
        failed,
        t0.elapsed().as_millis()
    ));
    for c in checks.failed() {
        log.push(format!(
            "[{}]   FAILED check={} detail={}",
            system_now_ms(),
            c.name,
            c.detail
        ));
    }
    ScenarioEvidence {
        name: name.to_string(),
        layer: "application-level".to_string(),
        scope: SCOPE.to_string(),
        simulated: true,
        status: status.to_string(),
        started_at_unix_ms,
        duration_ms: t0.elapsed().as_millis() as u64,
        checks: checks.items,
        metrics,
        notes,
    }
}

// ---------------------------------------------------------- partition gate ---

/// One-way / two-way application-level link state between actors A/B and the
/// database. `A` is the old lease owner, `B` the would-be new owner.
#[derive(Debug, Default)]
pub struct PartitionGate {
    a_blocked: AtomicBool,
    b_blocked: AtomicBool,
    blocked: Mutex<Vec<BlockedAttempt>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedAttempt {
    pub actor: String,
    pub op: String,
    pub db_label: String,
    pub at_system_ms: i64,
}

impl PartitionGate {
    pub fn new() -> Self {
        Self::default()
    }
    /// A -> DB blocked; B -> DB open. Healthy B can still reach the DB.
    pub fn set_one_way(&self) {
        self.a_blocked.store(true, Ordering::SeqCst);
        self.b_blocked.store(false, Ordering::SeqCst);
    }
    /// Both A -> DB and B -> DB blocked (two-way partition).
    pub fn set_two_way(&self) {
        self.a_blocked.store(true, Ordering::SeqCst);
        self.b_blocked.store(true, Ordering::SeqCst);
    }
    /// Heal: both directions open again.
    pub fn heal(&self) {
        self.a_blocked.store(false, Ordering::SeqCst);
        self.b_blocked.store(false, Ordering::SeqCst);
    }
    pub fn is_blocked(&self, actor: &str) -> bool {
        match actor {
            "A" => self.a_blocked.load(Ordering::SeqCst),
            "B" => self.b_blocked.load(Ordering::SeqCst),
            _ => false,
        }
    }
    pub fn record_blocked(&self, actor: &str, op: &str, db_label: &str) {
        if let Ok(mut v) = self.blocked.lock() {
            v.push(BlockedAttempt {
                actor: actor.to_string(),
                op: op.to_string(),
                db_label: db_label.to_string(),
                at_system_ms: system_now_ms(),
            });
        }
    }
    pub fn blocked_snapshot(&self) -> Vec<BlockedAttempt> {
        self.blocked.lock().map(|v| v.clone()).unwrap_or_default()
    }
    pub fn blocked_count(&self, actor: &str, op: &str) -> usize {
        self.blocked_snapshot()
            .iter()
            .filter(|b| b.actor == actor && b.op == op)
            .count()
    }
}

/// A simulated executor/owner: client clock offset is local-only; every DB
/// call goes through the gate and then through the real P3 schema (as the
/// least-privilege `p3_runtime` role).
pub struct Actor {
    pub name: String,
    pub node: String,
    pub agent: String,
    pub client_clock_offset_ms: i64,
    pub db: Db,
    pub gate: Arc<PartitionGate>,
}

impl Actor {
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        dsn: &str,
        name: &str,
        node: &str,
        agent: &str,
        client_clock_offset_ms: i64,
        gate: Arc<PartitionGate>,
        run_id: &str,
    ) -> Result<Actor, NetlabError> {
        let label = format!("{name}:{node}:{agent}");
        let db = Db::connect_as(dsn, &label, "p3_runtime")
            .await?
            .with_detail(json!({
                "run_id": run_id,
                "actor": name,
                "node": node,
                "agent": agent,
                "client_clock_offset_ms": client_clock_offset_ms,
                "scope": SCOPE,
                "simulated": true,
            }));
        Ok(Actor {
            name: name.to_string(),
            node: node.to_string(),
            agent: agent.to_string(),
            client_clock_offset_ms,
            db,
            gate,
        })
    }

    /// Simulated client wall clock: system wall clock + configured offset.
    /// Never sent to PostgreSQL and never used for ownership decisions.
    pub fn client_now_ms(&self) -> i64 {
        client_clock_ms(self.client_clock_offset_ms)
    }

    fn guard(&self, op: &str) -> Result<(), NetlabError> {
        if self.gate.is_blocked(&self.name) {
            self.gate.record_blocked(&self.name, op, &self.db.label);
            return Err(NetlabError::Partitioned(format!(
                "{op}_blocked_application_level"
            )));
        }
        Ok(())
    }

    pub async fn acquire(&mut self, task_id: &str, ttl_ms: i64) -> Result<LeaseView, NetlabError> {
        self.guard("acquire")?;
        self.db
            .acquire_lease(task_id, &self.agent, &self.node, ttl_ms)
            .await
    }

    pub async fn renew(
        &mut self,
        task_id: &str,
        lease_id: &str,
        token: i64,
        ttl_ms: i64,
    ) -> Result<LeaseView, NetlabError> {
        self.guard("renew")?;
        self.db
            .renew_lease(task_id, lease_id, &self.agent, &self.node, token, ttl_ms)
            .await
    }

    pub async fn mark_running(
        &mut self,
        task_id: &str,
        lease_id: &str,
        token: i64,
    ) -> Result<LeaseView, NetlabError> {
        self.guard("mark_running")?;
        self.db
            .mark_running(task_id, lease_id, &self.agent, &self.node, token)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn save_checkpoint(
        &mut self,
        task_id: &str,
        lease_id: &str,
        token: i64,
        expected_version: i32,
        state: &Value,
    ) -> Result<CheckpointInfo, NetlabError> {
        self.guard("save_checkpoint")?;
        self.db
            .save_checkpoint(
                task_id,
                lease_id,
                &self.agent,
                &self.node,
                token,
                expected_version,
                state,
                EXECUTOR_TYPE,
                EXECUTOR_VERSION,
            )
            .await
    }

    pub async fn load_checkpoint(
        &mut self,
        task_id: &str,
        lease_id: &str,
        token: i64,
    ) -> Result<Option<CheckpointInfo>, NetlabError> {
        self.guard("load_checkpoint")?;
        self.db
            .load_checkpoint(
                task_id,
                lease_id,
                &self.agent,
                &self.node,
                token,
                EXECUTOR_TYPE,
                EXECUTOR_VERSION,
            )
            .await
    }

    pub async fn commit_result(
        &mut self,
        task_id: &str,
        lease_id: &str,
        token: i64,
        output: &Value,
    ) -> Result<CommitOutcome, NetlabError> {
        self.guard("result_commit")?;
        self.db
            .commit_result_fenced(task_id, lease_id, &self.agent, &self.node, token, output, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn commit_effect(
        &mut self,
        task_id: &str,
        lease_id: &str,
        token: i64,
        effect_key: &str,
        effect_type: &str,
        payload: &Value,
    ) -> Result<EffectOutcome, NetlabError> {
        self.guard("effect_commit")?;
        self.db
            .commit_effect_fenced(
                task_id,
                lease_id,
                &self.agent,
                &self.node,
                token,
                effect_key,
                effect_type,
                payload,
            )
            .await
    }
}

fn rejected_reason<T>(r: Result<T, NetlabError>) -> String {
    match r {
        Ok(_) => "unexpected_ok".to_string(),
        Err(e) => e.reason(),
    }
}

async fn wait_until_db_time(control: &Db, target_ms: i64, timeout_ms: u64) -> Result<i64, NetlabError> {
    let t0 = Instant::now();
    loop {
        let now = control.db_now_ms().await?;
        if now >= target_ms {
            return Ok(now);
        }
        if t0.elapsed().as_millis() as u64 > timeout_ms {
            return Err(NetlabError::LeaseLost(format!(
                "wait_until_db_time_timeout target={target_ms} now={now}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
}

fn count_rej(rejs: &[Value], op: &str, reason: &str, owner: &str) -> usize {
    rejs.iter()
        .filter(|r| r["operation"] == op && r["reason"] == reason && r["lease_owner"] == owner)
        .count()
}

fn stale_old_count(rejs: &[Value], owner: &str) -> usize {
    rejs.iter()
        .filter(|r| r["reason"] == "stale_fencing_token" && r["lease_owner"] == owner)
        .count()
}

// ------------------------------------------------------------- clock lab ---

pub async fn run_clock_lab(
    dsn: &str,
    run_id: &str,
    log: &mut Vec<String>,
) -> Result<Vec<ScenarioEvidence>, NetlabError> {
    let mut out = Vec::new();
    out.push(clock_plus30(dsn, run_id, log).await?);
    out.push(clock_minus30(dsn, run_id, log).await?);
    Ok(out)
}

/// Client clock **+30s ahead of DB**: lease deadline must still be computed
/// from DB `clock_timestamp()`, renew extends from DB now, commit succeeds.
async fn clock_plus30(
    dsn: &str,
    run_id: &str,
    log: &mut Vec<String>,
) -> Result<ScenarioEvidence, NetlabError> {
    let scenario = "clock_client_plus30s";
    let started = system_now_ms();
    let t0 = Instant::now();
    let mut checks = Checks::new();
    let mut metrics = serde_json::Map::new();
    let mut notes: Vec<String> = Vec::new();
    let gate = Arc::new(PartitionGate::new());
    let mut control = Db::connect(dsn, "netlab-control").await?;
    let wf = format!("nl-{run_id}-wf-clock-plus30");
    let task = format!("nl-{run_id}-t-clock-plus30");
    let payload = json!({"steps": 3, "base": 11, "step_delay_ms": 0});
    let ttl_ms = 1_500i64;
    let body: Result<(), NetlabError> = async {
        control
            .create_workflow_task(&wf, &task, "netlab clock +30s (SIMULATED)", &payload, 3)
            .await?;
        let mut a = Actor::connect(
            dsn,
            "A",
            "netlab-node-a",
            "netlab-agent-a",
            30_000,
            gate.clone(),
            run_id,
        )
        .await?;
        let db_before = control.db_now_ms().await?;
        let client_before = a.client_now_ms();
        let observed_offset = client_before - db_before;
        let grant = a.acquire(&task, ttl_ms).await?;
        notes.push(format!(
            "acquire: token={} lease_until_ms={} db_now_ms={}",
            grant.fencing_token, grant.lease_until_ms, grant.db_now_ms
        ));
        let db_after = control.db_now_ms().await?;
        let remaining = grant.lease_until_ms - grant.db_now_ms;
        metrics.insert("ttl_ms".into(), json!(ttl_ms));
        metrics.insert("observed_client_offset_ms".into(), json!(observed_offset));
        metrics.insert("db_now_before_acquire_ms".into(), json!(db_before));
        metrics.insert("db_now_after_acquire_ms".into(), json!(db_after));
        metrics.insert("client_now_before_acquire_ms".into(), json!(client_before));
        metrics.insert("acquire_lease_until_ms".into(), json!(grant.lease_until_ms));
        metrics.insert("acquire_remaining_ms".into(), json!(remaining));
        metrics.insert("fencing_token".into(), json!(grant.fencing_token));
        checks.check(
            "lease_acquired_active_by_A",
            grant.status == "ACTIVE" && grant.unexpired && grant.lease_owner == "netlab-agent-a",
            json!({"status": grant.status, "unexpired": grant.unexpired, "owner": grant.lease_owner}),
        );
        checks.check(
            "client_clock_is_simulated_plus_30s",
            (observed_offset - 30_000).abs() <= 1_500,
            json!({"observed_offset_ms": observed_offset}),
        );
        checks.check(
            "lease_deadline_tracks_db_clock_not_client_clock",
            (remaining - ttl_ms).abs() <= 350
                && (grant.lease_until_ms - (client_before + ttl_ms)).abs() > 25_000,
            json!({
                "remaining_ms": remaining,
                "lease_until_ms": grant.lease_until_ms,
                "db_now_ms": grant.db_now_ms,
                "client_now_plus_ttl_ms": client_before + ttl_ms,
                "delta_from_client_deadline_ms": grant.lease_until_ms - (client_before + ttl_ms),
            }),
        );
        let running = a
            .mark_running(&task, &grant.lease_id, grant.fencing_token)
            .await?;
        checks.check(
            "mark_running_under_plus30s_client",
            running.status == "ACTIVE"
                && running.unexpired
                && running.lease_owner == "netlab-agent-a"
                && control.task_status(&task).await?.as_deref() == Some("RUNNING"),
            json!({"lease_status": running.status, "task_status": control.task_status(&task).await?}),
        );
        let st1 = state_at_step(&task, &payload, 1);
        let cp = a
            .save_checkpoint(&task, &grant.lease_id, grant.fencing_token, 0, &st1)
            .await?;
        checks.check(
            "checkpoint_step1_saved_under_plus30s_client",
            cp.checkpoint_version == 1
                && cp.state_digest == state_digest(&p3_core::state_from_json(&st1).unwrap()),
            json!({"version": cp.checkpoint_version, "state_digest": cp.state_digest}),
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        let renewed = a
            .renew(&task, &grant.lease_id, grant.fencing_token, ttl_ms)
            .await?;
        let rem2 = renewed.lease_until_ms - renewed.db_now_ms;
        metrics.insert("renew_lease_until_ms".into(), json!(renewed.lease_until_ms));
        metrics.insert("renew_remaining_ms".into(), json!(rem2));
        checks.check(
            "renew_extends_from_db_clock_not_client_clock",
            renewed.unexpired
                && renewed.lease_until_ms >= grant.lease_until_ms
                && (rem2 - ttl_ms).abs() <= 350,
            json!({"renew_lease_until_ms": renewed.lease_until_ms, "renew_remaining_ms": rem2,
                   "client_now_plus_ttl_ms": a.client_now_ms() + ttl_ms}),
        );
        let expected = expected_output(&task, &payload);
        let out_digest = output_digest(&expected);
        let commit = a
            .commit_result(&task, &renewed.lease_id, renewed.fencing_token, &expected)
            .await?;
        let result = control.get_result(&task).await?;
        let status = control.task_status(&task).await?;
        let lease_after = control.get_lease(&task).await?;
        let result_count = control.count_results(&task).await?;
        let effect_count = control.count_effects(&task).await?;
        let wf_status = control.workflow_status(&wf).await?;
        metrics.insert("output_digest".into(), json!(out_digest));
        metrics.insert("commit_outcome".into(), json!(commit.outcome));
        metrics.insert("result_count".into(), json!(result_count));
        metrics.insert("effect_count".into(), json!(effect_count));
        checks.check(
            "commit_committed",
            commit.outcome == "COMMITTED",
            json!({"outcome": commit.outcome}),
        );
        checks.check(
            "single_effective_result_matches_pure_output",
            result_count == 1
                && effect_count == 1
                && result
                    .as_ref()
                    .map(|r| {
                        r["output"] == expected
                            && r["output_digest"] == out_digest
                            && r["fencing_token"] == renewed.fencing_token
                    })
                    .unwrap_or(false),
            json!({"result_count": result_count, "effect_count": effect_count}),
        );
        checks.check(
            "task_succeeded_and_lease_released",
            status.as_deref() == Some("SUCCEEDED")
                && lease_after
                    .as_ref()
                    .map(|l| l.status == "RELEASED")
                    .unwrap_or(false),
            json!({"task_status": status, "lease_status": lease_after.map(|l| l.status)}),
        );
        checks.check(
            "workflow_succeeded",
            wf_status.as_deref() == Some("SUCCEEDED")
                && control
                    .workflow_result(&wf)
                    .await?
                    .map(|w| w["succeeded_count"] == 1)
                    .unwrap_or(false),
            json!({"workflow_status": wf_status}),
        );
        notes.push(format!(
            "commit: token={} output_digest={}",
            renewed.fencing_token, out_digest
        ));
        Ok(())
    }
    .await;
    if let Err(e) = body {
        checks.check(
            "scenario_no_unexpected_error",
            false,
            json!({"error": e.reason()}),
        );
        notes.push(format!("aborted: {}", e.reason()));
        log.push(format!(
            "[{}] clock_plus30 aborted: {}",
            system_now_ms(),
            e.reason()
        ));
    } else {
        checks.check("scenario_no_unexpected_error", true, json!({}));
    }
    Ok(finish(
        scenario,
        started,
        t0,
        checks,
        Value::Object(metrics),
        notes,
        log,
    ))
}

/// Client clock **−30s behind DB**: the old client believes its lease is still
/// valid when the DB clock has already expired it. Renewal/commit are rejected
/// with `lease_expired`; a new owner takes over and commits; the healed old
/// owner's stale token is rejected everywhere and cannot create a result/effect.
async fn clock_minus30(
    dsn: &str,
    run_id: &str,
    log: &mut Vec<String>,
) -> Result<ScenarioEvidence, NetlabError> {
    let scenario = "clock_client_minus30s_takeover_stale_token";
    let started = system_now_ms();
    let t0 = Instant::now();
    let mut checks = Checks::new();
    let mut metrics = serde_json::Map::new();
    let mut notes: Vec<String> = Vec::new();
    let gate = Arc::new(PartitionGate::new());
    let mut control = Db::connect(dsn, "netlab-control").await?;
    let wf = format!("nl-{run_id}-wf-clock-minus30");
    let task = format!("nl-{run_id}-t-clock-minus30");
    let payload = json!({"steps": 3, "base": 13, "step_delay_ms": 0});
    let ttl_ms = 900i64;
    let body: Result<(), NetlabError> = async {
        control
            .create_workflow_task(&wf, &task, "netlab clock -30s (SIMULATED)", &payload, 3)
            .await?;
        let mut a = Actor::connect(
            dsn,
            "A",
            "netlab-node-a",
            "netlab-agent-a",
            -30_000,
            gate.clone(),
            run_id,
        )
        .await?;
        let mut b = Actor::connect(
            dsn,
            "B",
            "netlab-node-b",
            "netlab-agent-b",
            0,
            gate.clone(),
            run_id,
        )
        .await?;
        let old = a.acquire(&task, ttl_ms).await?;
        notes.push(format!(
            "A acquire: token={} lease_until_ms={} db_now_ms={}",
            old.fencing_token, old.lease_until_ms, old.db_now_ms
        ));
        metrics.insert("ttl_ms".into(), json!(ttl_ms));
        metrics.insert("old_token".into(), json!(old.fencing_token));
        metrics.insert("old_lease_id".into(), json!(old.lease_id));
        metrics.insert("old_lease_until_ms".into(), json!(old.lease_until_ms));
        a.mark_running(&task, &old.lease_id, old.fencing_token).await?;
        let st1 = state_at_step(&task, &payload, 1);
        a.save_checkpoint(&task, &old.lease_id, old.fencing_token, 0, &st1)
            .await?;
        // Healthy lease: a second owner cannot steal it before DB expiry.
        let held = rejected_reason(b.acquire(&task, ttl_ms).await);
        checks.check(
            "takeover_rejected_while_lease_healthy_in_db_time",
            held == "lease_held",
            json!({"reason": held}),
        );
        // Wait until the DB clock has passed lease_until (regardless of client clocks).
        let db_now_past = wait_until_db_time(&control, old.lease_until_ms + 120, 5_000).await?;
        let client_now_at_expiry = a.client_now_ms();
        let client_thinks_valid = client_now_at_expiry < old.lease_until_ms;
        let lease_mid = control.get_lease(&task).await?;
        metrics.insert("db_now_past_expiry_ms".into(), json!(db_now_past));
        metrics.insert("client_minus30_now_ms".into(), json!(client_now_at_expiry));
        metrics.insert(
            "client_thinks_unexpired_at_db_expiry".into(),
            json!(client_thinks_valid),
        );
        checks.check(
            "client_minus30s_believes_unexpired_while_db_says_expired",
            client_thinks_valid
                && lease_mid.as_ref().map(|l| !l.unexpired).unwrap_or(false)
                && db_now_past > old.lease_until_ms,
            json!({"client_now_ms": client_now_at_expiry, "lease_until_ms": old.lease_until_ms,
                   "db_now_ms": db_now_past, "db_unexpired": lease_mid.as_ref().map(|l| l.unexpired)}),
        );
        // Old owner tries to renew/commit after DB expiry -> rejected by DB clock.
        let r_renew = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        let r_commit = rejected_reason(
            a.commit_result(
                &task,
                &old.lease_id,
                old.fencing_token,
                &expected_output(&task, &payload),
            )
            .await,
        );
        checks.check(
            "old_owner_renew_after_db_expiry_rejected",
            r_renew == "lease_expired",
            json!({"reason": r_renew}),
        );
        checks.check(
            "old_owner_commit_after_db_expiry_rejected",
            r_commit == "lease_expired",
            json!({"reason": r_commit}),
        );
        // New owner takes over after DB-clock expiry.
        let take = b.acquire(&task, ttl_ms).await?;
        metrics.insert("takeover_token".into(), json!(take.fencing_token));
        metrics.insert("takeover_generation".into(), json!(take.lease_generation));
        checks.check(
            "takeover_after_db_expiry_higher_token_new_owner",
            take.fencing_token > old.fencing_token
                && take.lease_generation == old.lease_generation + 1
                && take.lease_owner == "netlab-agent-b"
                && take.unexpired,
            json!({"old_token": old.fencing_token, "new_token": take.fencing_token,
                   "old_generation": old.lease_generation, "new_generation": take.lease_generation}),
        );
        let run = b.mark_running(&task, &take.lease_id, take.fencing_token).await?;
        checks.check(
            "new_owner_marked_running",
            run.status == "ACTIVE"
                && run.unexpired
                && control.task_status(&task).await?.as_deref() == Some("RUNNING"),
            json!({"lease_status": run.status, "task_status": control.task_status(&task).await?}),
        );
        let loaded = b
            .load_checkpoint(&task, &take.lease_id, take.fencing_token)
            .await?;
        let loaded_ok = loaded
            .as_ref()
            .map(|c| c.checkpoint_version == 1 && c.state.as_ref().map(|s| s == &st1).unwrap_or(false))
            .unwrap_or(false);
        checks.check(
            "new_owner_resumed_checkpoint_written_by_old_owner",
            loaded_ok,
            json!({"loaded_version": loaded.as_ref().map(|c| c.checkpoint_version)}),
        );
        let st2 = state_at_step(&task, &payload, 2);
        let cp2 = b
            .save_checkpoint(&task, &take.lease_id, take.fencing_token, 1, &st2)
            .await?;
        checks.check(
            "new_owner_saved_checkpoint_step2",
            cp2.checkpoint_version == 2,
            json!({"version": cp2.checkpoint_version}),
        );
        let expected = expected_output(&task, &payload);
        let out_digest = output_digest(&expected);
        let commit = b
            .commit_result(&task, &take.lease_id, take.fencing_token, &expected)
            .await?;
        checks.check(
            "new_owner_commit_committed",
            commit.outcome == "COMMITTED",
            json!({"outcome": commit.outcome}),
        );
        // Idempotent identical retry by the winner -> DUPLICATE, no new rows.
        let dup = b
            .commit_result(&task, &take.lease_id, take.fencing_token, &expected)
            .await?;
        checks.check(
            "winner_identical_retry_is_duplicate",
            dup.outcome == "DUPLICATE",
            json!({"outcome": dup.outcome}),
        );
        // Old owner (healed, stale token) tries every fenced path.
        let s_renew = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        let s_cp = rejected_reason(
            a.save_checkpoint(&task, &old.lease_id, old.fencing_token, 1, &st2)
                .await,
        );
        let s_commit = rejected_reason(
            a.commit_result(&task, &old.lease_id, old.fencing_token, &expected)
                .await,
        );
        let s_effect = rejected_reason(
            a.commit_effect(
                &task,
                &old.lease_id,
                old.fencing_token,
                "old-token-effect",
                "probe",
                &json!({"probe": "old-token"}),
            )
            .await,
        );
        checks.check(
            "old_token_renew_rejected_stale",
            s_renew == "stale_fencing_token",
            json!({"reason": s_renew}),
        );
        checks.check(
            "old_token_checkpoint_rejected_stale",
            s_cp == "stale_fencing_token",
            json!({"reason": s_cp}),
        );
        checks.check(
            "old_token_result_rejected_stale",
            s_commit == "stale_fencing_token",
            json!({"reason": s_commit}),
        );
        checks.check(
            "old_token_effect_rejected_stale",
            s_effect == "stale_fencing_token",
            json!({"reason": s_effect}),
        );
        let result = control.get_result(&task).await?;
        let result_count = control.count_results(&task).await?;
        let effect_count = control.count_effects(&task).await?;
        let status = control.task_status(&task).await?;
        let wf_status = control.workflow_status(&wf).await?;
        let rejs = control.rejections_for_task(&task).await?;
        let n_expired_renew = count_rej(&rejs, "renew", "lease_expired", "netlab-agent-a");
        let n_expired_commit = count_rej(&rejs, "result_commit", "lease_expired", "netlab-agent-a");
        let n_stale_old = stale_old_count(&rejs, "netlab-agent-a");
        let n_held = rejs.iter().filter(|r| r["reason"] == "lease_held").count();
        metrics.insert("result_count".into(), json!(result_count));
        metrics.insert("effect_count".into(), json!(effect_count));
        metrics.insert("rejection_rows".into(), json!(rejs.len()));
        metrics.insert("old_owner_stale_rejections".into(), json!(n_stale_old));
        metrics.insert("output_digest".into(), json!(out_digest));
        checks.check(
            "exactly_one_effective_result_and_effect",
            result_count == 1
                && effect_count == 1
                && result
                    .as_ref()
                    .map(|r| {
                        r["fencing_token"] == take.fencing_token
                            && r["output"] == expected
                            && r["output_digest"] == out_digest
                    })
                    .unwrap_or(false),
            json!({"result_count": result_count, "effect_count": effect_count,
                   "result_token": result.as_ref().map(|r| r["fencing_token"].clone())}),
        );
        checks.check(
            "no_old_token_effective_rows",
            result
                .as_ref()
                .map(|r| r["fencing_token"] != old.fencing_token)
                .unwrap_or(false),
            json!({"old_token": old.fencing_token}),
        );
        checks.check(
            "task_and_workflow_succeeded",
            status.as_deref() == Some("SUCCEEDED") && wf_status.as_deref() == Some("SUCCEEDED"),
            json!({"task_status": status, "workflow_status": wf_status}),
        );
        checks.check(
            "rejections_recorded_for_expiry_and_stale_token",
            n_expired_renew >= 1 && n_expired_commit >= 1 && n_stale_old >= 4 && n_held >= 1,
            json!({"renew_lease_expired": n_expired_renew, "commit_lease_expired": n_expired_commit,
                   "stale_fencing_token_old_owner": n_stale_old, "lease_held": n_held}),
        );
        notes.push(format!(
            "takeover: old token {} -> new token {}; stale rejections={} expired_renew={} expired_commit={}",
            old.fencing_token, take.fencing_token, n_stale_old, n_expired_renew, n_expired_commit
        ));
        Ok(())
    }
    .await;
    if let Err(e) = body {
        checks.check(
            "scenario_no_unexpected_error",
            false,
            json!({"error": e.reason()}),
        );
        notes.push(format!("aborted: {}", e.reason()));
        log.push(format!(
            "[{}] clock_minus30 aborted: {}",
            system_now_ms(),
            e.reason()
        ));
    } else {
        checks.check("scenario_no_unexpected_error", true, json!({}));
    }
    Ok(finish(
        scenario,
        started,
        t0,
        checks,
        Value::Object(metrics),
        notes,
        log,
    ))
}

// --------------------------------------------------------- partition lab ---

pub async fn run_partition_lab(
    dsn: &str,
    run_id: &str,
    log: &mut Vec<String>,
) -> Result<Vec<ScenarioEvidence>, NetlabError> {
    let mut out = Vec::new();
    out.push(partition_one_way(dsn, run_id, log).await?);
    out.push(partition_two_way(dsn, run_id, log).await?);
    Ok(out)
}

/// One-way app-level block: old owner A cannot reach the DB; B is healthy.
/// B cannot steal the lease before DB expiry (`lease_held`), takes over after,
/// commits; after heal A's stale token is rejected and creates nothing.
async fn partition_one_way(
    dsn: &str,
    run_id: &str,
    log: &mut Vec<String>,
) -> Result<ScenarioEvidence, NetlabError> {
    let scenario = "partition_oneway_a_blocked";
    let started = system_now_ms();
    let t0 = Instant::now();
    let mut checks = Checks::new();
    let mut metrics = serde_json::Map::new();
    let mut notes: Vec<String> = Vec::new();
    let gate = Arc::new(PartitionGate::new());
    let mut control = Db::connect(dsn, "netlab-control").await?;
    let wf = format!("nl-{run_id}-wf-part-oneway");
    let task = format!("nl-{run_id}-t-part-oneway");
    let payload = json!({"steps": 3, "base": 21, "step_delay_ms": 0});
    let ttl_ms = 1_000i64;
    let body: Result<(), NetlabError> = async {
        control
            .create_workflow_task(&wf, &task, "netlab partition one-way (SIMULATED)", &payload, 3)
            .await?;
        let mut a = Actor::connect(dsn, "A", "netlab-node-a", "netlab-agent-a", 0, gate.clone(), run_id).await?;
        let mut b = Actor::connect(dsn, "B", "netlab-node-b", "netlab-agent-b", 0, gate.clone(), run_id).await?;
        let old = a.acquire(&task, ttl_ms).await?;
        notes.push(format!("A acquire: token={} lease_until_ms={}", old.fencing_token, old.lease_until_ms));
        a.mark_running(&task, &old.lease_id, old.fencing_token).await?;
        let st1 = state_at_step(&task, &payload, 1);
        a.save_checkpoint(&task, &old.lease_id, old.fencing_token, 0, &st1).await?;
        gate.set_one_way();
        notes.push("SIMULATED one-way block: A->DB suppressed (renew/checkpoint/commit); B->DB open".to_string());
        let held = rejected_reason(b.acquire(&task, ttl_ms).await);
        checks.check(
            "healthy_lease_cannot_be_stolen_before_db_expiry_lease_held",
            held == "lease_held",
            json!({"reason": held}),
        );
        let r1 = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let r2 = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        checks.check(
            "a_renewal_attempts_blocked_at_application_layer",
            r1.contains("blocked_application_level") && r2.contains("blocked_application_level"),
            json!({"attempt1": r1, "attempt2": r2}),
        );
        let db_now_past = wait_until_db_time(&control, old.lease_until_ms + 120, 5_000).await?;
        let mid_rejs = control.rejections_for_task(&task).await?;
        let a_mid = mid_rejs.iter().filter(|r| r["lease_owner"] == "netlab-agent-a").count();
        let lease_mid = control.get_lease(&task).await?;
        checks.check(
            "blocked_calls_left_no_db_rejection_rows_for_A",
            a_mid == 0,
            json!({"a_rows_before_heal": a_mid}),
        );
        checks.check(
            "db_lease_expired_while_A_blocked",
            lease_mid.as_ref().map(|l| !l.unexpired && l.lease_owner == "netlab-agent-a").unwrap_or(false),
            json!({"db_now_ms": db_now_past, "lease_until_ms": old.lease_until_ms,
                   "unexpired": lease_mid.as_ref().map(|l| l.unexpired)}),
        );
        // B (healthy) takes over after DB-clock expiry.
        let take = b.acquire(&task, ttl_ms).await?;
        checks.check(
            "b_takeover_after_db_expiry_higher_token",
            take.fencing_token > old.fencing_token && take.lease_owner == "netlab-agent-b" && take.unexpired,
            json!({"old_token": old.fencing_token, "new_token": take.fencing_token}),
        );
        b.mark_running(&task, &take.lease_id, take.fencing_token).await?;
        let loaded = b.load_checkpoint(&task, &take.lease_id, take.fencing_token).await?;
        checks.check(
            "b_resumed_checkpoint_from_old_owner",
            loaded.as_ref().map(|c| c.checkpoint_version == 1 && c.state.as_ref() == Some(&st1)).unwrap_or(false),
            json!({"loaded_version": loaded.as_ref().map(|c| c.checkpoint_version)}),
        );
        let st2 = state_at_step(&task, &payload, 2);
        b.save_checkpoint(&task, &take.lease_id, take.fencing_token, 1, &st2).await?;
        let expected = expected_output(&task, &payload);
        let out_digest = output_digest(&expected);
        let commit = b.commit_result(&task, &take.lease_id, take.fencing_token, &expected).await?;
        checks.check("b_result_committed", commit.outcome == "COMMITTED", json!({"outcome": commit.outcome}));
        // Heal: A can reach DB again with its stale token.
        gate.heal();
        notes.push("SIMULATED heal: A->DB restored; stale token attempts now reach PostgreSQL".to_string());
        let s_renew = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        let s_cp = rejected_reason(a.save_checkpoint(&task, &old.lease_id, old.fencing_token, 1, &st2).await);
        let s_commit = rejected_reason(a.commit_result(&task, &old.lease_id, old.fencing_token, &expected).await);
        let s_effect = rejected_reason(
            a.commit_effect(&task, &old.lease_id, old.fencing_token, "old-token-effect-oneway", "probe", &json!({"probe": "old-token"}))
                .await,
        );
        checks.check("healed_old_token_renew_rejected_stale", s_renew == "stale_fencing_token", json!({"reason": s_renew}));
        checks.check("healed_old_token_checkpoint_rejected_stale", s_cp == "stale_fencing_token", json!({"reason": s_cp}));
        checks.check("healed_old_token_result_rejected_stale", s_commit == "stale_fencing_token", json!({"reason": s_commit}));
        checks.check("healed_old_token_effect_rejected_stale", s_effect == "stale_fencing_token", json!({"reason": s_effect}));
        let result = control.get_result(&task).await?;
        let result_count = control.count_results(&task).await?;
        let effect_count = control.count_effects(&task).await?;
        let cp_count = control.count_checkpoints(&task).await?;
        let status = control.task_status(&task).await?;
        let wf_status = control.workflow_status(&wf).await?;
        let rejs = control.rejections_for_task(&task).await?;
        let stale_old = stale_old_count(&rejs, "netlab-agent-a");
        let held_rows = rejs.iter().filter(|r| r["reason"] == "lease_held" && r["lease_owner"] == "netlab-agent-b").count();
        let blocked_a_renew = gate.blocked_count("A", "renew");
        let blocked_b_acquire = gate.blocked_count("B", "acquire");
        metrics.insert("ttl_ms".into(), json!(ttl_ms));
        metrics.insert("old_token".into(), json!(old.fencing_token));
        metrics.insert("takeover_token".into(), json!(take.fencing_token));
        metrics.insert("blocked_a_renew_attempts".into(), json!(blocked_a_renew));
        metrics.insert("blocked_b_acquire_attempts".into(), json!(blocked_b_acquire));
        metrics.insert("stale_old_token_rejections".into(), json!(stale_old));
        metrics.insert("result_count".into(), json!(result_count));
        metrics.insert("effect_count".into(), json!(effect_count));
        metrics.insert("checkpoint_count".into(), json!(cp_count));
        metrics.insert("output_digest".into(), json!(out_digest));
        checks.check(
            "no_duplicate_effective_result_or_effect",
            result_count == 1
                && effect_count == 1
                && result.as_ref().map(|r| r["fencing_token"] == take.fencing_token && r["output"] == expected && r["output_digest"] == out_digest).unwrap_or(false),
            json!({"result_count": result_count, "effect_count": effect_count,
                   "result_token": result.as_ref().map(|r| r["fencing_token"].clone())}),
        );
        checks.check(
            "only_new_owner_result_effective",
            result.as_ref().map(|r| r["fencing_token"] != old.fencing_token && r["agent_id"] == "netlab-agent-b").unwrap_or(false),
            json!({"old_token": old.fencing_token, "result_token": result.as_ref().map(|r| r["fencing_token"].clone())}),
        );
        checks.check(
            "checkpoint_chain_step1_then_step2",
            cp_count == 2,
            json!({"checkpoint_count": cp_count}),
        );
        checks.check(
            "task_and_workflow_succeeded",
            status.as_deref() == Some("SUCCEEDED") && wf_status.as_deref() == Some("SUCCEEDED"),
            json!({"task_status": status, "workflow_status": wf_status}),
        );
        checks.check(
            "blocked_attempts_plus_stale_rejections_observed",
            blocked_a_renew >= 2 && blocked_b_acquire == 0 && stale_old >= 4 && held_rows >= 1,
            json!({"blocked_a_renew": blocked_a_renew, "blocked_b_acquire": blocked_b_acquire,
                   "stale_old": stale_old, "lease_held_rows_b": held_rows}),
        );
        notes.push(format!(
            "blocked A renew x{}; B lease_held then takeover token {}->{}; stale rejections={}",
            blocked_a_renew, old.fencing_token, take.fencing_token, stale_old
        ));
        Ok(())
    }
    .await;
    if let Err(e) = body {
        checks.check(
            "scenario_no_unexpected_error",
            false,
            json!({"error": e.reason()}),
        );
        notes.push(format!("aborted: {}", e.reason()));
        log.push(format!(
            "[{}] partition_one_way aborted: {}",
            system_now_ms(),
            e.reason()
        ));
    } else {
        checks.check("scenario_no_unexpected_error", true, json!({}));
    }
    Ok(finish(
        scenario,
        started,
        t0,
        checks,
        Value::Object(metrics),
        notes,
        log,
    ))
}

/// Two-way app-level block: neither A nor B can reach the DB. Nothing can be
/// renewed/taken over while blocked; the DB still expires A's lease on DB
/// time. After heal, A's renew fails `lease_expired`, B takes over, and A's
/// stale token is rejected; exactly one result/effect exists.
async fn partition_two_way(
    dsn: &str,
    run_id: &str,
    log: &mut Vec<String>,
) -> Result<ScenarioEvidence, NetlabError> {
    let scenario = "partition_twoway_both_blocked";
    let started = system_now_ms();
    let t0 = Instant::now();
    let mut checks = Checks::new();
    let mut metrics = serde_json::Map::new();
    let mut notes: Vec<String> = Vec::new();
    let gate = Arc::new(PartitionGate::new());
    let mut control = Db::connect(dsn, "netlab-control").await?;
    let wf = format!("nl-{run_id}-wf-part-twoway");
    let task = format!("nl-{run_id}-t-part-twoway");
    let payload = json!({"steps": 3, "base": 33, "step_delay_ms": 0});
    let ttl_ms = 1_000i64;
    let body: Result<(), NetlabError> = async {
        control
            .create_workflow_task(&wf, &task, "netlab partition two-way (SIMULATED)", &payload, 3)
            .await?;
        let mut a = Actor::connect(dsn, "A", "netlab-node-a", "netlab-agent-a", 0, gate.clone(), run_id).await?;
        let mut b = Actor::connect(dsn, "B", "netlab-node-b", "netlab-agent-b", 0, gate.clone(), run_id).await?;
        let old = a.acquire(&task, ttl_ms).await?;
        notes.push(format!("A acquire: token={} lease_until_ms={}", old.fencing_token, old.lease_until_ms));
        a.mark_running(&task, &old.lease_id, old.fencing_token).await?;
        let st1 = state_at_step(&task, &payload, 1);
        a.save_checkpoint(&task, &old.lease_id, old.fencing_token, 0, &st1).await?;
        gate.set_two_way();
        notes.push("SIMULATED two-way block: both A->DB and B->DB suppressed".to_string());
        let a1 = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        let b1 = rejected_reason(b.acquire(&task, ttl_ms).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let a2 = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        let b2 = rejected_reason(b.acquire(&task, ttl_ms).await);
        checks.check(
            "both_directions_blocked_at_application_layer",
            a1.contains("blocked_application_level")
                && a2.contains("blocked_application_level")
                && b1.contains("blocked_application_level")
                && b2.contains("blocked_application_level"),
            json!({"a_renew": [a1, a2], "b_acquire": [b1, b2]}),
        );
        let db_now_past = wait_until_db_time(&control, old.lease_until_ms + 120, 5_000).await?;
        let lease_mid = control.get_lease(&task).await?;
        let mid_rejs = control.rejections_for_task(&task).await?;
        checks.check(
            "two_way_block_leaves_db_state_unchanged_no_takeover",
            lease_mid
                .as_ref()
                .map(|l| l.lease_owner == "netlab-agent-a" && l.fencing_token == old.fencing_token && !l.unexpired)
                .unwrap_or(false)
                && mid_rejs.is_empty(),
            json!({"db_now_ms": db_now_past, "lease_until_ms": old.lease_until_ms,
                   "owner": lease_mid.as_ref().map(|l| l.lease_owner.clone()),
                   "token": lease_mid.as_ref().map(|l| l.fencing_token),
                   "unexpired": lease_mid.as_ref().map(|l| l.unexpired),
                   "db_rejection_rows_before_heal": mid_rejs.len()}),
        );
        gate.heal();
        notes.push("SIMULATED heal: both directions restored".to_string());
        // A reaches DB first: its lease expired in DB time -> renew rejected.
        let r_renew = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        checks.check(
            "healed_old_owner_renew_rejected_expired",
            r_renew == "lease_expired",
            json!({"reason": r_renew}),
        );
        let take = b.acquire(&task, ttl_ms).await?;
        checks.check(
            "b_takeover_after_heal_higher_token",
            take.fencing_token > old.fencing_token && take.lease_owner == "netlab-agent-b" && take.unexpired,
            json!({"old_token": old.fencing_token, "new_token": take.fencing_token}),
        );
        b.mark_running(&task, &take.lease_id, take.fencing_token).await?;
        let loaded = b.load_checkpoint(&task, &take.lease_id, take.fencing_token).await?;
        checks.check(
            "b_resumed_checkpoint_after_two_way_outage",
            loaded.as_ref().map(|c| c.checkpoint_version == 1 && c.state.as_ref() == Some(&st1)).unwrap_or(false),
            json!({"loaded_version": loaded.as_ref().map(|c| c.checkpoint_version)}),
        );
        let st2 = state_at_step(&task, &payload, 2);
        b.save_checkpoint(&task, &take.lease_id, take.fencing_token, 1, &st2).await?;
        let expected = expected_output(&task, &payload);
        let out_digest = output_digest(&expected);
        let commit = b.commit_result(&task, &take.lease_id, take.fencing_token, &expected).await?;
        checks.check("new_owner_commit_committed", commit.outcome == "COMMITTED", json!({"outcome": commit.outcome}));
        // Old owner with stale token reaches DB after heal.
        let s_renew = rejected_reason(a.renew(&task, &old.lease_id, old.fencing_token, ttl_ms).await);
        let s_cp = rejected_reason(a.save_checkpoint(&task, &old.lease_id, old.fencing_token, 1, &st2).await);
        let s_commit = rejected_reason(a.commit_result(&task, &old.lease_id, old.fencing_token, &expected).await);
        let s_effect = rejected_reason(
            a.commit_effect(&task, &old.lease_id, old.fencing_token, "old-token-effect-twoway", "probe", &json!({"probe": "old-token"}))
                .await,
        );
        checks.check("stale_token_renew_rejected", s_renew == "stale_fencing_token", json!({"reason": s_renew}));
        checks.check("stale_token_checkpoint_rejected", s_cp == "stale_fencing_token", json!({"reason": s_cp}));
        checks.check("stale_token_result_rejected", s_commit == "stale_fencing_token", json!({"reason": s_commit}));
        checks.check("stale_token_effect_rejected", s_effect == "stale_fencing_token", json!({"reason": s_effect}));
        let result = control.get_result(&task).await?;
        let result_count = control.count_results(&task).await?;
        let effect_count = control.count_effects(&task).await?;
        let cp_count = control.count_checkpoints(&task).await?;
        let status = control.task_status(&task).await?;
        let wf_status = control.workflow_status(&wf).await?;
        let rejs = control.rejections_for_task(&task).await?;
        let stale_old = stale_old_count(&rejs, "netlab-agent-a");
        let n_expired_renew = count_rej(&rejs, "renew", "lease_expired", "netlab-agent-a");
        let blocked_a_renew = gate.blocked_count("A", "renew");
        let blocked_b_acquire = gate.blocked_count("B", "acquire");
        metrics.insert("ttl_ms".into(), json!(ttl_ms));
        metrics.insert("old_token".into(), json!(old.fencing_token));
        metrics.insert("takeover_token".into(), json!(take.fencing_token));
        metrics.insert("blocked_a_renew_attempts".into(), json!(blocked_a_renew));
        metrics.insert("blocked_b_acquire_attempts".into(), json!(blocked_b_acquire));
        metrics.insert("stale_old_token_rejections".into(), json!(stale_old));
        metrics.insert("result_count".into(), json!(result_count));
        metrics.insert("effect_count".into(), json!(effect_count));
        metrics.insert("checkpoint_count".into(), json!(cp_count));
        metrics.insert("output_digest".into(), json!(out_digest));
        checks.check(
            "exactly_one_effective_result_and_effect",
            result_count == 1
                && effect_count == 1
                && result.as_ref().map(|r| r["fencing_token"] == take.fencing_token && r["output"] == expected && r["output_digest"] == out_digest).unwrap_or(false),
            json!({"result_count": result_count, "effect_count": effect_count,
                   "result_token": result.as_ref().map(|r| r["fencing_token"].clone())}),
        );
        checks.check(
            "checkpoint_chain_step1_then_step2",
            cp_count == 2,
            json!({"checkpoint_count": cp_count}),
        );
        checks.check(
            "task_and_workflow_succeeded",
            status.as_deref() == Some("SUCCEEDED") && wf_status.as_deref() == Some("SUCCEEDED"),
            json!({"task_status": status, "workflow_status": wf_status}),
        );
        checks.check(
            "blocked_calls_counted_and_expiry_stale_recorded",
            blocked_a_renew >= 2 && blocked_b_acquire >= 2 && n_expired_renew >= 1 && stale_old >= 4,
            json!({"blocked_a_renew": blocked_a_renew, "blocked_b_acquire": blocked_b_acquire,
                   "expired_renew_rows": n_expired_renew, "stale_old": stale_old}),
        );
        notes.push(format!(
            "blocked A renew x{}, B acquire x{}; after heal: expired renew, takeover {}->{}, stale rejections={}",
            blocked_a_renew, blocked_b_acquire, old.fencing_token, take.fencing_token, stale_old
        ));
        Ok(())
    }
    .await;
    if let Err(e) = body {
        checks.check(
            "scenario_no_unexpected_error",
            false,
            json!({"error": e.reason()}),
        );
        notes.push(format!("aborted: {}", e.reason()));
        log.push(format!(
            "[{}] partition_two_way aborted: {}",
            system_now_ms(),
            e.reason()
        ));
    } else {
        checks.check("scenario_no_unexpected_error", true, json!({}));
    }
    Ok(finish(
        scenario,
        started,
        t0,
        checks,
        Value::Object(metrics),
        notes,
        log,
    ))
}

// ------------------------------------------- limits + redaction evidence ---

/// Runtime evidence for the resource-isolation policy: exact byte caps,
/// bounded retry/backoff, bounded concurrency and the real `p3-core` 10k-step
/// clamp terminating an "unbounded" steps request. Pure/local — no DB/OS
/// limits are modified.
pub async fn run_limits_lab() -> Value {
    let p = LimitPolicy::default();
    let mut checks = Checks::new();
    let mut metrics = serde_json::Map::new();

    let payload = json!({"steps": 2, "base": 9, "data": "x".repeat(100)});
    let plen = serde_json::to_vec(&payload).unwrap().len();
    let mut q = p.clone();
    q.max_payload_bytes = plen;
    let payload_ok_at = q.validate_task(&payload).is_ok();
    q.max_payload_bytes = plen - 1;
    let payload_err = q.validate_task(&payload).err().map(|e| e.reason);
    checks.check(
        "payload_byte_cap_exact_boundary",
        payload_ok_at && payload_err.as_deref() == Some("payload_too_large"),
        json!({"payload_bytes": plen, "err_at_cap_minus_1": payload_err}),
    );

    let output = json!({"value": 123u64, "blob": "y".repeat(64)});
    let olen = serde_json::to_vec(&output).unwrap().len();
    let mut q = p.clone();
    q.max_output_bytes = olen;
    let out_ok_at = q.validate_output_bytes(&output).is_ok();
    q.max_output_bytes = olen - 1;
    let out_err = q.validate_output_bytes(&output).err().map(|e| e.reason);
    checks.check(
        "output_byte_cap_exact_boundary",
        out_ok_at && out_err.as_deref() == Some("output_too_large"),
        json!({"output_bytes": olen, "err_at_cap_minus_1": out_err}),
    );

    let state = json!({"step": 3, "value": 18446744073709551615u64});
    let slen = serde_json::to_vec(&state).unwrap().len();
    let mut q = p.clone();
    q.max_checkpoint_bytes = slen;
    let st_ok_at = q.validate_checkpoint_bytes(&state).is_ok();
    q.max_checkpoint_bytes = slen - 1;
    let st_err = q.validate_checkpoint_bytes(&state).err().map(|e| e.reason);
    checks.check(
        "checkpoint_byte_cap_exact_boundary",
        st_ok_at && st_err.as_deref() == Some("checkpoint_too_large"),
        json!({"checkpoint_bytes": slen, "err_at_cap_minus_1": st_err}),
    );

    let huge_payload = json!({"steps": 1, "data": "z".repeat(1_048_576)});
    let huge_err = p.validate_task(&huge_payload).err().map(|e| e.reason);
    checks.check(
        "over_one_mib_payload_rejected",
        huge_err.as_deref() == Some("payload_too_large"),
        json!({"reason": huge_err}),
    );

    let clamped_steps = p3_core::task_steps(&json!({"steps": 100_000}));
    let strict = LimitPolicy {
        max_steps: 8,
        ..p.clone()
    };
    let strict_err = strict.validate_task(&json!({"steps": 9})).err().map(|e| e.reason);
    checks.check(
        "core_steps_clamp_10000_and_strict_policy_fails_closed",
        clamped_steps == 10_000
            && strict_err.as_deref() == Some("steps_exceed_limit")
            && strict.validate_task(&json!({"steps": 8})).is_ok(),
        json!({"clamped_steps": clamped_steps, "strict_err": strict_err}),
    );

    let t = Instant::now();
    let out = p3_core::execute_pure("nl-limits-unbounded", &json!({"steps": 100_000, "base": 1}));
    let elapsed_ms = t.elapsed().as_millis() as u64;
    checks.check(
        "unbounded_steps_input_terminates_at_10000_step_clamp",
        out["steps"] == 10_000 && elapsed_ms < 5_000,
        json!({"requested_steps": 100_000, "effective_steps": out["steps"], "elapsed_ms": elapsed_ms}),
    );
    metrics.insert("unbounded_steps_elapsed_ms".into(), json!(elapsed_ms));

    let backoffs: Vec<u64> = (0..=6).map(|a| p.backoff_ms(a)).collect();
    let monotonic = backoffs.windows(2).all(|w| w[0] <= w[1]);
    let capped = backoffs.iter().all(|b| *b <= p.retry_max_backoff_ms);
    checks.check(
        "retry_backoff_bounded_monotonic_and_capped",
        monotonic
            && capped
            && backoffs[0] == 0
            && backoffs[6] == p.retry_max_backoff_ms
            && p.retry_allowed(2)
            && !p.retry_allowed(3)
            && p.backoff_ms(u32::MAX) == p.retry_max_backoff_ms,
        json!({"backoffs_ms": backoffs, "max_retries": p.max_retries}),
    );

    let claim_ok = p.effective_claim_batch(0) == 1
        && p.effective_claim_batch(4) == 4
        && p.effective_claim_batch(1_000_000) == p.max_claim_batch;
    let conc_ok = p.effective_agent_concurrency(0) == 1 && p.effective_agent_concurrency(64) == 1;
    checks.check(
        "claim_batch_and_agent_concurrency_clamped",
        claim_ok && conc_ok,
        json!({"max_claim_batch": p.max_claim_batch, "agent_concurrency_limit": p.agent_concurrency_limit}),
    );

    let jobs = (0..9)
        .map(|i| {
            move || async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                i
            }
        })
        .collect::<Vec<_>>();
    let (mut outs, peak) = run_bounded(3, jobs).await;
    outs.sort_unstable();
    checks.check(
        "worker_semaphore_bounds_actual_concurrency",
        peak == 3 && outs == (0..9).collect::<Vec<_>>(),
        json!({"semaphore_limit": 3, "observed_peak_in_flight": peak, "jobs": 9}),
    );

    checks.check(
        "step_timeout_policy_bounded",
        p.step_timeout_ms(120) == 5_120
            && p.step_timeout_ms(60_000) == 65_000
            && p.step_timeout_ms(u64::MAX) == p.max_step_timeout_ms,
        json!({"timeout_for_120ms_step": p.step_timeout_ms(120), "max_step_timeout_ms": p.max_step_timeout_ms}),
    );

    let failed: Vec<String> = checks.failed().iter().map(|c| c.name.clone()).collect();
    let status = if checks.all_pass() { "PASS" } else { "FAIL" };
    json!({
        "scope": SCOPE,
        "status": status,
        "layer": "lab policy + p3-core pure execution",
        "checks": checks.items,
        "failed": failed,
        "policy": p,
        "metrics": metrics,
        "enforced_by_p3_core": ["task_steps clamped to 10000", "task_step_delay_ms clamped to 60000"],
        "enforced_by_p3_node_per_runtime_dev": [
            "--agents N logical agents, p3_agents.concurrency_limit=1, one worker per active lease",
            "--max-payload-bytes 1048576: fail_task_fenced payload_too_large before execution",
            "--max-checkpoint-bytes 524288: fail_task_fenced checkpoint_too_large, no save",
            "--max-output-bytes 262144: fail_task_fenced output_too_large, no commit",
            "--max-steps 10000: steps > cap fail_task_fenced steps_exceed_limit before running",
            "--max-step-delay-ms 60000: per-step delay capped",
            "bounded --claim-batch in scheduler; bounded poll/heartbeat retries; no node retry loop"
        ],
        "configured_only_or_lab_policy": [
            "OS sandbox/cgroup/job object: NOT implemented (no OS limits modified by this lab)",
            "per-step wall-clock timeout: NOT enforced in p3-node; step_timeout_ms is a lab policy helper only",
            "DB-side byte caps: not implemented (validated in node/harness before write)",
            "p3-node never retries a failed task itself; lease-expiry takeover bounded by scheduler/store max_attempts semantics (not verified by netlab DB scenarios)",
            "global worker semaphore: lab runner bound only (p3-node bounds work via agents x 1 lease per agent)"
        ],
        "note": "Resource isolation is cooperative/process-level on a single shared host; no cgroup/job-object/container isolation was verified."
    })
}

/// Runtime evidence for log redaction: canary secrets must not appear in
/// redacted output, non-secret identifiers must survive, JSON stays parseable
/// and redaction is idempotent. Evidence records leak counts, never canaries.
pub fn run_redaction_lab() -> Value {
    let mut checks = Checks::new();
    let canaries: Vec<(&str, &str)> = vec![
        ("url_password", "NETLAB_CANARY_URL_PW_7f3a"),
        ("env_token", "NETLAB_CANARY_TOKEN_9c2b"),
        ("json_password", "NETLAB_CANARY_JSON_PW_5d1e"),
        ("pem_material", "NETLAB_CANARY_PEM_MATERIAL_3a8c"),
        ("bearer", "NETLAB_CANARY_BEARER_2b6f"),
        ("extra_literal", "NETLAB_CANARY_LITERAL_4d8e"),
    ];
    let input = format!(
        "dsn=postgres://p1:{}@127.0.0.1:55432/p3test\n\
         P3_NODE_TOKEN={}\n\
         {{\"password\":\"{}\",\"task_id\":\"nl-redact-1\",\"token_count\":5}}\n\
         -----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n\
         Authorization: Bearer {}\n\
         literal={}\n\
         idempotency_key=nl-1:idem password_required=false monkey=1",
        canaries[0].1, canaries[1].1, canaries[2].1, canaries[3].1, canaries[4].1, canaries[5].1
    );
    let extra = vec![canaries[5].1.to_string()];
    let out = redact::redact_text(&input, &extra);
    let leaks: Vec<&str> = canaries
        .iter()
        .filter(|(_, c)| out.contains(*c))
        .map(|(label, _)| *label)
        .collect();
    checks.check(
        "no_canary_secret_survives_redaction",
        leaks.is_empty(),
        json!({"canary_count": canaries.len(), "leak_count": leaks.len(), "leaked_labels": leaks}),
    );
    let markers = out.matches("[REDACTED]").count();
    checks.check(
        "redaction_markers_present",
        out.contains("[REDACTED]") && out.contains("[REDACTED_PRIVATE_KEY]") && markers >= 5,
        json!({"redacted_markers": markers, "pem_marker": out.contains("[REDACTED_PRIVATE_KEY]")}),
    );
    checks.check(
        "non_secret_identifiers_preserved",
        out.contains("idempotency_key=nl-1:idem")
            && out.contains("token_count\":5")
            && out.contains("password_required=false")
            && out.contains("monkey=1")
            && out.contains("nl-redact-1"),
        json!({}),
    );
    let twice = redact::redact_text(&out, &extra);
    checks.check("redaction_idempotent", twice == out, json!({}));
    // JSON embedded in the log line stays parseable after redaction.
    let json_line = out.lines().find(|l| l.starts_with("{\"password\"")).unwrap_or("");
    let json_ok = serde_json::from_str::<Value>(json_line)
        .map(|v| v["password"] == "[REDACTED]" && v["task_id"] == "nl-redact-1" && v["token_count"] == 5)
        .unwrap_or(false);
    checks.check("embedded_json_stays_valid_and_redacted", json_ok, json!({}));
    let failed: Vec<String> = checks.failed().iter().map(|c| c.name.clone()).collect();
    let status = if checks.all_pass() { "PASS" } else { "FAIL" };
    json!({
        "scope": SCOPE,
        "status": status,
        "checks": checks.items,
        "failed": failed,
        "sample_redacted_line": out.lines().next().map(|l| redact::redact_text(l, &[])).unwrap_or_default(),
        "note": "Canary-only self-test; evidence records leak counts, not canary values. Runtime redaction helper is `p3-netlab redact`."
    })
}
