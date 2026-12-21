//! Local security negative tests: least-privilege DB roles, checkpoint access
//! control, gateway RPC fencing and append-only enforcement.
//!
//! Each role is exercised with `SET ROLE <role>` on the local `p3test`
//! database (DSN user p1 is superuser only for setup/oracle). PostgreSQL ACLs
//! are enforced for real (SQLSTATE `42501 insufficient_privilege`) and schema
//! triggers run as the current role (`SECURITY INVOKER`). This is a **local
//! DB-ACL lab**: live multi-host TLS/mTLS identity, NATS account enforcement
//! and certificate rotation are **UNVERIFIED / BLOCKED** (see docs/11).

use crate::db::{expected_output, state_at_step, Db, NetlabError};
use crate::lab::Checks;
use crate::SCOPE;
use p3_core::{sha256_value, EXECUTOR_TYPE, EXECUTOR_VERSION};
use serde_json::{json, Value};
use uuid::Uuid;

fn db_err_parts(e: &tokio_postgres::Error) -> (String, String) {
    match e.as_db_error() {
        Some(d) => (d.code().code().to_string(), d.message().to_string()),
        None => (String::new(), e.to_string()),
    }
}

async fn expect_denied(db: &mut Db, checks: &mut Checks, name: &str, role: &str, sql: &str) {
    match db.raw_exec(sql).await {
        Ok(_) => checks.check(
            name,
            false,
            json!({"role": role, "expected": "denied", "actual": "allowed"}),
        ),
        Err(e) => {
            let (code, msg) = db_err_parts(&e);
            let denied = code == "42501" || msg.to_lowercase().contains("permission denied");
            checks.check(
                name,
                denied,
                json!({
                    "role": role,
                    "expected": "denied",
                    "actual": if denied { "denied" } else { "other_error" },
                    "sqlstate": code,
                    "message": msg,
                }),
            );
        }
    }
}

async fn expect_allowed_scalar(db: &mut Db, checks: &mut Checks, name: &str, role: &str, sql: &str) {
    match db.raw_scalar(sql).await {
        Ok(Some(v)) => checks.check(
            name,
            true,
            json!({"role": role, "expected": "allowed", "actual": "ok", "value": v}),
        ),
        Ok(None) => checks.check(
            name,
            false,
            json!({"role": role, "expected": "allowed", "actual": "no_rows"}),
        ),
        Err(e) => {
            let (code, msg) = db_err_parts(&e);
            checks.check(
                name,
                false,
                json!({"role": role, "expected": "allowed", "actual": "error", "sqlstate": code, "message": msg}),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn gateway_sql(
    effect_id: &str,
    task: &str,
    lease_id: &str,
    owner: &str,
    node: &str,
    token: i64,
    generation: i64,
    key: &str,
    effect_type: &str,
    digest: &str,
    payload_json: &str,
) -> String {
    let pj = payload_json.replace('\'', "''");
    format!(
        "SELECT p3_gateway_commit_effect('{effect_id}'::uuid, '{task}'::text, '{lease_id}'::uuid, \
         '{owner}'::text, '{node}'::text, {token}::bigint, {generation}::bigint, '{key}'::text, \
         '{effect_type}'::text, '{digest}'::text, '{pj}'::jsonb)::text"
    )
}

/// Run the local DB-ACL negative suite. Returns evidence JSON; caller decides
/// file placement. All checks are real statements against `p3test`.
pub async fn run_security_lab(dsn: &str, run_id: &str) -> Result<Value, NetlabError> {
    let mut checks = Checks::new();
    let mut control = Db::connect(dsn, "netlab-sec-control").await?;

    // ---- setup (owner role p1): workflows + pending tasks ----------------
    let wf_sched = format!("nl-{run_id}-wf-sec-sched");
    let t_sched = format!("nl-{run_id}-t-sec-sched");
    let wf_node = format!("nl-{run_id}-wf-sec-node");
    let t_node = format!("nl-{run_id}-t-sec-node");
    let wf_gw = format!("nl-{run_id}-wf-sec-gw");
    let t_gw = format!("nl-{run_id}-t-sec-gw");
    let payload = json!({"steps": 2, "base": 5, "step_delay_ms": 0});
    control
        .create_workflow_task(&wf_sched, &t_sched, "sec lab: scheduler-only task", &payload, 3)
        .await?;
    control
        .create_workflow_task(&wf_node, &t_node, "sec lab: node full-flow task", &payload, 3)
        .await?;
    control
        .create_workflow_task(&wf_gw, &t_gw, "sec lab: gateway effect task", &payload, 3)
        .await?;

    // ---- p3_scheduler: legitimate acquire + denied paths -----------------
    let mut sched = Db::connect_as(dsn, "sec-scheduler", "p3_scheduler").await?;
    let sched_grant = sched
        .acquire_lease(&t_sched, "netlab-agent-sched", "netlab-node-sched", 5_000)
        .await;
    match &sched_grant {
        Ok(g) => checks.check(
            "scheduler_can_acquire_lease",
            g.fencing_token > 0 && g.status == "ACTIVE" && g.unexpired,
            json!({"role": "p3_scheduler", "expected": "allowed", "actual": "ok", "token": g.fencing_token, "lease_id": g.lease_id}),
        ),
        Err(e) => checks.check(
            "scheduler_can_acquire_lease",
            false,
            json!({"role": "p3_scheduler", "expected": "allowed", "actual": "error", "error": e.reason()}),
        ),
    }
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_result_insert",
        "p3_scheduler",
        "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json) VALUES ('x','x','x','x','00000000-0000-0000-0000-000000000000'::uuid,1,1,'x','x','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_effect_insert",
        "p3_scheduler",
        "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json) VALUES ('00000000-0000-0000-0000-000000000001'::uuid,'deny-sched-effect','x','00000000-0000-0000-0000-000000000000'::uuid,'x','x',1,1,'probe','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_results_select",
        "p3_scheduler",
        &format!("SELECT count(*) FROM p3_results WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_checkpoint_metadata_select",
        "p3_scheduler",
        "SELECT count(*) FROM p3_checkpoints",
    )
    .await;
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_checkpoint_blob_select",
        "p3_scheduler",
        "SELECT count(*) FROM p3_checkpoint_blobs",
    )
    .await;
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_event_delete",
        "p3_scheduler",
        &format!("DELETE FROM p3_events WHERE task_id = '{t_sched}'"),
    )
    .await;
    expect_denied(
        &mut sched,
        &mut checks,
        "scheduler_denied_workflow_update",
        "p3_scheduler",
        &format!("UPDATE p3_workflows SET title = 'x' WHERE workflow_id = '{wf_sched}'"),
    )
    .await;

    // ---- leases for node flow + gateway task -----------------------------
    let node_grant = sched
        .acquire_lease(&t_node, "netlab-agent-node", "netlab-node-node", 8_000)
        .await?;
    let gw_grant = sched
        .acquire_lease(&t_gw, "netlab-agent-gw", "netlab-node-gw", 8_000)
        .await?;

    // ---- p3_node: full lease/checkpoint/commit flow (allowed) ------------
    let mut node = Db::connect_as(dsn, "sec-node", "p3_node").await?;
    let node_flow: Result<(), NetlabError> = async {
        node.mark_running(
            &t_node,
            &node_grant.lease_id,
            &node_grant.lease_owner,
            &node_grant.owner_node_id,
            node_grant.fencing_token,
        )
        .await?;
        let st1 = state_at_step(&t_node, &payload, 1);
        node.save_checkpoint(
            &t_node,
            &node_grant.lease_id,
            &node_grant.lease_owner,
            &node_grant.owner_node_id,
            node_grant.fencing_token,
            0,
            &st1,
            EXECUTOR_TYPE,
            EXECUTOR_VERSION,
        )
        .await?;
        let loaded = node
            .load_checkpoint(
                &t_node,
                &node_grant.lease_id,
                &node_grant.lease_owner,
                &node_grant.owner_node_id,
                node_grant.fencing_token,
                EXECUTOR_TYPE,
                EXECUTOR_VERSION,
            )
            .await?;
        if loaded.is_none() {
            return Err(NetlabError::Checkpoint(
                "expected_checkpoint_after_save".to_string(),
            ));
        }
        node.renew_lease(
            &t_node,
            &node_grant.lease_id,
            &node_grant.lease_owner,
            &node_grant.owner_node_id,
            node_grant.fencing_token,
            8_000,
        )
        .await?;
        let expected = expected_output(&t_node, &payload);
        let outcome = node
            .commit_result_fenced(
                &t_node,
                &node_grant.lease_id,
                &node_grant.lease_owner,
                &node_grant.owner_node_id,
                node_grant.fencing_token,
                &expected,
                None,
            )
            .await?;
        if outcome.outcome != "COMMITTED" {
            return Err(NetlabError::FencingRejected(format!(
                "unexpected_outcome_{}",
                outcome.outcome
            )));
        }
        Ok(())
    }
    .await;
    checks.check(
        "node_role_full_flow_allowed_renew_checkpoint_load_commit",
        node_flow.is_ok(),
        json!({"role": "p3_node", "expected": "allowed", "actual": if node_flow.is_ok() {"ok"} else {"error"},
               "error": node_flow.err().map(|e| e.reason())}),
    );
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_fencing_counter_update",
        "p3_node",
        "UPDATE p3_fencing_counter SET value = value WHERE id = 1",
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_result_update",
        "p3_node",
        &format!("UPDATE p3_results SET output_digest = 'x' WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_result_delete",
        "p3_node",
        &format!("DELETE FROM p3_results WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_event_update",
        "p3_node",
        &format!("UPDATE p3_events SET event_type = 'x' WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_event_delete",
        "p3_node",
        &format!("DELETE FROM p3_events WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_checkpoint_update",
        "p3_node",
        &format!("UPDATE p3_checkpoints SET state_digest = 'x' WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_scheduler_insert",
        "p3_node",
        "INSERT INTO p3_schedulers (scheduler_id, boot_id, status) VALUES ('x','00000000-0000-0000-0000-000000000000'::uuid,'ACTIVE')",
    )
    .await;
    expect_denied(
        &mut node,
        &mut checks,
        "node_denied_scheduler_select",
        "p3_node",
        "SELECT count(*) FROM p3_schedulers",
    )
    .await;

    // ---- gateway task: node marks RUNNING; gateway effects via RPC --------
    node.mark_running(
        &t_gw,
        &gw_grant.lease_id,
        &gw_grant.lease_owner,
        &gw_grant.owner_node_id,
        gw_grant.fencing_token,
    )
    .await?;

    let mut gw = Db::connect_as(dsn, "sec-gateway", "p3_gateway").await?;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_direct_effect_insert",
        "p3_gateway",
        "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json) VALUES ('00000000-0000-0000-0000-000000000002'::uuid,'deny-gw-effect','x','00000000-0000-0000-0000-000000000000'::uuid,'x','x',1,1,'probe','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_result_insert",
        "p3_gateway",
        "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json) VALUES ('x','x','x','x','00000000-0000-0000-0000-000000000000'::uuid,1,1,'x','x','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_task_read",
        "p3_gateway",
        "SELECT count(*) FROM p3_tasks",
    )
    .await;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_checkpoint_read",
        "p3_gateway",
        "SELECT count(*) FROM p3_checkpoints",
    )
    .await;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_checkpoint_blob_read",
        "p3_gateway",
        "SELECT count(*) FROM p3_checkpoint_blobs",
    )
    .await;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_result_read",
        "p3_gateway",
        "SELECT count(*) FROM p3_results",
    )
    .await;
    expect_denied(
        &mut gw,
        &mut checks,
        "gateway_denied_task_update",
        "p3_gateway",
        &format!("UPDATE p3_tasks SET last_error = 'x' WHERE task_id = '{t_gw}'"),
    )
    .await;

    // Valid gateway RPC (fence trigger enforced under SECURITY DEFINER).
    let effect_payload = json!({"probe": "gateway-effect", "run_id": run_id, "simulated": true});
    let payload_json = effect_payload.to_string();
    let digest = sha256_value(&effect_payload);
    let gw_key = format!("nl-{run_id}-gw-effect-1");
    let gw_eid = Uuid::new_v4().to_string();
    let gw_sql = gateway_sql(
        &gw_eid,
        &t_gw,
        &gw_grant.lease_id,
        &gw_grant.lease_owner,
        &gw_grant.owner_node_id,
        gw_grant.fencing_token,
        gw_grant.lease_generation,
        &gw_key,
        "external_effect",
        &digest,
        &payload_json,
    );
    match gw.raw_scalar(&gw_sql).await {
        Ok(Some(v)) if v == gw_eid => checks.check(
            "gateway_rpc_valid_fence_allowed",
            true,
            json!({"role": "p3_gateway", "expected": "allowed", "actual": "ok", "effect_id": v}),
        ),
        Ok(other) => checks.check(
            "gateway_rpc_valid_fence_allowed",
            false,
            json!({"role": "p3_gateway", "expected": "allowed", "actual": "unexpected_result", "value": other}),
        ),
        Err(e) => {
            let (code, msg) = db_err_parts(&e);
            checks.check(
                "gateway_rpc_valid_fence_allowed",
                false,
                json!({"role": "p3_gateway", "expected": "allowed", "actual": "error", "sqlstate": code, "message": msg}),
            );
        }
    }
    // Idempotent duplicate call returns the same effect id (no new row).
    match gw.raw_scalar(&gw_sql).await {
        Ok(Some(v)) if v == gw_eid => checks.check(
            "gateway_rpc_identical_retry_is_idempotent",
            true,
            json!({"role": "p3_gateway", "expected": "allowed", "actual": "ok", "effect_id": v}),
        ),
        other => checks.check(
            "gateway_rpc_identical_retry_is_idempotent",
            false,
            json!({"role": "p3_gateway", "expected": "allowed", "actual": format!("{other:?}")}),
        ),
    }
    // Stale token -> DB fence trigger raises; no row for the stale key.
    let gw_key_stale = format!("nl-{run_id}-gw-effect-stale");
    let gw_eid_stale = Uuid::new_v4().to_string();
    let stale_sql = gateway_sql(
        &gw_eid_stale,
        &t_gw,
        &gw_grant.lease_id,
        &gw_grant.lease_owner,
        &gw_grant.owner_node_id,
        gw_grant.fencing_token - 1,
        gw_grant.lease_generation,
        &gw_key_stale,
        "external_effect",
        &digest,
        &payload_json,
    );
    match gw.raw_scalar(&stale_sql).await {
        Ok(_) => checks.check(
            "gateway_rpc_stale_token_rejected_by_db_trigger",
            false,
            json!({"role": "p3_gateway", "expected": "rejected", "actual": "unexpected_ok"}),
        ),
        Err(e) => {
            let (code, msg) = db_err_parts(&e);
            let rejected = msg.contains("p3_fencing_rejected");
            checks.check(
                "gateway_rpc_stale_token_rejected_by_db_trigger",
                rejected,
                json!({"role": "p3_gateway", "expected": "rejected", "actual": if rejected {"rejected"} else {"other_error"}, "sqlstate": code, "message": msg}),
            );
        }
    }
    // Wrong generation/owner path through the RPC is also rejected by trigger.
    let gw_key_bad_owner = format!("nl-{run_id}-gw-effect-bad-owner");
    let bad_owner_sql = gateway_sql(
        &Uuid::new_v4().to_string(),
        &t_gw,
        &gw_grant.lease_id,
        "netlab-agent-impostor",
        &gw_grant.owner_node_id,
        gw_grant.fencing_token,
        gw_grant.lease_generation,
        &gw_key_bad_owner,
        "external_effect",
        &digest,
        &payload_json,
    );
    match gw.raw_scalar(&bad_owner_sql).await {
        Ok(_) => checks.check(
            "gateway_rpc_wrong_owner_rejected_by_db_trigger",
            false,
            json!({"role": "p3_gateway", "expected": "rejected", "actual": "unexpected_ok"}),
        ),
        Err(e) => {
            let (_, msg) = db_err_parts(&e);
            let rejected = msg.contains("p3_fencing_rejected");
            checks.check(
                "gateway_rpc_wrong_owner_rejected_by_db_trigger",
                rejected,
                json!({"role": "p3_gateway", "expected": "rejected", "actual": if rejected {"rejected"} else {"other_error"}, "message": msg}),
            );
        }
    }
    let gw_effects = control.count_effects(&t_gw).await?;
    let stale_key_rows = control
        .raw_scalar(&format!(
            "SELECT count(*) FROM p3_side_effect_ledger WHERE idempotency_key = '{gw_key_stale}'"
        ))
        .await?
        .unwrap_or_default();
    let bad_owner_rows = control
        .raw_scalar(&format!(
            "SELECT count(*) FROM p3_side_effect_ledger WHERE idempotency_key = '{gw_key_bad_owner}'"
        ))
        .await?
        .unwrap_or_default();
    checks.check(
        "gateway_rejected_attempts_left_no_effect_rows",
        gw_effects == 1 && stale_key_rows == "0" && bad_owner_rows == "0",
        json!({"effects_for_task": gw_effects, "stale_key_rows": stale_key_rows, "bad_owner_rows": bad_owner_rows}),
    );

    // ---- p3_validator: read-only + finalization writes only ---------------
    let mut validator = Db::connect_as(dsn, "sec-validator", "p3_validator").await?;
    expect_allowed_scalar(
        &mut validator,
        &mut checks,
        "validator_can_read_checkpoint_metadata",
        "p3_validator",
        &format!("SELECT count(*) FROM p3_checkpoints WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_allowed_scalar(
        &mut validator,
        &mut checks,
        "validator_can_read_checkpoint_blobs",
        "p3_validator",
        &format!("SELECT count(*) FROM p3_checkpoint_blobs b JOIN p3_checkpoints c ON c.checkpoint_id = b.checkpoint_id WHERE c.task_id = '{t_node}'"),
    )
    .await;
    expect_allowed_scalar(
        &mut validator,
        &mut checks,
        "validator_can_read_results",
        "p3_validator",
        &format!("SELECT count(*) FROM p3_results WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut validator,
        &mut checks,
        "validator_denied_result_insert",
        "p3_validator",
        "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json) VALUES ('x','x','x','x','00000000-0000-0000-0000-000000000000'::uuid,1,1,'x','x','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut validator,
        &mut checks,
        "validator_denied_effect_insert",
        "p3_validator",
        "INSERT INTO p3_side_effect_ledger (effect_id, idempotency_key, task_id, lease_id, lease_owner, owner_node_id, lease_generation, fencing_token, effect_type, payload_digest, payload_json) VALUES ('00000000-0000-0000-0000-000000000003'::uuid,'deny-val-effect','x','00000000-0000-0000-0000-000000000000'::uuid,'x','x',1,1,'probe','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut validator,
        &mut checks,
        "validator_denied_checkpoint_insert",
        "p3_validator",
        "INSERT INTO p3_checkpoints (checkpoint_id, task_id, workflow_id, checkpoint_version, executor_type, executor_version, input_digest, state_digest, fencing_token, lease_id, source_node_id) VALUES ('00000000-0000-0000-0000-000000000004'::uuid,'x','x',1,'x','1.0','x','x',1,'00000000-0000-0000-0000-000000000000'::uuid,'x')",
    )
    .await;
    expect_denied(
        &mut validator,
        &mut checks,
        "validator_denied_task_update",
        "p3_validator",
        &format!("UPDATE p3_tasks SET last_error = 'x' WHERE task_id = '{t_gw}'"),
    )
    .await;
    expect_denied(
        &mut validator,
        &mut checks,
        "validator_denied_event_delete",
        "p3_validator",
        &format!("DELETE FROM p3_events WHERE task_id = '{t_node}'"),
    )
    .await;

    // ---- p3_readonly: SELECT only ----------------------------------------
    let mut ro = Db::connect_as(dsn, "sec-readonly", "p3_readonly").await?;
    expect_allowed_scalar(
        &mut ro,
        &mut checks,
        "readonly_can_select_results",
        "p3_readonly",
        &format!("SELECT count(*) FROM p3_results WHERE task_id = '{t_node}'"),
    )
    .await;
    expect_denied(
        &mut ro,
        &mut checks,
        "readonly_denied_result_insert",
        "p3_readonly",
        "INSERT INTO p3_results (task_id, workflow_id, agent_id, node_id, lease_id, lease_generation, fencing_token, idempotency_key, input_digest, output_digest, output_json) VALUES ('x','x','x','x','00000000-0000-0000-0000-000000000000'::uuid,1,1,'x','x','x','{}'::jsonb)",
    )
    .await;
    expect_denied(
        &mut ro,
        &mut checks,
        "readonly_denied_task_update",
        "p3_readonly",
        &format!("UPDATE p3_tasks SET last_error = 'x' WHERE task_id = '{t_gw}'"),
    )
    .await;
    expect_denied(
        &mut ro,
        &mut checks,
        "readonly_denied_event_delete",
        "p3_readonly",
        &format!("DELETE FROM p3_events WHERE task_id = '{t_node}'"),
    )
    .await;

    // ---- final DB-state invariants (nothing leaked through a denied path) --
    let node_results = control.count_results(&t_node).await?;
    let gw_results = control.count_results(&t_gw).await?;
    let node_effects = control.count_effects(&t_node).await?;
    let node_cp = control.count_checkpoints(&t_node).await?;
    let node_status = control.task_status(&t_node).await?;
    let node_wf_status = control.workflow_status(&wf_node).await?;
    checks.check(
        "denied_paths_did_not_change_effective_state",
        node_results == 1
            && gw_results == 0
            && node_effects == 1
            && node_cp == 1
            && node_status.as_deref() == Some("SUCCEEDED")
            && node_wf_status.as_deref() == Some("SUCCEEDED"),
        json!({"node_results": node_results, "gateway_results": gw_results, "node_effects": node_effects,
               "node_checkpoints": node_cp, "node_task_status": node_status, "node_workflow_status": node_wf_status}),
    );

    let total = checks.items.len();
    let failed: Vec<String> = checks.failed().iter().map(|c| c.name.clone()).collect();
    let denied = checks
        .items
        .iter()
        .filter(|c| c.detail.get("expected").and_then(Value::as_str) == Some("denied"))
        .count();
    let rejected = checks
        .items
        .iter()
        .filter(|c| c.detail.get("expected").and_then(Value::as_str) == Some("rejected"))
        .count();
    let allowed = checks
        .items
        .iter()
        .filter(|c| c.detail.get("expected").and_then(Value::as_str) == Some("allowed"))
        .count();
    let status = if checks.all_pass() { "PASS" } else { "FAIL" };
    Ok(json!({
        "scope": SCOPE,
        "status": status,
        "method": "SET ROLE <role> from p1 superuser on local p3test; PostgreSQL ACL enforced (SQLSTATE 42501) + schema fence/append-only triggers; no OS/network changes",
        "roles_tested": ["p3_scheduler", "p3_node", "p3_gateway", "p3_validator", "p3_readonly"],
        "runtime_role_tested_by_clock_partition_labs": "p3_runtime",
        "tests_total": total,
        "allowed_checks": allowed,
        "denied_checks": denied,
        "trigger_rejected_checks": rejected,
        "failed": failed,
        "checks": checks.items,
        "role_model": {
            "p3_scheduler": "SELECT/UPDATE tasks; SELECT/INSERT/UPDATE leases; UPDATE fencing_counter; SELECT agents/nodes/workflows; INSERT events/rejections; scheduler rows. No results/effects/checkpoints",
            "p3_node": "SELECT/UPDATE tasks+leases; SELECT/INSERT checkpoints+blobs; SELECT/INSERT results+effect ledger; SELECT/INSERT events/rejections/outbox; SELECT/UPDATE workflows; INSERT workflow_results. No counter update, no scheduler rows, no UPDATE/DELETE on append-only tables",
            "p3_runtime": "INHERIT union of p3_scheduler + p3_node (local single-DSN runtime/lab); still no DELETE/TRUNCATE",
            "p3_gateway": "no table privileges; EXECUTE only on SECURITY DEFINER p3_gateway_commit_effect(uuid,text,uuid,text,text,bigint,bigint,text,text,text,jsonb); fence trigger is final boundary",
            "p3_validator": "SELECT on all p3 tables incl. checkpoints/blobs; INSERT workflow_results/events; UPDATE workflows; no result/effect/checkpoint/task writes",
            "p3_readonly": "SELECT on p3 tables only"
        },
        "residual_limits": [
            "Local DB-ACL lab only: login roles/passwords and TLS/mTLS server+client certificates were not live-verified; live NATS account permissions and cross-host security are BLOCKED/UNVERIFIED",
            "SET ROLE from superuser tests ACL/trigger enforcement, not password or client-certificate authentication",
            "Triggers are SECURITY INVOKER and SELECT ... FOR UPDATE: roles that write results/effects/leases need UPDATE on p3_tasks/p3_leases. Row guards + append-only triggers are the final boundary; column-level UPDATE grants for runtime roles are not implemented",
            "p3_gateway RPC trusts caller-supplied payload_digest (64-hex validated); canonical digest computation is the gateway's responsibility (mirrors store commit_effect_fenced)",
            "DB-side byte/size caps and rate limits are not implemented; resource caps are enforced in node/harness (docs/12)",
            "No secrets are committed; role logins/passwords/TLS keys must be injected from the environment (roles-login.example.sql, gen-local-certs.sh for lab only)"
        ]
    }))
}
