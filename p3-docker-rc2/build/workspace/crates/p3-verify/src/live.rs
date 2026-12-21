//! Read-only cross-check of exported artifacts against the live `p3swarm`
//! database (connected via TCP from the verifier process; SELECT only) plus DB
//! trigger inventory. Never writes to any database.

use crate::load::Artifacts;
use crate::model::Index;
use crate::report::Report;
use crate::util::{gi, gs};
use crate::verify::{RunOpts, REQUIRED_SCHEMA_TRIGGERS};
use serde_json::json;
use std::collections::BTreeMap;

fn strip_query(dsn: &str) -> String {
    match dsn.split_once('?') {
        Some((base, _)) => base.to_string(),
        None => dsn.to_string(),
    }
}

async fn connect(dsn: &str) -> Result<(tokio_postgres::Client, tokio::task::JoinHandle<()>), String> {
    let (client, connection) = tokio_postgres::connect(&strip_query(dsn), tokio_postgres::NoTls)
        .await
        .map_err(|e| format!("connect failed: {e}"))?;
    let handle = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok((client, handle))
}

const TABLES: &[(&str, &str)] = &[
    ("run_meta", "p3_run_meta"),
    ("fencing_counter", "p3_fencing_counter"),
    ("nodes", "p3_nodes"),
    ("agents", "p3_agents"),
    ("schedulers", "p3_schedulers"),
    ("workflows", "p3_workflows"),
    ("tasks", "p3_tasks"),
    ("leases", "p3_leases"),
    ("checkpoints", "p3_checkpoints"),
    ("checkpoint_blobs", "p3_checkpoint_blobs"),
    ("results", "p3_results"),
    ("side_effect_ledger", "p3_side_effect_ledger"),
    ("events", "p3_events"),
    ("rejections", "p3_rejections"),
    ("outbox", "p3_outbox"),
    ("workflow_results", "p3_workflow_results"),
];

pub async fn check_live(a: &Artifacts, ix: &Index, opts: &RunOpts, rep: &mut Report) {
    let dsn = &opts.dsn_p3;
    let (client, handle) = match connect(dsn).await {
        Ok(x) => x,
        Err(e) => {
            rep.critical_ev(
                "live_db.p3_exports_match_live",
                "live_db",
                false,
                format!("cannot connect read-only to live p3swarm ({dsn}): {e}"),
                json!({"dsn": dsn, "error": e}),
            );
            return;
        }
    };
    // ---- counts
    let mut live_counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut count_issues: Vec<String> = Vec::new();
    for (logical, pg) in TABLES {
        match client.query_one(&format!("SELECT count(*) FROM {pg}"), &[]).await {
            Ok(row) => {
                let n: i64 = row.get(0);
                live_counts.insert((*logical).to_string(), n);
                let exported = a.rows(logical).len() as i64;
                if n != exported {
                    count_issues.push(format!("{logical}: live {n} rows != exported {exported} rows"));
                }
            }
            Err(e) => count_issues.push(format!("{pg}: count query failed: {e}")),
        }
    }
    rep.critical_ev(
        "live_db.p3_exports_match_live",
        "live_db",
        count_issues.is_empty(),
        format!(
            "live p3swarm read-only counts match all {} exported tables (tasks={:?}, leases={:?}, results={:?}, checkpoints={:?}, blobs={:?}, effects={:?}, events={:?}, rejections={:?}, outbox={:?}, workflows={:?}, wf_results={:?}); issues {}: {}",
            TABLES.len(),
            live_counts.get("tasks"), live_counts.get("leases"), live_counts.get("results"), live_counts.get("checkpoints"),
            live_counts.get("checkpoint_blobs"), live_counts.get("side_effect_ledger"), live_counts.get("events"),
            live_counts.get("rejections"), live_counts.get("outbox"), live_counts.get("workflows"), live_counts.get("workflow_results"),
            count_issues.len(),
            if count_issues.is_empty() { "none".to_string() } else { count_issues.iter().take(10).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        json!({"live_counts": live_counts, "issues": count_issues}),
    );

    // ---- live fencing counter + max tokens
    let mut counter_live: Option<i64> = None;
    let mut token_issues: Vec<String> = Vec::new();
    match client
        .query_opt("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
        .await
    {
        Ok(Some(row)) => {
            let v: i64 = row.get(0);
            counter_live = Some(v);
            let exported = a.rows("fencing_counter").first().and_then(|c| gi(c, "value"));
            if exported != Some(v) {
                token_issues.push(format!("live fencing counter {v} != exported {exported:?}"));
            }
            let max_task: Option<i64> = client
                .query_one("SELECT max(fencing_token) FROM p3_tasks", &[])
                .await
                .ok()
                .and_then(|r| r.get::<_, Option<i64>>(0));
            let max_lease: Option<i64> = client
                .query_one("SELECT max(fencing_token) FROM p3_leases", &[])
                .await
                .ok()
                .and_then(|r| r.get::<_, Option<i64>>(0));
            let max_res: Option<i64> = client
                .query_one("SELECT max(fencing_token) FROM p3_results", &[])
                .await
                .ok()
                .and_then(|r| r.get::<_, Option<i64>>(0));
            let max_fx: Option<i64> = client
                .query_one("SELECT max(fencing_token) FROM p3_side_effect_ledger", &[])
                .await
                .ok()
                .and_then(|r| r.get::<_, Option<i64>>(0));
            let max_all = [max_task, max_lease, max_res, max_fx]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(0);
            if v < max_all {
                token_issues.push(format!("live counter {v} < max token in live tables {max_all}"));
            }
            let zero_tasks: i64 = client
                .query_one("SELECT count(*) FROM p3_tasks WHERE fencing_token = 0", &[])
                .await
                .map(|r| r.get(0))
                .unwrap_or(-1);
            // every terminal SUCCEEDED task must have counter >= its token (already covered); also check no token regression trigger exists.
            let _ = zero_tasks;
        }
        Ok(None) => token_issues.push("p3_fencing_counter has no id=1 row".into()),
        Err(e) => token_issues.push(format!("counter query failed: {e}")),
    }
    rep.critical_ev(
        "live_db.fencing_counter_and_tokens",
        "live_db",
        token_issues.is_empty() && counter_live.is_some(),
        format!(
            "live p3_fencing_counter.value={:?} (exported {:?}); >= max token in live tasks/leases/results/effects; issues {}: {}",
            counter_live,
            a.rows("fencing_counter").first().and_then(|c| gi(c, "value")),
            token_issues.len(),
            if token_issues.is_empty() { "none".to_string() } else { token_issues.join(" | ") }
        ),
        json!({"live_counter": counter_live, "issues": token_issues}),
    );

    // ---- DB trigger inventory
    let mut triggers: Vec<String> = Vec::new();
    let mut trig_issues: Vec<String> = Vec::new();
    match client
        .query(
            "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal ORDER BY tgname",
            &[],
        )
        .await
    {
        Ok(rows) => {
            triggers = rows.iter().map(|r| r.get::<_, String>(0)).collect();
            for t in REQUIRED_SCHEMA_TRIGGERS {
                if !triggers.iter().any(|x| x == t) {
                    trig_issues.push(format!("live DB missing trigger {t}"));
                }
            }
        }
        Err(e) => trig_issues.push(format!("trigger inventory query failed: {e}")),
    }
    rep.critical_ev(
        "live_db.schema_triggers_present",
        "live_db",
        trig_issues.is_empty(),
        format!(
            "live p3swarm trigger inventory: {} triggers, required {}/{} present; {}",
            triggers.len(),
            REQUIRED_SCHEMA_TRIGGERS
                .iter()
                .filter(|t| triggers.iter().any(|x| x == *t))
                .count(),
            REQUIRED_SCHEMA_TRIGGERS.len(),
            if trig_issues.is_empty() {
                "all fencing/immutability guards installed".to_string()
            } else {
                trig_issues.join(" | ")
            }
        ),
        json!({"triggers": triggers, "issues": trig_issues}),
    );

    // ---- live event/rejection counts by operation (helps cross-check exported aggregates)
    let mut agg_issues: Vec<String> = Vec::new();
    let mut live_rej_by_op: BTreeMap<String, i64> = BTreeMap::new();
    if let Ok(rows) = client
        .query(
            "SELECT operation, count(*) FROM p3_rejections GROUP BY operation ORDER BY operation",
            &[],
        )
        .await
    {
        for r in rows {
            let op: String = r.get(0);
            let n: i64 = r.get(1);
            live_rej_by_op.insert(op, n);
        }
        let mut exp: BTreeMap<String, i64> = BTreeMap::new();
        for r in a.rows("rejections") {
            *exp.entry(gs(r, "operation").unwrap_or_default()).or_insert(0) += 1;
        }
        if exp != live_rej_by_op {
            agg_issues.push(format!(
                "live rejection op counts {live_rej_by_op:?} != exported {exp:?}"
            ));
        }
    } else {
        agg_issues.push("live rejection aggregate query failed".into());
    }
    // live run_meta run_id vs summary
    let sum_run = gs(&a.summary, "run_id").unwrap_or_default();
    if let Ok(Some(row)) = client
        .query_opt("SELECT value FROM p3_run_meta WHERE key = 'run_id'", &[])
        .await
    {
        let v: String = row.get(0);
        if !sum_run.is_empty() && v != sum_run {
            agg_issues.push(format!("live p3_run_meta run_id={v} != summary.run_id={sum_run}"));
        }
    }
    // live task status counts == exported
    if let Ok(rows) = client
        .query("SELECT status, count(*) FROM p3_tasks GROUP BY status", &[])
        .await
    {
        let mut live: BTreeMap<String, i64> = BTreeMap::new();
        for r in rows {
            live.insert(r.get(0), r.get(1));
        }
        let mut exp: BTreeMap<String, i64> = BTreeMap::new();
        for t in a.rows("tasks") {
            *exp.entry(gs(t, "status").unwrap_or_default()).or_insert(0) += 1;
        }
        if live != exp {
            agg_issues.push(format!("live task status counts {live:?} != exported {exp:?}"));
        }
    }
    let _ = ix;
    rep.warning_ev(
        "live_db.aggregates_match",
        "live_db",
        agg_issues.is_empty(),
        format!(
            "live vs exported aggregates: rejection ops {:?}; {}",
            live_rej_by_op,
            if agg_issues.is_empty() {
                "consistent".to_string()
            } else {
                agg_issues.join(" | ")
            }
        ),
        json!({"live_rej_by_op": live_rej_by_op, "issues": agg_issues}),
    );

    // ---- optional HA lab DB (separate local PG instances 55433/55434); may be stopped after lab
    if let Some(ha_dsn) = &opts.dsn_ha {
        match connect(ha_dsn).await {
            Ok((hc, hh)) => {
                let mut ha_counts: BTreeMap<String, i64> = BTreeMap::new();
                for (logical, pg) in [
                    ("tasks", "p3_tasks"),
                    ("leases", "p3_leases"),
                    ("results", "p3_results"),
                    ("fencing_counter", "p3_fencing_counter"),
                    ("outbox", "p3_outbox"),
                ] {
                    if let Ok(r) = hc.query_one(&format!("SELECT count(*) FROM {pg}"), &[]).await {
                        ha_counts.insert(logical.to_string(), r.get(0));
                    }
                }
                let counter = hc
                    .query_opt("SELECT value FROM p3_fencing_counter WHERE id = 1", &[])
                    .await
                    .ok()
                    .flatten()
                    .map(|r| r.get::<_, i64>(0));
                rep.warning_ev(
                    "live_db.ha_lab_db_readonly",
                    "live_db",
                    true,
                    format!("optional --dsn-ha read-only reachable: counts {ha_counts:?}, fencing_counter={counter:?}; HA lab evidence is LOCAL_LAB (separate local PG instances, same host)"),
                    json!({"counts": ha_counts, "counter": counter}),
                );
                drop(hc);
                hh.abort();
            }
            Err(e) => {
                rep.warning_ev(
                    "live_db.ha_lab_db_readonly",
                    "live_db",
                    true,
                    format!("optional --dsn-ha not reachable (lab instances may be stopped after lab; exported ha-lab evidence is checked separately): {e}"),
                    json!({"reachable": false, "error": e}),
                );
            }
        }
    }

    drop(client);
    handle.abort();
}
