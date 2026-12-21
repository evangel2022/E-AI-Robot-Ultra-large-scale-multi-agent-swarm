//! Baseline integrity: the 686-file P0/P1/P2 hash manifest and the live P1/P2
//! formal databases (`p1swarm`, `p2swarm`, `p2control`). Everything read-only.

use crate::report::Issues;
use crate::util::{find_repo_root, sha256_file, sha256_hex};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const BASELINE_MANIFEST_REL: &str = "p3/audit/p0-p2-baseline-sha256.txt";
/// SHA-256 of the audited manifest recorded in `p3/audit/baseline-audit.md`.
pub const BASELINE_MANIFEST_SHA256: &str = "f560c4991ae2c07cdd0c47e9c08c21fb8cd8f0842baa8607f7027962f4f26f2a";
pub const BASELINE_ENTRIES: usize = 686;
pub const BASELINE_P0: usize = 74;
pub const BASELINE_P1: usize = 205;
pub const BASELINE_P2: usize = 407;

pub const P1_DSN_DEFAULT: &str = "postgres://p1@127.0.0.1:55432/p1swarm?sslmode=disable";
pub const P2_DSN_DEFAULT: &str = "postgres://p1@127.0.0.1:55432/p2swarm?sslmode=disable";
pub const P2_CONTROL_DSN_DEFAULT: &str = "postgres://p1@127.0.0.1:55432/p2control?sslmode=disable";
pub const P3_DSN_DEFAULT: &str = "postgres://p1@127.0.0.1:55432/p3swarm?sslmode=disable";

/// Audited P1 formal end-state counts.
pub const P1_EXPECTED_NODES: i64 = 3;
pub const P1_EXPECTED_AGENTS: i64 = 100;
pub const P1_EXPECTED_RESULTS: i64 = 10_600;
pub const P1_EXPECTED_OUTBOX: i64 = 12_126;
pub const P1_EXPECTED_MESSAGES: i64 = 12_126;

/// Audited P2 formal end-state counts.
pub const P2_EXPECTED_TASKS: i64 = 2_909;
pub const P2_EXPECTED_RESULTS: i64 = 2_897;
pub const P2_EXPECTED_WF_VALIDATIONS: i64 = 18;
pub const P2_EXPECTED_DEAD_LETTERS: i64 = 0;
pub const P2_CONTROL_EXPECTED_TASKS: i64 = 2_500;
pub const P2_CONTROL_EXPECTED_RESULTS: i64 = 2_500;

#[derive(Debug, Default, Serialize)]
pub struct BaselineHashOutcome {
    pub repo_root: Option<String>,
    pub manifest_path: String,
    pub manifest_sha256: Option<String>,
    pub manifest_sha_matches_audit: bool,
    pub entries: usize,
    pub p0_entries: usize,
    pub p1_entries: usize,
    pub p2_entries: usize,
    pub matched: usize,
    pub p0_matched: usize,
    pub p1_matched: usize,
    pub p2_matched: usize,
    pub missing: usize,
    pub mismatched: usize,
    pub issues: Vec<String>,
}

pub fn repo_root_for(start: &Path) -> Option<PathBuf> {
    find_repo_root(start).or_else(|| std::env::current_dir().ok().and_then(|d| find_repo_root(&d)))
}

/// Verify all 686 baseline hashes from the audited manifest.
pub fn verify_hashes(start: &Path) -> BaselineHashOutcome {
    let mut out = BaselineHashOutcome {
        manifest_path: BASELINE_MANIFEST_REL.to_string(),
        ..Default::default()
    };
    let Some(root) = repo_root_for(start) else {
        out.issues
            .push("repository root not found (looked for p3/audit/p0-p2-baseline-sha256.txt)".to_string());
        return out;
    };
    out.repo_root = Some(root.display().to_string());
    let manifest = root.join(BASELINE_MANIFEST_REL);
    let text = match std::fs::read_to_string(&manifest) {
        Ok(t) => t,
        Err(e) => {
            out.issues.push(format!(
                "cannot read baseline manifest {}: {e}",
                manifest.display()
            ));
            return out;
        }
    };
    let manifest_hash = sha256_hex(text.as_bytes());
    out.manifest_sha_matches_audit = manifest_hash == BASELINE_MANIFEST_SHA256;
    out.manifest_sha256 = Some(manifest_hash);
    let mut issues = Issues::new(40);
    if !out.manifest_sha_matches_audit {
        issues.push(format!(
            "baseline manifest SHA-256 {} differs from audited {}",
            out.manifest_sha256.as_deref().unwrap_or(""),
            BASELINE_MANIFEST_SHA256
        ));
    }
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() < 66 {
            issues.push(format!("line {}: malformed baseline entry", idx + 1));
            continue;
        }
        let hash = &line[..64];
        let path = line[66..].trim().trim_start_matches('*');
        out.entries += 1;
        let (p0, p1, p2) = (
            !path.starts_with("p1/") && !path.starts_with("p2/"),
            path.starts_with("p1/"),
            path.starts_with("p2/"),
        );
        if p1 {
            out.p1_entries += 1;
        } else if p2 {
            out.p2_entries += 1;
        } else {
            out.p0_entries += 1;
        }
        let full = root.join(path);
        match sha256_file(&full) {
            Ok(actual) if actual == hash => {
                out.matched += 1;
                if p1 {
                    out.p1_matched += 1;
                } else if p2 {
                    out.p2_matched += 1;
                } else {
                    out.p0_matched += 1;
                }
            }
            Ok(actual) => {
                out.mismatched += 1;
                issues.push(format!(
                    "baseline hash changed: {path} (expected {hash}, actual {actual})"
                ));
            }
            Err(_) => {
                out.missing += 1;
                issues.push(format!("baseline file missing: {path}"));
            }
        }
        let _ = p0;
    }
    if out.entries != BASELINE_ENTRIES {
        issues.push(format!(
            "baseline manifest has {} entries, expected {BASELINE_ENTRIES}",
            out.entries
        ));
    }
    if out.p0_entries != BASELINE_P0 || out.p1_entries != BASELINE_P1 || out.p2_entries != BASELINE_P2 {
        issues.push(format!(
            "baseline breakdown P0/P1/P2 = {}/{}/{} expected {}/{}/{}",
            out.p0_entries, out.p1_entries, out.p2_entries, BASELINE_P0, BASELINE_P1, BASELINE_P2
        ));
    }
    out.issues = issues.items;
    out
}

// ------------------------------------------------------------------ live DBs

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

async fn scalar(client: &tokio_postgres::Client, sql: &str) -> Result<i64, String> {
    let row = client
        .query_one(sql, &[])
        .await
        .map_err(|e| format!("query `{sql}`: {e}"))?;
    let v: i64 = row.get(0);
    Ok(v)
}

async fn table_count(client: &tokio_postgres::Client, table: &str) -> Result<i64, String> {
    // table name is compile-time constant from our code, never user input.
    scalar(client, &format!("SELECT count(*) FROM {table}")).await
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct P1DbOutcome {
    pub dsn: String,
    pub connected: bool,
    pub nodes: Option<i64>,
    pub agents: Option<i64>,
    pub task_results: Option<i64>,
    pub message_processing: Option<i64>,
    pub outbox: Option<i64>,
    pub outbox_pending: Option<i64>,
    pub p3_tables_in_p1swarm: Option<i64>,
    pub issues: Vec<String>,
}

pub async fn verify_p1_db(dsn: &str) -> P1DbOutcome {
    let mut out = P1DbOutcome {
        dsn: dsn.to_string(),
        ..Default::default()
    };
    let (client, handle) = match connect(dsn).await {
        Ok(x) => x,
        Err(e) => {
            out.issues.push(format!("p1swarm: {e}"));
            return out;
        }
    };
    out.connected = true;
    macro_rules! q {
        ($field:ident, $sql:expr) => {
            match scalar(&client, $sql).await {
                Ok(v) => out.$field = Some(v),
                Err(e) => out.issues.push(e),
            }
        };
    }
    q!(nodes, "SELECT count(*) FROM p1_nodes");
    q!(agents, "SELECT count(*) FROM p1_agents");
    q!(task_results, "SELECT count(*) FROM p1_task_results");
    q!(message_processing, "SELECT count(*) FROM p1_message_processing");
    q!(outbox, "SELECT count(*) FROM p1_outbox");
    q!(
        outbox_pending,
        "SELECT count(*) FROM p1_outbox WHERE published_at_ms IS NULL"
    );
    q!(
        p3_tables_in_p1swarm,
        "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3\\_%'"
    );
    if out.nodes != Some(P1_EXPECTED_NODES) {
        out.issues.push(format!("p1_nodes: {:?} (expected 3)", out.nodes));
    }
    if out.agents != Some(P1_EXPECTED_AGENTS) {
        out.issues
            .push(format!("p1_agents: {:?} (expected 100)", out.agents));
    }
    if out.task_results != Some(P1_EXPECTED_RESULTS) {
        out.issues.push(format!(
            "p1_task_results: {:?} (expected 10600)",
            out.task_results
        ));
    }
    if out.message_processing != Some(P1_EXPECTED_MESSAGES) {
        out.issues.push(format!(
            "p1_message_processing: {:?} (expected 12126)",
            out.message_processing
        ));
    }
    if out.outbox != Some(P1_EXPECTED_OUTBOX) {
        out.issues
            .push(format!("p1_outbox: {:?} (expected 12126)", out.outbox));
    }
    if let Some(p) = out.p3_tables_in_p1swarm {
        if p != 0 {
            out.issues.push(format!("p3_* tables found inside p1swarm: {p}"));
        }
    }
    drop(client);
    handle.abort();
    out
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct P2DbOutcome {
    pub p2swarm_dsn: String,
    pub p2control_dsn: String,
    pub connected: bool,
    pub tasks: Option<i64>,
    pub results: Option<i64>,
    pub workflow_validations: Option<i64>,
    pub dead_letters: Option<i64>,
    pub control_tasks: Option<i64>,
    pub control_results: Option<i64>,
    pub p3_tables_in_p2_dbs: Option<i64>,
    pub issues: Vec<String>,
}

pub async fn verify_p2_dbs(dsn_swarm: &str, dsn_control: &str) -> P2DbOutcome {
    let mut out = P2DbOutcome {
        p2swarm_dsn: dsn_swarm.to_string(),
        p2control_dsn: dsn_control.to_string(),
        ..Default::default()
    };
    match connect(dsn_swarm).await {
        Ok((client, handle)) => {
            out.connected = true;
            macro_rules! q {
                ($field:ident, $sql:expr) => {
                    match scalar(&client, $sql).await {
                        Ok(v) => out.$field = Some(v),
                        Err(e) => out.issues.push(e),
                    }
                };
            }
            q!(tasks, "SELECT count(*) FROM p2_tasks");
            q!(results, "SELECT count(*) FROM p2_results");
            q!(
                workflow_validations,
                "SELECT count(*) FROM p2_workflow_validations"
            );
            q!(dead_letters, "SELECT count(*) FROM p2_dead_letters");
            q!(
                p3_tables_in_p2_dbs,
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3\\_%'"
            );
            drop(client);
            handle.abort();
        }
        Err(e) => out.issues.push(format!("p2swarm: {e}")),
    }
    match connect(dsn_control).await {
        Ok((client, handle)) => {
            match scalar(&client, "SELECT count(*) FROM p2_tasks").await {
                Ok(v) => out.control_tasks = Some(v),
                Err(e) => out.issues.push(e),
            }
            match scalar(&client, "SELECT count(*) FROM p2_results").await {
                Ok(v) => out.control_results = Some(v),
                Err(e) => out.issues.push(e),
            }
            if let Ok(n) = scalar(
                &client,
                "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3\\_%'",
            )
            .await
            {
                out.p3_tables_in_p2_dbs = Some(out.p3_tables_in_p2_dbs.unwrap_or(0) + n);
            }
            drop(client);
            handle.abort();
        }
        Err(e) => out.issues.push(format!("p2control: {e}")),
    }
    if out.tasks != Some(P2_EXPECTED_TASKS) {
        out.issues
            .push(format!("p2_tasks: {:?} (expected 2909)", out.tasks));
    }
    if out.results != Some(P2_EXPECTED_RESULTS) {
        out.issues
            .push(format!("p2_results: {:?} (expected 2897)", out.results));
    }
    if out.workflow_validations != Some(P2_EXPECTED_WF_VALIDATIONS) {
        out.issues.push(format!(
            "p2_workflow_validations: {:?} (expected 18)",
            out.workflow_validations
        ));
    }
    if out.dead_letters != Some(P2_EXPECTED_DEAD_LETTERS) {
        out.issues
            .push(format!("p2_dead_letters: {:?} (expected 0)", out.dead_letters));
    }
    if out.control_tasks != Some(P2_CONTROL_EXPECTED_TASKS) {
        out.issues.push(format!(
            "p2control p2_tasks: {:?} (expected 2500)",
            out.control_tasks
        ));
    }
    if out.control_results != Some(P2_CONTROL_EXPECTED_RESULTS) {
        out.issues.push(format!(
            "p2control p2_results: {:?} (expected 2500)",
            out.control_results
        ));
    }
    if let Some(p) = out.p3_tables_in_p2_dbs {
        if p != 0 {
            out.issues.push(format!("p3_* tables found inside P2 DBs: {p}"));
        }
    }
    out
}

/// Read-only counts for the live p3swarm database (used to cross-check the
/// exported artifacts). Returns (counts by table, connected, issues).
pub async fn p3_live_counts(dsn: &str) -> (std::collections::BTreeMap<String, i64>, bool, Vec<String>) {
    let mut counts = std::collections::BTreeMap::new();
    let mut issues = Vec::new();
    let (client, handle) = match connect(dsn).await {
        Ok(x) => x,
        Err(e) => {
            issues.push(format!("p3swarm live: {e}"));
            return (counts, false, issues);
        }
    };
    let tables = [
        "p3_run_meta",
        "p3_fencing_counter",
        "p3_nodes",
        "p3_agents",
        "p3_schedulers",
        "p3_workflows",
        "p3_tasks",
        "p3_leases",
        "p3_checkpoints",
        "p3_checkpoint_blobs",
        "p3_results",
        "p3_side_effect_ledger",
        "p3_events",
        "p3_rejections",
        "p3_outbox",
        "p3_workflow_results",
    ];
    for t in tables {
        match table_count(&client, t).await {
            Ok(v) => {
                counts.insert(t.to_string(), v);
            }
            Err(e) => issues.push(e),
        }
    }
    // trigger inventory gives direct evidence of DB-level fencing guards.
    match client
        .query(
            "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal ORDER BY tgname",
            &[],
        )
        .await
    {
        Ok(rows) => {
            let names: Vec<String> = rows.iter().map(|r| r.get::<_, String>(0)).collect();
            counts.insert("__triggers".to_string(), names.len() as i64);
            counts.insert(
                "__fence_triggers_present".to_string(),
                names
                    .iter()
                    .filter(|n| {
                        n.contains("fence")
                            || n.contains("guard")
                            || n.contains("immutable")
                            || n.contains("append_only")
                    })
                    .count() as i64,
            );
        }
        Err(e) => issues.push(format!("trigger inventory: {e}")),
    }
    drop(client);
    handle.abort();
    (counts, true, issues)
}

pub fn p1_dsn() -> String {
    std::env::var("P3_P1_DSN").unwrap_or_else(|_| P1_DSN_DEFAULT.to_string())
}
pub fn p2_dsn() -> String {
    std::env::var("P3_P2_DSN").unwrap_or_else(|_| P2_DSN_DEFAULT.to_string())
}
pub fn p2control_dsn() -> String {
    std::env::var("P3_P2CONTROL_DSN").unwrap_or_else(|_| P2_CONTROL_DSN_DEFAULT.to_string())
}
pub fn p3_dsn() -> String {
    std::env::var("P3_DSN").unwrap_or_else(|_| P3_DSN_DEFAULT.to_string())
}
