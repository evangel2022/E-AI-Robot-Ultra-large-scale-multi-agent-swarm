//! p3-docker-tools — Docker-lab workload and fault tooling for P3.
//!
//! All authority decisions (leases, fencing, expiry, checkpoint validation)
//! are made by the real PostgreSQL-backed `p3-store`; all workflow success
//! evidence is recomputed independently with `p3-core`. Output is one compact
//! JSON document on stdout (and errors as JSON on stderr); the DSN password is
//! never printed.

mod commands;
mod faults;
mod util;
mod validate;

use clap::{Args, Parser, Subcommand};
use p3_store::PgStore;
use serde_json::json;

use util::{redact, ToolError, ToolResult};

#[derive(Parser, Debug)]
#[command(
    name = "p3-docker-tools",
    version,
    about = "P3 Docker lab workload/verification/fault tools (real PostgreSQL authority)"
)]
struct Cli {
    /// PostgreSQL DSN (default: env P3_DSN). Password is never printed.
    #[arg(long, global = true)]
    dsn: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Insert one PENDING workflow + N tasks (idempotent for an identical existing workflow)
    Seed(SeedArgs),
    /// Poll until all tasks of a workflow are terminal (and workflow finalized)
    Wait(WaitArgs),
    /// Independently recompute outputs, checkpoints, leases and workflow aggregate
    Validate(ValidateArgs),
    /// Read-only export of all p3_* tables + stats + schema hashes
    Export(ExportArgs),
    /// Print JSON counts/stats
    Counts(CountsArgs),
    /// Concurrent acquire_lease race on one task (expects exactly 1 winner)
    FaultRace(FaultRaceArgs),
    /// Expiry -> takeover -> new owner commit -> old-token result/effect rejected
    FaultStale(FaultStaleArgs),
    /// Checkpoint v1 -> expiry -> takeover -> resume/commit -> old-token checkpoint rejected
    #[command(alias = "fault-checkpoint")]
    FaultTakeover(FaultTakeoverArgs),
    /// Tamper p3_checkpoint_blobs.content only (metadata unchanged) for F08 tests
    CorruptCheckpoint(CorruptArgs),
    /// Inspect one task with lease/result/effects/checkpoints/events/rejections
    GetTask(GetTaskArgs),
    /// List workflows/tasks (optionally one workflow with results/effects/checkpoints)
    List(ListArgs),
}

#[derive(Args, Debug)]
pub struct SeedArgs {
    /// Workflow id
    #[arg(long)]
    pub workflow: String,
    /// Number of tasks (ignored when --task-id is given); ids are {prefix}-task-001..N
    #[arg(long, default_value_t = 1)]
    pub tasks: usize,
    /// Number of deterministic chain steps per task
    #[arg(long, default_value_t = 3)]
    pub steps: u32,
    /// Simulated per-step delay stored in payload.step_delay_ms
    #[arg(long, default_value_t = 50)]
    pub delay_ms: u64,
    /// Whether tasks are checkpointable
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub checkpointable: bool,
    /// JSON object injected as payload.fault (e.g. '{"crash_before_checkpoint_step":2}')
    #[arg(long)]
    pub fault_json: Option<String>,
    /// Task max_attempts
    #[arg(long, default_value_t = 3)]
    pub max_attempts: i32,
    /// Task id prefix (default: workflow id)
    #[arg(long)]
    pub prefix: Option<String>,
    /// Workflow title (default: "P3 docker workload <workflow>")
    #[arg(long)]
    pub title: Option<String>,
    /// Single explicit task id instead of generated ids
    #[arg(long)]
    pub task_id: Option<String>,
    /// Optional integer payload.base (default: derived from task id by p3-core)
    #[arg(long)]
    pub base: Option<i64>,
}

#[derive(Args, Debug)]
pub struct WaitArgs {
    #[arg(long)]
    pub workflow: String,
    /// Overall timeout in milliseconds; exit 1 when exceeded
    #[arg(long, default_value_t = 180_000)]
    pub timeout_ms: u64,
    /// Poll interval in milliseconds
    #[arg(long, default_value_t = 250)]
    pub poll_ms: u64,
}

#[derive(Args, Debug)]
pub struct ValidateArgs {
    #[arg(long)]
    pub workflow: String,
    /// Also write the full validate JSON (pretty) to this file
    #[arg(long)]
    pub out: Option<String>,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    /// Output directory (created if missing); receives p3_*.jsonl + stats.json + db_stats.json + schema_hashes.json
    #[arg(long)]
    pub out: String,
    /// Optional JSON file copied to <out>/run_meta.json (not written to DB)
    #[arg(long)]
    pub run_meta: Option<String>,
}

#[derive(Args, Debug)]
pub struct CountsArgs {
    /// Optional workflow to include in the counts output
    #[arg(long)]
    pub workflow: Option<String>,
}

#[derive(Args, Debug)]
pub struct FaultRaceArgs {
    #[arg(long)]
    pub task_id: String,
    /// Workflow id (default: fault-race-<task-id>); must not exist unless the task already does
    #[arg(long)]
    pub workflow: Option<String>,
    /// Number of concurrent acquirers (separate pool connections)
    #[arg(long, default_value_t = 16)]
    pub contenders: usize,
    /// Lease TTL in milliseconds
    #[arg(long, default_value_t = 5000)]
    pub ttl_ms: i64,
    /// Only acquire (do not mark_running/commit the winner)
    #[arg(long, default_value_t = false)]
    pub no_commit: bool,
}

#[derive(Args, Debug)]
pub struct FaultStaleArgs {
    #[arg(long)]
    pub task_id: String,
    /// Workflow id (default: fault-stale-<task-id>)
    #[arg(long)]
    pub workflow: Option<String>,
    /// Lease TTL in milliseconds (A's lease expires after this)
    #[arg(long, default_value_t = 600)]
    pub ttl_ms: i64,
    #[arg(long, default_value = "stale-agent-a")]
    pub agent_a: String,
    #[arg(long, default_value = "stale-node-a")]
    pub node_a: String,
    #[arg(long, default_value = "stale-agent-b")]
    pub agent_b: String,
    #[arg(long, default_value = "stale-node-b")]
    pub node_b: String,
}

#[derive(Args, Debug)]
pub struct FaultTakeoverArgs {
    #[arg(long)]
    pub task_id: String,
    /// Workflow id (default: fault-takeover-<task-id>)
    #[arg(long)]
    pub workflow: Option<String>,
    /// Lease TTL in milliseconds (A's lease expires after this)
    #[arg(long, default_value_t = 600)]
    pub ttl_ms: i64,
    #[arg(long, default_value = "takeover-agent-a")]
    pub agent_a: String,
    #[arg(long, default_value = "takeover-node-a")]
    pub node_a: String,
    #[arg(long, default_value = "takeover-agent-b")]
    pub agent_b: String,
    #[arg(long, default_value = "takeover-node-b")]
    pub node_b: String,
}

#[derive(Args, Debug)]
pub struct CorruptArgs {
    #[arg(long)]
    pub task_id: String,
    /// Checkpoint version to corrupt (default: current/latest checkpoint of the task)
    #[arg(long)]
    pub checkpoint_version: Option<i32>,
}

#[derive(Args, Debug)]
pub struct GetTaskArgs {
    #[arg(long)]
    pub task_id: String,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    /// Restrict to one workflow
    #[arg(long)]
    pub workflow: Option<String>,
}

async fn run(cli: &Cli, dsn: &str) -> ToolResult {
    let store = PgStore::connect(dsn).map_err(|e| ToolError::new(format!("connect failed: {e}")))?;
    match &cli.command {
        Command::Seed(a) => commands::cmd_seed(&store, a).await,
        Command::Wait(a) => commands::cmd_wait(&store, a).await,
        Command::Validate(a) => validate::cmd_validate(&store, a).await,
        Command::Export(a) => commands::cmd_export(&store, a).await,
        Command::Counts(a) => commands::cmd_counts(&store, a).await,
        Command::FaultRace(a) => faults::cmd_fault_race(&store, a).await,
        Command::FaultStale(a) => faults::cmd_fault_stale(&store, a).await,
        Command::FaultTakeover(a) => faults::cmd_fault_takeover(&store, a).await,
        Command::CorruptCheckpoint(a) => faults::cmd_corrupt_checkpoint(&store, a).await,
        Command::GetTask(a) => commands::cmd_get_task(&store, a).await,
        Command::List(a) => commands::cmd_list(&store, a).await,
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let dsn = cli
        .dsn
        .clone()
        .filter(|d| !d.trim().is_empty())
        .or_else(|| std::env::var("P3_DSN").ok().filter(|d| !d.trim().is_empty()));
    let Some(dsn) = dsn else {
        let msg = "missing DSN: pass --dsn <postgres://...> or set env P3_DSN";
        eprintln!("{}", json!({"ok": false, "error": msg}));
        std::process::exit(2);
    };
    match run(&cli, &dsn).await {
        Ok(value) => {
            let ok = value.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let text = serde_json::to_string(&value)
                .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"serialize output: {e}\"}}"));
            println!("{}", redact(&text, &dsn));
            std::process::exit(if ok { 0 } else { 1 });
        }
        Err(e) => {
            let err = json!({
                "ok": false,
                "error": e.message,
                "dsn": util::redact_dsn(&dsn),
            });
            let text = serde_json::to_string(&err).unwrap_or_else(|_| "{\"ok\":false}".to_string());
            eprintln!("{}", redact(&text, &dsn));
            std::process::exit(if e.code == 0 { 2 } else { e.code });
        }
    }
}
