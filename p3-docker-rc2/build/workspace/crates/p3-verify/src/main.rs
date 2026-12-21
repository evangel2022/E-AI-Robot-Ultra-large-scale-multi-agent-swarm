//! `p3-verify` — independent verifier for P3 evidence.
//!
//! Commands:
//! * `run --run-dir <dir> [--dsn-p3 ...] [--dsn-ha ...] [--offline] [--out ...]`
//! * `tamper-self-test --run-dir <dir> [--out <file>] [--scratch <dir>] [--only ...]`
//! * `baseline-check [--out <file>]`
//!
//! The verifier emits TWO verdicts and never conflates them:
//! * `local_verdict` / `local_kernel_checks` — PASS or FAIL of everything that
//!   can be checked locally (raw artifacts, read-only live DB, local labs).
//! * `p3_verdict` — the final P3 verdict. It is **BLOCKED** regardless of local
//!   results, because real 3-independent-host infrastructure and a real 24h
//!   multi-host soak are unavailable. `p3-verify` never emits PASS for P3.
//!
// Verifier harness: selected non-functional style/dead-code lints are allowed;
// correctness/unsafe lints stay denied by `clippy -D warnings`.
#![allow(
    dead_code,
    unused_imports,
    unused_variables,
    unused_mut,
    unused_assignments,
    unused_must_use
)]
#![allow(
    clippy::empty_line_after_doc_comments,
    clippy::vec_init_then_push,
    clippy::type_complexity,
    clippy::useless_format,
    clippy::unused_async,
    clippy::too_many_arguments,
    clippy::if_same_then_else,
    clippy::needless_range_loop
)]

//! Exit codes for `run`: 0 = local checks PASS (P3 verdict is still BLOCKED);
//! 2 = local checks FAIL; 1 = usage/IO error. Baseline/tamper: 0 pass, 2 fail.

mod baseline;
mod checksum;
mod faults;
mod live;
mod load;
mod model;
mod report;
mod tamper;
mod util;
mod verify;

use clap::{Parser, Subcommand};
use report::Report;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "p3-verify",
    version,
    about = "Independent P3 verifier: recomputes leases/fencing, checkpoints, results, effects, workflows, faults, scale/soak, labs and baseline from raw artifacts + read-only live DB; never trusts bench PASS flags; final P3 verdict is BLOCKED (multi-host/24h unavailable)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verify an official/local run directory (artifacts + read-only live DB when online).
    Run(RunArgs),
    /// Tamper self-test on copies of a run directory (source is only read, never modified).
    TamperSelfTest(TamperArgs),
    /// Verify the 686-file P0/P1/P2 baseline hashes and the live P1/P2 formal DBs (read-only).
    BaselineCheck(BaselineArgs),
}

#[derive(Parser, Debug)]
struct RunArgs {
    /// Run directory (e.g. p3/artifacts/runs/official-local).
    #[arg(long)]
    run_dir: PathBuf,
    /// Live p3swarm DSN (read-only). Defaults to postgres://p1@127.0.0.1:55432/p3swarm.
    #[arg(long)]
    dsn_p3: Option<String>,
    /// Optional HA-lab DB DSN (read-only; e.g. p3ha on 55433). Not required (lab may be stopped).
    #[arg(long)]
    dsn_ha: Option<String>,
    /// Live p1swarm DSN (read-only baseline check). Defaults to postgres://p1@127.0.0.1:55432/p1swarm.
    #[arg(long)]
    dsn_p1: Option<String>,
    /// Live p2swarm DSN (read-only baseline check).
    #[arg(long)]
    dsn_p2: Option<String>,
    /// Live p2control DSN (read-only baseline check).
    #[arg(long)]
    dsn_p2control: Option<String>,
    /// Output directory (verification.json + full-verify.txt) or a .json file path.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Suppress per-check lines on stdout (files are still written).
    #[arg(long, default_value_t = false)]
    quiet: bool,
    /// Artifacts only: skip live p3swarm cross-check and live DB trigger inventory (P1/P2 hashes still verified).
    #[arg(long, default_value_t = false)]
    offline: bool,
    /// Skip the live P1/P2 DB baseline checks even when online.
    #[arg(long, default_value_t = false)]
    skip_baseline_db: bool,
}

#[derive(Parser, Debug)]
struct TamperArgs {
    /// Run directory to copy (never modified).
    #[arg(long)]
    run_dir: PathBuf,
    /// Output JSON file or directory (tamper_selftest.json).
    #[arg(long)]
    out: Option<PathBuf>,
    /// Scratch directory for tampered copies.
    #[arg(long)]
    scratch: Option<PathBuf>,
    /// Keep the scratch copies after the test.
    #[arg(long, default_value_t = false)]
    keep: bool,
    /// Comma separated case names (substring match; default all).
    #[arg(long, default_value = "")]
    only: String,
}

#[derive(Parser, Debug)]
struct BaselineArgs {
    #[arg(long)]
    dsn_p1: Option<String>,
    #[arg(long)]
    dsn_p2: Option<String>,
    #[arg(long)]
    dsn_p2control: Option<String>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    quiet: bool,
}

fn default_out_dir(run_dir: &Path) -> PathBuf {
    match baseline::repo_root_for(run_dir) {
        Some(root) => root.join("p3").join("artifacts").join("verifier"),
        None => run_dir.join("verifier-out"),
    }
}

fn write_json_file(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        util::ensure_dir(parent)?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| format!("serialize json: {e}"))?;
    std::fs::write(path, format!("{text}\n")).map_err(|e| format!("write {}: {e}", path.display()))
}

fn print_checks(rep: &Report) {
    let c = rep.counts();
    for ch in &rep.checks {
        println!(
            "[{}] {:<8} {:<46} {}",
            if ch.passed { "PASS" } else { "FAIL" },
            ch.severity,
            ch.id,
            ch.detail
        );
    }
    println!();
    println!(
        "Checks: {} total ({} critical / {} warning) — {} passed, {} failed (critical failed {}, warnings failed {})",
        c.total, c.critical, c.warnings, c.passed, c.failed, c.critical_failed, c.warnings_failed
    );
    println!("LOCAL KERNEL CHECKS: {}", rep.local_verdict());
    println!("FINAL P3 VERDICT: BLOCKED");
    if !rep.blocked_reasons.is_empty() {
        println!("Blocked reasons:");
        for r in &rep.blocked_reasons {
            println!("  - {r}");
        }
    }
    if !rep.reservations.is_empty() {
        println!("Reservations:");
        for r in &rep.reservations {
            println!("  - {r}");
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => cmd_run(args).await,
        Commands::TamperSelfTest(args) => cmd_tamper(args).await,
        Commands::BaselineCheck(args) => cmd_baseline(args).await,
    }
}

async fn cmd_run(args: RunArgs) -> ExitCode {
    let run_dir = args.run_dir.clone();
    if !run_dir.is_dir() {
        eprintln!("run directory not found: {}", run_dir.display());
        return ExitCode::from(1);
    }
    let (json_path, txt_path) = match &args.out {
        Some(p) if p.extension().map(|e| e == "json").unwrap_or(false) => {
            (p.clone(), p.with_extension("txt"))
        }
        Some(p) => (p.join("verification.json"), p.join("full-verify.txt")),
        None => {
            let d = default_out_dir(&run_dir);
            (d.join("verification.json"), d.join("full-verify.txt"))
        }
    };
    let mut opts = verify::RunOpts {
        offline: args.offline,
        ..verify::RunOpts::default()
    };
    if let Some(v) = &args.dsn_p3 {
        opts.dsn_p3 = v.clone();
    }
    if let Some(v) = &args.dsn_p1 {
        opts.dsn_p1 = v.clone();
    }
    if let Some(v) = &args.dsn_p2 {
        opts.dsn_p2 = v.clone();
    }
    if let Some(v) = &args.dsn_p2control {
        opts.dsn_p2control = v.clone();
    }
    if let Some(v) = &args.dsn_ha {
        opts.dsn_ha = Some(v.clone());
    }
    let started_ms = now_ms();
    let mut rep = verify::verify_run(&run_dir, &opts).await;
    let finished_ms = now_ms();
    let local = rep.local_verdict();

    // bench local_verdict consistency check: a PASS claim while independent local
    // checks fail would be a dishonest/incorrect bench verdict.
    let a = load::load(&run_dir);
    let bench_local = util::gs(&a.summary, "local_verdict").unwrap_or_default();
    let bench_claims_pass = bench_local == "PASS";
    let consistent = bench_claims_pass == (local == "PASS");
    rep.critical_ev(
        "labels.bench_local_verdict_consistent",
        "labels",
        consistent,
        format!(
            "bench summary.local_verdict='{bench_local}' vs independently recomputed local_kernel_checks={local}; {}",
            if consistent { "consistent".to_string() } else if bench_claims_pass { "bench claims local PASS but independent checks FAIL".to_string() } else { "bench local verdict differs from independent recompute".to_string() }
        ),
        json!({"bench_local_verdict": bench_local, "independent_local_verdict": local}),
    );

    let blocked = rep.blocked_reasons.clone();
    let header = format!(
        "p3-verify independent verification\nrun_dir: {}\nstarted_at_ms: {started_ms}\nfinished_at_ms: {finished_ms}\nmode: {}\n\nFINAL P3 VERDICT: BLOCKED (real 3-independent-host infrastructure + real cross-host network/clock/HA + real 24h multi-host soak unavailable)\nLOCAL KERNEL CHECKS: {local}\n",
        run_dir.display(),
        if opts.offline { "offline (artifacts only; live p3swarm cross-check skipped)" } else { "live (artifacts + read-only live p3swarm/P1/P2 DB checks + trigger inventory)" }
    );
    let text = rep.render_text(&header);
    let extra = json!({
        "started_at_ms": started_ms,
        "finished_at_ms": finished_ms,
        "offline": opts.offline,
        "verification_mode": if opts.offline { "artifacts_only" } else { "artifacts_plus_readonly_live_db" },
        "run_id": util::gs(&a.summary, "run_id").unwrap_or_default(),
        "header": header,
        "p3_verdict": "BLOCKED",
        "local_kernel_checks": local,
        "blocked_reasons": blocked,
    });
    let out_json = rep.to_json("run", &run_dir, Some(extra));
    if let Err(e) = write_json_file(&json_path, &out_json) {
        eprintln!("failed to write {}: {e}", json_path.display());
    } else {
        println!("wrote {} and {}", json_path.display(), txt_path.display());
    }
    if let Err(e) = std::fs::write(&txt_path, &text) {
        eprintln!("failed to write {}: {e}", txt_path.display());
    }
    if !args.quiet {
        print_checks(&rep);
    } else {
        let c = rep.counts();
        println!(
            "p3-verify: FINAL P3 VERDICT BLOCKED; LOCAL KERNEL CHECKS {local} — {} checks ({} passed, {} failed; critical failed {}){}",
            c.total,
            c.passed,
            c.failed,
            c.critical_failed,
            if c.failed > 0 {
                format!(": {}", rep.failed_checks().iter().map(|x| x.id.clone()).collect::<Vec<_>>().join(", "))
            } else {
                String::new()
            }
        );
    }
    if local == "PASS" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

async fn cmd_tamper(args: TamperArgs) -> ExitCode {
    let out_path = match &args.out {
        Some(p) if p.extension().map(|e| e == "json").unwrap_or(false) => p.clone(),
        Some(p) => p.join("tamper_selftest.json"),
        None => default_out_dir(&args.run_dir).join("tamper_selftest.json"),
    };
    let scratch = args
        .scratch
        .clone()
        .unwrap_or_else(|| default_out_dir(&args.run_dir).join("tmp").join("tamper"));
    let only: Vec<String> = args
        .only
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    match tamper::run_tamper_selftest(&args.run_dir, &scratch, &out_path, &only, args.keep).await {
        Ok(summary) => {
            let all_ok = summary
                .get("all_cases_rejected_as_expected")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let src_ok = summary
                .get("source_unchanged")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let passed = summary.get("passed").and_then(|v| v.as_u64()).unwrap_or(0);
            let failed = summary.get("failed").and_then(|v| v.as_u64()).unwrap_or(0);
            let cases = summary
                .get("cases")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for c in &cases {
                let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                let ok = c.get("passed").and_then(|v| v.as_bool()).unwrap_or(false);
                println!(
                    "[{}] {:<26} expected={:<46} {}",
                    if ok { "PASS" } else { "FAIL" },
                    name,
                    c.get("expected_check").and_then(|v| v.as_str()).unwrap_or("?"),
                    c.get("detail").and_then(|v| v.as_str()).unwrap_or("")
                );
                if !ok {
                    if let Some(fc) = c.get("failed_checks").and_then(|v| v.as_array()) {
                        println!(
                            "        failed checks: {}",
                            fc.iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                }
            }
            println!(
                "tamper-self-test: {} — {passed} passed / {failed} failed (of {} cases); source unchanged={src_ok}; wrote {}",
                if all_ok && src_ok { "PASS" } else { "FAIL" },
                summary.get("case_count").and_then(|v| v.as_u64()).unwrap_or(0),
                out_path.display()
            );
            if all_ok && src_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(e) => {
            eprintln!("tamper-self-test failed: {e}");
            ExitCode::from(1)
        }
    }
}

async fn cmd_baseline(args: BaselineArgs) -> ExitCode {
    let mut rep = Report::new();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let bh = baseline::verify_hashes(&cwd);
    let hash_ok = bh.issues.is_empty()
        && bh.entries == baseline::BASELINE_ENTRIES
        && bh.matched == baseline::BASELINE_ENTRIES
        && bh.p0_matched == baseline::BASELINE_P0
        && bh.p1_matched == baseline::BASELINE_P1
        && bh.p2_matched == baseline::BASELINE_P2
        && bh.manifest_sha_matches_audit;
    rep.critical_ev(
        "baseline.p0_p2_hashes_unchanged",
        "baseline",
        hash_ok,
        format!(
            "P0/P1/P2 baseline manifest: {}/{} entries match (P0 {}/{}, P1 {}/{}, P2 {}/{}), missing {}, mismatched {}, manifest_sha256={}, matches audited={}; {}",
            bh.matched, bh.entries, bh.p0_matched, bh.p0_entries, bh.p1_matched, bh.p1_entries,
            bh.p2_matched, bh.p2_entries, bh.missing, bh.mismatched,
            bh.manifest_sha256.as_deref().unwrap_or("<none>"), bh.manifest_sha_matches_audit,
            if bh.issues.is_empty() { "all baseline files unchanged".to_string() } else { bh.issues.iter().take(8).cloned().collect::<Vec<_>>().join(" | ") }
        ),
        serde_json::to_value(&bh).unwrap_or(Value::Null),
    );
    let p1 = baseline::verify_p1_db(&args.dsn_p1.clone().unwrap_or_else(baseline::p1_dsn)).await;
    rep.critical_ev(
        "baseline.p1_live_db_intact",
        "baseline",
        p1.connected && p1.issues.is_empty(),
        format!(
            "live p1swarm read-only: nodes={:?} agents={:?} task_results={:?} message_processing={:?} outbox={:?} pending={:?}; expected 3/100/10600/12126/12126, no p3_* tables; issues: {}",
            p1.nodes, p1.agents, p1.task_results, p1.message_processing, p1.outbox, p1.outbox_pending,
            if p1.issues.is_empty() { "none".into() } else { p1.issues.join("; ") }
        ),
        serde_json::to_value(&p1).unwrap_or(Value::Null),
    );
    let p2 = baseline::verify_p2_dbs(
        &args.dsn_p2.clone().unwrap_or_else(baseline::p2_dsn),
        &args.dsn_p2control.clone().unwrap_or_else(baseline::p2control_dsn),
    )
    .await;
    rep.critical_ev(
        "baseline.p2_live_dbs_intact",
        "baseline",
        p2.connected && p2.issues.is_empty(),
        format!(
            "live p2swarm/p2control read-only: tasks={:?} results={:?} workflow_validations={:?} dead_letters={:?} control_tasks={:?} control_results={:?}; expected 2909/2897/18/0/2500/2500, no p3_* tables; issues: {}",
            p2.tasks, p2.results, p2.workflow_validations, p2.dead_letters, p2.control_tasks, p2.control_results,
            if p2.issues.is_empty() { "none".into() } else { p2.issues.join("; ") }
        ),
        serde_json::to_value(&p2).unwrap_or(Value::Null),
    );
    let jsonv = rep.to_json(
        "baseline-check",
        &cwd,
        Some(json!({"baseline": bh, "p1_db": p1, "p2_dbs": p2, "final_p3_verdict": "BLOCKED"})),
    );
    if let Some(out) = &args.out {
        if let Err(e) = write_json_file(out, &jsonv) {
            eprintln!("write {}: {e}", out.display());
        } else {
            println!("wrote {}", out.display());
        }
    }
    if !args.quiet {
        print_checks(&rep);
    }
    if rep.local_verdict() == "PASS" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
