//! p3-bench — P3 local fault suite + scale + short soak + evidence harness.
//!
//! Usage:
//!   p3-bench run --out <fresh dir> [--mode local] [--scale 100,300,1000]
//!                [--soak-seconds 180] [--quick] [--only f01,...,soak]
//!
//! Honesty: this harness runs LOCAL_MULTI_PROCESS evidence on a single host
//! against the local WSL2 PostgreSQL `p3swarm` database. The overall verdict is
//! always BLOCKED (no multi-host infrastructure, no 24h soak). A separate
//! local verdict is reported.

// P3 harness: selected non-functional style/dead-code lints are allowed; the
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
    clippy::vec_init_then_push,
    clippy::type_complexity,
    clippy::useless_format,
    clippy::unused_async,
    clippy::too_many_arguments,
    clippy::if_same_then_else,
    clippy::needless_range_loop
)]

mod db;
mod export;
mod faults;
mod ops;
mod proc;
mod report;
mod run;
mod scale;
mod soak;
mod util;

use clap::{Parser, Subcommand};
use run::{Bench, RunArgs};

#[derive(Parser, Debug)]
#[command(
    name = "p3-bench",
    version,
    about = "P3 local fault suite / scale / short soak harness (LOCAL_MULTI_PROCESS; overall verdict BLOCKED for multi-host)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the local official-local campaign (faults F01-F24, scale, short soak, export, reports, checksums).
    Run(RunCli),
}

#[derive(clap::Args, Debug)]
struct RunCli {
    /// Fresh output directory (must not exist or be empty).
    #[arg(long)]
    out: String,
    /// Only `local` is supported (single host, multiple processes).
    #[arg(long, default_value = "local")]
    mode: String,
    /// PostgreSQL DSN; must point at the official-local `p3swarm` database.
    #[arg(long, default_value = "postgres://p1@127.0.0.1:55432/p3swarm?sslmode=disable")]
    dsn: String,
    /// Comma-separated scale agent counts (default 100,300,1000).
    #[arg(long, default_value = "100,300,1000")]
    scale: String,
    /// Short local soak duration in seconds (default 180; NOT 24h).
    #[arg(long, default_value_t = 180)]
    soak_seconds: u64,
    /// Quick smoke: first scale only and soak capped at 20s.
    #[arg(long)]
    quick: bool,
    /// Optional comma-separated subset for smoke/debug: f01..f24,scale100,scale300,soak.
    #[arg(long)]
    only: Option<String>,
    /// Directory containing p3-node / p3-scheduler binaries (default: sibling of this exe).
    #[arg(long)]
    bin_dir: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run(rc) => {
            let args = RunArgs {
                out: rc.out,
                mode: rc.mode,
                dsn: rc.dsn,
                scale: rc.scale,
                soak_seconds: rc.soak_seconds,
                quick: rc.quick,
                only: rc.only,
                bin_dir: rc.bin_dir,
            };
            match Bench::new(&args).await {
                Ok(bench) => match bench.run().await {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("p3-bench: run failed: {e}");
                        1
                    }
                },
                Err(e) => {
                    eprintln!("p3-bench: setup failed: {e}");
                    2
                }
            }
        }
    };
    std::process::exit(code);
}
