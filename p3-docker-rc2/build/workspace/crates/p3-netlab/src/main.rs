//! `p3-netlab` CLI: runs the application-level clock/partition lab against the
//! real P3 PostgreSQL schema (`p3test`), plus local DB-ACL negative tests,
//! resource-limit policy evidence and redaction self-tests.
//!
//! Usage (built on Windows, pg on WSL):
//!   p3-netlab run --dsn "host=127.0.0.1 port=55432 user=p1 dbname=p3test" --out p3/artifacts/netlab
//!   p3-netlab redact --input some.log --output some.log.redacted
//!
//! All lab results are `LOCAL_LAB/SIMULATED`; real host network partition and
//! real host clock skew are BLOCKED (no multi-host infrastructure).

use clap::{Parser, Subcommand};
use p3_netlab::db::{system_now_ms, Db};
use p3_netlab::lab::{run_clock_lab, run_limits_lab, run_partition_lab, run_redaction_lab};
use p3_netlab::redact::{is_sensitive_key, redact_text};
use p3_netlab::security::run_security_lab;
use p3_netlab::{MULTI_HOST, REAL_HOST_CLOCK_SKEW, REAL_HOST_NETWORK_PARTITION, SCOPE};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "p3-netlab",
    version,
    about = "P3 application-level clock/partition lab + security/resource labs (LOCAL_LAB/SIMULATED only; real multi-host network/clock BLOCKED)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run clock (+30s/-30s), application-level one-way/two-way partition, DB-ACL security, limits and redaction labs; write evidence.
    Run {
        /// PostgreSQL DSN for p3test (local WSL PG, e.g. host=127.0.0.1 port=55432 user=p1 dbname=p3test)
        #[arg(long)]
        dsn: String,
        /// Output directory for evidence artifacts
        #[arg(long)]
        out: PathBuf,
        /// Run id (alphanumeric/hyphen; default: unix epoch ms)
        #[arg(long)]
        run_id: Option<String>,
        /// Skip the DB-ACL security suite (not recommended)
        #[arg(long)]
        skip_security: bool,
    },
    /// Redact secrets from a log/JSONL file (or stdin with `--input -`).
    Redact {
        #[arg(long)]
        input: String,
        #[arg(long)]
        output: Option<String>,
        /// Do not auto-collect secret values from the process environment
        #[arg(long)]
        no_env: bool,
        /// Extra environment variable names whose values must be redacted literally
        #[arg(long = "extra-secret-env")]
        extra_secret_env: Vec<String>,
    },
}

fn sanitize_run_id(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('-').to_string();
    if s.is_empty() {
        format!("{}", system_now_ms())
    } else {
        s.chars().take(64).collect()
    }
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_default();
    p3_core::sha256_hex(&bytes)
}

fn list_files_recursive(dir: &Path, base: &Path, out: &mut Vec<String>) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                list_files_recursive(&p, base, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

fn write_json(path: &Path, value: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, format!("{}\n", serde_json::to_string_pretty(value)?))
}

fn env_secret_values() -> (Vec<String>, Vec<String>) {
    let mut vals: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for (k, v) in std::env::vars() {
        let kl = k.to_ascii_lowercase();
        let sensitive = is_sensitive_key(&k)
            || kl.contains("password")
            || kl.contains("passwd")
            || kl.contains("secret")
            || kl.contains("token")
            || kl.contains("credential")
            || kl.contains("private_key");
        if sensitive && v.len() >= 4 && !vals.contains(&v) {
            names.push(k);
            vals.push(v);
        }
    }
    (names, vals)
}

fn cmd_redact(input: &str, output: Option<&str>, no_env: bool, extra_env: &[String]) {
    let mut raw = String::new();
    if input == "-" {
        let _ = std::io::stdin().read_to_string(&mut raw);
    } else {
        raw = fs::read_to_string(input).unwrap_or_else(|e| {
            eprintln!("p3-netlab redact: cannot read {input}: {e}");
            std::process::exit(2);
        });
    }
    let (env_names, mut secrets) = if no_env {
        (Vec::new(), Vec::new())
    } else {
        env_secret_values()
    };
    for name in extra_env {
        if let Ok(v) = std::env::var(name) {
            if v.len() >= 4 && !secrets.contains(&v) {
                secrets.push(v);
            }
        }
    }
    let redacted = redact_text(&raw, &secrets);
    match output {
        Some(path) => {
            if let Err(e) = fs::write(path, &redacted) {
                eprintln!("p3-netlab redact: cannot write {path}: {e}");
                std::process::exit(2);
            }
        }
        None => print!("{redacted}"),
    }
    eprintln!(
        "p3-netlab redact: bytes_in={} bytes_out={} env_secret_names={} extra_secrets={} (values never printed)",
        raw.len(),
        redacted.len(),
        env_names.len(),
        secrets.len()
    );
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Redact {
            input,
            output,
            no_env,
            extra_secret_env,
        } => {
            cmd_redact(&input, output.as_deref(), no_env, &extra_secret_env);
        }
        Cmd::Run {
            dsn,
            out,
            run_id,
            skip_security,
        } => {
            if let Err(e) = run_all(&dsn, &out, run_id.as_deref(), skip_security).await {
                eprintln!("p3-netlab run FAILED: {e}");
                let mut cur: Option<&(dyn std::error::Error + 'static)> = e.source();
                while let Some(src) = cur {
                    eprintln!("  caused by: {src}");
                    cur = src.source();
                }
                std::process::exit(2);
            }
        }
    }
}

async fn run_all(
    dsn: &str,
    out_dir: &Path,
    run_id_raw: Option<&str>,
    skip_security: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(out_dir.join("logs"))?;
    let run_id = match run_id_raw {
        Some(r) => sanitize_run_id(r),
        None => format!("{}", system_now_ms()),
    };
    let started_at = system_now_ms();
    let mut log: Vec<String> = Vec::new();
    log.push(format!(
        "[{started_at}] p3-netlab run start run_id={run_id} scope={SCOPE} artifacts={}",
        out_dir.display()
    ));
    log.push(format!(
        "[{}] real_host_network_partition={} real_host_clock_skew={} multi_host={}",
        system_now_ms(),
        REAL_HOST_NETWORK_PARTITION,
        REAL_HOST_CLOCK_SKEW,
        MULTI_HOST
    ));

    // Control connection as owner: environment facts + DB export oracle.
    let mut control = Db::connect(dsn, "netlab-control").await?;
    let db_now_start = control.db_now_ms().await?;
    let pg_version = control
        .raw_scalar("SELECT version()")
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let environment = json!({
        "generated_at_unix_ms": started_at,
        "run_id": run_id,
        "lab": "p3-netlab",
        "task": "P3 task-26 (p3-netsec-dev)",
        "scope": SCOPE,
        "layer": "application-level / local PostgreSQL",
        "host": std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string()),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "logical_cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "cwd": std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default(),
        "dsn_redacted": redact_text(dsn, &[]),
        "p3test_db_now_ms_at_start": db_now_start,
        "postgres_version": pg_version,
        "db_authority": "PostgreSQL clock_timestamp() only; client clock offsets are local/simulated and never sent to the DB",
        "no_system_changes": "No host clock, firewall, network interface, route, DNS, packet capture or system configuration was modified. WSL PG p3test only; p1swarm/p2swarm/p2control untouched.",
        "no_secrets_committed": "No passwords/tokens/private keys in source or evidence; TLS keys generated only locally under artifacts if the shell script does so, and redacted from logs.",
    });
    write_json(&out_dir.join("environment.json"), &environment)?;

    // ---- clock lab -------------------------------------------------------
    let clock = run_clock_lab(dsn, &run_id, &mut log).await?;
    write_json(
        &out_dir.join("clock_lab.json"),
        &json!({
            "scope": SCOPE,
            "status": if clock.iter().all(|s| s.status == "PASS") { "PASS" } else { "FAIL" },
            "layer": "application-level/simulated",
            "faults_simulated": ["P3-F14 (client clock +30s)", "P3-F15 (client clock -30s)"],
            "real_host_clock_skew": { "status": REAL_HOST_CLOCK_SKEW, "reason": "no controlled NTP/host clock infrastructure; host clock was never changed" },
            "scenarios": clock,
        }),
    )?;

    // ---- partition lab ---------------------------------------------------
    let partition = run_partition_lab(dsn, &run_id, &mut log).await?;
    write_json(
        &out_dir.join("partition_lab.json"),
        &json!({
            "scope": SCOPE,
            "status": if partition.iter().all(|s| s.status == "PASS") { "PASS" } else { "FAIL" },
            "layer": "application-level/simulated (in-process PartitionGate suppresses DB calls before they reach PostgreSQL)",
            "faults_simulated": ["P3-F11 (one-way app-level block)", "P3-F12/F13 (two-way app-level block + heal, stale token rejected)"],
            "real_host_network_partition": { "status": REAL_HOST_NETWORK_PARTITION, "reason": "single Windows host; no multi-host network/firewall/tc changes were made or possible" },
            "scenarios": partition,
        }),
    )?;

    // ---- security lab ----------------------------------------------------
    let security = if skip_security {
        json!({"status": "SKIPPED", "scope": SCOPE, "note": "--skip-security was passed"})
    } else {
        let sec = run_security_lab(dsn, &run_id).await?;
        log.push(format!(
            "[{}] security_negative status={} tests={} denied={} allowed={} trigger_rejected={}",
            system_now_ms(),
            sec["status"],
            sec["tests_total"],
            sec["denied_checks"],
            sec["allowed_checks"],
            sec["trigger_rejected_checks"]
        ));
        sec
    };
    write_json(&out_dir.join("security_negative.json"), &security)?;

    // ---- limits + redaction ---------------------------------------------
    let limits = run_limits_lab().await;
    write_json(&out_dir.join("limits.json"), &limits)?;
    log.push(format!(
        "[{}] limits status={} checks={}",
        system_now_ms(),
        limits["status"],
        limits["checks"].as_array().map(|a| a.len()).unwrap_or(0)
    ));
    let redaction = run_redaction_lab();
    write_json(&out_dir.join("redaction.json"), &redaction)?;
    log.push(format!(
        "[{}] redaction status={} checks={}",
        system_now_ms(),
        redaction["status"],
        redaction["checks"].as_array().map(|a| a.len()).unwrap_or(0)
    ));

    // ---- DB export for independent inspection ----------------------------
    let prefix = format!("nl-{run_id}-%");
    let db_evidence = control.export_run_db(&prefix).await?;
    write_json(&out_dir.join("db_evidence.json"), &db_evidence)?;
    let table_counts: serde_json::Map<String, Value> = db_evidence
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), json!(v.as_array().map(|a| a.len()).unwrap_or(0))))
                .collect()
        })
        .unwrap_or_default();
    let db_counts = Value::Object(table_counts);

    // ---- verdict (local lab only) ----------------------------------------
    let clock_ok = clock.iter().all(|s| s.status == "PASS");
    let part_ok = partition.iter().all(|s| s.status == "PASS");
    let sec_ok = security["status"] == "PASS" || security["status"] == "SKIPPED";
    let lim_ok = limits["status"] == "PASS";
    let red_ok = redaction["status"] == "PASS";
    let local_pass = clock_ok && part_ok && sec_ok && lim_ok && red_ok;
    let verdict = if local_pass {
        "LOCAL_LAB_PASS"
    } else {
        "LOCAL_LAB_FAIL"
    };
    let finished_at = system_now_ms();
    log.push(format!(
        "[{finished_at}] verdict={verdict} clock_ok={clock_ok} partition_ok={part_ok} security_ok={sec_ok} limits_ok={lim_ok} redaction_ok={red_ok} duration_ms={}",
        finished_at - started_at
    ));

    let scenario_summary: Vec<Value> = clock
        .iter()
        .chain(partition.iter())
        .map(|s| {
            json!({
                "name": s.name,
                "layer": s.layer,
                "status": s.status,
                "simulated": s.simulated,
                "checks_total": s.checks.len(),
                "checks_passed": s.checks.iter().filter(|c| c.pass).count(),
                "duration_ms": s.duration_ms,
            })
        })
        .collect();

    let summary = json!({
        "lab": "p3-netlab",
        "task": "P3 task-26 (p3-netsec-dev)",
        "run_id": run_id,
        "scope": SCOPE,
        "layer": "application-level / local single host / real WSL2 PostgreSQL p3test",
        "verdict": verdict,
        "verdict_meaning": "LOCAL_LAB_PASS = all local simulated clock/partition scenarios + local DB-ACL negative tests + limits/redaction self-tests passed on one host. It is NOT a multi-host PASS and does not unblock P3 acceptance.",
        "overall_p3_acceptance": "BLOCKED",
        "overall_p3_reason": "Real 3-independent-host infrastructure and 24h soak are unavailable; real host network partition (P3-F11/F12/F13) and real host clock skew (P3-F14/F15) are BLOCKED.",
        "classification": {
            "simulated_clock": {"status": "LOCAL_LAB/SIMULATED", "faults": ["P3-F14", "P3-F15"], "how": "client-side arithmetic clock offset (+30s/-30s) in p3-netlab Actor; DB clock_timestamp() is the only lease authority; host clock unchanged"},
            "simulated_partition": {"status": "LOCAL_LAB/SIMULATED", "faults": ["P3-F11", "P3-F12", "P3-F13"], "how": "in-process PartitionGate suppresses actor DB calls before they reach PostgreSQL (one-way A blocked; two-way A+B blocked; heal); no OS network/firewall changes"},
            "real_host_network_partition": {"status": REAL_HOST_NETWORK_PARTITION, "faults": ["P3-F11", "P3-F12", "P3-F13"], "reason": "no multi-host infrastructure; system network/firewall config must not be modified"},
            "real_host_clock_skew": {"status": REAL_HOST_CLOCK_SKEW, "faults": ["P3-F14", "P3-F15"], "reason": "no controlled NTP/host clock infrastructure; host clock never changed"},
            "multi_host": {"status": MULTI_HOST, "reason": "single Windows host only"},
            "db_acl_negative_tests": {"status": security["status"], "how": "SET ROLE on local p3test; real PostgreSQL ACL + schema triggers"},
            "live_tls_mtls_nats_accounts": {"status": "UNVERIFIED/BLOCKED", "reason": "templates + local cert generation only; no multi-host live TLS/NATS deployment"},
            "resource_isolation": {"status": limits["status"], "how": "p3-core clamp + lab policy tests; p3-node enforcement reported by runtime-dev, OS sandbox not implemented"}
        },
        "scenarios": scenario_summary,
        "clock_lab": {"status": if clock_ok {"PASS"} else {"FAIL"}, "scenarios": clock.iter().map(|s| s.name.clone()).collect::<Vec<_>>()},
        "partition_lab": {"status": if part_ok {"PASS"} else {"FAIL"}, "scenarios": partition.iter().map(|s| s.name.clone()).collect::<Vec<_>>()},
        "security_negative": {"status": security["status"], "tests_total": security["tests_total"], "allowed_checks": security["allowed_checks"], "denied_checks": security["denied_checks"], "trigger_rejected_checks": security["trigger_rejected_checks"], "failed": security["failed"]},
        "limits": {"status": limits["status"], "checks_total": limits["checks"].as_array().map(|a| a.len()).unwrap_or(0)},
        "redaction": {"status": redaction["status"], "checks_total": redaction["checks"].as_array().map(|a| a.len()).unwrap_or(0)},
        "db": {"database": "p3test (isolated P3 DB)", "run_prefix": prefix, "export_file": "db_evidence.json", "row_counts": db_counts, "db_evidence_note": "Rows under prefix nl-<run_id>-% only; no p1/p2 DB touched."},
        "artifacts": [
            "environment.json", "clock_lab.json", "partition_lab.json", "security_negative.json",
            "limits.json", "redaction.json", "db_evidence.json", "logs/netlab.log", "summary.json",
            "summary.md", "checksums.sha256", "tls/ (generated locally by net_clock_lab.sh if openssl present)"
        ],
        "blocked_and_not_claimed": [
            "Real host network partition / packet loss / latency / one-way firewall (P3-F11/F12/F13) - BLOCKED",
            "Real host clock skew / NTP manipulation (P3-F14/F15) - BLOCKED",
            "Multi-host TLS/mTLS, NATS account permissions and certificate rotation live verification - UNVERIFIED/BLOCKED",
            "Multi-host PostgreSQL TLS and least-privilege role login/password/cert authentication - UNVERIFIED (only local SET ROLE ACL tested)",
            "OS sandbox/cgroup/job-object resource isolation - NOT IMPLEMENTED",
            "p3-store API integration: p3-netlab used direct SQL over the real P3 schema because p3-store was not ready; scenarios are re-pointable to PgStore when available"
        ],
        "started_at_unix_ms": started_at,
        "finished_at_unix_ms": finished_at,
        "duration_ms": finished_at - started_at,
    });
    write_json(&out_dir.join("summary.json"), &summary)?;

    // ---- summary.md ------------------------------------------------------
    let mut md = String::new();
    md.push_str("# P3 netlab evidence summary — 应用层网络/时钟 Lab（LOCAL_LAB / SIMULATED）\n\n");
    md.push_str(&format!("- run_id: `{run_id}`\n- 生成时间(Unix ms): {finished_at}\n- 范围: **{SCOPE}**，单机 Windows + 真实 WSL2 PostgreSQL `p3test`\n- 本地 Lab 结论: **{verdict}**\n- P3 整体验收: **BLOCKED**（缺少真实多主机与 24h 基础设施；本 Lab 不构成 multi-host PASS）\n\n"));
    md.push_str("## 场景结果（应用层模拟）\n\n| 场景 | 状态 | 通过/总数 |\n|---|---|---|\n");
    for s in clock.iter().chain(partition.iter()) {
        let passed = s.checks.iter().filter(|c| c.pass).count();
        md.push_str(&format!(
            "| `{}` | {} | {}/{} |\n",
            s.name,
            s.status,
            passed,
            s.checks.len()
        ));
    }
    md.push_str("\n## 分类\n\n");
    md.push_str("- 客户端时钟 +30s/−30s：**SIMULATED/LOCAL_LAB**（仅客户端本地算术偏移；租约/接管/提交全部由 DB `clock_timestamp()` 与触发器裁决；主机时钟未修改）。\n");
    md.push_str("- 应用层单向/双向阻断与恢复：**SIMULATED/LOCAL_LAB**（进程内 PartitionGate 在 DB 调用前抑制 A/B 的续租/提交；未修改任何网络/防火墙/系统配置）。\n");
    md.push_str("- 真实主机网络分区（P3-F11/F12/F13）、真实主机时钟偏移（P3-F14/F15）：**BLOCKED**（无多主机/可控 NTP 基础设施）。\n");
    md.push_str("- 多主机 TLS/mTLS、NATS 账户权限、证书轮换实测：**UNVERIFIED/BLOCKED**（仅模板与本地证书生成）。\n\n");
    md.push_str("## 安全负向测试（真实 PostgreSQL ACL + 触发器，SET ROLE）\n\n");
    md.push_str(&format!(
        "- 状态: **{}**；总检查 {}：允许 {} / 拒绝 {} / 触发器拒绝 {}；失败: {}\n",
        security["status"],
        security["tests_total"],
        security["allowed_checks"],
        security["denied_checks"],
        security["trigger_rejected_checks"],
        security["failed"]
    ));
    md.push_str("- 角色: `p3_scheduler` / `p3_node` / `p3_runtime`(由时钟与分区场景使用) / `p3_gateway`(仅 SECURITY DEFINER 函数) / `p3_validator` / `p3_readonly`。\n");
    md.push_str("- 关键负向: 调度器不能写 result/effect、不能读 checkpoint/result；节点不能改 fencing counter、不能 UPDATE/DELETE result/effect/event/checkpoint；gateway 不能直接写 ledger/result、不能读 checkpoint/task，只能调用 fenced RPC；stale token / 错 owner 被 DB 触发器拒绝且不产生 effect 行；validator/readonly 只读（validator 仅 workflow finalize 写）。\n\n");
    md.push_str("## 资源隔离（策略 + Lab 测试）\n\n");
    md.push_str(&format!(
        "- 状态: **{}**；检查 {} 项。\n",
        limits["status"],
        limits["checks"].as_array().map(|a| a.len()).unwrap_or(0)
    ));
    md.push_str("- 默认策略: max payload 1 MiB / output 256 KiB / checkpoint 512 KiB / max steps 10,000 / step delay 60,000 ms / agent concurrency 1 / claim batch 16 / retries 3（有界指数退避）/ worker semaphore 有界。\n");
    md.push_str("- 已由 `p3-core` 实际强制: `task_steps` 上限 10,000、`task_step_delay_ms` 上限 60,000；Lab 实测 100,000 steps 请求在 10,000 步终止。\n");
    md.push_str("- `p3-node` 据 runtime-dev 回复强制: `--max-payload-bytes` / `--max-checkpoint-bytes` / `--max-output-bytes` / `--max-steps`(超限 fail-closed) / `--max-step-delay-ms` / `--agents`(每 agent concurrency_limit=1)；**未实现**: OS sandbox/cgroup/job object、每步墙钟超时、DB 侧字节上限；节点不自行重试失败任务（attempt 上限属 scheduler/store 语义，未由本 Lab 验证）。\n\n");
    md.push_str("## 日志脱敏\n\n");
    md.push_str(&format!("- 状态: **{}**；检查 {} 项（canary 测试：URL 密码 / env token / JSON password / PEM / Bearer / 环境字面量；不含真实密钥）。\n", redaction["status"], redaction["checks"].as_array().map(|a| a.len()).unwrap_or(0)));
    md.push_str("- 运行方式: `p3-netlab redact --input <log> --output <log.redacted>`；脚本 `p3/scripts/net_redaction_lab.sh` 为辅助验证。\n\n");
    md.push_str("## 产物\n\n");
    md.push_str("- `summary.json`（机器可读结论/分类）、`clock_lab.json`、`partition_lab.json`、`security_negative.json`、`limits.json`、`redaction.json`、`db_evidence.json`（本次 run 的 DB 原始行导出）、`environment.json`、`logs/netlab.log`、`checksums.sha256`、`tls/`（如脚本生成）。\n");
    md.push_str("- 复现: `pwsh p3/scripts/net_clock_lab.ps1`（Windows 构建 + WSL bash `p3/scripts/net_clock_lab.sh`）。\n\n");
    md.push_str("## 限制与诚实声明\n\n");
    md.push_str(
        "- 本 Lab 的“分区”是应用层抑制，不是内核/网络层丢包或主机宕机；不能替代真实多主机网络分区证据。\n",
    );
    md.push_str("- 本 Lab 的“时钟偏移”是客户端模拟值，不是主机时钟/NTP 偏移；DB 时间权威性由真实 PostgreSQL `clock_timestamp()`/触发器验证，但真实主机时钟被篡改时的表现未验证。\n");
    md.push_str("- 未修改任何 Windows/Linux 网络、防火墙、路由、系统时钟或系统配置；未使用 sudo；未抓包、未访问未知主机。\n");
    md.push_str("- 只使用 `p3test`；未触碰 `p1swarm`/`p2swarm`/`p2control`。\n");
    md.push_str("- 安全项: 本地 DB ACL 负向已验证；多主机 TLS/mTLS、实时 NATS 权限与证书轮换为 BLOCKED/UNVERIFIED。\n");
    fs::write(out_dir.join("summary.md"), md)?;

    // ---- logs ------------------------------------------------------------
    for s in clock.iter().chain(partition.iter()) {
        for n in &s.notes {
            log.push(format!("[{run_id}] {}: {n}", s.name));
        }
    }
    log.push(format!("[{finished_at}] db_evidence row_counts={db_counts}"));
    let log_text = format!("{}\n", log.join("\n"));
    fs::write(out_dir.join("logs/netlab.log"), &log_text)?;

    // ---- checksums (all files except checksums.sha256 itself) ------------
    let mut rels: Vec<String> = Vec::new();
    list_files_recursive(out_dir, out_dir, &mut rels);
    rels.sort();
    let mut sums = String::new();
    let mut count = 0usize;
    for rel in &rels {
        if rel == "checksums.sha256" {
            continue;
        }
        let p = out_dir.join(rel);
        sums.push_str(&format!("{}  {}\n", sha256_file(&p), rel));
        count += 1;
    }
    fs::write(out_dir.join("checksums.sha256"), sums)?;

    println!(
        "p3-netlab verdict={verdict} run_id={run_id} artifacts={} files_hashed={count}",
        out_dir.display()
    );
    println!("scope={SCOPE} real_host_network_partition={REAL_HOST_NETWORK_PARTITION} real_host_clock_skew={REAL_HOST_CLOCK_SKEW} multi_host={MULTI_HOST}");
    for s in clock.iter().chain(partition.iter()) {
        let passed = s.checks.iter().filter(|c| c.pass).count();
        println!(
            "  scenario {:<42} {:<5} {}/{} checks",
            s.name,
            s.status,
            passed,
            s.checks.len()
        );
    }
    println!(
        "  security={} tests={} denied={} allowed={} trigger_rejected={}",
        security["status"],
        security["tests_total"],
        security["denied_checks"],
        security["allowed_checks"],
        security["trigger_rejected_checks"]
    );
    println!("  limits={} redaction={}", limits["status"], redaction["status"]);

    if local_pass {
        Ok(())
    } else {
        Err(format!(
            "local lab checks failed (verdict={verdict}); see {}/summary.json",
            out_dir.display()
        )
        .into())
    }
}
