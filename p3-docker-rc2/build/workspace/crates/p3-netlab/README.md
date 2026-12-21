# p3-netlab — P3 application-level clock/partition lab + security/resource labs

> **Scope: `LOCAL_LAB` / `SIMULATED` only, single Windows host + real WSL2 PostgreSQL (`p3test_netsec`).**
> Real cross-host network partition (P3-F11/F12/F13) and real host clock skew (P3-F14/F15) are **BLOCKED** (no multi-host infrastructure). This crate never claims multi-host PASS. P3 overall acceptance remains **BLOCKED**.

## What it does

| Module | Purpose | Evidence |
|---|---|---|
| `lab.rs` — clock | Actors with simulated client clock `+30s` / `−30s`; real DB `clock_timestamp()` authority; lease deadline/renewal/takeover; old-token rejection; exactly one result/effect | `p3/artifacts/netlab/clock_lab.json` |
| `lab.rs` — partition | In-process `PartitionGate` suppresses an actor's DB calls before PostgreSQL (one-way A blocked; two-way A+B blocked; heal); real DB lease expiry/takeover/fencing still decides; stale token rejected everywhere | `p3/artifacts/netlab/partition_lab.json` |
| `security.rs` | Local DB-ACL negative tests with `SET ROLE`: scheduler/node/runtime/gateway/validator/readonly; checkpoint access; gateway SECURITY DEFINER RPC; append-only | `p3/artifacts/netlab/security_negative.json` |
| `limits.rs` | Resource policy: payload 1 MiB / checkpoint 512 KiB / output 256 KiB / steps 10,000 / delay 60,000 ms / bounded retry backoff / claim batch / semaphore-bounded concurrency; real `p3-core` 10k-step clamp | `p3/artifacts/netlab/limits.json` |
| `redact.rs` + `redact` CLI | Deterministic secret redaction (URL userinfo, `password=`, `P3_*_TOKEN`, JSON keys, PEM, Bearer, env literal); canary self-test | `p3/artifacts/netlab/redaction.json`, `redaction_lab/` |
| `db.rs` | Direct-SQL authority adapter over the real `p3/sql/001_init.sql` schema (mirrors `INTERFACES.md` §2); DB triggers remain the final boundary | `db_evidence.json` |

## Build / run

The crate is intentionally a **standalone workspace** (own `[workspace]`, not a member of `p3/Cargo.toml`) so it builds even while `p3-store`/`p3-node` are evolving:

```powershell
# one-click: build + pure unit tests + WSL DB/TLS/NATS-syntax/redaction/Rust lab + checksums
pwsh p3/scripts/net_clock_lab.ps1 -FreshDb
# local only (no fresh DB): 
pwsh p3/scripts/net_clock_lab.ps1 -SkipBuild -RunId my-run
```

```bash
# manual build/test from Windows
cargo build --manifest-path p3/crates/p3-netlab/Cargo.toml --offline
cargo test  --manifest-path p3/crates/p3-netlab/Cargo.toml --offline   # 24 pure tests
# manual run against the dedicated isolated DB (created by p3/scripts/net_db_setup.sh)
p3/crates/p3-netlab/target/debug/p3-netlab.exe run \
  --dsn "postgres://p1@127.0.0.1:55432/p3test_netsec?sslmode=disable" \
  --out p3/artifacts/netlab --run-id official-<timestamp>
# redact a log (env-injected secrets auto-collected; canary self-test not needed)
p3/crates/p3-netlab/target/debug/p3-netlab.exe redact --input app.log --output app.log.redacted
```

`p3test_netsec` is a netlab-owned `p3test*` database. `net_db_setup.sh` applies `p3/sql/001_init.sql` + `p3/infra/tls/roles.sql`; with `P3_NETLAB_FRESH_DB=1` it drops **only** `p3test_netsec*` (refuses generic `p3test`/`p3swarm`). It never touches `p1swarm`/`p2swarm`/`p2control`.

## Design notes / honesty

- **No host/system changes**: no clock change, no firewall/route/DNS/network change, no packet capture, no `sudo`. Partition is an in-process flag that skips DB calls; clock offset is local arithmetic. Only `127.0.0.1:55432` PostgreSQL is contacted.
- **DB is the authority**: all acquire/renew/takeover/checkpoint/result/effect decisions use DB `clock_timestamp()` and the schema's fence/append-only triggers. Lab SQL mirrors `p3-store` semantics; because `p3-store` landed mid-task, the lab uses direct SQL instead of `PgStore` — same tables/triggers. Scenarios are straightforward to re-point at `PgStore` later.
- **Roles**: clock/partition scenarios execute business DML as `p3_runtime` (`SET ROLE` from local superuser `p1`); security negative tests use each specific role. `SET ROLE` validates PostgreSQL ACL + trigger enforcement, not password/client-certificate authentication.
- **No OS sandbox/cgroup/job object** is implemented; `systemd` limits are templates only. `p3-node` enforces payload/checkpoint/output/steps/delay caps and `--agents N` (per-agent concurrency 1) in its own source; see `p3/docs/12-resource-isolation.md`.
- **Not verified / BLOCKED**: real multi-host network partition, real host clock skew/NTP, live multi-host NATS/PG TLS, NATS account permission enforcement, certificate rotation, multi-host security deployment, 24h soak. See `p3/docs/09–12` and `p3/infra/tls/README.md`.

## Files

- `src/main.rs` — CLI (`run`, `redact`), evidence writer (`summary.json`/`summary.md`/`checksums.sha256`).
- `src/db.rs` — `Db`, `NetlabError`, `LeaseView`, acquire/renew/mark_running/save+load_checkpoint/commit_result_fenced/commit_effect_fenced, rejection recording, run DB export.
- `src/lab.rs` — `PartitionGate`, `Actor`, 4 clock/partition scenarios, limits/redaction evidence builders.
- `src/security.rs` — role ACL negative suite.
- `src/limits.rs`, `src/redact.rs` — pure policies + unit tests.
- Evidence: `p3/artifacts/netlab/`; docs: `p3/docs/09-network-partition.md`, `10-clock-skew.md`, `11-security-model.md`, `12-resource-isolation.md`.
