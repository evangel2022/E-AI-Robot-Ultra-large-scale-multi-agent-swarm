# p3-scheduler — P3 lease-granting scheduler process

`p3-scheduler` marks stale nodes/agents, lists claimable tasks and grants
leases through p3-store's DB-clock transaction. It holds **no ownership
authority in memory** and never renews node-owned leases.

**Deployment class of all local evidence: `LOCAL_MULTI_PROCESS` (single host).**
No multi-host/HA claim.

## Build & run

```powershell
cd p3
cargo build -p p3-scheduler
./target/debug/p3-scheduler.exe --scheduler-id scheduler-1 --dsn "postgres://p1@127.0.0.1:55432/p3swarm?sslmode=disable" --admin-bind 127.0.0.1:19301
```

Use only P3 databases (`p3swarm`, `p3test`, `p3test*`); never P1/P2 DBs.

## CLI (INTERFACES §4)

| Flag | Default | Meaning |
|---|---|---|
| `--scheduler-id` | required | Unique scheduler id (restart keeps the id; `restart_count++` on a new boot). |
| `--dsn` | required | PostgreSQL DSN (p3 DB only). |
| `--tick-ms` | `60` | Tick interval (each tick: stale marking → claimable tasks → grants). |
| `--lease-ttl-ms` | `3000` | TTL requested in `acquire_lease` (DB clock). |
| `--claim-batch` | `16` | Max claimable tasks examined/claimed per tick. |
| `--admin-bind` | `127.0.0.1:19301` | Admin HTTP bind address. |
| `--node-offline-ms` | `2500` | Nodes/agents with no heartbeat for this long are marked OFFLINE by `mark_stale_nodes`. |
| `--heartbeat-ms` | `300` | Scheduler registry heartbeat interval. |
| `--drain-timeout-ms` | `5000` | Max wait for the in-flight tick on shutdown. |

For scale runs use a smaller tick and larger batch (e.g. `--tick-ms 20
--claim-batch 64`). Scheduler never renews leases and has no fault-injection
hooks; crash/restart is inherently safe.

## Startup

1. Parse/validate args; log `scheduler_starting` (no DSN).
2. `PgStore::connect` + `migrate()` with retry (~30 s; `migrate()` skips DDL
   when the schema is current, serialized by an advisory lock).
3. `register_scheduler(scheduler_id, new boot_id)` with retry → `restart_count++`
   on a new boot, row ACTIVE. Log `scheduler_registered`.
4. Bind admin; spawn heartbeat + scheduler loops; status `ACTIVE`, log
   `scheduler_active`.
5. Wait for `Ctrl-C` or `POST /admin/drain`.

## Tick (all authority re-read from PostgreSQL every tick)

1. `mark_stale_nodes(--node-offline-ms)` → nodes + their agents OFFLINE;
   logs `stale_nodes_marked` (`node_ids`, `agents_marked`).
2. `claimable_tasks(--claim-batch)` → PENDING tasks plus LEASED/RUNNING tasks
   whose ACTIVE lease has expired by DB time (takeover candidates).
3. `list_active_agents()` → ACTIVE agents on ACTIVE nodes.
4. `active_lease_counts()` → current non-expired ACTIVE lease load per agent.
5. For each claimable task (stopping if stop was requested):
   - pick the eligible agent (`load < concurrency_limit`) with the fewest active
     leases; tie-break by `agent_id`; local load is incremented after each win
     so one tick spreads work;
   - `acquire_lease(task_id, agent_id, node_id, ttl_ms)`.
     - `Ok(grant)` → `claim_win` (task, agent, node, lease_id, fencing_token,
       lease_generation, attempt, lease_until_ms) and `bump_scheduler_claim(id, true)`;
     - `LeaseHeld` → `claim_conflict` + `bump_scheduler_claim(id, false)`; the
       store recorded `p3_rejections op=acquire reason=lease_held`;
     - other errors → `claim_error` (retried on a later tick; task terminal
       races and transient DB errors never crash the scheduler).
   - if no agent has capacity → `no_agent_skips` counter and try the next task.

Multiple schedulers race on the same task: the store's transaction (task row
lock, `p3_fencing_counter` row lock, exact DB time) grants exactly one active
owner with a strictly increasing token; losers get `LeaseHeld`. Scheduler
restart does not invalidate valid leases: nodes renew their own leases, and
any expired lease is taken over by whichever scheduler ticks next. The
fencing counter is never reset during a run.

## Admin HTTP

- `GET /health` → `{ok, scheduler_id, boot_id, status, pid, restart_count,
  tick_ms, lease_ttl_ms, claim_batch, node_offline_ms, uptime_ms, stopping}`
- `GET /stats` → core fields + `counters` (`ticks`, `stale_marked`,
  `claimable_seen`, `claim_wins`, `claim_conflicts`, `claim_errors`,
  `lease_conflicts`, `leases_won`, `no_agent_skips`, `stats_record_errors`) +
  best-effort `db` (`tasks` TaskCounts, `workflows` WorkflowCounts,
  `active_leases`, nodes/agents totals+active, `schedulers`,
  `scheduler_row` with `claim_wins`/`claim_rejections`/`restart_count`).
  DB queries time out at 800 ms and degrade to `{ok:false,error}`.
- `POST /admin/drain` (alias `/admin/stop`) → `202 {ok:true, draining:true,
  stopping:true, already_stopping, scheduler_id}`; graceful stop, `stop_scheduler`
  marks the row `STOPPED`, exits 0.
- `POST /admin/cancel` `{workflow_id, reason?, actor?}` → calls
  `cancel_workflow(workflow_id, reason)`; `200` with status/counts/digest,
  `400` invalid/empty, `404` unknown workflow, `500` store error.

## Log format

One JSON object per stderr line: `ts_ms`, `level`, `event`, `pid`,
`scheduler_id`, `boot_id` + event fields (never the DSN). Events:
`scheduler_starting`, `store_init_retry`, `store_ready`, `register_retry`,
`scheduler_registered`, `scheduler_active`, `heartbeat_*_failed`, `tick`,
`stale_nodes_marked`, `mark_stale_nodes_failed`, `claimable_tasks_failed`,
`list_active_agents_failed`, `active_lease_counts_failed`, `claim_win`,
`claim_conflict`, `claim_error`, `admin_drain_requested`, `admin_cancel_*`,
`scheduler_stopping`, `scheduler_stop_marked`, `scheduler_loop_stopped`,
`scheduler_stopped`.

## Local smoke

Exercised by `p3/crates/p3-node/smoke.ps1` (scenarios A/B/C); see
`p3/crates/p3-node/SMOKE_EVIDENCE.md` and `p3/crates/p3-node/smoke-evidence/`.
Scenario C: two schedulers race on 16 tasks (`acquire:lease_held` conflicts
recorded), both hard-killed while nodes renewed, a third restarted and all
tasks completed exactly once (`attempt=1` each).

## Explicit limits

- Local single-host only; no multi-host/partition/HA claims.
- No NATS/outbox publishing, no schedule persistence beyond `p3_schedulers`
  counters; `claim_wins`/`claim_rejections` are incremented per claim and are
  observability, not authority.
- No in-memory retry queue: claim errors are simply retried by later ticks
  from DB state.
- `mark_stale_nodes` only marks liveness; it never releases or renews leases.
