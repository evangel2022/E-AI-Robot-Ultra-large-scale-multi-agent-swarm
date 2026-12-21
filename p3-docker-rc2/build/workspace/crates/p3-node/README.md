# p3-node — P3 worker node process

`p3-node` hosts logical agents, polls active leases owned by its node, runs one
tokio worker task per active lease, saves/loads fenced checkpoints, honours
one-shot crash hooks and finishes with `commit_result_fenced`.

**Deployment class of all local evidence: `LOCAL_MULTI_PROCESS` (single host).**
There is no multi-host claim. Lease authority is PostgreSQL `clock_timestamp()`
inside p3-store transactions; the node keeps no ownership authority in memory.

## Build & run

```powershell
cd p3
cargo build -p p3-node --release          # or debug
./target/debug/p3-node.exe --node-id node-a --dsn "postgres://p1@127.0.0.1:55432/p3swarm?sslmode=disable" --agents 34 --admin-bind 127.0.0.1:19201
```

Default DSN in examples is `p3test` / `p3test_runtime`; official-local runs use
`p3swarm` (only via bench). Never point this at `p1swarm` / `p2swarm` /
`p2control`.

## CLI (INTERFACES §3)

| Flag | Default | Meaning |
|---|---|---|
| `--node-id` | required | Unique node id. |
| `--dsn` | required | PostgreSQL DSN (p3 DB only). |
| `--host-label` | `local-host` | Host label recorded in `p3_nodes`. |
| `--agents` | `10` | Logical agents registered by this process (`concurrency_limit=1` each, `team=general`). |
| `--agent-prefix` | `agent` | Agent ids are `{prefix}-{node_id}-{i:03}`, `i = 0..agents-1` (e.g. `agent-node-a-000`). |
| `--lease-ttl-ms` | `3000` | TTL requested from the store on renew (DB clock). |
| `--renew-interval-ms` | `700` | Per-worker lease renewal interval. |
| `--heartbeat-ms` | `300` | Node + agents registry heartbeat interval. |
| `--poll-ms` | `100` | Lease poll interval. |
| `--admin-bind` | `127.0.0.1:19201` | Admin HTTP bind address. |
| `--executor-version` | `1.0` | Executor version passed to checkpoint load/save. A node with `2.0` fails closed on `1.0` checkpoints (`executor_version_incompatible`). |
| `--clock-offset-ms` | `0` | **Simulated client clock, logging/admin only.** Never sent to the store, never used for lease acquisition/renewal/expiry/checkpoint/commit; those use DB `clock_timestamp()`. Logged as `clock_offset_ms` / `local_clock_ms`. |
| `--fault-marker-dir` | env `P3_FAULT_MARKER_DIR` | Directory for one-shot crash markers. |
| `--drain-timeout-ms` | `15000` | Max time to wait for in-flight workers while draining. |
| `--max-steps` | `10000` | Fail-closed `steps_exceed_limit` above this (aligned with p3-core cap 10 000). |
| `--max-step-delay-ms` | `60000` | Fail-closed `step_delay_exceed_limit` above this. |
| `--max-payload-bytes` | `1048576` | Fail-closed `payload_too_large`. |
| `--max-checkpoint-bytes` | `524288` | Fail-closed `checkpoint_too_large` (no save). |
| `--max-output-bytes` | `262144` | Fail-closed `output_too_large` (no commit). |

`--renew-interval-ms >= --lease-ttl-ms` is allowed (useful for expiry
simulations) but logs `renew_interval_not_below_ttl`; DB time stays
authoritative. Secrets (DSN) are never logged.

## Startup

1. Parse/validate args; log `node_starting` (identity, flags, marker dir, no DSN).
2. `PgStore::connect(dsn)` + `migrate()` with retry (~30 s). `migrate()` is
   idempotent and skips DDL when the schema is current.
3. `register_node(node_id, host_label, boot_id, agents_total)` then
   `register_agents(node_id, specs)` with retry; a new `boot_id` increments
   `restart_count`. Retrying the same boot never inflates it. Logs
   `node_registered`.
4. Bind admin; spawn heartbeat + poll loops; status `ACTIVE`, log `node_active`.
5. Wait for `Ctrl-C` or `POST /admin/drain`.

## Worker flow (one task per active lease)

1. `mark_running` (bounded retry on transient errors; idempotent when already
   `RUNNING`). Lease lost → log `lease_lost` (`stage=mark_running`), stop.
2. `get_task`: skip terminal tasks; read `payload`, `checkpointable`.
3. Resource caps above → `fail_task_fenced(reason)` where applicable.
4. Start **renewal task** (every `--renew-interval-ms`):
   - success → `lease_renewed` (+ counter `renew_ok`);
   - any failure → `lease_renew_failed` (+ `lease_lost` when the error is
     lease lost/expired/stale), set the worker's lost flag, stop renewal.
5. Checkpointable: `load_checkpoint(..., expected type p3_checkpointable_chain,
   expected version --executor-version)` with bounded retry on transient errors
   only. Fail-closed handling:
   - lease lost → stop, no `fail_task_fenced`;
   - `task_cancelled` / `checkpoint_task_state_invalid` → stop, never fail;
   - `checkpoint_corrupt`, `checkpoint_missing`, `executor_version_incompatible`,
     `checkpoint_version_mismatch`, `input_mismatch`, other checkpoint errors →
     `fail_task_fenced(reason)`, no result (`checkpoint_load_failed` logged).
   - `Ok(None)` → `initial_state`; `Ok(Some)` → resume from `chain_state`;
     `crash_after_load` hook fires here.
   Non-checkpointable tasks skip load/save.
6. Step loop for `k = state.step+1 .. steps`:
   - step delay (`payload.step_delay_ms`, default 120 ms), interruptible by
     lease loss;
   - `advance(state)` deterministic (p3-core);
   - `crash_before_checkpoint_step` hook (checkpointable only) → abort before save;
   - `save_checkpoint(expected_version = current version)` with the returned
     `checkpoint_version` becoming the new current version. Transient errors and
     `VersionConflict` are reconciled against the authoritative checkpoint rows
     (a save that actually committed is accepted if version + state digest match;
     otherwise transient retried / version conflict fails closed). Lease lost →
     stop before anything else; other error → `fail_task_fenced(...)`;
   - `crash_after_checkpoint_step` hook → abort right after save;
   - `step_done` log (with `state_digest`).
7. `validate_state` on the final state; output = `final_output(task_id, payload,
   state)`; output size cap; `crash_before_result` hook → abort before commit.
8. If renewal marked the lease lost → stop before commit (`lease_lost`,
   `stage=before_commit`).
9. `commit_result_fenced(task_id, lease_id, owner_agent, owner_node,
   fencing_token, &output, None)` (bounded retry on transient errors; a retry
   after a lost response is safe because the store returns `Duplicate` for the
   same fence + output digest):
   - `Committed` → `result_committed`, counter `completed`;
   - `Duplicate` → `result_duplicate`, counter `completed` + `result_duplicates`;
   - lease lost / fencing rejected → `lease_lost` + (`stale_token_rejected` for
     fencing) and counter `stale_rejected`/`result_rejected`; **never retried
     with an old token**, never calls `fail_task_fenced`;
   - other error → `result_commit_error`; the lease is left to expire and be
     taken over (no stale failure).
10. Guard removes the task from the local in-progress set; `worker_stopped`
    logs the outcome.

A renewal failure (any error) is treated as lease loss for that worker: it
stops at the next interruption point and does not attempt another checkpoint or
the final commit. It never uses old-token fallbacks.

## Crash hooks & marker files (bench contract)

Payload: `"fault": { ... }` with keys

| Key | Value (bench uses) | Fires |
|---|---|---|
| `crash_after_load` | `true` | immediately after `load_checkpoint` returned `Some` (and only then) |
| `crash_before_checkpoint_step` | integer `k` | after computing step `k`, before saving checkpoint version `k` |
| `crash_after_checkpoint_step` | integer `k` | after checkpoint version `k` was saved |
| `crash_before_result` | `true` | after all steps, before `commit_result_fenced` |

Also accepted: `true` (first opportunity), numeric strings, `{"step": k}`.
`crash_before_result` with integer `k` fires only when the final step equals
`k`. Step numbering: completed step = checkpoint version (1..N).

**One-shot semantics (essential for F07/F09):** when a marker directory is
configured (flag or `P3_FAULT_MARKER_DIR`), a hook for a task fires **only if
`<marker-dir>/<task_id>.json` does not already exist**. The marker is written
atomically (`<dir>/.<task_id>.json.tmp.<pid>` → fsync → rename) immediately
before `std::process::abort()`. Any later attempt (same node, another node, a
restarted process) sees the marker and skips **all** hooks for that task. If no
marker dir is configured, the fallback is `attempt == 1` (from the
`mark_running` grant); the abort still happens, only the marker is skipped.

Marker JSON (exact fields):

```json
{"fault":"crash_before_checkpoint_step","task_id":"task-smoke-f07","step":2,"node_id":"node-smoke-a2","boot_id":"...","pid":3488}
```

The abort is a real `std::process::abort()` (Windows exit code `0xC0000409` /
nonzero); the node never catches it. Logs `crash_marker_written` then
`fault_abort` immediately before aborting. Marker directory is shared across
nodes/campaigns — clean it per campaign.

## Admin HTTP

- `GET /health` → `{ok, node_id, boot_id, status, pid, executor_version,
  agents_total, agent_prefix, active_leases, in_progress_task_ids,
  clock_offset_ms, local_clock_ms, restart_count, uptime_ms, draining,
  host_label, lease_ttl_ms, renew_interval_ms, fault_marker_dir}`
- `GET /stats` → same core fields + `counters` (`leases_seen`, `workers_started`,
  `completed`, `failed`, `lease_lost`, `stale_rejected`, `checkpoint_errors`,
  `checkpoint_saved`, `checkpoint_loaded`, `checkpoint_save_retries`,
  `steps_done`, `renew_ok`, `renew_failed`, `result_commits`,
  `result_duplicates`, `result_rejected`, `result_errors`, `fault_aborts`,
  `payload_rejected`, `worker_errors`) + best-effort `db` (`tasks`, active
  leases total/own-node, nodes, own node row); DB queries time out at 800 ms and
  degrade to `{ok:false,error}`.
- `POST /admin/drain` (alias `/admin/stop`) → `202 {ok:true, draining:true,
  already_draining, node_id, active_leases}`. Idempotent.

### Graceful drain (Ctrl-C or `/admin/drain`)

1. set `draining`, stop starting new workers, wake loops;
2. stop heartbeat loop, then `stop_node(node_id)` marks node + agents `OFFLINE`
   (in-flight workers keep renewing their existing leases);
3. poll loop drains in-flight workers up to `--drain-timeout-ms`, then aborts
   what remains (`drain_timeout_aborting_workers`);
4. status `STOPPED`, log `node_stopped` with counters, exit 0.

A hard kill leaves the `ACTIVE` lease row in place until DB expiry; the next
scheduler tick takes it over. No old-token writes can succeed after takeover.

## Log format

One JSON object per stderr line: `ts_ms`, `level`, `event`, `pid`, `node_id`,
`boot_id` + event fields (never the DSN). Events: `node_starting`,
`store_init_retry`, `store_ready`, `register_retry`, `node_registered`,
`node_active`, `heartbeat_*_failed`, `lease_seen`, `worker_started`,
`mark_running_ok`, `mark_running_error`, `fault_spec_detected`,
`checkpoint_loaded`, `checkpoint_load_failed`, `checkpoint_saved`,
`checkpoint_save_failed`, `step_done`, `lease_renewed`, `lease_renew_failed`,
`lease_lost`, `stale_token_rejected`, `result_committed`, `result_duplicate`,
`result_commit_error`, `task_fail_requested`, `task_failed_fenced`,
`task_fail_error`, `crash_marker_written`, `fault_abort`, `admin_drain_requested`,
`node_draining`, `node_stop_marked`, `node_offline_marked`, `node_stopped`.

## Local smoke

`smoke.ps1` + `examples/seed.rs` (smoke-only helper) run on `p3test_runtime`
only. See `SMOKE_EVIDENCE.md`; evidence in `smoke-evidence/`.

## Explicit limits

- Single-host local only; no multi-host/HA claims.
- No NATS/outbox publisher in the runtime (only p3-store writes `p3_outbox`
  rows on result commit); F22 relay is bench-owned.
- No OS sandbox/cgroup/job-object; limits are the flags above (agent slots,
  one worker per lease, payload/checkpoint/output/step/delay caps).
- No client-side retry of a lost lease; takeover is scheduler + DB authority.
- `--clock-offset-ms` is simulated and logged only (real host clock skew is
  BLOCKED by the environment audit).
