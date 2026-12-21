# p3-node / p3-scheduler local smoke evidence

**Label: `LOCAL_MULTI_PROCESS` — single Windows host, loopback PostgreSQL
(WSL2 PG 12 @ 127.0.0.1:55432), database `p3test_runtime` only.**
This is not multi-host, not HA, not a 24h soak. P1/P2 databases and
`p3swarm` were not touched.

- Date: 2026-12-20 (Asia/Shanghai), after the p3-store TTL/offline-ms bind fixes.
- Command: `pwsh -NoProfile -File p3/crates/p3-node/smoke.ps1` (from repo root or anywhere).
- Result: **33 passed, 0 failed** (`smoke-evidence/smoke-summary.json`, `checks`).
- Evidence directory: `p3/crates/p3-node/smoke-evidence/`
  - `smoke-summary.json` — all checks, timestamps, final DB summary, marker content, old-token probe
  - `sched-1.log`, `node-a1.log`, `sched-2.log`, `node-a2.log`, `node-b2.log`,
    `sched-race-a.log`, `sched-race-b.log`, `sched-race-c.log`,
    `node-race-c.log`, `node-race-d.log` — full JSON-lines stderr logs
  - `fault_markers/task-smoke-f07.json` — crash hook marker
- Helper binary: `p3/crates/p3-node/examples/seed.rs` → `target/debug/examples/seed.exe`
  (`reset`, `workflow`, `many`, `oldtoken`, `show`, `verify`, `summary`;
  only usable against `p3test*` because `reset_database` refuses others).

## Scenario A — basic checkpointed chain

1 scheduler (`sched-smoke-1`, tick 40 ms, TTL 3000 ms) + 1 node
(`node-smoke-a`, 4 agents, poll 50 ms, renew 400 ms); 1 task `task-smoke-basic`
(`steps=4`, `step_delay_ms=80`), workflow `wf-smoke-basic`.

Observed (checks A.*):
- task SUCCEEDED, `attempt=1`, 4 checkpoints, 1 result, result token == task token;
- independent recomputation: `p3_core::execute_pure(task_id, payload)` equals
  the stored output and `output_digest` (`verify`: `{"bad":0,"ok":1,"results":1,"tasks":1}`);
- node `/health` + `/stats`: `result_commits>=1`, `checkpoint_saved==4`;
- `/admin/drain` on both: node and scheduler exit 0 (`node_stopped` counters
  show `completed=1`, `checkpoint_saved=4`, `renew_ok>=1`);
- workflow finalized `SUCCEEDED`.

## Scenario B — crash at step 2, marker + real abort, takeover resume, old-token rejection

Task `task-smoke-f07` (`steps=5`, `step_delay_ms=100`,
`fault={"crash_before_checkpoint_step":2}`), workflow `wf-smoke-f07`.
Shared `--fault-marker-dir smoke-evidence/fault_markers`; scheduler
`--node-offline-ms 1500 --lease-ttl-2500`; node-a2 TTL 2500 ms, renew 400 ms;
node-b2 joins after the abort.

Observed (checks B.*):
- marker written before abort:
  `{"fault":"crash_before_checkpoint_step","task_id":"task-smoke-f07","step":2,"node_id":"node-smoke-a2","boot_id":"...","pid":3488}`;
- node-a2 exited abnormally (nonzero exit code) after `crash_marker_written` + `fault_abort` logs;
- at crash: `attempt=1`, checkpoint version 1 persisted (saved by node-a2, token 2),
  no result; lease still ACTIVE (expires by DB clock);
- node-b2 takeover: `attempt=2`, event `TAKEOVER`, new token 3 > old token 2,
  resumed from checkpoint 1 (`checkpoint_loaded` … `step=1`), saved versions 2..5,
  result owned by `node-smoke-b2`; exactly 1 result for the task;
- old-token replay (captured old `lease_id`/token/agent/node →
  `commit_result_fenced` with a forged output):
  `rejected is_lease_lost=true is_fencing_rejected=true reason=stale_fencing_token`
  (`existing result token=3 ... caller token=2 ...`), a `result_commit`
  rejection row recorded, still one result for the task and no new effect;
- independent recompute: `verify {"bad":0,"ok":2,"results":2,"tasks":2}`.

## Scenario C — scheduler race, scheduler kill/restart, nodes keep renewing

Workflow `wf-smoke-race`: 16 tasks `race-000..race-015` (`steps=6`,
`step_delay_ms=100`). Two schedulers started together (`sched-race-a`,
`sched-race-b`, tick 20 ms, claim batch 16, TTL 2500 ms), two nodes
(`node-race-c`, `node-race-d`, 8 agents each, TTL 2500 ms, renew 400 ms).
After 700 ms both schedulers were hard-killed (`Stop-Process -Force`); nodes kept
renewing their leases; after 1.1 s a third scheduler (`sched-race-c`) started.

Observed (checks C.*):
- results at scheduler kill = 2; all 18 tasks (2 prior + 16 race) SUCCEEDED,
  18 results, 16 unique race results, every race task `attempt=1` (no duplicate
  effective result, no unnecessary takeover);
- checkpoint total = 105 (4 + 5 + 16×6);
- `p3_rejections` contains `acquire:lease_held` rows (scheduler race conflicts
  recorded by the store and logged as `claim_conflict`);
- independent recompute: `verify {"bad":0,"ok":18,"results":18,"tasks":18}`.

## Notes / limits of this smoke

- This smoke does not exercise: lease expiry while a node process is suspended
  (F03), corrupt blob (F08), executor-version mismatch (F10), clock-offset
  cases (F14/F15), NATS/outbox relay (F22), scale/soak. Those are covered by
  p3-tests / p3-bench / p3-netlab and p3-verify; this smoke is the runtime
  end-to-end evidence for checkpointing, crash markers + takeover + old-token
  rejection, scheduler race/kill/restart.
- `crash_after_load` and `crash_after_checkpoint_step` share the same code path
  as the exercised hooks (unit-tested in `src/fault.rs` / `src/worker.rs`), but
  only `crash_before_checkpoint_step` is exercised end-to-end in this script.
- Store bugs found during this smoke and fixed by store-dev/lead: TTL bind in
  `acquire_lease`/`renew_lease` and `offline_ms` bind in `mark_stale_nodes`
  (i64 vs `double precision`); binary must be rebuilt after those fixes.
