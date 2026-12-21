# 06 — Fault Injection & Recovery Evidence

**Run:** `p3docker-rc2-20261220-223800` · **Matrix result: 10 PASS / 0 FAIL / 8 NOT_RUN / 0 BLOCKED** (`PARTIAL`, `local_fault_verdict=PASS_WITH_NOT_RUN`).  
**Scope:** single Windows 11 host + Docker Desktop Linux engine; container-scoped faults. **Not** real multi-host, not real host power-off, not cross-host network partition, not 24h soak. P3 overall remains `BLOCKED`.

## 1. Matrix

| Fault ID | Scenario | Result | Recovery |
|---|---|---|---:|
| DOCKER-C01 | Scheduler-1 kill + restart while processing 140 tasks | **PASS 9/9** | 6,290 ms |
| DOCKER-C02 | Scheduler-3 stop/start with 120 tasks | **PASS 8/8** | 12,604 ms |
| DOCKER-C03 | Node-1 hard stop (`restart=no`), 24 active leases; held down through lease expiry/takeover; workflow completed; node restarted | **PASS 18/18** | 5,817 ms |
| DOCKER-C04 | Node-2 `stop -t 1`, 80 tasks; held down through takeover; restarted | **PASS 18/18** | 6,023 ms |
| DOCKER-LEASE01 | Stale-token rejection (`fault-stale`) | **PASS 9/9** | 1,243 ms |
| DOCKER-LEASE02 | 24 contenders (`fault-race`) | **PASS 7/7** | 640 ms |
| DOCKER-LEASE03 | Takeover probe with real schedulers paused | **PASS 10/10** | 1,240 ms |
| DOCKER-CHK01 | Current checkpoint of a RUNNING task corrupted; fail-closed on takeover | **PASS 19/19** | 12,845 ms |
| DOCKER-OUTBOX01 | Outbox persistence/consistency with a clearly-labelled test-side relay simulation | **PASS 10/10** | 325 ms |
| DOCKER-DUP01 | Duplicate result/effect INSERTs rejected at the DB boundary | **PASS 8/8** | 1,231 ms |
| DOCKER-NET01–04 | Network delay/loss/partition scenarios | **NOT_RUN** | — |
| DOCKER-PG01–03 | Docker end-to-end PostgreSQL restart/failover scenarios | **NOT_RUN** | — |
| DOCKER-NATS01 | Docker end-to-end NATS restart scenario | **NOT_RUN** | — |

- **8 NOT_RUN is not a pass.** `NOT_RUN` items are never counted as PASS. The fault summary is intentionally `PARTIAL`, not a full green board.
- `harness_partial=0`: the four scenarios that were harness-partial in RC.1 (C03, C04, LEASE03, CHK01) now run to completion with full checks.
- Recovery times are from the per-fault JSON (`recovered_at − injected_at` / recorded `recovery_ms`); C03/C04 recovery is measured while the stopped node is still down (kill/stop → workflow terminal), not including node restart time.

## 2. What each fix changed in RC.2

| Item | RC.1 issue | RC.2 fix |
|---|---|---|
| C03 / C04 | Killed/stopped node auto-restarted too early (or was restarted by the harness), so leases did not expire / takeover was not observed deterministically | Set `docker update --restart=no` before `kill`/`stop`; verify the node stays exited while the workflow completes; only then restore policy and restart; verify old-node/old-token effective rows are 0 and results/effects are unique with higher fencing tokens |
| LEASE03 | A real scheduler could steal the tool-level probe task | Pause all schedulers (`docker stop -t 1`, verify exited) around `fault-takeover`; resume after; check the probe task is not stolen |
| CHK01 | Race: owner restarted/advanced checkpoints while the harness corrupted a checkpoint, leaving a corrupt blob on an already-SUCCEEDED task | Stop schedulers; set owner `restart=no` and stop it; confirm the task is RUNNING with a stable current checkpoint id/version; corrupt **that current checkpoint**; start schedulers only, keep owner down → takeover loads corrupt state → fail-closed `checkpoint_corrupt` FAILED task, 0 result/effect, rejection `checkpoint_load`/`checkpoint_corrupt`, workflow FAILED; corrupt blob isolated on the FAILED task; follow-up workflow SUCCEEDED; restore owner |
| DUP01 | Check only accepted unique/PK error text | Duplicate INSERTs are rejected by `p3_fencing_rejected` triggers (non-RUNNING/terminal task guard) before PK/unique; harness accepts the actual DB rejection and requires unchanged row counts |
| OUTBOX01 | Not executed | DB-level outbox persistence/consistency + test-side relay simulation (documented as a simulation; the runtime has no relay; pending rows are not cleared) |

## 3. CHK01 expected fail-closed outcome (not an unexplained failure)

- Task: `rc2df-2249-chk01-task-001` (workflow `rc2df-2249-chk01`), `status=FAILED`, `last_error=checkpoint_corrupt`, attempt 2, fencing token 461.
- 17 checkpoints (v1..v17); checkpoint v17 blob content was corrupted in place. On takeover, loading failed the digest check and the executor returned fail-closed.
- **0 results, 0 effects** for this task; rejection `operation=checkpoint_load`, `reason=checkpoint_corrupt`, `task_status=RUNNING` → workflow status FAILED; follow-up workflow `rc2df-2249-chk01-followup` SUCCEEDED.
- Corrupt blob count in the export = **1**, on this FAILED task only; **0 corrupt blobs on SUCCEEDED tasks**. The verifier and public checker both allow exactly this expected case; any additional FAILED task / corrupt SUCCEEDED blob fails verification.
- RC.1's earlier anomaly (a corrupt blob on an already-SUCCEEDED task) is **not** repeated here; its evidence is preserved read-only under `p3-docker-rc2/artifacts/rc1-preservation/` (`ANOMALY.md`) and not deleted.

## 4. Transparent harness corrections

- Initial full fault run in RC.2: 8 PASS / 2 FAIL. Both failures were harness-check issues, not product failures:
  - CHK01 isolation SQL returned null due to a quoting bug; re-evaluated read-only on the same DB state → 19/19. Product checks had already passed in-run; the corrupt blob was on the FAILED task.
  - DUP01 harness regex expected unique-violation text; actual DB rejection came from the fencing trigger (`p3_fencing_rejected`). Re-evaluated same raw outputs → 8/8; row counts unchanged.
- Raw original outputs before re-evaluation and the read-only recheck evidence are preserved (`raw/before-recheck-*`, `raw/run-console.log`, `summary.json.harness_corrections`). No assertions were lowered and no DB state was modified by the recheck.
- Separate tamper-suite harness correction (27/30 → 30/30) is described in [docs/04-VERIFICATION.md](04-VERIFICATION.md); raw logs preserved.

## 5. External evidence (not counted in the 18-item PASS count)

| Source | Result | Notes |
|---|---|---|
| `fault-extra` deterministic node stop | **8/8**, recovery **6,119 ms**, 12 takeovers | node-1 held down (`restart=no`+kill) while owning 12 leases; results completed on another node; 120 other-node checkpoints; old node restarted healthy; no old-token/duplicate effective rows |
| Isolated same-host PostgreSQL lab | **10/10**, promotion RTO **644 ms**, fencing 10→20, sync resume 199 ms | Primary + standby containers; sync streaming; standby stop blocks writes; manual promotion; **carried from RC.1 same images/config; not rerun in RC.2** |
| Isolated NATS lab | **25/25**, leader failover **334 ms**, rejoin **2,920 ms** | R3, message retention, consumer recovery, dedupe/redelivery; **carried from RC.1; not rerun in RC.2; NATS is not in the fenced result path** |
| Backup/restore | PASS (16 tables; 0 count mismatch; 12 triggers; protected-name guard) | carried from RC.1 lab; logical dump only, no PITR |
| Netfault sidecar self-test | PASS (delay 300±80 ms, loss, one-way drop/restore) | carried; test-only image |
| RC.1 CHK01 anomaly | preserved read-only | not deleted; not RC.2 evidence |

These are **supplemental** and do not change the Docker matrix counts. In particular, Docker end-to-end PG/NATS restart and network-fault scenarios remain NOT_RUN.

## 6. How to run

```powershell
# Clean stack after core/scale recommended; core phase = C01–C04, LEASE01–03, CHK01, OUTBOX01, DUP01
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId <run-id> -Prefix local -SkipBuild

# Deterministic node stop/takeover evidence (adds fault-extra.json to the run dir)
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId <run-id>
```

- The suite runs against the already-deployed `p3docker` stack. It restarts nodes/schedulers and restores policies at the end; verify health afterwards.
- Do not run fault injection concurrently with core/scale/soak or another acceptance run. Do not run CHK01 twice on the same acceptance DB (it would leave a second FAILED task and fail the expected-case check).
- Outputs: `p3-docker-rc2/artifacts/faults/<run-id>/{summary.json,summary.md,faults/,raw/,db/,external/,checksums.sha256}`. Use a new run id for your runs; do not overwrite accepted evidence.
- `-Phase all` includes network/PG/NATS cases (NET/PG/NATS). RC.2's accepted run used `-Phase core`; the other cases are NOT_RUN in the matrix. If you run them, record your own results honestly; they are not RC.2 acceptance evidence.

## 7. Interpretation boundaries

- **Single host only.** Containers share a kernel/disk; a host power-off, kernel panic, disk loss, Docker engine restart, or cross-host partition is not simulated. Real multi-host is out of scope and P3 overall remains BLOCKED.
- **No production HA / RPO/RTO SLA.** PG/NATS same-host labs and manual promotion only; no automatic failover or DSN cutover.
- **NOT_RUN is not PASS.** Do not describe the 18-item matrix as fully passed; 10/18 executed, 8 NOT_RUN.
- **Short soak ≠ 24h.** See [docs/05-PERFORMANCE.md](05-PERFORMANCE.md) and [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
