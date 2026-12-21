# P3 Docker fault suite — p3docker-rc2-20261220-223800

- Phase: `core`; started: 2026-12-20T14:49:10.074Z; finished: 2026-12-20T14:51:15.228Z; duration: 125158 ms
- Environment: single host + Docker Desktop Linux engine; **NOT multi-host**, **NOT a real network partition**, **NOT host power-off**.
- Counts: **PASS 10** / FAIL 0 / NOT_RUN 8 / BLOCKED 0 (total 18)
- Harness corrections applied post-run (no DB writes, no assertions lowered): CHK01 isolation-SQL quote typo; DUP01 duplicate-INSERT guard message. See `harness_corrections` in summary.json + `raw/*-recheck.json`; originals kept as `raw/before-recheck-*` / `raw/run-console.log`.

| ID | Status | Class | Recovery ms | Checks | Name |
|---|---|---|---|---|---|
| DOCKER-C01 | **PASS** | DOCKER_CONTAINER | 6290 | 9/9 | scheduler-1 SIGKILL during active workload -> auto-restart -> workflow completes |
| DOCKER-C02 | **PASS** | DOCKER_CONTAINER | 12604 | 8/8 | scheduler-3 graceful stop/start during active workload -> workflow completes |
| DOCKER-C03 | **PASS** | DOCKER_CONTAINER | 5817 | 18/18 | node-1 hard kill (auto-restart disabled) mid-workload; node held DOWN until lease expiry + takeover + checkpoint resume + workflow completion; then restart -> no old-token effective rows, unique results |
| DOCKER-C04 | **PASS** | DOCKER_CONTAINER | 6023 | 18/18 | node-2 graceful stop (docker stop -t 1, no auto-restart) mid-workload; held DOWN until lease expiry + takeover + workflow completion; then restart -> no old-token effective rows, unique results |
| DOCKER-LEASE01 | **PASS** | DOCKER_CONTAINER | 1243 | 9/9 | stale lease takeover: old fencing token result/effect attempts rejected; new owner commits; no old-token effective rows |
| DOCKER-LEASE02 | **PASS** | DOCKER_CONTAINER | 640 | 7/7 | concurrent lease acquire race (24 contenders): exactly one winner, monotonic tokens, one result/effect |
| DOCKER-LEASE03 | **PASS** | DOCKER_CONTAINER | 1240 | 10/10 | lease expiry + takeover: checkpoint loaded, chain resumed and committed; old-token checkpoint save rejected (schedulers paused around the probe) |
| DOCKER-CHK01 | **PASS** | DOCKER_CONTAINER | 12845 | 19/19 | checkpoint corruption fail-closed (deterministic): schedulers paused; task RUNNING on current checkpoint; owner restart=no + stopped; CURRENT checkpoint corrupted; takeover by another node fails closed checkpoint_corrupt -> task FAILED, 0 result/effect; owner kept DOWN through takeover; corrupt blob isolated |
| DOCKER-OUTBOX01 | **PASS** | DOCKER_CONTAINER | 325 | 10/10 | outbox pending/published audit + simulated relay: crash-before-ack then redelivery, no row loss/dup |
| DOCKER-DUP01 | **PASS** | DOCKER_CONTAINER | 1231 | 8/8 | duplicate result/effect/outbox attempts rejected by DB idempotency constraints; second relay pass is a no-op; completed task refused by race probe |
| DOCKER-NET01 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET01 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NET02 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET02 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NET03 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET03 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NET04 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET04 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-PG01 | **NOT_RUN** | HA_POSTGRES | — | 0/0 | scenario PG01 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-PG02 | **NOT_RUN** | HA_POSTGRES | — | 0/0 | scenario PG02 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-PG03 | **NOT_RUN** | HA_POSTGRES | — | 0/0 | scenario PG03 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NATS01 | **NOT_RUN** | HA_NATS | — | 0/0 | scenario NATS01 NOT_RUN in this run (not selected by phase 'core') |

- Executed: C01, C02, C03, C04, LEASE01, LEASE02, LEASE03, CHK01, OUTBOX01, DUP01
- NOT_RUN: NET01, NET02, NET03, NET04, PG01, PG02, PG03, NATS01 — recorded for full 18-ID coverage; not claimed as verified by this run; external evidence referenced under `external/`.

## Harness-only post-run corrections
- **DOCKER-CHK01** (FAIL 18/19 -> PASS): stray-quote typo in read-only isolation SQL -> null result. corrected SQL; re-evaluated read-only against the same DB state; all 19 checks now pass (18 were already pass in the original run; fail-closed evidence all present). Artifacts: raw/DOCKER-CHK01-isolation-recheck.json, raw/DOCKER-CHK01-corrupt-isolation.json, raw/before-recheck-DOCKER-CHK01-corrupt-isolation.json.
- **DOCKER-DUP01** (FAIL 6/8 -> PASS): duplicate INSERTs were rejected at DB boundary by p3_result_fence_guard / p3_effect_fence_guard (p3_fencing_rejected, terminal task) before PK/unique; harness regex accepted only duplicate-key/unique. re-evaluated the same raw INSERT outputs: exit=1 + DB trigger rejection + unchanged row counts 10/10/11 -> 10/10/11. Artifacts: raw/DOCKER-DUP01-recheck.json, raw/DOCKER-DUP01-dup-result.txt, raw/DOCKER-DUP01-dup-effect.txt.
- **DOCKER-C03 / DOCKER-C04** metadata only: recovery_ms (kill/stop -> workflow terminal with node held DOWN) did not equal recovered_at-injected_at because recovered_at was sampled after the later restart+health+validate phase. recovered_at set to injected_at + recovery_ms (C03=5817ms, C04=6023ms); recovery_ms, checks, before/after counts and DB rows unchanged. Artifacts: .
- No DB rows were written during recheck; as-run console retained at `raw/run-console.log`; original fault records under `raw/before-recheck-DOCKER-CHK01.json` / `raw/before-recheck-DOCKER-DUP01.json`.

## Known harness issues
- Initial harness results were CHK01 18/19 and DUP01 6/8; both were HARNESS check-logic bugs, not product failures. CHK01: a stray-quote typo in the read-only corruption-isolation SQL made the query return null; it was fixed and re-evaluated read-only against the same unchanged DB state, and all 19 checks now pass. DUP01: duplicate result/effect INSERTs were in fact rejected at the DB boundary by the p3_result_fence_guard / p3_effect_fence_guard triggers (p3_fencing_rejected, task already SUCCEEDED) before the PK/unique constraint; the harness regex only accepted duplicate-key/unique messages; the same raw INSERT outputs were re-evaluated and all 8 checks now pass.
- C03/C04 metadata correction: recovered_at was sampled after the restart+health+validate phase (~5.6 s after the workflow had already completed while the node was held DOWN) while recovery_ms correctly measured kill/stop -> workflow terminal. recovered_at is now injected_at + recovery_ms (C03=5817 ms, C04=6023 ms); recovery_ms, checks, before/after snapshots and DB rows are unchanged.
- No DB rows were written, updated or deleted during re-evaluation; no product assertion was lowered or removed. Originals are preserved as raw/before-recheck-*.json and raw/run-console.log; per-fault recheck objects and raw/*-recheck.json record the corrected queries/derivations. The script fixes are in scripts/fault-suite.ps1 (CHK01 isolation SQL quote + error capture; DUP01 guard-aware rejection check; C03/C04 recovered_at = injected_at + recovery_ms).

## Limitations
- Single-host Docker multi-container deployment: NOT real multi-host, NOT host power-off, NOT a real cross-host network partition.
- PostgreSQL primary/standby and NATS 3-node cluster are same-host LOCAL_LAB only. Promotion/app failover is NOT_RUN (DOCKER-PG03). In this RC.2 run the PG/NATS fault IDs were NOT_RUN by the fault suite and rely on external RC.2 lab evidence referenced under external/.
- DOCKER-NET01..NET04 were NOT_RUN in this RC.2 fault run (NET optional/timebox); no network-impairment or partition claim is made from this run.
- 24h reliability soak is NOT_RUN in this suite (short workload faults only).
- P3 runtime has no outbox publisher and no NATS consumer; outbox relay and duplicate-delivery checks are bench-style SQL simulations / DB constraint tests. NATS JetStream message-preservation across node kill is NOT_RUN in Docker (see DOCKER-NATS01).
- No DB rows are deleted/truncated by this suite; the only intentional non-success task outcome is the checkpoint-corruption fail-closed task in DOCKER-CHK01 (unique workflow). The DOCKER-PG02 write-availability probe inserts and deletes one unique p3_run_meta key (not executed in a core-only run).
- Harness-only post-run re-evaluation (see harness_corrections / known_harness_issues): CHK01 isolation-SQL quote typo and DUP01 duplicate-INSERT guard-message regex were fixed and re-evaluated read-only from the same DB state/raw outputs; no DB writes, no assertions lowered, originals preserved under raw/before-recheck-*.

Evidence: `faults/<ID>.json` (per-fault), `raw/` (tool JSON, docker logs/inspect, probes), `db/` (before/after snapshots; `db/final-export` = p3-docker-tools export), `checksums.sha256`.

## External evidence references (not merged into PASS counts)

Collected under `external/` (`external-evidence.json` + `README.md`, with SHA-256 of copies). **References only; NOT counted in this run's PASS totals and not included in `counts`.**

| Ref | Kind | Status | checks | Copy |
|---|---|---|---|---|
| EXTERNAL-LEAD-CORE-SUITE | lead_container_core_suite | PASS_EXTERNAL | 52/52 | `external/lead-core-suite/core.json` |
| EXTERNAL-LAB-NATS-LAB-SUMMARY | same_host_lab | PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1 | 25/25 | `external/labs/pg-nats-lab/nats-lab-summary.json` |
| EXTERNAL-LAB-PG-BACKUP-RESTORE-SUMMARY | same_host_lab | PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1 | 6/6 | `external/labs/pg-nats-lab/pg-backup-restore-summary.json` |
| EXTERNAL-LAB-PG-ISOLATED-LAB-SUMMARY | same_host_lab | PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1 | 10/10 | `external/labs/pg-nats-lab/pg-isolated-lab-summary.json` |
| EXTERNAL-LEAD-SCALE-SOAK-SCALE | lead_scale_soak | REFERENCE_ONLY | 7/8 | `external/lead-scale-soak/scale.json` |
| EXTERNAL-SECURITY-AUDIT | security_audit | REFERENCE_ONLY | 14/20 | `external/security/summary.json` |
| EXTERNAL-RC1-CHK01-ANOMALY | rc1_anomaly_retention | RETROSPECTIVE_ANOMALY | — | `external/rc1-chk01-anomaly/summary.json` |

RC.1 anomaly evidence (run `p3docker-rc-20261220-192940`) retained untouched: True (checksums ok 111/111); read-only copies under `external/rc1-chk01-anomaly/`.
