# P3 Docker fault suite — p3docker-rc2-20261220-223800

- Phase: `core`; started: 2026-12-20T14:49:10.074Z; finished: 2026-12-20T14:51:15.228Z; duration: 125158 ms
- Environment: single host + Docker Desktop Linux engine; **NOT multi-host**, **NOT a real network partition**, **NOT host power-off**.
- Counts: **PASS 8** / FAIL 2 / NOT_RUN 8 / BLOCKED 0 (total 18)

| ID | Status | Class | Recovery ms | Checks | Name |
|---|---|---|---|---|---|
| DOCKER-C01 | **PASS** | DOCKER_CONTAINER | 6290 | 9/9 | scheduler-1 SIGKILL during active workload -> auto-restart -> workflow completes |
| DOCKER-C02 | **PASS** | DOCKER_CONTAINER | 12604 | 8/8 | scheduler-3 graceful stop/start during active workload -> workflow completes |
| DOCKER-C03 | **PASS** | DOCKER_CONTAINER | 5817 | 18/18 | node-1 hard kill (auto-restart disabled) mid-workload; node held DOWN until lease expiry + takeover + checkpoint resume + workflow completion; then restart -> no old-token effective rows, unique results |
| DOCKER-C04 | **PASS** | DOCKER_CONTAINER | 6023 | 18/18 | node-2 graceful stop (docker stop -t 1, no auto-restart) mid-workload; held DOWN until lease expiry + takeover + workflow completion; then restart -> no old-token effective rows, unique results |
| DOCKER-LEASE01 | **PASS** | DOCKER_CONTAINER | 1243 | 9/9 | stale lease takeover: old fencing token result/effect attempts rejected; new owner commits; no old-token effective rows |
| DOCKER-LEASE02 | **PASS** | DOCKER_CONTAINER | 640 | 7/7 | concurrent lease acquire race (24 contenders): exactly one winner, monotonic tokens, one result/effect |
| DOCKER-LEASE03 | **PASS** | DOCKER_CONTAINER | 1240 | 10/10 | lease expiry + takeover: checkpoint loaded, chain resumed and committed; old-token checkpoint save rejected (schedulers paused around the probe) |
| DOCKER-CHK01 | **FAIL** | DOCKER_CONTAINER | 12845 | 18/19 | checkpoint corruption fail-closed (deterministic): schedulers paused; task RUNNING on current checkpoint; owner restart=no + stopped; CURRENT checkpoint corrupted; takeover by another node fails closed checkpoint_corrupt -> task FAILED, 0 result/effect; owner kept DOWN through takeover; corrupt blob isolated |
| DOCKER-OUTBOX01 | **PASS** | DOCKER_CONTAINER | 325 | 10/10 | outbox pending/published audit + simulated relay: crash-before-ack then redelivery, no row loss/dup |
| DOCKER-DUP01 | **FAIL** | DOCKER_CONTAINER | 1231 | 6/8 | duplicate result/effect/outbox attempts rejected by DB idempotency constraints; second relay pass is a no-op; completed task refused by race probe |
| DOCKER-NET01 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET01 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NET02 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET02 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NET03 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET03 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NET04 | **NOT_RUN** | NETWORK | — | 0/0 | scenario NET04 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-PG01 | **NOT_RUN** | HA_POSTGRES | — | 0/0 | scenario PG01 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-PG02 | **NOT_RUN** | HA_POSTGRES | — | 0/0 | scenario PG02 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-PG03 | **NOT_RUN** | HA_POSTGRES | — | 0/0 | scenario PG03 NOT_RUN in this run (not selected by phase 'core') |
| DOCKER-NATS01 | **NOT_RUN** | HA_NATS | — | 0/0 | scenario NATS01 NOT_RUN in this run (not selected by phase 'core') |

Coverage: executed 10/18 IDs (C01, C02, C03, C04, LEASE01, LEASE02, LEASE03, CHK01, OUTBOX01, DUP01); NOT_RUN 8/18 (NET01, NET02, NET03, NET04, PG01, PG02, PG03, NATS01). PASS counts only cover executed scenarios.

## Limitations
- Single-host Docker multi-container deployment: NOT real multi-host, NOT host power-off, NOT a real cross-host network partition.
- PostgreSQL primary/standby and NATS 3-node cluster are same-host LOCAL_LAB only. Promotion/app failover is NOT_RUN (DOCKER-PG03). In this RC.2 run the PG/NATS fault IDs were NOT_RUN by the fault suite and rely on external RC.2 lab evidence referenced under external/.
- DOCKER-NET01..NET04 were NOT_RUN in this RC.2 fault run (NET optional/timebox); no network-impairment or partition claim is made from this run.
- 24h reliability soak is NOT_RUN in this suite (short workload faults only).
- P3 runtime has no outbox publisher and no NATS consumer; outbox relay and duplicate-delivery checks are bench-style SQL simulations / DB constraint tests. NATS JetStream message-preservation across node kill is NOT_RUN in Docker (see DOCKER-NATS01).
- No DB rows are deleted/truncated by this suite; the only intentional non-success task outcome is the checkpoint-corruption fail-closed task in DOCKER-CHK01 (unique workflow). The DOCKER-PG02 write-availability probe inserts and deletes one unique p3_run_meta key (not executed in a core-only run).

Evidence: `faults/<ID>.json` (per-fault), `raw/` (tool JSON, docker logs/inspect, probes), `db/` (before/after snapshots; `db/final-export` = p3-docker-tools export), `checksums.sha256`.

External evidence (not merged into this run's PASS counts): `external/external-evidence.json` + `external/README.md` (lead container core suite, lead fault-extra, PG/NATS same-host labs, backup/restore, RC.1 CHK01 anomaly retained untouched under `p3-docker/artifacts/faults/p3docker-rc-20261220-192940`).