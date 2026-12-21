# 02 — Operations Guide

**Applies to:** `0.3.0-docker-rc.2` · single-host Docker multi-container research/development RC.  
For install and environment setup, start with [docs/01-DEPLOYMENT.md](01-DEPLOYMENT.md).

## 1. Daily commands

Run from the repository root (`p3-docker-rc2/` is the runtime directory).

```powershell
# Status and DB summary
pwsh -File p3-docker-rc2/scripts/health.ps1
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180 -Out health.json

# Compose status (after .env exists)
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml ps

# Logs (json-file driver; capped at 10 MB × 3 per container)
docker logs --tail 100 p3docker-db-primary
docker logs --tail 100 p3docker-scheduler-1
docker logs --tail 100 p3docker-node-1
```

The database, NATS and admin endpoints are container-internal. Use `docker exec`, the one-shot `p3-tools` container, or scripts; do not expect host-published ports.

```bash
# DB summary directly (example)
docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc \
  "SELECT status, count(*) FROM p3_tasks GROUP BY status ORDER BY status;"

# one-shot tools container (example: validate a workflow)
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml \
  --profile tools run --rm --no-deps -T p3-tools validate --workflow <workflow-id>
```

## 2. Start / stop / restart

| Action | Command |
|---|---|
| Start (build if needed) and wait | `pwsh -File p3-docker-rc2/scripts/deploy.ps1 -Wait` or `bash p3-docker-rc2/scripts/deploy.sh` |
| Stop, keep data | `pwsh -File p3-docker-rc2/scripts/stop.ps1` or `bash p3-docker-rc2/scripts/stop.sh` |
| Start again on existing data | `pwsh -File p3-docker-rc2/scripts/deploy.ps1 -NoBuild -Wait` |
| Destructive reset (only `p3docker` volumes) | `bash p3-docker-rc2/scripts/stop.sh --volumes` / `pwsh -File p3-docker-rc2/scripts/stop.ps1 -Volumes` |
| Restart one container | `docker restart p3docker-scheduler-1` (for fault tests use the scripts; for maintenance prefer `/admin/drain` on nodes/schedulers) |

`docker stop` is not a graceful drain by default: nodes/schedulers handle SIGINT and `POST /admin/drain`; otherwise in-flight work is recovered through lease expiry, takeover and checkpoint resume. Fault-suite stop/start scenarios therefore exercise crash-like interruption + recovery. Archive evidence before a destructive reset.

## 3. Scaling

Agent count is set per node (`P3_NODE_AGENTS`); the four node containers are recreated by the scale suite:

| Target | Per-node agents | Compose override | Typical claim batch | TTL used by scale run |
|---:|---:|---|---:|---:|
| 100 | 25 | default | 100 | 30 s |
| 300 | 75 | `P3_NODE_AGENTS=75` | 300 | 30 s |
| 1,000 | 250 | `P3_NODE_AGENTS=250` | 1,000 | 30 s |

```powershell
# Automated scale run: recreates nodes/schedulers as needed, runs 100/300/1000, restores 3 schedulers
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase scale -RunId <run-id> -SoakSeconds 0
```

The scale phase deliberately uses a **single scheduler**, `claim_batch=n`, and a **30 s TTL**; this is tuning, not the general default. Core and lease-fault evidence uses **3 schedulers + 3 s TTL**. A 3 s TTL scale attempt reached 964/1000 and is not the acceptance result. Scale numbers are single-host short bursts, not capacity guarantees.

After a scale run, the stack is back to three schedulers and 1,000 agents (four nodes × 250). To return to the default 100-agent stack, recreate the node containers with `P3_NODE_AGENTS=25` or perform a clean reset.

## 4. Short stability runs

```powershell
pwsh -File p3-docker-rc2/tests/soak-rc2.ps1 -RunId <run-id> -SoakSeconds 660
```

- Continuous batches of 12 tasks, periodic node/scheduler container restarts, CPU/memory samples in `artifacts/docker-run/<run-id>/soak-samples.jsonl`, final validation and DB counts merged into `scale.json.short_soak` plus `soak.json`.
- Must be run on a stack with the scale topology (1,000 agents, 3 schedulers) for comparable results; 660 s is the RC.2 acceptance duration (10–30 min window). **NOT 24 hours.**
- RC.2 result: 50 batches / 600 tasks all succeeded / 5 restarts / 51 samples / 12.4 min total. See [docs/05-PERFORMANCE.md](05-PERFORMANCE.md).

## 5. Fault injection

```powershell
# Core fault matrix (C01–C04, LEASE01–03, CHK01, OUTBOX01, DUP01)
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId <run-id> -Prefix local -SkipBuild
# Additional deterministic node-stop evidence
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId <run-id>
```

- Fault scripts orchestrate from the host with Docker CLI; no `docker.sock` in application containers.
- They stop/kill/restart containers, pause schedulers for deterministic lease probes, corrupt the current checkpoint of a RUNNING task for CHK01, and restore the stack. Run them on a stack you can afford to disturb; do not run them concurrently with scale/soak or the acceptance core suite.
- Results go to `p3-docker-rc2/artifacts/faults/<run-id>/`; the extra node-stop goes to `artifacts/docker-run/<run-id>/fault-extra.json`.
- RC.2 matrix: **10 PASS / 0 FAIL / 8 NOT_RUN** (NET01–04, PG01–03, NATS01 NOT_RUN). See [docs/06-FAULT-TESTING.md](06-FAULT-TESTING.md).

## 6. Security audit

```powershell
pwsh -File p3-docker-rc2/scripts/security-audit.ps1 -RunId <run-id> -SkipTrivy
```

- Read-only host-side audit: container user/privilege/caps/rootfs/limits/ports/network/volumes, image history/config, repo/log secret scans, DB roles, TLS static checks, P3 limits, health.
- Writes `p3-docker-rc2/artifacts/security/<run-id>/summary.json`, `security-report.md`, and redacted `raw/`.
- Run it after moving `.env` out of the workspace if you want `env_file_present=false` in the summary (as in RC.2 final audit). It reads `.env` values for exact-secret scanning when present; never commit the raw output.
- RC.2 result: **PASS_WITH_FINDINGS** — 16 VERIFIED / 2 STATIC_ONLY / 1 NOT_VERIFIED / 1 FINDING / 0 FAIL. Trivy CVE scan is **not** integrated in this script (`-SkipTrivy` used; vuln DB unavailable). See [docs/07-SECURITY.md](07-SECURITY.md).

## 7. Backup and restore (logical, scratch-verified)

The provided helpers run `pg_dump`/`pg_restore` from inside the containers and never print DB passwords:

```bash
# Backup: default output under p3-docker-rc2/artifacts/pg-nats-lab/backups/
bash p3-docker-rc2/scripts/pg_backup.sh --container p3docker-db-primary --db p3swarm --label local-before-reset

# Restore verification: restores ONLY into a fresh scratch database (default p3swarm_restore_verify),
# refuses protected names (p3swarm, p1swarm, p2swarm, ...), compares table row counts, then drops scratch DB.
bash p3-docker-rc2/scripts/pg_restore.sh <backup.dump> --container p3docker-db-primary
```

- Backups are logical dumps, not PITR/WAL archiving. No production RPO/RTO SLA.
- `pg_restore.sh` will not restore over the live `p3swarm` database; verify in a scratch DB first.
- RC.1 lab backup/restore passed (16 tables; 0 count mismatch; 12 triggers; protected-name guard). Not rerun in RC.2; carried as supplemental evidence.

## 8. PostgreSQL standby promotion (manual, lab only)

The primary and standby are same-host containers with synchronous streaming replication. Promotion is **manual**:

```bash
docker exec -u root p3docker-db-standby /usr/local/bin/pg-promote-standby.sh
```

- The old primary **must stay stopped** (or be re-cloned as a standby) to avoid split-brain.
- Compose DNS `p3-postgres-primary` does **not** automatically follow the promoted standby; the operator must switch the application DSN, and no automatic client failover is claimed.
- After promotion, `synchronous_standby_names` is reset (async) until a new standby is configured — RPO is no longer guarded by a synchronous standby.
- Lab evidence: promotion RTO 644 ms, fencing 10→20, same-host only. Not production HA. See [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).

## 9. NATS operations (auxiliary)

- Three `p3docker-nats-1..3` containers run NATS 2.15.4 JetStream as a same-host cluster. Monitor ports are container-internal; use `docker exec` for `nats`/monitoring checks.
- NATS is **not in the fenced result path**. P3 runtime has no NATS publisher/consumer, and there is no runtime Outbox→NATS relay. Outbox rows remain DB-internal; pending rows are not cleared; no delivery guarantee.
- Same-host NATS lab evidence (carried from RC.1, not rerun in RC.2): 25/25, leader failover 334 ms, rejoin 2,920 ms, dedupe/redelivery. Not a production HA SLA.

## 10. Logs, evidence retention, and upgrade notes

- Container logs: Docker `json-file`, max 10 MB × 3 per container. Application logs are structured JSON on stdout.
- Evidence: never overwrite `p3-docker-rc2/artifacts/` acceptance data with new runs; use new run ids. Archive copies before destructive resets.
- `stop` preserves volumes; `stop --volumes` / `-Volumes` is destructive and only affects this project's volumes.
- RC.2 uses fresh `p3rc2-*` volumes; RC.1 `p3-*` volumes can remain side by side and are not reused.
- This is a release candidate, not a stable 1.0: expect schema/deploy changes in future versions. Back up logical data before upgrading. See [RELEASE_NOTES.md](../RELEASE_NOTES.md) and [ROADMAP.md](../ROADMAP.md).
