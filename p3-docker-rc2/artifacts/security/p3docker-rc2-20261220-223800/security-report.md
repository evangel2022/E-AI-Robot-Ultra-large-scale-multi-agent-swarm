# P3 Docker security audit — p3docker-rc2-20261220-223800

- Generated: 2026-12-20T15:14:00.162Z; host: <acceptance-host>; overall: **PASS_WITH_FINDINGS**
- Checks: **VERIFIED 16** / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0 (total 20)

| ID | Category | Status | Check | Detail |
|---|---|---|---|---|
| SEC-C01 | container | **VERIFIED** | all p3docker containers run service processes as non-root | containers=12; non-root service procs=12; runtime/nats uid via exec id -u; PG server processes run as postgres after root entrypoint; exceptions= |
| SEC-C02 | container | **VERIFIED** | no container is privileged | privileged=true count=0/12 |
| SEC-C03 | container | **VERIFIED** | cap_drop ALL for runtime + NATS containers; PG only keeps entrypoint-required caps | cap_drop ALL missing: ; NET_ADMIN on services: 0; cap_add: p3docker-db-primary: CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_FOWNER,CAP_SETGID,CAP_SETUID / p3docker-db-standby: CAP_CHOWN,CAP_DAC_OVERRIDE,CAP_FOWNER,CAP_SETGID,CAP_SETUID |
| SEC-C04 | container | **VERIFIED** | no-new-privileges:true on every p3docker container | missing count=0/12 |
| SEC-C05 | container | **VERIFIED** | read-only rootfs for runtime (node/scheduler) containers; writable only where data lives | read_only: p3docker-scheduler-1,p3docker-scheduler-2,p3docker-scheduler-3,p3docker-node-1,p3docker-node-2,p3docker-node-3,p3docker-node-4; writable (PG/NATS data + tmpfs): p3docker-db-primary,p3docker-db-standby,p3docker-nats-1,p3docker-nats-2,p3docker-nats-3 |
| SEC-C06 | container | **VERIFIED** | CPU and memory limits set on all containers | memory_limit set=12/12; nano_cpus set=12/12; sample: node-1 mem=1610612736 bytes cpus=1500000000; db-primary mem=1073741824 cpus=2000000000 |
| SEC-C07 | health | **VERIFIED** | all 12 expected containers running and healthy at audit time | healthy=12/12; unhealthy= |
| SEC-N01 | network | **VERIFIED** | no DB / NATS / node / scheduler ports published to the host | published port bindings across 12 containers=0; compose has no ports: mappings for p3 services |
| SEC-N02 | network | **VERIFIED** | all containers attached only to the dedicated p3docker-net bridge (no host network) | networks=p3docker-net; network=p3docker-net; driver=bridge; internal=False (no host ports; containers can still egress for build/package fetch) |
| SEC-N03 | network | **VERIFIED** | no docker.sock / host runtime socket mounted into any container | docker.sock mounts=0; host PID/IPC/user namespaces not shared (pid_mode/ipc_mode/userns_mode defaults) |
| SEC-N04 | network | **STATIC_ONLY** | TLS/mTLS on DB, NATS and admin links | DB ssl='off', DSN sslmode=disable, NATS tls/authorization config blocks=0, cert mounts=0; TLS/mTLS templates exist only under p3/infra/tls (not mounted). No live TLS handshake verified. |
| SEC-V01 | volumes | **VERIFIED** | expected named volumes only; no host-path bind mounts for data (tools evidence bind only) | named volumes seen=p3rc2-evidence,p3rc2-nats-1-data,p3rc2-nats-2-data,p3rc2-nats-3-data,p3rc2-pg-primary-data,p3rc2-pg-standby-data; missing=; bind mounts:  |
| SEC-S01 | secrets | **VERIFIED** | no application secret in image history/config, compose, Dockerfile, scripts or docs | image history/config secret hits=0; repo file hits=0; .env is local-only (excluded from scan; present=False, keys=) |
| SEC-S02 | secrets | **VERIFIED** | no application secret in container logs | containers scanned (tail 4000)=12; containers with secret-pattern hits=0; redacted samples saved in raw/secrets-scan.json only |
| SEC-S03 | secrets | **VERIFIED** | image runs as non-root user; image config carries no secret values | image users: p3-runtime:local=10001:10001; p3-postgres:local=; p3-nats:local=10002:10002; p3-netfault:local= |
| SEC-D01 | db | **FINDING** | PostgreSQL role separation / least privilege for app user | app user 'p3' is_superuser=True, rolcreatedb/createrole privilege implied, owns p3 tables (tables_not_owned=0); p3/infra/tls/roles.sql present=True; limited app/ro roles found=0 (); roles.sql NOT applied to RC DB -> app runs as DB owner/superuser. Documented limitation. |
| SEC-D02 | db | **VERIFIED** | pg_hba: local socket trust (in-container only) + TCP requires scram-sha-256; replication restricted to replicator role | hba rules=8; host rules=6; non-scram host rules=0; replication rules=3 |
| SEC-L01 | input | **STATIC_ONLY** | P3 runtime input/size limits exposed and documented (defaults from p3-node --help) | flags present=5/5; values=--max-steps=10000; --max-step-delay-ms=60000; --max-payload-bytes=1048576; --max-checkpoint-bytes=524288; --max-output-bytes=262144; fail-closed enforcement in p3-node/p3-core (payload/checkpoint/output/steps/step-delay). Not load-tested in this audit. |
| SEC-T01 | supply-chain | **NOT_VERIFIED** | Trivy image vulnerability scan | trivy image present=True; run=False; reason=skipped by -SkipTrivy |
| SEC-H01 | health | **VERIFIED** | container healthchecks defined (compose) and currently healthy | containers with healthcheck status healthy=12/12; without healthcheck= |

## Findings / limitations
- **F-TLS** (medium): No TLS/mTLS on DB/NATS/admin links in this single-host RC: DB ssl=off, DSN sslmode=disable, pg_hba TCP scram-sha-256 only (password auth, no channel encryption), NATS cluster/client has no tls{} or authorization{}; traffic is confined to the private docker bridge with no host ports.
- **F-ENV** (medium): Credentials are injected as container environment variables (P3_DSN incl. DB password on runtime/tools; POSTGRES_PASSWORD/P3_REPL_PASSWORD on PG; P3_DB_PASSWORD on tools): visible to anyone with docker inspect access on the host. Local RC design; not in image layers or logs. containers with inline secret env: p3docker-db-primary,p3docker-db-standby,p3docker-scheduler-1,p3docker-scheduler-2,p3docker-scheduler-3,p3docker-node-1,p3docker-node-2,p3docker-node-3,p3docker-node-4
- **F-DBROLE** (medium): Least-privilege DB roles NOT applied to RC database: app user 'p3' is_superuser=True, owns all p3 tables, and runtime DSN uses this owner role. roles.sql exists at p3/infra/tls/roles.sql (present=True) but was not applied. Only one p3swarm DB / one app role is used.
- Single-host Docker Desktop RC (not a production security certification). Network isolation is a private Docker bridge with no host-published ports; there is no TLS/mTLS on DB/NATS/admin in this RC.
- DB least-privilege roles (p3/infra/tls/roles.sql) are NOT applied: app user p3 is the DB owner/superuser. Credentials are env-injected (visible via docker inspect) rather than Docker secrets.
- TLS/mTLS is STATIC_ONLY: templates/docs only, no certs mounted and sslmode=disable; no live TLS handshake tested.
- Trivy vulnerability scan is NOT_VERIFIED unless its DB was reachable in this run; supply-chain scanning is not a release gate here.
- Static image/repo/log secret scans are pattern+exact-value based (redacted evidence); they do not prove absence of unknown credentials. No penetration test or host-level hardening audit was performed.

Raw evidence: `raw/inspect-all.redacted.json`, `raw/container-facts.json`, `raw/effective-uids.txt`, `raw/image-facts.json`, `raw/image-history-*.txt`, `raw/db-roles.json`, `raw/pg-hba.json`, `raw/tls-static.txt`, `raw/secrets-scan.json`, `raw/logs/`, `raw/trivy-p3-runtime.txt`. Secrets are redacted in all saved evidence.