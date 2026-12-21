# 01 — Deployment Guide

**Release:** `0.3.0-docker-rc.2` · **Scope:** single-host Docker multi-container research/development RC  
**Verified environment of record:** Windows 11, Docker Desktop Linux engine 29.8.2, Compose v5.5.1, 20 CPU / 16 GiB, one host.

> This is **not** a multi-host deployment guide. All containers run on one Docker engine and share a kernel/disk. Official RC.2 images are built via **`Dockerfile.fast`**; the multi-stage source-build `Dockerfile` is **UNVERIFIED** in the acceptance environment. See [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| Docker Engine + Compose v2 | Docker Desktop with Linux containers (tested: 29.8.2 / Compose 5.5.1); or Linux Docker Engine with Compose plugin. |
| Bash + `openssl` (or `/dev/urandom`) | For `p3-docker-rc2/scripts/deploy.sh` and `.sh` helpers in WSL/Linux/macOS. |
| PowerShell 7 (`pwsh`) | For `deploy.ps1`, `health.ps1`, `container-suite.ps1`, `fault-suite.ps1`, `security-audit.ps1`. Windows PowerShell 5.1 may work for some scripts, but `pwsh` is recommended. |
| Python 3.8+ | Standard library only, for `verify/check_public_evidence.py` and the full verifier. WSL recommended on Windows. |
| Local base images | `postgres:16`, `alpine:3.20`, `debian:bookworm-slim`. If Docker Hub is unreachable, preload them from cache or your mirror. |
| Resources | The acceptance host had 20 CPU / 16 GiB; 100–1,000 short-burst scaling and 12 containers fit there. A laptop with fewer resources can run core tests but scale numbers will differ. |
| Disk | RC.2 acceptance archive ~417 MiB unpacked (~89 MiB compressed); allow several GB for images, DB and evidence. |
| Network | No host ports are published. The default stack does not require inbound access. Image/build steps may need registry access unless images are cached. |

**Do not** change host firewall/network/global Docker configuration for this project. Do not mount `docker.sock` into application containers.

## 2. What you get

`p3-docker-rc2/` is both the runtime source/deploy directory and the accepted RC.2 evidence directory:

```
p3-docker-rc2/
├── compose.yaml                  # project p3docker, 12 long-running + 1 one-shot tools service
├── Dockerfile                    # multi-stage source build (UNVERIFIED in acceptance env)
├── Dockerfile.fast               # official RC.2 image path: prebuilt Linux binaries
├── deploy/{postgres,nats,netfault}/
├── scripts/                      # deploy, stop, health, fault, security, backup/restore, entrypoints
├── tests/                        # container-suite.ps1, soak-rc2.ps1, fault-core-extra.ps1, finalize-run.ps1
├── verify/                       # verify.py, tamper.py, make_report.py, check_public_evidence.py, REPORT.md
├── build/workspace/              # P3 source copy + SQL + .cargo + vendor/ (175 crates)
├── build/prebuilt/               # 5 prebuilt Linux binaries used by Dockerfile.fast
└── artifacts/                    # accepted RC.2 evidence (see docs/09-EVIDENCE.md)
```

## 3. Environment configuration

### 3.1 Automatic local `.env`

From the repository root, the deploy scripts create `p3-docker-rc2/.env` from `.env.example` when it does not exist, replacing the two placeholder credentials with random local values. A `.env` that still contains `change-me-local` is refused.

```bash
# Linux/WSL/macOS
bash p3-docker-rc2/scripts/deploy.sh
```

```powershell
# Windows PowerShell 7
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -Wait -TimeoutSeconds 180
```

`.env` is git-ignored, excluded from `.dockerignore`, and never part of the release archives. **Never commit or share it.** The random values are local hygiene, not a production secret-management scheme.

### 3.2 Variables

| Variable | Default | Meaning |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | `p3docker` | Compose project name |
| `P3_DB_USER` / `P3_DB_NAME` | `p3` / `p3swarm` | application DB role and DB (local RC) |
| `P3_DB_PASSWORD` / `P3_REPL_PASSWORD` | generated | local DB and replication credentials; required in `.env` |
| `P3_NODE_AGENTS` | `25` | logical agents per node container; 4 nodes → 100 |
| `P3_SCHED_CLAIM_BATCH` | `64` | tasks considered per claim tick; scale runs set batch = agent count |
| `P3_LEASE_TTL_MS` | `3000` | lease TTL; scale uses 30,000 (documented tuning) |
| `P3_RENEW_INTERVAL_MS` | `700` | node lease renewal interval |
| `P3_SCHED_TICK_MS` | `60` | scheduler tick interval |
| `P3_IMAGE_TAG` | `local` | local image tag; images are not pushed automatically |
| `P3_RUNTIME_DOCKERFILE` | `Dockerfile.fast` | **official RC.2 build path**; set `Dockerfile` only on a network where the source build is known to work (not verified here) |

### 3.3 Image build paths

- **Official / verified path — `Dockerfile.fast`:** `p3-runtime:local` copies the five prebuilt Linux binaries from `build/prebuilt/` (compiled in WSL Rust 1.100.1 from the vendored workspace in `build/workspace/`) into a slim non-root runtime image. Label is `0.3.0-docker-rc.2`; image manifest/digest in the live capture is `sha256:6dbd9b05d5cbbcb0c6611d83a3f2055000f925c9b4e8fab7d2ed6cb38ede8f58` (351 MB). This is the path used by the RC.2 acceptance run.
- **Unverified path — `Dockerfile`:** multi-stage builder (`rust` toolchain + cargo build from the vendored source) → slim non-root runtime. It is retained for future/CI use. In the acceptance environment, two `docker build` attempts stalled on Debian apt index downloads before compilation; **no source-build success is claimed**. Set `P3_RUNTIME_DOCKERFILE=Dockerfile` only if you have verified network/toolchain access.
- `p3-postgres:local` is built from `deploy/postgres` on `postgres:16` with custom entrypoint/replication init; `p3-nats:local` from `deploy/nats` on `alpine:3.20` with a bundled `nats-server`; `p3-netfault:local` is an optional test-only sidecar (not in the default stack).

### 3.4 Published Docker Hub image (optional)

The runtime image is published as `ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0` (and `:latest`; same digest) — see <https://hub.docker.com/r/ninjaclan/ultra-large-scale-multi-agent-swarm>. The PostgreSQL and NATS helper images are built from the reviewed repository files and are not separately published.

```bash
docker pull ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0
docker tag ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0 p3-runtime:local
# build PG/NATS helper images once from this repo
docker compose -p p3docker --env-file p3-docker-rc2/.env.example -f p3-docker-rc2/compose.yaml \
  build p3-postgres-primary p3-postgres-standby p3-nats-1 p3-nats-2 p3-nats-3
# deploy with the pulled runtime image (PowerShell 7; generates .env on first run; does not rebuild runtime)
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -NoBuild -Wait
```

The published image is built from RC.2 via the verified `Dockerfile.fast` path (image label `0.3.0-docker-rc.2`; formal release tag `v0.3.0`). It contains no `.env`, credentials or dev logs. It is **not** a source-build claim: the multi-stage `Dockerfile` remains UNVERIFIED.
## 4. Deploy, verify, and stop

```powershell
# From repository root
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -Wait -TimeoutSeconds 180
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
python3 p3-docker-rc2/verify/check_public_evidence.py     # fast public evidence check
```

Expected on a fresh stack:

- 12 long-running containers healthy: `p3docker-db-primary`, `p3docker-db-standby`, `p3docker-nats-1..3`, `p3docker-scheduler-1..3`, `p3docker-node-1..4`.
- DB summary `tasks 0, results 0, effects 0, leases 0, counter 0, outbox_pending 0`; ~100 active agents at default `P3_NODE_AGENTS=25`.
- The preserved acceptance stack (restarted later for the live capture) shows the accepted totals: 2,449 tasks = 2,448 SUCCEEDED + 1 expected CHK01 FAILED; 2,448 results/effects; counter 2,515; outbox pending 2,495.

Stop safely (keeps volumes):

```bash
bash p3-docker-rc2/scripts/stop.sh
```

```powershell
pwsh -File p3-docker-rc2/scripts/stop.ps1
```

Explicit destructive reset of **only** this project's named volumes:

```bash
bash p3-docker-rc2/scripts/stop.sh --volumes
# or: pwsh -File p3-docker-rc2/scripts/stop.ps1 -Volumes
```

There is no need to clean other containers/volumes. Do not run `docker system prune -a --volumes` for this RC.

## 5. Network, ports, and volumes

- **Network:** private bridge `p3docker-net`. No published host ports for PostgreSQL (5432), NATS (4222/6222/8222), node admin (19201–19204 internally; container ports as configured) or scheduler admin (19301–19303 internally). Check with `docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml config` / `docker ps`.
- **Volumes (RC.2 clean run):** `p3rc2-pg-primary-data`, `p3rc2-pg-standby-data`, `p3rc2-nats-1-data`, `p3rc2-nats-2-data`, `p3rc2-nats-3-data`, `p3rc2-evidence` (`/evidence` in `p3-tools`). RC.1's `p3-*` volumes are preserved separately; RC.2 does not reuse them.
- **No host bind mounts** for application data; no `docker.sock`; runtime/NATS drop all capabilities; runtime has read-only rootfs + tmpfs; resource limits are set in Compose (see [docs/07-SECURITY.md](07-SECURITY.md) and [docs/05-PERFORMANCE.md](05-PERFORMANCE.md)).
- **NATS:** deployed as a three-node same-host JetStream cluster; auxiliary only. It is **not** in the fenced result path and there is no runtime Outbox→NATS relay. Outbox rows are DB-internal persistent records; pending rows are not cleared.

## 6. Verification checklist after deployment

1. `docker ps` / Compose `ps`: 12 healthy; no unexpected host port bindings.
2. `health.ps1`: all expected containers healthy; DB query succeeds; `pg_stat_replication` shows `walreceiver|streaming|sync` on the primary.
3. `python3 p3-docker-rc2/verify/check_public_evidence.py`: 24/24 on the shipped evidence (does not need Docker).
4. New deployment: run `tests/container-suite.ps1 -Phase core -RunId <id>` on a clean stack. For a full acceptance-like run, see [docs/08-REPRODUCE.md](08-REPRODUCE.md).

## 7. Common deployment issues

See [docs/03-TROUBLESHOOTING.md](03-TROUBLESHOOTING.md). Most first-run issues are: Docker daemon not running; base images not cached; `.env` placeholder refusal; PostgreSQL/standby still initializing (allow 60–90 s); running scale/fault tests after core on the same stack without a clean reset; or trying the unverified `Dockerfile` source build.

## 8. Files not part of the runtime

The public tree does not ship P0–P2 historical workspaces, the full RC.1 package, internal audit/engineering notes, release-engineering scripts (`package-rc*.ps1`, `merge-tamper.ps1`; `finalize-run.ps1` is included as the evidence-export helper), failed tuning runs, personal paths, or credentials. Original acceptance archives are retained in the project archive. See [docs/09-EVIDENCE.md](09-EVIDENCE.md).
