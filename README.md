# P3 Docker RC.2 — A Database-Fenced Multi-Agent Runtime

**A single-host, Docker-based reference runtime for people who need to know what actually happened when many agents race, crash, retry, and try to commit work.**

P3 Docker RC.2 packages a compact reliability kernel — database-authoritative leases, monotonic fencing tokens, durable checkpoints, fenced result/effect commits, transactional workflow finalization, and an independent evidence verifier — into a one-command local stack. It is built for distributed-systems engineers, researchers, and reviewers who want to **inspect, break, and independently verify** the coordination guarantees rather than trust a dashboard.

> **Author: Lei Meng**  
> **Email: [evangel2022@163.com](mailto:evangel2022@163.com)**
>
> Open-source research/development release: **v0.3.0-docker-rc.2**.  
> Verification verdict: **`READY_WITH_RESERVATIONS`** (local Docker verdict `PASS`; 54/54 independent checks).  
> **Not production-ready. Not production-security-certified. Not real multi-host. 24-hour soak NOT RUN. P3 overall remains `BLOCKED`.**  
> No Git commit/tag/push, GitHub Release, Docker Hub push, or public publication has been executed. This tree is prepared for commit review.

![P3 Docker RC.2 architecture](docs/images/architecture.svg)

*Schematic — system architecture of RC.2. Not a live screenshot; scope is one host running Docker containers.*

---

## 1. What problem does this project solve?

When multiple agents execute tasks concurrently, the hard part is rarely "run a loop". It is **deciding who owns a task, what happens when an owner disappears, and which result is allowed to become effective**. In-memory schedulers and best-effort retries tend to produce the same failure modes again and again:

- two schedulers or workers claim the same task, so the work runs twice;
- a worker crashes mid-task and the task stays stuck, or a restarted worker resumes from inconsistent state;
- a paused or partitioned "zombie" worker wakes up after its lease expired and still commits a result;
- retries and duplicate deliveries create a second result or a second side effect;
- a damaged checkpoint is loaded silently and the agent continues from corrupted state;
- several schedulers compete for work, producing conflicts, starvation, or duplicate assignments;
- test harnesses report "PASS", but nobody recomputes the result from raw data.

P3 Docker RC.2 takes a deliberately **database-first** position: PostgreSQL holds the authority; schedulers and nodes are stateless workers; every lease grant, checkpoint, result, effect, and workflow transition is fenced in the database; and an independent verifier recomputes the claims from raw exports instead of trusting a harness boolean.

**Who is this for?** Engineers and researchers evaluating lease/fencing/checkpoint protocols, reviewers who want to reproduce and tamper with the evidence, and teams looking for a small, inspectable reference implementation. **It is not for production-critical workloads** — see [§9 Limits and non-claims](#9-limits-and-non-claims).

---

## 2. Release status at a glance

| Item | RC.2 result (run `p3docker-rc2-20261220-223800`) |
|---|---|
| Deployment | Clean deploy on a single Windows 11 host + Docker Desktop Linux engine; **12/12 containers healthy** |
| Core container suite | **52/52 PASS** |
| Scale (short burst) | **100/100, 300/300, 1,000/1,000** agents with results; **0 failed, 0 duplicate results** |
| Fault matrix | **10 PASS / 0 FAIL / 8 NOT_RUN** (PARTIAL; `PASS_WITH_NOT_RUN`) |
| Short stability run | **12.4 min** (660 s loop, 743.8 s incl. validation); 50 batches / 600 tasks all succeeded / **5 container restarts** / 51 samples — **NOT 24 h** |
| Security audit | **PASS_WITH_FINDINGS**: 20 checks = VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0 |
| Independent verifier | **54/54 checks PASS**, 0 failed; `local_docker_verdict=PASS`; `commit_review_verdict=READY_WITH_RESERVATIONS`; 13 reservations |
| Tamper suite | **30/30 cases detected as expected**; control clean; source unchanged |
| Package recheck | **11/11 PASS** (manifest, tar, embedded evidence, RC.1 retention) |
| Docker multi-stage source build | **UNVERIFIED** in the acceptance environment; official image uses **`Dockerfile.fast`** |
| Trivy vulnerability scan | Offline secret/misconfig scans only; **CVE database scan NOT_VERIFIED** |
| P3 overall | **BLOCKED** (real multi-host acceptance not satisfied; unchanged) |

**Environment of record:** Windows 11, Docker Desktop Linux engine **29.8.2**, Compose **v5.5.1**, 20 CPU / 16 GiB, **one host**. All containers share the same kernel and disk. This is **not** a multi-host test, not a production SLA, and not a 24-hour endurance result.

*Live environment capture, 2026-12-21 08:23 CST — actual `docker ps`, `health.ps1`, image label and recorded verifier output rendered to an image (not a screen recording):*

![RC.2 live environment capture](docs/images/rc2-live-evidence.png)

---

## 3. Quick start

> Commands below are written for the repository root. The runtime source/deploy directory is **`p3-docker-rc2/`**; existing RC.2 acceptance evidence is already inside `p3-docker-rc2/artifacts/`. The full public-release tree mirrors these paths.

### 3.1 Prerequisites

- **Docker Engine with Compose v2** and a Linux container engine. Tested with Docker Desktop on Windows 11 (Docker 29.8.2, Compose 5.5.1, 20 CPU / 16 GiB).
- **Bash** and `openssl` (or `/dev/urandom`) for `scripts/deploy.sh`; on Windows, **PowerShell 7 (`pwsh`)** for `scripts/deploy.ps1` / `health.ps1` / tests.
- **Python 3.8+** (standard library only) for the public evidence checker and the independent verifier. On Windows, WSL is recommended for the Python tooling.
- Local base images: `postgres:16`, `alpine:3.20`, `debian:bookworm-slim`. If Docker Hub is unavailable, load them from your local cache/mirror first. The runtime image is built from the prebuilt Linux binaries in `build/prebuilt` via `Dockerfile.fast`.
- No host ports are published; nothing listens on the host network. Do not run two stacks with the same `p3docker` project/container names at once.
- Disk: the RC.2 acceptance archive is ~417 MiB unpacked (~89 MiB compressed); allow several GB for images and local volumes.

### 3.2 Get the code

The project is **not yet publicly released**; this tree is prepared for review. After the maintainer approves publication, the intended remote is:

```bash
git clone https://github.com/evangel2022/E-AI-Robot-Ultra-large-scale-multi-agent-swarm.git
```

For offline review, unpack the prepared public archive (`public-release.tar.gz`) or use the `public-release/` directory; no Git operation is required to run it.

### 3.3 Configure environment variables

**You do not need to write passwords by hand for a first local run.** `scripts/deploy.sh` and `scripts/deploy.ps1` create a local `.env` from `.env.example` on first run with random DB and replication credentials, and refuse to deploy if the placeholder values (`change-me-local-...`) are still present.

`.env` is **local-only** and excluded from images, source, and release archives. Never commit it.

```bash
# optional: inspect the template before first start
cat p3-docker-rc2/.env.example
```

Key variables (see [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md) for the full table):

| Variable | Default | Purpose |
|---|---|---|
| `P3_DB_USER` / `P3_DB_NAME` | `p3` / `p3swarm` | application DB role and database (local RC) |
| `P3_DB_PASSWORD` / `P3_REPL_PASSWORD` | generated | local DB / replication credentials; **never committed** |
| `P3_NODE_AGENTS` | `25` | logical agents per node container (4 nodes: 25→100, 75→300, 250→1000) |
| `P3_SCHED_CLAIM_BATCH` | `64` | tasks considered per scheduler claim tick (scale runs use batch = agent count) |
| `P3_LEASE_TTL_MS` / `P3_RENEW_INTERVAL_MS` / `P3_SCHED_TICK_MS` | `3000` / `700` / `60` | lease and scheduler tuning; the 1,000-agent scale run uses a 30 s TTL |
| `P3_RUNTIME_DOCKERFILE` | `Dockerfile.fast` | **official RC.2 build path**; `Dockerfile` is the unverified multi-stage source-build path |
| `P3_IMAGE_TAG` | `local` | local image tag; images are never pushed automatically |

### 3.4 Start the stack

From the repository root, choose one:

```bash
# Linux / WSL / macOS shell
bash p3-docker-rc2/scripts/deploy.sh
```

```powershell
# Windows PowerShell 7 (build + wait for health)
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -Wait -TimeoutSeconds 180
```

`deploy` builds the local images (`p3-runtime:local` via `Dockerfile.fast`, `p3-postgres:local`, `p3-nats:local`, `p3-netfault:local`) and starts **12 long-running containers** plus a one-shot `p3-tools` profile container when needed. It does not publish ports, modify host firewall/network configuration, or push images.

### 3.5 Wait for and check health

```powershell
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
```

Expected output ends with `[health] all expected containers healthy` and a DB summary such as:

```json
{"tasks": 0, "results": 0, "effects": 0, "leases": 0, "counter": 0, "outbox_pending": 0}
```

On a fresh deployment the database is empty. (On the preserved RC.2 acceptance stack the summary shows 2,449 tasks — see §5.)

Without PowerShell, use the Compose CLI after `.env` exists:

```bash
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml ps
```

### 3.6 Run the provided validation workflow

**Fast public evidence check** (recommended first; no Docker needed, ~seconds, Python stdlib only):

```bash
python3 p3-docker-rc2/verify/check_public_evidence.py
```

It re-checks tasks/results/effects, fencing token equality, checkpoint version continuity and digest-vs-content mismatch isolation, CHK01 fail-closed facts, scale/soak shapes, security/fault summaries, and verifier/tamper/recheck summaries directly from the shipped evidence. In RC.2 it reports **24/24 passed**. This is a sanity check; the full independent verifier result is **54/54** (see §8).

**Run the real container suites on your own deployment** (after a clean `deploy`):

```powershell
# core: smoke, multi-scheduler claim, lease renewal, fencing probes — ~40 s
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase core -RunId rc2-local-core

# scale: 100 / 300 / 1000 agents (recreates node/scheduler containers) — a few minutes
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase scale -RunId rc2-local-scale -SoakSeconds 0

# short soak (10–30 min; NOT 24 h) — use a separate run id or the same one
pwsh -File p3-docker-rc2/tests/soak-rc2.ps1 -RunId rc2-local-scale -SoakSeconds 660
```

> The scale phase intentionally tunes the stack (single scheduler, `claim_batch` = agents, 30 s TTL). Run **core** first on a clean stack; the 3-scheduler contention evidence comes from the core phase. See [docs/08-REPRODUCE.md](docs/08-REPRODUCE.md).

**Fault injection** (real container faults; run after core/scale, keep the stack healthy afterwards):

```powershell
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId rc2-local-faults -Prefix local -SkipBuild
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId rc2-local-faults
```

> A full RC.2-like acceptance run takes roughly 25–35 minutes (deploy + core + scale + soak + faults + security audit + verify/tamper) and writes new artifacts under `p3-docker-rc2/artifacts/`. Do not overwrite the shipped acceptance evidence; use a new run id.

### 3.7 View status and logs

```bash
# container state and health
docker compose -p p3docker --env-file p3-docker-rc2/.env -f p3-docker-rc2/compose.yaml ps
# logs of a container (application logs are JSON to stdout; json-file logging is capped at 10 MB × 3)
docker logs --tail 100 p3docker-node-1
docker logs --tail 100 p3docker-scheduler-1
# health + DB summary via script
pwsh -File p3-docker-rc2/scripts/health.ps1
```

DB, NATS, node-admin and scheduler-admin ports are **container-internal only** (no host publishing). Use `docker exec` (for example `docker exec p3docker-db-primary psql -U p3 -d p3swarm`) or the provided tools; see [docs/02-OPERATIONS.md](docs/02-OPERATIONS.md).

### 3.8 Stop and clean up

```bash
# Linux / WSL / macOS — stop containers, KEEP named volumes (safe default)
bash p3-docker-rc2/scripts/stop.sh
```

```powershell
# Windows PowerShell — stop containers, KEEP named volumes
pwsh -File p3-docker-rc2/scripts/stop.ps1
```

A full local reset removes **only** the `p3docker` project's named volumes and is explicitly destructive:

```bash
bash p3-docker-rc2/scripts/stop.sh --volumes
# or: pwsh -File p3-docker-rc2/scripts/stop.ps1 -Volumes
```

Export/archive any evidence you need before resetting. `stop.sh --volumes` does not touch non-`p3docker` containers or volumes.

### 3.9 Data volumes and persistence

RC.2 uses fresh **`p3rc2-*`** named volumes (RC.1's `p3-*` volumes are preserved separately and are never reused for RC.2 data):

| Volume | Content |
|---|---|
| `p3rc2-pg-primary-data` | PostgreSQL primary data directory |
| `p3rc2-pg-standby-data` | PostgreSQL standby base backup / data directory |
| `p3rc2-nats-1-data`, `p3rc2-nats-2-data`, `p3rc2-nats-3-data` | NATS JetStream storage |
| `p3rc2-evidence` | mounted at `/evidence` in the one-shot `p3-tools` container |

Normal `stop` preserves volumes; `deploy` reuses them. Removing volumes (`--volumes` / `-Volumes`) destroys local DB, replication, and NATS state — it is not a backup. See [docs/02-OPERATIONS.md](docs/02-OPERATIONS.md) for backup/restore and [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md) for the full storage layout.

### 3.10 Common startup failures

| Symptom | Likely cause / action |
|---|---|
| `Cannot connect to the Docker daemon` | Start Docker Desktop / Docker Engine and wait for the Linux engine; check `docker version`. |
| Image pull/build fails (`postgres:16`, `alpine:3.20`, `debian:bookworm-slim`) | Registry unavailable: preload the base images or configure your own mirror; do not edit global host network settings for this project. |
| `.env` placeholder error / `change-me-local` refused | Delete the placeholder `.env` and let `deploy.sh`/`deploy.ps1` regenerate random credentials, or fill real local-only values. |
| Containers start but health stays `starting` | First startup initializes PostgreSQL, base backup and NATS; allow 60–90 s. Check `docker logs p3docker-db-primary` / `p3docker-db-standby` / `p3docker-nats-1`. |
| Windows build path / WSL integration issues | Run the bash path from WSL with Docker integration enabled, or use the PowerShell scripts. Ensure `build/prebuilt/` and `deploy/nats/nats-server` are present. |
| Tests fail with unexpected assigned agents or stale leases | Use a clean deployment for acceptance runs; scale/fault tests change container topology and TTLs. See [docs/03-TROUBLESHOOTING.md](docs/03-TROUBLESHOOTING.md). |
| Source build of `Dockerfile` stalls | Known limitation: the multi-stage source build was not verified in the acceptance environment (Debian apt downloads stalled). Use the official `Dockerfile.fast` path. |

More: [docs/03-TROUBLESHOOTING.md](docs/03-TROUBLESHOOTING.md).

### 3.11 Published Docker Hub image (optional)

The runtime image used by the scheduler, node and tools containers is published on Docker Hub:

- `ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0` — release tag, matching Git tag `v0.3.0`
- `ninjaclan/ultra-large-scale-multi-agent-swarm:latest` — same digest
- Docker Hub: <https://hub.docker.com/r/ninjaclan/ultra-large-scale-multi-agent-swarm>

```bash
docker pull ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0
docker tag ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0 p3-runtime:local

# build the PostgreSQL and NATS helper images from this repository once
# (the published image is the runtime; PG/NATS helpers are built from reviewed repo files)
docker compose -p p3docker --env-file p3-docker-rc2/.env.example -f p3-docker-rc2/compose.yaml \
  build p3-postgres-primary p3-postgres-standby p3-nats-1 p3-nats-2 p3-nats-3

# deploy without rebuilding the runtime image (PowerShell 7 on Windows/Linux/macOS; generates .env on first run)
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -NoBuild -Wait
```

The published image is the RC.2 runtime built via `Dockerfile.fast`; it carries image label `0.3.0-docker-rc.2` (source `VERSION=0.3.0-docker-rc.2`; formal Git release tag `v0.3.0`). It contains no `.env`, credentials or development logs. The multi-stage source-build `Dockerfile` remains **UNVERIFIED**; the Docker Hub image is not a source-build claim. PostgreSQL and NATS images are built from the reviewed repository files on top of upstream base images and are not separately published. For a fully local build, use §3.4.
---

## 4. Architecture and core flow

![P3 Docker RC.2 core flow](docs/images/core-flow.svg)

*Schematic — the task lifecycle and the guard at each step. Evidence numbers are from run `p3docker-rc2-20261220-223800`.*

**In one paragraph:** workloads write workflows and tasks into PostgreSQL; stateless schedulers claim tasks by changing database state and creating a lease with a new monotonic fencing token; nodes/agents run a deterministic checkpointable chain, renew their lease, persist checkpoints and commit result + effect only while they still own a valid lease/token; database guards reject stale, non-RUNNING, or duplicate commits; workflow finalization and outbox rows are persisted transactionally; the independent verifier recomputes all of this from the raw export. NATS JetStream is deployed as a three-node same-host cluster and lab-tested, but **is not in the fenced result path** and there is **no Outbox → NATS runtime relay/consumer** in this release.

> **No general "exactly-once" claim.** RC.2 verifies **at-most-one effective result and one effect per SUCCEEDED task** for the tested schema and scenarios, with stale-token and duplicate commits rejected by the database. It is not a general exactly-once delivery/processing guarantee for arbitrary external side effects.

### 4.1 The seven recurring failure modes, and what RC.2 does about them

Each row follows the same structure: **the usual problem → the mechanism in this project → the RC.2 evidence**. "PASS" means the listed execution-level checks passed in the single-host acceptance run; it does not mean every possible fault or a multi-host deployment was validated.

| # | Usual failure in multi-agent systems | Mechanism in P3 / Docker RC.2 | RC.2 evidence |
|---|---|---|---|
| 1 | **Duplicate claiming & scheduling races.** Two schedulers/workers pick the same task; work executes twice. | Claim authority is PostgreSQL, not process memory: a transition creates/updates the task, a lease row, and a new fencing token; a task has at most one current lease. Conflict losers get `LeaseHeld`/`claim_conflict` and retry later. The scheduler selects the least-loaded eligible agent under the task's hosted-agent constraints. | Core multi-scheduler probe: `claim_wins=32`, `acquire rejections=64`, **2 schedulers with wins**, 24/24 tasks succeeded; full core **52/52 PASS**; scale 100/300/1000 had **0 duplicate results**. Scale itself used one scheduler for tuning (see #6). |
| 2 | **Owner crash/restart leaves work stuck or inconsistent.** In-memory ownership disappears; a restarted worker resumes from stale state. | A lease is a database row with a DB-clock expiry. If heartbeats stop, the lease expires; the next scheduler tick makes the task claimable; a surviving node claims it and resumes from the latest durable checkpoint. Workflow finalization is transactional and consistent with task outcomes. | **C03** (node-1 hard-stopped with `restart=no`, 24 active leases; 24 takeovers): workflow SUCCEEDED, **5,817 ms**; **C04** (node-2 stop, 80 tasks): **6,023 ms**; lead `fault-extra`: **8/8**, **6,119 ms**, 12 takeovers, old-token effective rows 0; scheduler kill/stop **C01 6,290 ms / C02 12,604 ms**; short soak survived **5 container restarts** (node-4, scheduler-2, node-2, scheduler-1, node-3). |
| 3 | **Expired lease, old executor still commits.** A paused/zombie worker wakes up after takeover and overwrites state with its stale result. | Every lease grant draws a **strictly monotonic fencing token** from `p3_fencing_counter` (guarded by a trigger against regression/reset/delete). Result/effect writes must match the current lease owner/generation/token and task state; DB guards reject stale tokens and non-RUNNING commits. The counter itself is never rollback-able advisory state. | **LEASE01** stale-token rejection: **1,243 ms (9/9)**; **LEASE02** 24-way race: **640 ms (7/7)**; **LEASE03** takeover with schedulers paused: **1,240 ms (10/10)**; core `fault-stale` / `fault-takeover` probes pass; independent verifier: **0 old-token effective result/effect rows**, token equality for all 2,448 results/effects; public checker re-confirms. |
| 4 | **Duplicate results and duplicate side effects.** Retries or duplicate deliveries insert a second result/effect. | Result and effect boundaries are database-enforced: at most one result per task, at most one effect per result/committed task; duplicate inserts are rejected (primary/unique constraints and `p3_fencing_rejected` trigger guards) and counted; an effect payload digest is stored for recomputation. | **DUP01 8/8 (1,231 ms)**: duplicate result/effect INSERTs rejected at the DB boundary, row counts unchanged (10 tasks / 10 results / 10 effects / 11 outbox rows before and after). Final DB: 2,448 SUCCEEDED tasks ↔ **2,448 results ↔ 2,448 effects**; verifier duplicate checks pass. |
| 5 | **Corrupt checkpoint silently resumed.** A damaged checkpoint is loaded and the agent continues from wrong state. | Durable checkpoints are versioned (v1..vN contiguous per task) with input/state digests and a content SHA-256; loading validates the chain and blob content. A digest mismatch is **fail-closed**: the task becomes `FAILED` with `checkpoint_corrupt`, no result/effect is committed. The corrupt blob is isolated and preserved as evidence. | **CHK01 19/19 (12,845 ms)**: exactly **one FAILED task** (`rc2df-2249-chk01-task-001`, `last_error=checkpoint_corrupt`, 17 checkpoints), 0 result/effect, rejection `checkpoint_load`/`checkpoint_corrupt`, workflow FAILED, corrupt blob isolated; the follow-up workflow SUCCEEDED. Public checker: 1 corrupt blob, on the FAILED task only, **0 on SUCCEEDED tasks**. RC.1's earlier anomaly evidence is preserved under `p3-docker-rc2/artifacts/rc1-preservation/` and not deleted. |
| 6 | **Multi-scheduler competition and uneven task distribution.** Several dispatchers fight over work, causing conflicts, starvation, or imbalance. | Schedulers are stateless; all assignment decisions are committed in PostgreSQL with per-task guards and conflict recording; batch size and eligible-agent selection are explicit settings; task/lease rows are the source of truth. | **Core (3 schedulers, 3 s TTL)**: 52/52 PASS with 32 claim wins, 64 acquire rejections, 2 schedulers winning tasks. **Scale (100/300/1000)** used a tuned single scheduler + `claim_batch=n` + 30 s TTL: 100/100, 300/300, 1,000/1,000; **0 failed, 0 duplicates**. We do **not** claim the 1,000-agent figures as multi-scheduler throughput. See [docs/05-PERFORMANCE.md](docs/05-PERFORMANCE.md). |
| 7 | **"PASS" cannot be trusted.** The harness and the runtime share assumptions; a bug can make both wrong together. | `verify.py` is independent of bench/lead/tools/runtime and recomputes digests, chain outputs, lease/fencing invariants, checkpoint chains, results/effects, workflow aggregates, outbox, scale/soak, security/Trivy and RC manifest/RC.1 retention from raw data. `tamper.py` mutates copies and requires the expected check to fail. Playbook and evidence are public. | **54/54 independent checks PASS**, 0 failed; **30/30 tamper cases detected**, control clean (54/54), source unchanged; final package recheck **11/11 PASS**; public evidence checker **24/24 PASS**. Full result: `p3-docker-rc2/artifacts/verifier/`. |

### 4.2 What the verifier actually recomputes

- **Digest chains**: canonical SHA-256 of executor inputs, outputs and state; Checkpoint chain and result output/input/state digests; 2,448 effective results.
- **Lease/fencing**: token monotonicity and uniqueness, counter = grants/max token, final owner/task/lease consistency, renewal-before-expiry, old-token effective rows = 0.
- **Checkpoints**: contiguous versions, blob/state/content digest match, step recomputation, fence window, takeover resume, and the one expected corrupt CHK01 blob isolated on its FAILED task.
- **Results/effects/workflows/outbox**: one result per SUCCEEDED task, no result/effect for non-succeeded tasks, at most one effect per result, payload digest, transactional workflow status/aggregate digest, outbox rows consistent with committed/finalized events (pending is expected — there is no runtime relay).
- **Scale/soak/security**: recomputed agent totals, latencies/throughput from DB timestamps; soak duration/samples/restarts; security audit and Trivy status.
- **Release integrity**: RC.2 manifest/SHA256SUMS/tar, RC.1 manifest/tar retention, baseline hashes (P3 512/512, P0–P2 686/686), and the final package recheck.

The **full verifier** is an acceptance tool: it expects the original RC.1/RC.2 archive layout (`--rc-dir`, `--rc1-dir`, tar files, workspace). The public tree ships `verify.py`, `tamper.py`, the authoritative outputs, and a lightweight `check_public_evidence.py` that works from the public tree. See [docs/04-VERIFICATION.md](docs/04-VERIFICATION.md) and [docs/09-EVIDENCE.md](docs/09-EVIDENCE.md).

---

## 5. Docker deployment topology (single host)

![P3 Docker RC.2 deployment topology](docs/images/docker-topology.svg)

*Schematic — actual RC.2 single-host topology: 12 long-running containers, one one-shot tools container, private bridge, named volumes, no host ports.*

| Role | Containers | Notes |
|---|---|---|
| Database | `p3docker-db-primary`, `p3docker-db-standby` | PostgreSQL 16; synchronous streaming replication; private bridge only |
| Broker (auxiliary) | `p3docker-nats-1..3` | NATS 2.15.4 JetStream, 3-node same-host cluster; **not in the fenced result path** |
| Schedulers | `p3docker-scheduler-1..3` | stateless; DB-authoritative claim; no in-memory task ownership |
| Workers | `p3docker-node-1..4` | agents inside (`P3_NODE_AGENTS` each); deterministic chain, lease renewal, checkpoint, fenced commit |
| Tools | `p3docker-tools` (`--profile tools`, one-shot) | seed, wait, validate, export, counts, fault probes |

- **Network:** `p3docker-net` (private bridge). **No host ports** are published for DB, NATS, node or scheduler admin endpoints. There is **no `docker.sock` mount** in any application container.
- **Volumes:** `p3rc2-pg-primary-data`, `p3rc2-pg-standby-data`, `p3rc2-nats-1..3-data`, `p3rc2-evidence` (clean RC.2 run; RC.1 volumes preserved under `p3-*`).
- **Images:** `p3-runtime:local` (351 MB; label `0.3.0-docker-rc.2`; non-root UID 10001, read-only rootfs, tmpfs, `cap_drop ALL`), `p3-postgres:local`, `p3-nats:local` (UID 10002), `p3-netfault:local` (test-only sidecar, not part of the default stack). The runtime image is published on Docker Hub as `ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.0` / `:latest` (see §3.11); local builds never push automatically.
- **Build path:** the official image is built with **`Dockerfile.fast`** — prebuilt Linux binaries in `build/prebuilt/` compiled from the same vendored Rust workspace (`build/workspace/`, Rust 1.100.1, 175 crates). The multi-stage source-build `Dockerfile` is retained for a network where apt/Docker builds succeed, but **it was NOT verified in the acceptance environment** (Debian apt downloads stalled before compilation). Do not present the source-build path as validated.
- **Deviations from a classic HA topology:** no permanent validator/fault-controller container (finalization is transactional and independently recomputed; fault injection is host-side script with no docker.sock). PG/NATS HA is same-host lab only; manual promotion; no automatic DSN cutover. NATS is not on the fenced path and has no runtime outbox relay/consumer.

Full environment, variable and port details: [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md). Day-2 operations: [docs/02-OPERATIONS.md](docs/02-OPERATIONS.md).

---

## 6. What RC.2 actually measured

All numbers below are from **one single-host acceptance run** (`p3docker-rc2-20261220-223800`, 2026-12-20, Windows 11 / Docker Desktop 29.8.2 / Compose 5.5.1, 20 CPU / 16 GiB). They are short-lived test results, **not a production SLA**.

### 6.1 Scale: 100 / 300 / 1,000 agents (short burst)

| Agents | Agents with results | Tasks succeeded / failed | Duration | Throughput | e2e p50 / p95 / p99 |
|---:|---:|---:|---:|---:|---|
| 100 | 100/100 | 100 / 0 | 2,079 ms | 48.10 tasks/s | 821.5 / 1,233.5 / 1,293.1 ms |
| 300 | 300/300 | 300 / 0 | 3,661 ms | 81.94 tasks/s | 1,661.1 / 2,720.2 / 2,810.1 ms |
| 1,000 | 1,000/1,000 | 1,000 / 0 | 10,605 ms | 94.30 tasks/s | 5,221.4 / 9,083.8 / 9,342.3 ms |

- **0 failed, 0 duplicate results**; checkpoints 300 / 900 / 3,000.
- Scale tuning: **one scheduler + `claim_batch=n` + 30 s lease TTL**, four node containers (25 / 75 / 250 agents per node). The core and lease-fault tests used **3 schedulers + 3 s TTL** and separately verify multi-scheduler contention. A 3 s TTL scale attempt reached 964/1000 and is retained as tuning evidence, not as the acceptance result.
- Resource samples at scale are one-shot `docker stats` snapshots, not peak time series; database size, connections, outbox and counter snapshots are in [docs/05-PERFORMANCE.md](docs/05-PERFORMANCE.md).

### 6.2 Short stability run — 10–30 min, **NOT 24 hours**

- Requested **660 s**; soak loop **660.6 s**; total **743.8 s (12.4 min)** including validation.
- **50 batches / 600 tasks — 600 succeeded, 0 failed, 0 duplicates**; 50/50 workflows validated and SUCCEEDED.
- **5 container restarts**, all healthy again: node-4 @12.8 s, scheduler-2 @70.7 s, node-2 @145.5 s, scheduler-1 @278.9 s, node-3 @461.4 s.
- **51 resource samples** spanning 650.4 s; aggregate CPU across 12 containers roughly 12–32% (host 20-core percentage basis), memory about 351–477 MB. Labelled `DOCKER_SHORT_SOAK_NOT_24H`, `is_24h=false`.
- **This is not a 24-hour endurance certification and must not be described as long-term stability.** 24h soak is NOT RUN and is out of scope for this release.

### 6.3 Fault matrix — PARTIAL, honest counts

**10 PASS / 0 FAIL / 8 NOT_RUN / 0 BLOCKED** (`local_fault_verdict=PASS_WITH_NOT_RUN`):

| Fault | Result | Recovery |
|---|---|---:|
| C01 scheduler kill + restart (140 tasks) | PASS 9/9 | 6,290 ms |
| C02 scheduler stop/start (120 tasks) | PASS 8/8 | 12,604 ms |
| C03 node-1 hard stop (`restart=no`) → takeover → restart | PASS 18/18 | 5,817 ms |
| C04 node-2 stop → takeover → restart (80 tasks) | PASS 18/18 | 6,023 ms |
| LEASE01 stale token rejection | PASS 9/9 | 1,243 ms |
| LEASE02 24-way race | PASS 7/7 | 640 ms |
| LEASE03 takeover with schedulers paused | PASS 10/10 | 1,240 ms |
| CHK01 checkpoint corruption → fail-closed | PASS 19/19 | 12,845 ms |
| OUTBOX01 outbox persistence/consistency (test-side relay simulation) | PASS 10/10 | 325 ms |
| DUP01 duplicate result/effect protection | PASS 8/8 | 1,231 ms |
| NET01–04, PG01–03, NATS01 | **NOT_RUN** | — |

**Additional evidence outside the 18-item matrix:** deterministic node-stop `fault-extra` **8/8, 6,119 ms** (12 takeovers, old-token rows 0); isolated same-host PostgreSQL lab **10/10** (RTO 644 ms, fencing 10→20, sync resume 199 ms; carried forward from RC.1, same images/config, not rerun in RC.2); isolated NATS lab **25/25** (leader 334 ms, rejoin 2,920 ms; carried forward, not in the fenced path); backup/restore PASS; netfault self-test PASS. Docker end-to-end PG/NATS restart and network fault cases remain **NOT_RUN**; see [docs/06-FAULT-TESTING.md](docs/06-FAULT-TESTING.md).

### 6.4 Security posture — `PASS_WITH_FINDINGS`

- 20 checks: **VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0**.
- Verified: non-root service processes, no privileged containers, runtime/NATS `cap_drop ALL`, `no-new-privileges`, read-only runtime rootfs, CPU/memory limits, 12/12 health checks, 0 host-published ports, no `docker.sock`, private network, no secrets in image history/logs/repo, restricted `pg_hba` replication, P3 input/output limits.
- **Findings:** `F-TLS` — plaintext inside the private bridge (`sslmode=disable`, NATS has no TLS/auth/accounts); `F-ENV` — runtime credentials are environment variables visible to anyone with Docker inspect access; `F-DBROLE` — the application DB role is owner/superuser, least-privilege roles are not applied.
- **Trivy 0.77.0:** offline runtime image secret+misconfig scan = 0 / 0; NATS image offline = 0 / 0; filesystem scan = 1 synthetic `PRIVATE KEY` test string in `p3-netlab` (not a real key) + 7 Dockerfile lints (2 HIGH static root-user: PostgreSQL entrypoint drops to UID 999, test-only netfault sidecar; 5 LOW no Dockerfile HEALTHCHECK — Compose healthchecks exist). **CVE database scan NOT_VERIFIED** (database download did not complete over the available network); **this release does not claim "no vulnerabilities"**, and postgres image offline scan was not completed.
- No `.env` in the public tree or acceptance archives; RC.2 package secret scan 0 hits; `.env.example` is placeholder-only. Random local `.env` is hygiene, not a secret manager.
- **Not a production security certification.** Full detail: [docs/07-SECURITY.md](docs/07-SECURITY.md).

### 6.5 Independent verification and tamper

- `verify.py`: **54/54 checks PASS**, `local_docker_verdict=PASS`, `rc_verdict=PASS_WITH_RESERVATIONS`, `commit_review_verdict=READY_WITH_RESERVATIONS`, **13 reservations**.
- `tamper.py`: **30/30 cases detected as expected**, control clean (54/54), source unchanged. (An initial full run detected 27/30 because of three Python-3.8 mutation-harness bugs — not verifier/product failures; the harness was fixed and only those three cases were rerun, 3/3 detected; raw logs preserved. No assertion was lowered.)
- Final package recheck: **11/11 PASS** (manifest 9,055/9,055 coverage, tar SHA-256/structure, RC.1 retention, workspace hygiene, embedded verifier/tamper outputs equal authoritative copies).
- Public evidence sanity checker: **24/24 PASS**.
- **24-hour soak: NOT RUN. Real multi-host: NOT RUN. P3 overall: BLOCKED.**

---

## 7. Install, operate, and troubleshoot

Detailed guides live in [`docs/`](docs/):

| Document | What it covers |
|---|---|
| [01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md) | Prerequisites, files, env vars, build/deploy/health, ports, volumes, Dockerfile.fast vs unverified source build |
| [02-OPERATIONS.md](docs/02-OPERATIONS.md) | Status/logs, scaling knobs, restart, backup/restore, fault runs, stop/reset, upgrade/rollback notes |
| [03-TROUBLESHOOTING.md](docs/03-TROUBLESHOOTING.md) | Docker, base images, PostgreSQL standby, NATS, leases/checkpoints, Windows/WSL and build issues |
| [04-VERIFICATION.md](docs/04-VERIFICATION.md) | Public checker, full verifier/tamper, what 54/54 covers, how to reproduce the checks |
| [05-PERFORMANCE.md](docs/05-PERFORMANCE.md) | Scale and short-soak methodology, numbers, resource samples, caveats |
| [06-FAULT-TESTING.md](docs/06-FAULT-TESTING.md) | Fault matrix, fixes, recovery times, external lab evidence, NOT_RUN items |
| [07-SECURITY.md](docs/07-SECURITY.md) | Security model, verified controls, findings, Trivy/CVE status, secret handling |
| [08-REPRODUCE.md](docs/08-REPRODUCE.md) | End-to-end local reproduction and expected results |
| [09-EVIDENCE.md](docs/09-EVIDENCE.md) | Evidence map, acceptance archive integrity, RC.1 preservation, audit trail |

### 7.1 Environment variables (summary)

`.env.example` is the source of truth. Defaults that matter most: `P3_RUNTIME_DOCKERFILE=Dockerfile.fast` (RC.2 official path), `P3_NODE_AGENTS=25`, `P3_SCHED_CLAIM_BATCH=64`, `P3_LEASE_TTL_MS=3000`, `P3_RENEW_INTERVAL_MS=700`, `P3_SCHED_TICK_MS=60`. Scale and soak runs override agent counts and tuning; see [docs/01-DEPLOYMENT.md](docs/01-DEPLOYMENT.md) and [docs/05-PERFORMANCE.md](docs/05-PERFORMANCE.md).

### 7.2 Reproducing an acceptance-like run (sketch)

```powershell
# clean deploy (fresh p3rc2-* volumes required for a clean acceptance run)
bash p3-docker-rc2/scripts/deploy.sh        # from WSL/bash
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase core -RunId <run-id>
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase scale -RunId <run-id> -SoakSeconds 0
pwsh -File p3-docker-rc2/tests/soak-rc2.ps1 -RunId <run-id> -SoakSeconds 660
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId <run-id> -Prefix local -SkipBuild
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId <run-id>
pwsh -File p3-docker-rc2/scripts/security-audit.ps1 -RunId <run-id>
# export + verify (full verifier needs original RC.1/RC.2 archives; see docs/04 and docs/08)
python3 p3-docker-rc2/verify/check_public_evidence.py
```

The public tree ships the accepted evidence already; generating new runs writes under `p3-docker-rc2/artifacts/` and does not alter the shipped acceptance data unless you overwrite the same run id. Do not modify original RC.1/RC.2 evidence.

---

## 8. Repository layout and public evidence

```
.
├── README.md / README.zh-CN.md     # English / 简体中文
├── LICENSE, THIRD_PARTY_NOTICES.md # MIT for project-owned RC code; third-party licenses retained
├── VERSION, RELEASE_NOTES.md, KNOWN_LIMITATIONS.md, ROADMAP.md
├── docs/                            # user & technical documentation + docs/images/
└── p3-docker-rc2/                   # runtime source and accepted evidence
    ├── compose.yaml, Dockerfile, Dockerfile.fast, .dockerignore, .env.example
    ├── deploy/                      # postgres / nats / netfault build context
    ├── scripts/                     # deploy, stop, health, fault, security, backup/restore
    ├── tests/                       # container-suite, soak, fault-extra, finalize-run
    ├── tools/                       # README for the p3-docker-tools CLI (binary in build/prebuilt + runtime image)
    ├── verify/                      # verify.py, tamper.py, REPORT.md, check_public_evidence.py
    ├── build/workspace/             # P3 source copy + SQL + .cargo + vendor/ (175 crates)
    ├── build/prebuilt/              # Linux release binaries for Dockerfile.fast
    └── artifacts/                   # accepted RC.2 evidence (raw DB export, faults, security, verifier, RC.1 preservation)
```

**What is in the public tree:** project source, required Docker deploy files, deploy/stop/health/test/verification tools, user documentation, README images, license and third-party notices, RELEASE_NOTES / KNOWN_LIMITATIONS / ROADMAP, the accepted RC.2 evidence needed for independent checking, and a read-only RC.1 preservation bundle (`artifacts/rc1-preservation/`). **What is not:** P0–P2 historical research trees, RC.1's full package/archive (preserved separately in the project archive), internal audit/engineering notes, release-engineering scripts, temporary logs/tuning runs, personal machine paths, and any `.env` or credentials. See the release-review whitelist/exclusion lists delivered alongside the tree; the public tree itself contains no internal review notes.

Public evidence is a curated copy: local workspace paths, host name, and local user paths are normalized to placeholders, while raw DB exports and numeric results are unchanged (see `p3-docker-rc2/artifacts/REDACTION_NOTICE.md`). Original RC.1/RC.2 archives are **not modified or deleted** by public-release preparation; the accepted RC.2 archive remains the immutable reference (manifest and tar SHA-256 are recorded in `docs/09-EVIDENCE.md`). For the public tree itself, **`PUBLIC_MANIFEST.json`** and **`PUBLIC_SHA256SUMS.txt`** at the repository root record the file list/sizes and per-file SHA-256 (manifest/checksums exclusions are stated in the manifest). See [docs/09-EVIDENCE.md](docs/09-EVIDENCE.md) for the evidence map and integrity results.

---

## 9. Limits and non-claims

This is an **open-source research/development release**, not a production system and **not a production security certification**. In particular:

- **P3 overall remains `BLOCKED`.** Real multi-host acceptance (three independent hosts/failure domains) has **not** been executed. All RC.2 Docker tests run on **one host / one Docker engine**; containers share a kernel and disk and are not independent failure domains. Single-host Docker success must not be described as multi-host validation.
- **24-hour soak: NOT RUN.** The 12.4-minute short run is not a 24-hour endurance result and must not be described as long-term stability certification. This release does not add a 24h requirement.
- **Docker multi-stage source build (`Dockerfile`) is UNVERIFIED in the acceptance environment.** The official RC.2 image was built with **`Dockerfile.fast`** (prebuilt Linux binaries from the same vendored workspace). Do not claim the source-build path was validated.
- **Trivy CVE database scan is NOT_VERIFIED** (vulnerability DB download did not complete). Offline secret/misconfig scans ran; the `p3-netlab` private-key test string is synthetic; two HIGH static Dockerfile root-user lints and five LOW HEALTHCHECK lints are documented. **We do not claim there are no vulnerabilities.** The `postgres:16` image offline scan was not completed.
- **TLS/mTLS, NATS authentication/accounts, and production key rotation are not implemented.** TLS is static-only in the audit; DB/NATS run plaintext on the private bridge; local `.env` credentials are visible via `docker inspect` (environment injection).
- **Database least-privilege is not implemented:** the application uses the owner/superuser role `p3`; `roles.sql` was not applied to the RC database.
- **Fault matrix is PARTIAL:** 10/18 executed and PASS, 8 NOT_RUN (NET01–04, PG01–03, NATS01). External lab evidence is same-host and does not replace Docker end-to-end network/HA fault tests. PostgreSQL/NATS APIs are same-host LOCAL_LAB only; promotion is manual; no automatic failover/DSN cutover or production RPO/RTO SLA.
- **Outbox → NATS runtime chain is not implemented.** Outbox rows are persistent DB records; `pending` means result/workflow event rows awaiting delivery. There is no runtime relay/consumer, no delivery guarantee, and pending rows are not cleared. NATS is not in the fenced result path.
- **Performance numbers are short burst results**, not production capacity or SLA. Scale runs used a tuned single-scheduler configuration; multi-scheduler scale was not measured. `docker stats` samples are point-in-time, and some node RSS values are implausibly low — not capacity-planning data.
- **No general exactly-once claim; no production HA claim; no enterprise security certification.** Enterprise HA/PITR, real host power-off, cross-host partition, and real NTP/clock-skew tests are out of scope for this release and listed in [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) and [ROADMAP.md](ROADMAP.md).
- **Status of this preparation:** open-source docs/review are prepared; **no Git commit, tag, push, GitHub Release, or Docker Hub push has been executed**; a human maintains the release decision.

---

## 10. License, provenance, and author

- **Project-owned RC code:** MIT — see [LICENSE](LICENSE). This follows the existing `p3-node` / `p3-scheduler` Cargo `license = "MIT"` metadata; P0–P2 historical code is not relicensed by this release.
- **Third-party assets:** vendored crates (175 crates, 304 license files under `p3-docker-rc2/build/workspace/vendor/`) retain their own licenses and are **not** relicensed; PostgreSQL, NATS, Debian, Alpine and other upstream images retain their own terms. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **No third-party asset has been given a new license** by this preparation.

**Author: Lei Meng**  
**Email: [evangel2022@163.com](mailto:evangel2022@163.com)**

For security reports or release questions, contact the author by email. Please do not include secrets or private environment details in public issues. This repository is prepared for commit review; publication and release decisions remain with the author.
