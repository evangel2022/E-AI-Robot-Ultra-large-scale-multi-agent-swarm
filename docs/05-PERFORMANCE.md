# 05 — Performance and Short-Stability Results

**Run:** `p3docker-rc2-20261220-223800` · **Date:** 2026-12-20 (Asia/Shanghai)  
**Environment:** Windows 11 Enterprise x86_64, Docker Desktop Linux engine 29.8.2, Compose v5.5.1, 20 CPU / 16 GiB, **single host**.  
**Scope:** one host, containers sharing kernel/disk. **These are short bursts and a 12.4-minute stability run, not a production SLA and not a 24-hour endurance result.** P3 overall remains `BLOCKED` (real multi-host not executed).

## 1. Scale — 100 / 300 / 1,000 agents

| Agents | Agents with results | Tasks / succeeded / failed | Duration | Throughput | e2e p50 / p95 / p99 | Checkpoints |
|---:|---:|---|---:|---:|---|---:|
| 100 | 100/100 | 100 / 100 / 0 | 2,079 ms | 48.10 tasks/s | 821.5 / 1,233.5 / 1,293.1 ms | 300 |
| 300 | 300/300 | 300 / 300 / 0 | 3,661 ms | 81.94 tasks/s | 1,661.1 / 2,720.2 / 2,810.1 ms | 900 |
| 1,000 | 1,000/1,000 | 1,000 / 1,000 / 0 | 10,605 ms | 94.30 tasks/s | 5,221.4 / 9,083.8 / 9,342.3 ms | 3,000 |

- **0 failed, 0 duplicate results**; all tasks validated by `p3-docker-tools validate`.
- **Tuning used for scale:** one scheduler, `claim_batch = n`, 30 s lease TTL / 5 s renewal, 4 node containers with 25 / 75 / 250 agents per node. The core and lease-fault phases use **3 schedulers + 3 s TTL** and separately demonstrate multi-scheduler contention. The scale figures are therefore **not** multi-scheduler throughput.
- A 3 s TTL scaling attempt reached 964/1000 (tail leases expired before execution); it is tuning evidence, not the acceptance result. Earlier failed/tuning attempts are not part of the clean 100/300/1000 acceptance rows.
- e2e latency is measured from task/lease/result timestamps in PostgreSQL and recomputed by the verifier; throughput = tasks / measured duration.

## 2. DB / resource snapshots at scale

Snapshots from `scale.json` / `docker_stats` (one-shot `docker stats` around each scale completion; **point-in-time, not peak time series**):

| Metric | 100 | 300 | 1,000 |
|---|---:|---:|---:|
| DB size | 25.3 MiB | 32.1 MiB | 49.7 MiB |
| PG connections | — | — | 73 |
| Outbox pending | 530 | 831 | 1,832 |
| Fencing counter | 591 | 891 | 1,891 |
| db-primary CPU / RSS (sample) | — | — | 12.27% / 323.1 MiB |
| db-standby CPU / RSS (sample) | — | — | 0.57% / 71.64 MiB |
| scheduler-1 CPU / RSS (sample) | — | — | 0.58% / 3.47 MiB |
| node containers CPU / RSS (sample) | — | — | 0.27–0.34% / 3.38–6.36 MiB |
| NATS containers (3) | — | — | small; see `scale.json` |

> The node RSS values are implausibly low for real process footprint (likely cgroup/stat sampling artifact); treat them as **not capacity-planning data**. One-shot `docker stats` is not a continuous resource series. CPU is on the host's 20-core percentage basis.

The scale run writes `artifacts/docker-run/<runid>/scale.json`, `soak.json`, `soak-samples.jsonl`, and `db_export/`; these are the authoritative raw records.

## 3. Short stability run — 10–30 minutes, **NOT 24 hours**

| Item | RC.2 result |
|---|---|
| Requested | 660 s (11 min) |
| Soak loop | **660.6 s** (started 22:54:45, loop ended 23:05:45) |
| Total including validation | **743.8 s (12.4 min)** |
| Batches / tasks | **50 batches / 600 tasks — 600 succeeded, 0 failed, 0 duplicate** |
| Workflows | 50/50 validated & SUCCEEDED |
| Container restarts | **5**: node-4 @12.8 s, scheduler-2 @70.7 s, node-2 @145.5 s, scheduler-1 @278.9 s, node-3 @461.4 s — all healthy again |
| Resource samples | **51** samples, spanning 650.4 s (`soak-samples.jsonl`) |
| Aggregate CPU / memory | CPU roughly **12–32%** (host 20-core percentage basis), memory roughly **351–477 MB** across 12 containers |
| Label | `DOCKER_SHORT_SOAK_NOT_24H`, `is_24h=false` |

**This is not a 24-hour endurance test and must not be presented as long-term stability certification.** A real workload ran continuously in batches of 12 tasks (4 steps, 60 ms per step); node/scheduler containers were restarted during the run; final results were validated and independently recomputed. 24h soak is NOT RUN and is out of scope for this release.

## 4. Final database totals (after soak + fault-extra)

| Metric | Value |
|---|---:|
| Tasks | **2,449** = 2,448 SUCCEEDED + **1 FAILED** (expected CHK01 `checkpoint_corrupt`, isolated) |
| Results / effects | 2,448 / 2,448 |
| Workflows | 71 = 70 SUCCEEDED + 1 FAILED |
| Checkpoints | 11,287 |
| Outbox | 2,519 = 2,495 pending + 24 published |
| Fencing counter | 2,515 |
| Active leases | 0 |

`db_export/p3_*.jsonl` + `db_export/stats.json` are the raw source; the verifier and `check_public_evidence.py` recompute from them. Pending outbox rows are expected: the runtime has **no Outbox→NATS relay/consumer**, pending rows are not cleared, and no delivery guarantee is claimed.

## 5. Fault recovery timings (summary)

| Scenario | Recovery |
|---|---:|
| C01 scheduler kill + restart (140 tasks) | 6,290 ms |
| C02 scheduler stop/start (120 tasks) | 12,604 ms |
| C03 node-1 hard stop, 24 active leases, held down through takeover | 5,817 ms |
| C04 node-2 stop, 80 tasks, held down through takeover | 6,023 ms |
| LEASE01 stale-token rejection | 1,243 ms |
| LEASE02 24-way race | 640 ms |
| LEASE03 takeover with schedulers paused | 1,240 ms |
| CHK01 corrupt checkpoint fail-closed | 12,845 ms |
| OUTBOX01 outbox consistency (test-side simulation) | 325 ms |
| DUP01 duplicate result/effect rejection | 1,231 ms |
| `fault-extra` deterministic node stop (12 takeovers) | 6,119 ms |

Recovery time definitions and per-check evidence are in [docs/06-FAULT-TESTING.md](06-FAULT-TESTING.md) and `artifacts/faults/<runid>/faults/<ID>.json`. Same-host PG/NATS lab recovery figures are supplemental and not production RPO/RTO SLAs.

## 6. What these numbers do NOT mean

- Not production capacity, throughput guarantees, or SLOs; not a multi-host benchmark.
- Not a multi-scheduler scaling result (scale used one scheduler; core proves 3-scheduler contention only at small scale).
- Not a continuous resource profile: `docker stats` samples are one-shot; no long-term memory/WAL/disk growth curve.
- Not a 24-hour stability certification; short soak is explicitly labelled NOT 24h.
- Not a security or HA certification; see [docs/07-SECURITY.md](07-SECURITY.md) and [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
- Repeating on different hardware, fewer CPUs, cold caches, or different storage will produce different numbers. Compare only with the same environment and tuning.
