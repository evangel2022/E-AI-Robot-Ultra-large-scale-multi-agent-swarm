# 08 — Reproduce and Verify Locally

**Goal:** start from the public tree, run the stack and the test suites, and check the evidence.  
**Reference run:** `p3docker-rc2-20261220-223800` (Windows 11, Docker Desktop 29.8.2, Compose 5.5.1, 20 CPU / 16 GiB, single host).  
**Not in scope / not run:** real multi-host, 24h soak, production TLS/mTLS, enterprise HA/PITR. **P3 overall remains BLOCKED.**

> A fresh local run writes new artifacts under `p3-docker-rc2/artifacts/` with a **new run id**. Do **not** overwrite the shipped RC.2 acceptance evidence (`p3docker-rc2-20261220-223800`). Do not modify RC.1 or RC.2 original archives.

## 0. Fastest path — verify the shipped evidence (no Docker)

```bash
# from the repository root; Python 3.8+, stdlib only
python3 p3-docker-rc2/verify/check_public_evidence.py
```

Expected: **24/24 passed**. It reads `p3-docker-rc2/artifacts/` (raw DB export, verifier/tamper/recheck, fault/security summaries). This does not rebuild or rerun the stack; it checks that the shipped public evidence is internally consistent.

## 1. Prerequisites

Docker Desktop/Engine with Compose v2; bash + openssl (or PowerShell 7); Python 3.8+; base images `postgres:16`, `alpine:3.20`, `debian:bookworm-slim`; several GB free. See [docs/01-DEPLOYMENT.md](01-DEPLOYMENT.md). **Official image path is `Dockerfile.fast`; the multi-stage source build `Dockerfile` is UNVERIFIED.**

## 2. Clean deployment

From the repository root:

```bash
# Linux / WSL / macOS
bash p3-docker-rc2/scripts/deploy.sh
```

```powershell
# Windows PowerShell 7
pwsh -File p3-docker-rc2/scripts/deploy.ps1 -Wait -TimeoutSeconds 180
```

For a **clean** acceptance-like run, start from fresh `p3rc2-*` volumes (if the stack already ran, archive any evidence and explicitly reset only this project's volumes):

```bash
bash p3-docker-rc2/scripts/stop.sh --volumes   # DESTRUCTIVE: removes p3rc2-* volumes only; archive first
bash p3-docker-rc2/scripts/deploy.sh
```

Check:

```powershell
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
```

RC.2 clean-start state: 12/12 healthy; 100 agents; 3 schedulers; DB summary `tasks 0, results 0, effects 0, leases 0, counter 0, outbox_pending 0`; `pg_stat_replication` shows `walreceiver|streaming|sync`.

## 3. Core suite (3 schedulers, 3 s TTL)

```powershell
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase core -RunId rc2-local-core
```

- Runs smoke, multi-scheduler claim contention, lease renewal, and deterministic fence/lease probes (`fault-race`, `fault-stale`, `fault-takeover`).
- RC.2: **52/52 PASS**; multi-scheduler probe: `claim_wins=32`, `acquire rejections=64`, 2 schedulers with wins, 24/24 successful; 16 lease renewals observed.
- Output: `p3-docker-rc2/artifacts/docker-run/<run-id>/core.json` + logs. Run **core on a clean stack** before scale/faults.

## 4. Scale suite (100 / 300 / 1,000 agents)

```powershell
pwsh -File p3-docker-rc2/tests/container-suite.ps1 -Phase scale -RunId rc2-local-scale -SoakSeconds 0
```

- Recreates node/scheduler containers per scale: 25/75/250 agents per node, single scheduler, `claim_batch=n`, 30 s TTL; then restores 3 schedulers. At the end nodes remain at 250 agents each.
- RC.2: **100/100, 300/300, 1,000/1,000**; 0 failed, 0 duplicate; 2,079 / 3,661 / 10,605 ms; 48.10 / 81.94 / 94.30 tasks/s; e2e p50/p95/p99 821.5/1,233.5/1,293.1 → 1,661.1/2,720.2/2,810.1 → 5,221.4/9,083.8/9,342.3 ms.
- `-SoakSeconds 0` runs only the three scale rows; the eighth scale check (`short_soak.workflows_valid`) is satisfied by the separate soak run in the next step. If you run `-Phase scale` without a following soak, expect that check to be false — run the soak before finalizing.
- Output: `artifacts/docker-run/<run-id>/scale.json`.

## 5. Short soak (10–30 min; NOT 24 h)

```powershell
pwsh -File p3-docker-rc2/tests/soak-rc2.ps1 -RunId rc2-local-scale -SoakSeconds 660
```

- Runs 12-task batches continuously, restarts node/scheduler containers at fixed batch milestones, samples `docker stats` into `soak-samples.jsonl`, validates all workflows and merges `short_soak` into `scale.json` (plus `soak.json`).
- RC.2: loop **660.6 s**, total **743.8 s (12.4 min)**; **50 batches / 600 tasks all succeeded**; **5 restarts**; **51 samples** span 650.4 s; **NOT 24 h**.
- Use the same `RunId` as the scale run (so `scale.json.short_soak` is merged); the soak script expects a 1,000-agent / 3-scheduler topology.

## 6. Fault injection

```powershell
# Core matrix: C01–C04, LEASE01–03, CHK01, OUTBOX01, DUP01 (~2–3 min)
pwsh -File p3-docker-rc2/scripts/fault-suite.ps1 -Phase core -RunId rc2-local-faults -Prefix local -SkipBuild

# Deterministic node-stop / takeover evidence (writes fault-extra.json to its own run dir)
pwsh -File p3-docker-rc2/tests/fault-core-extra.ps1 -RunId rc2-local-faults
```

- Run on a healthy stack, not concurrently with core/scale/soak. The suite restores nodes/schedulers and policies; verify health afterwards.
- RC.2: **10 PASS / 0 FAIL / 8 NOT_RUN**; recovery: C01 6,290, C02 12,604, C03 5,817, C04 6,023, LEASE01 1,243, LEASE02 640, LEASE03 1,240, CHK01 12,845, OUTBOX01 325, DUP01 1,231 ms; `fault-extra` 8/8, 6,119 ms.
- CHK01 intentionally leaves **one** `checkpoint_corrupt` FAILED task (`<prefix>-chk01-task-001`); do not run CHK01 twice on the same acceptance DB or the expected "exactly one FAILED task" check will fail. NET/PG/NATS cases are `-Phase all`/`network`/`ha`/`nats`; RC.2's accepted run did not execute them (NOT_RUN). See [docs/06-FAULT-TESTING.md](06-FAULT-TESTING.md).

## 7. Security audit

```powershell
pwsh -File p3-docker-rc2/scripts/security-audit.ps1 -RunId rc2-local-security -SkipTrivy
```

- For the final `.env`-absent audit (`env_file_present=false`), move `p3-docker-rc2/.env` outside the workspace before running, then restore it if you still need to run tools (the accepted RC.2 audit did this; never commit `.env`).
- RC.2: **PASS_WITH_FINDINGS** — 20 checks: VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0; repo hits 0. Trivy CVE scan is **not** run by this script (`-SkipTrivy`); it is **NOT_VERIFIED**. See [docs/07-SECURITY.md](07-SECURITY.md).

## 8. Export and finalize your run

`p3-tools export` writes a consistent snapshot of all P3 tables as JSONL. `tests/finalize-run.ps1` aggregates core/scale/faults/security into `summary.json` and sanitizes container inspect. It expects a `run_meta.json` in the run dir:

```powershell
# create/adapt artifacts/docker-run/<run-id>/run_meta.json (see the accepted run's run_meta.json for fields)
pwsh -File p3-docker-rc2/tests/finalize-run.ps1 -RunId rc2-local-faults
```

- Requires `p3-docker-rc2/.env` at `p3-docker-rc2/.env` (run from inside `p3-docker-rc2/` or the script resolves its root and needs `.env` there).
- Raw inspect is never written: `container-inspect.json` is a redacted security projection (no `Config.Env`/`Args`). Fault raw DSNs are redacted by the fault suite.
- Evidence: `artifacts/docker-run/<run-id>/db_export/`, `summary.json`, `soak*.json(l)`, `fault-extra.json`, logs; `artifacts/faults/<run-id>/`; `artifacts/security/<run-id>/`; `artifacts/verifier/`.

## 9. Independent verification of your run

For a quick sanity check of the shipped public evidence, use §0. For **your own** run, options:

- **Full independent verifier/tamper**: use the original RC.1/RC.2 archive layout (as in the RC.2 acceptance run). The public tree does not republish the full RC.1 package or the original tar context, so the manifest/tar/RC.1-retention checks cannot pass on the pared tree. With preserved archives, run `verify/verify.py` with explicit `--run-dir`, `--evidence-root`, `--rc-dir`, `--rc1-dir`, `--rc2-tar`, `--rc1-tar`, `--rc2-workspace`, `--expected-runid`; see [docs/04-VERIFICATION.md](04-VERIFICATION.md) §6.
- **Public evidence checker** works only on the shipped evidence layout/run-id; for a new run, adapt or use the full verifier. It is intentionally not a full reimplementation.
- **Manual recompute**: `check_public_evidence.py` is readable (~300 lines) and shows which invariants to recompute from `db_export/*.jsonl` (counts, token equality, checkpoint digests, CHK01 isolation, scale/soak shape).

Do not edit `MANIFEST.json`/`SHA256SUMS.txt`; the public tree is not the RC.2 acceptance package manifest. The accepted RC.2 archive remains the immutable reference: **9,055 covered files, 437,319,208 bytes, tar 93,676,995 bytes, SHA-256 `1ca63d429219d96a794c0d99d0441616b05310c627ebc7d8b19709f66ce8ccb8`** (see [docs/09-EVIDENCE.md](09-EVIDENCE.md)).

## 10. Expected result checklist

- [ ] 12/12 containers healthy; DB fresh (clean deploy) or 2,449 tasks (accepted evidence).
- [ ] Core 52/52; scale 8/8 after soak merge (100/100, 300/300, 1000/1000; 0 failed/duplicate).
- [ ] Soak: 50 batches / 600 tasks / 5 restarts / 51 samples; NOT 24 h.
- [ ] Faults: 10 PASS / 0 FAIL / 8 NOT_RUN; CHK01 exactly one FAILED `checkpoint_corrupt` task; `fault-extra` 8/8.
- [ ] Security: PASS_WITH_FINDINGS 16/2/1/1/0; Trivy CVE NOT_VERIFIED.
- [ ] Public evidence check: 24/24; accepted full verifier: 54/54; tamper: 30/30; recheck: 11/11.
- [ ] No `.env` or credentials in archives/logs; do not publish an internal `.env`.

If numbers differ on your hardware, that is expected; report your environment/tuning honestly and do not overwrite the accepted evidence.
