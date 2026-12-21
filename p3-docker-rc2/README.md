# p3-docker-rc2 — Runtime Source and Accepted RC.2 Evidence

This directory contains the runnable P3 Docker RC.2 stack: Compose file, Dockerfiles, deploy configs, scripts, tests, independent verification tools, source/build inputs, and the accepted RC.2 evidence.

**Start with the project README at the repository root:** [`../README.md`](../README.md) (English) · [`../README.zh-CN.md`](../README.zh-CN.md) (简体中文).

## Quick reference (run from repository root)

```bash
# deploy (generates a random local .env on first run; official Dockerfile.fast path)
bash p3-docker-rc2/scripts/deploy.sh
# health (PowerShell 7)
pwsh -File p3-docker-rc2/scripts/health.ps1 -Wait -TimeoutSeconds 180
# public evidence check (no Docker required)
python3 p3-docker-rc2/verify/check_public_evidence.py
# stop, keeping volumes
bash p3-docker-rc2/scripts/stop.sh
```

Published runtime image: `docker pull ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.1` (release tag `v0.3.1`; see [`../README.md`](../README.md) §3.11 and [`../docs/01-DEPLOYMENT.md`](../docs/01-DEPLOYMENT.md) §3.4).`n`nFull documentation: [`../docs/01-DEPLOYMENT.md`](../docs/01-DEPLOYMENT.md) · [`../docs/02-OPERATIONS.md`](../docs/02-OPERATIONS.md) · [`../docs/03-TROUBLESHOOTING.md`](../docs/03-TROUBLESHOOTING.md) · [`../docs/04-VERIFICATION.md`](../docs/04-VERIFICATION.md) · [`../docs/08-REPRODUCE.md`](../docs/08-REPRODUCE.md) · [`../docs/09-EVIDENCE.md`](../docs/09-EVIDENCE.md).

## Layout

| Path | Content |
|---|---|
| `compose.yaml` | Compose project `p3docker`: 12 long-running containers + one-shot `p3-tools` |
| `Dockerfile`, `Dockerfile.fast` | Multi-stage source build (**UNVERIFIED**) and official prebuilt-binary build path |
| `deploy/` | PostgreSQL, NATS, netfault build contexts/configs |
| `scripts/` | deploy/stop/health, fault suite, security audit, backup/restore, entrypoints |
| `tests/` | `container-suite.ps1` (core/scale), `soak-rc2.ps1`, `fault-core-extra.ps1`, `finalize-run.ps1` |
| `verify/` | `verify.py` (full independent verifier), `tamper.py`, `REPORT.md`, `check_public_evidence.py` (public sanity check) |
| `build/workspace/` | P3 source copy + SQL + `.cargo` + vendored crates (175) |
| `build/prebuilt/` | Linux release binaries used by `Dockerfile.fast` |
| `artifacts/` | Accepted RC.2 evidence: run export/faults/security/verifier/pg-nats lab/RC.1 preservation; see [docs/09-EVIDENCE.md](../docs/09-EVIDENCE.md) |

## Verification state

- Independent verifier: **54/54 checks PASS**; `local_docker_verdict=PASS`; `commit_review_verdict=READY_WITH_RESERVATIONS`; 13 reservations.
- Tamper suite: **30/30 detected as expected**; control clean; source unchanged. Final package recheck: **11/11 PASS**.
- Public evidence checker: **24/24 PASS**.
- **Not production-ready / not production-security-certified. Single-host only. 24h soak NOT RUN. Real multi-host NOT RUN. P3 overall BLOCKED.** CVE scan NOT_VERIFIED; source Docker build UNVERIFIED; see [../KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).

> The accepted RC.2 evidence in this directory is a **public, path-redacted copy** of the original acceptance artifacts (local workspace paths/hostname normalized; see `artifacts/REDACTION_NOTICE.md`). The unmodified original RC.2 archive remains the authoritative acceptance artifact; numeric results and raw DB exports are unchanged.

**Author:** Lei Meng · evangel2022@163.com · Project license: MIT (`../LICENSE`).
