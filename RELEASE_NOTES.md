# Release Notes — Ultra-large-scale Multi-Agent Swarm v0.3.1 (Docker RC.2 basis)

**Release date:** 2026-12-20 (Asia/Shanghai) · **Formal release:** Git tag / GitHub Release **`v0.3.1`** (source/runtime version `0.3.0-docker-rc.2`; Docker image tags `v0.3.1` / `latest`).  
**Author:** Lei Meng · evangel2022@163.com  

> **v0.3.1 erratum (current release):** The initial `v0.3.0` tag/release had a line-ending normalization defect in Git objects for 216 CRLF text files (Git `core.autocrlf` normalized them to LF before the `.gitattributes` byte-preservation rule took effect), so `PUBLIC_SHA256SUMS.txt` did not validate for those files when checked out from the `v0.3.0` tag. `v0.3.1` is the corrected release: all public files are stored byte-exact in Git, the release archive is regenerated from tag `v0.3.1`, and per-file checksums validate. `v0.3.0` tag/release are kept for audit history and marked superseded; do not use `v0.3.0` for new deployments. Docker Hub `v0.3.1` and `latest` point to the corrected release image; the old `v0.3.0` image tag remains for history only.
**Scope:** single-host Docker multi-container reference runtime. **Not real multi-host. Not 24-hour soak. Not production-security-certified. P3 overall remains BLOCKED.**

## Published artifacts (v0.3.1)

- **GitHub repository:** <https://github.com/evangel2022/E-AI-Robot-Ultra-large-scale-multi-agent-swarm> (public)
- **GitHub Release:** <https://github.com/evangel2022/E-AI-Robot-Ultra-large-scale-multi-agent-swarm/releases/tag/v0.3.1> — assets: `ultra-large-scale-multi-agent-swarm-v0.3.1.tar.gz` and `SHA256SUMS`
- **Docker Hub runtime image:** <https://hub.docker.com/r/ninjaclan/ultra-large-scale-multi-agent-swarm>
  - tags `v0.3.1` and `latest` (same digest); built from the RC.2 source tree via `Dockerfile.fast` (image label `0.3.0-docker-rc.2`)
  - `docker pull ninjaclan/ultra-large-scale-multi-agent-swarm:v0.3.1`
  - Full-stack deployment: pull the runtime image, build the PostgreSQL/NATS helper images from this repository once, then deploy with the published image as described in README §3.11 / `docs/01-DEPLOYMENT.md`.
- **Version mapping:** formal release/tag `v0.3.1` = source/runtime RC.2 (`VERSION` = `0.3.0-docker-rc.2`, image label `0.3.0-docker-rc.2`). RC.2 evidence/testing below was executed on `p3docker-rc2-20261220-223800` before this formal release; no test result was re-generated for the tag.

---
## Highlights

This is the first open-source-facing release package of the P3 Docker runtime. It packages a database-fenced multi-agent reliability kernel into a single-host Docker Compose stack, together with fault injection, security checks, a tamper suite, and an independent verifier.

- **Database-authoritative coordination:** PostgreSQL is the authority for tasks, leases, fencing tokens, checkpoints, results, effects, workflows, events, rejections, and outbox rows.
- **Monotonic fencing:** every lease grant gets a strictly increasing fencing token from a trigger-guarded counter; stale-token and non-RUNNING commits are rejected by database guards.
- **Durable checkpoint chain + fail-closed corruption handling:** checkpoint versions, state/input digests, and content SHA-256 are verified; a corrupt current checkpoint leads to a `checkpoint_corrupt` FAILED task with no result/effect, and the corrupt blob is preserved and isolated.
- **At-most-one effective result/effect per SUCCEEDED task in the tested model:** duplicates are rejected at the database boundary and verified independently. This is **not** a general exactly-once claim.
- **Independent verification:** `verify.py` recomputes the claims from raw DB exports and evidence; `tamper.py` proves the expected checks fail on altered copies; a lightweight `check_public_evidence.py` works directly from the public evidence.
- **Open-source documentation:** English + Simplified Chinese READMEs, architecture/core-flow/topology diagrams, deployment/operations/troubleshooting/verification/performance/fault/security/evidence guides, MIT license, third-party notices, roadmap and explicit limitations.

## What was fixed since RC.1

| Item | RC.1 | RC.2 |
|---|---|---|
| DOCKER-C03 node hard stop/takeover | harness-partial | **PASS 18/18, 5,817 ms** — node-1 held down (`restart=no`) with 24 active leases; 24 takeovers; workflow SUCCEEDED while node down; old-token effective rows 0 |
| DOCKER-C04 node stop/takeover/restart | harness-partial | **PASS 18/18, 6,023 ms** — 80 tasks; old-token rows 0; unique results/effects |
| DOCKER-LEASE03 takeover probe | harness-partial | **PASS 10/10, 1,240 ms** — schedulers paused around the probe; no task stealing |
| DOCKER-CHK01 checkpoint corruption | corrupt blob left on an already-SUCCEEDED task | **PASS 19/19, 12,845 ms** — schedulers stopped, owner `restart=no` + stopped, the current checkpoint corrupted while RUNNING; takeover fails closed: exactly one `checkpoint_corrupt` FAILED task, 0 result/effect, workflow FAILED, corrupt v17 blob isolated; follow-up SUCCEEDED |
| DOCKER-DUP01 duplicate result/effect | harness regex too narrow | **PASS 8/8, 1,231 ms** — duplicate INSERTs rejected by `p3_fencing_rejected` triggers; row counts unchanged |
| DOCKER-OUTBOX01 outbox consistency | not run | **PASS 10/10, 325 ms** — test-side relay simulation; pending rows are not cleared |
| Security audit | 16/2/1/1/0 | final RC.2: **PASS_WITH_FINDINGS 16/2/1/1/0** (VERIFIED 16, STATIC_ONLY 2, NOT_VERIFIED 1, FINDING 1, FAIL 0); `.env` absent (`env_file_present=false`), repo hits 0 |
| Tamper suite | RC.1 21 cases | **30/30 cases detected as expected** (21 RC.1 + 9 RC.2-specific); control clean 54/54; source unchanged. An initial 27/30 run was caused by three Python-3.8 mutation-harness bugs — harness fixed, only those three cases rerun (3/3 detected), raw logs preserved, no assertion lowered |
| Clean deployment | RC.1 volumes | fresh **`p3rc2-*`** volumes; `.env` auto-generated with random local credentials (placeholder values refused); 12/12 healthy |
| Image label | rc.1 label on early build | `Dockerfile.fast` label `0.3.0-docker-rc.2`; runtime image rebuilt/redeployed; live digest `sha256:6dbd9b05d5cbbcb0c6611d83a3f2055000f925c9b4e8fab7d2ed6cb38ede8f58` |

RC.1 evidence (including the original CHK01 anomaly) is preserved unchanged; a read-only preservation bundle is included under `p3-docker-rc2/artifacts/rc1-preservation/`. The full RC.1 package/archive is kept in the project archive and is not part of the public release tree.

## RC.2 verification summary (run `p3docker-rc2-20261220-223800`)

| Area | Result |
|---|---|
| Environment | Windows 11, Docker Desktop Linux engine 29.8.2, Compose 5.5.1, 20 CPU / 16 GiB, **single host** |
| Clean deployment | 12/12 containers healthy; DB 0 tasks / 100 agents / 3 schedulers / counter 0 |
| Core container suite | **52/52 PASS** |
| Scale (short burst) | **100/100, 300/300, 1,000/1,000**; 0 failed, 0 duplicate; 2,079 / 3,661 / 10,605 ms; 48.10 / 81.94 / 94.30 tasks/s; single scheduler + claim batch=n + 30 s TTL |
| Fault matrix | **10 PASS / 0 FAIL / 8 NOT_RUN** (`PASS_WITH_NOT_RUN`); C01 6,290, C02 12,604, C03 5,817, C04 6,023, LEASE01 1,243, LEASE02 640, LEASE03 1,240, CHK01 12,845, OUTBOX01 325, DUP01 1,231 ms; NOT_RUN NET01–04, PG01–03, NATS01 |
| Additional evidence | deterministic `fault-extra` node-stop **8/8, 6,119 ms**, 12 takeovers; same-host PG lab 10/10 (RTO 644 ms; carried from RC.1, not rerun); NATS lab 25/25 (leader 334 ms, rejoin 2,920 ms; carried, not in fenced path); backup/restore PASS |
| Short stability | **12.4 min** (660 s loop / 743.8 s total); 50 batches / 600 tasks all succeeded / 0 failed / 0 duplicate / 5 container restarts / 51 samples; **NOT 24 h** |
| Security audit | **PASS_WITH_FINDINGS**: 20 checks = VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0 |
| Trivy 0.77.0 | runtime + NATS offline secret/misconfig = 0 / 0; filesystem = 1 synthetic `PRIVATE KEY` test string (`p3-netlab`) + 7 Dockerfile lints (2 HIGH static root-user, 5 LOW HEALTHCHECK); **CVE database scan NOT_VERIFIED**; postgres image offline scan not completed; **no "no vulnerabilities" claim** |
| Independent verifier | **54/54 checks PASS**, 0 failed; `local_docker_verdict=PASS`; `rc_verdict=PASS_WITH_RESERVATIONS`; `commit_review_verdict=READY_WITH_RESERVATIONS`; 13 reservations |
| Tamper | **30/30 detected as expected**; control clean (54/54); source unchanged |
| Package recheck | **11/11 PASS**; RC.2 manifest 9,055/9,055 covered checksums |
| Public evidence checker | **24/24 PASS** (`verify/check_public_evidence.py`) |
| Baselines | P3 512/512; P0–P2 686/686; RC.1 manifest/tar intact; P1/P2 live DB unchanged |

## Known issues and limitations (summary)

Full list: [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

- **P3 overall remains BLOCKED** — real multi-host (three independent hosts/failure domains) was not executed; single-host containers are not independent failure domains.
- **24-hour soak NOT RUN**; the short soak is not an endurance certification.
- **Docker multi-stage source build (`Dockerfile`) UNVERIFIED** in the acceptance environment (Debian apt downloads stalled); the official image uses **`Dockerfile.fast`** with prebuilt Linux binaries from the same vendored workspace.
- **Trivy CVE scan NOT_VERIFIED**; offline secret/misconfig scans only. No claim of zero vulnerabilities.
- **TLS/mTLS, NATS authentication/accounts, production key rotation: not implemented** (TLS static-only; plaintext on the private bridge).
- **DB least privilege not implemented** — application uses owner/superuser role `p3`.
- **Fault matrix partial** — 8 of 18 scenarios NOT_RUN (NET/PG/NATS end-to-end); same-host labs are supplementary, not a substitute.
- **Outbox → NATS runtime relay/consumer not implemented** — outbox rows are DB-internal persistent records; pending rows are not cleared; no delivery guarantee; NATS is not in the fenced result path.
- **Performance numbers are short-burst, single-host results**, not a production SLA; scale used a tuned single-scheduler configuration.
- **No general exactly-once claim, no production HA claim, no enterprise security certification.**
- **No publication has been executed** — Git commit/tag/push, GitHub Release and Docker Hub push remain for separate explicit authorization.

## Upgrade / compatibility notes

- RC.2 uses new `p3rc2-*` named volumes and can coexist with RC.1's preserved `p3-*` volumes (not reused).
- The Compose project/container names and API/schema baseline remain the same family as RC.1; this is a release candidate, not a stable 1.0 — expect schema/ops changes in future releases.
- `.env` is never included in source or archives; generate it locally via deploy scripts and keep it out of version control.
- The prebuilt-binary fallback (`Dockerfile.fast`) is an acceptance-environment workaround; a stable release should build from source in CI.

## License

Project-owned RC code is MIT (see [LICENSE](LICENSE)); third-party vendored crates and upstream images retain their own licenses (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

## Author

**Lei Meng** · [evangel2022@163.com](mailto:evangel2022@163.com)
