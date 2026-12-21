# P3 Docker RC — Release Notes

**Version:** `0.3.0-docker-rc.2`  
**Release date:** 2026-12-20 (Asia/Shanghai)  
**Status:** **Release Candidate — local only, NOT published.** Delivered locally (directory + tarball + SHA-256); no Git commit/tag/push, no GitHub Release, no Docker Hub/registry push, no package publication/announcement.  
**Scope:** Single-host Docker Desktop (Linux engine) multi-container RC. **Not** real multi-host, **not** 24 h soak, **not** production-ready, **not** production security certified.  
**License:** project-owned RC code MIT (consistent with existing `p3-node`/`p3-scheduler` Cargo metadata); third-party vendored crates untouched. See `LICENSE` + `THIRD_PARTY_NOTICES.md`.  
**P3 overall verdict:** remains **BLOCKED** (real multi-host acceptance unmet). This RC is a separate single-host Docker research/development release and does not upgrade the P3 verdict.

## 1. Highlights (RC.2)

- **Fault-suite fixes + rerun:** DOCKER-C03/C04, LEASE03, CHK01 were fixed in `scripts/fault-suite.ps1`/`fault_suite_lib.ps1` and rerun on the clean RC.2 stack:
  - C03/C04: hold the killed/stopped node down until lease expiry/takeover; query old leases correctly.
  - LEASE03: pause schedulers around the takeover probe so real agents do not claim the probe task.
  - CHK01: stop schedulers, set the owner `--restart=no`, corrupt the current checkpoint while RUNNING, then restore schedulers and observe takeover → `checkpoint_corrupt` FAILED with **no result / no effect**, corrupt blob isolated on the FAILED task (not on a SUCCEEDED task), evidence preserved.
  - **Outcomes:** **C03 PASS 18/18 (5,817 ms); C04 PASS 18/18 (6,023 ms); LEASE03 PASS 10/10 (1,240 ms); CHK01 PASS 19/19 (12,845 ms)**. CHK01: exactly one FAILED task `rc2df-2249-chk01-task-001` (`checkpoint_corrupt`, attempt 2, token 461, checkpoint v17), 0 result/effect, corrupt blob preserved and isolated on the FAILED task, workflow FAILED, follow-up SUCCEEDED. Full matrix: **PASS 10 / FAIL 0 / NOT_RUN 8** (PARTIAL; `PASS_WITH_NOT_RUN`) — see `docs/06-FAULT-INJECTION.md`.
- **Clean RC.2 deployment:** **12/12 containers healthy** on fresh `p3rc2-pg-primary-data`, `p3rc2-pg-standby-data`, `p3rc2-nats-1..3-data`, `p3rc2-evidence`; DB at start 0 tasks / 100 agents / 3 schedulers / counter 0; random `.env` auto-generated; RC.1 volumes and evidence preserved, not reused. Core container suite: **52/52 PASS**.
- **Random `.env` by default:** `scripts/deploy.sh` and `scripts/deploy.ps1` now generate random local DB/replication credentials from `.env.example` when `.env` is absent, `chmod 600` (bash), and refuse to deploy if `change-me-local` placeholders remain. No default placeholder is used. This is local hygiene only, **not** production secret management.
- **Source multi-stage Docker build:** **UNVERIFIED / FAILED-in-env** — direct `docker build` attempted twice (~22:33, ~22:36) and stalled on Debian apt `Packages` download (`Ign:4 ... bookworm/main`); no cargo compile; local builder-base workaround abandoned per external-network allowance (see `docs/05` §2, `docs/08` §2). Official RC.2 image = **`Dockerfile.fast`** fallback (prebuilt Linux binaries from the same Rust 1.100.1/vendored workspace; RC.2 label fixed to `0.3.0-docker-rc.2`; rebuilt/redeployed after soak; DB persists).
- **100 / 300 / 1000 agents:** **100/100, 300/300, 1000/1000** agents with results; tasks **100/100, 300/300, 1000/1000**; 0 failed, 0 duplicate results; duration **2,079 / 3,661 / 10,605 ms**; throughput **48.10 / 81.94 / 94.30 tasks/s**; e2e p50/p95/p99 **821.5/1,233.5/1,293.1**, **1,661.1/2,720.2/2,810.1**, **5,221.4/9,083.8/9,342.3 ms**; checkpoints 300/900/3,000; single scheduler + claim batch=n + 30 s TTL. See `docs/05-PERFORMANCE.md`.
- **Short soak (10–30 min, NOT 24 h):** requested **660 s (11 min)** from 22:54:45; restarts of node/scheduler containers during soak; **50 批 / 600 任务全部成功 / 0 failed / 5 次重启 / 51 采样 / 循环 660.6 s（总 743.8 s）** (see `docs/05` §5). Does not substitute for 24 h.
- **Trivy 0.77.0 + open-source security checks:** offline runtime image secret+misconfig scan = **0 secrets / 0 misconfigs**; FS scan = 1 synthetic `PRIVATE KEY` test string in `p3-netlab` redact test + 7 misconfigs (2 HIGH static Dockerfile root-user lints: official PG entrypoint drops to postgres UID 999, netfault test-only sidecar; 5 LOW no HEALTHCHECK, compose-level healthchecks exist). **Image CVE scan NOT_VERIFIED** (vuln DB download failed over network; no known HIGH/CRITICAL; not production certified). Security audit fixed rerun: **`PASS_WITH_FINDINGS`, 20 checks = VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 (Trivy vuln DB) / FINDING 1 (DB least privilege) / FAIL 0**; final rerun after `.env` moved out: `PASS_WITH_FINDINGS` 16/2/1/1/0, `env_file_present=false`, repo hits 0. See `docs/04-SECURITY-AUDIT.md` and `artifacts/security/trivy/`.
- **Independent verifier + tamper:** `verify.py`: **54/54 checks PASS**, `local_docker_verdict=PASS`, `rc_verdict=READY_WITH_RESERVATIONS` (not claimed `READY_FOR_COMMIT_REVIEW`); `tamper.py`: **30/30 cases detected as expected, control clean PASS, source unchanged**. Authoritative: `artifacts/verifier/verification.json` and `tamper_summary.json`.
- **Open-source hygiene / release audit:** added MIT `LICENSE`, `THIRD_PARTY_NOTICES.md`, `ROADMAP.md`, `COMMIT_REVIEW.md`, `PROPOSED_COMMIT_MESSAGE.md`; read-only Git audit (repo is not a Git repository) with RC.1→RC.2 diff and sensitive-file scan; RC.2 package under `p3-docker/artifacts/release-candidates/p3-docker-rc.2/`.
- **Outbox semantics clarification (documentation only; no P3 runtime behavior change):** **Outbox = DB-internal persistent records; `pending` = result/workflow event rows awaiting delivery. There is NO Outbox→NATS runtime relay/consumer in this release; no delivery guarantee is claimed; pending rows are not cleared.** The NATS 3-node cluster is deployed and independently lab-tested, but **NATS is not in the fenced result path**; PostgreSQL fenced ledger remains the authority.

## 2. Changes vs RC.1 (`0.3.0-docker-rc.1`)

| Area | RC.1 | RC.2 |
|---|---|---|
| Version / workspace | `0.3.0-docker-rc.1`; `p3-docker/` | `0.3.0-docker-rc.2`; independent copy `p3-docker-rc2/`; RC.1 preserved read-only |
| Run id / volumes | `p3docker-rc-20261220-192940`; `p3-*` volumes | `p3docker-rc2-20261220-223800`; `p3rc2-*` volumes (clean deployment) |
| `.env` | copied from `.env.example` (placeholder; manual edit required) | auto-generated random local credentials; placeholder refused |
| Runtime image | `Dockerfile.fast` prebuilt fallback | source multi-stage build **UNVERIFIED** (apt stall); official image = `Dockerfile.fast` rebuilt from RC.2 context (`0.3.0-docker-rc.2` label; manifest `sha256:45ab18c5…` for pre-label-fix build; rebuilt/redeployed after soak) |
| Fault matrix | PARTIAL: PASS 4 / FAIL 0 / NOT_RUN 14 (C03/C04/LEASE03/CHK01 harness-partial) | **PARTIAL: PASS 10 / FAIL 0 / NOT_RUN 8 / BLOCKED 0** (C03/C04/LEASE03/CHK01 PASS; NOT_RUN NET01–04/PG01–03/NATS01; `PASS_WITH_NOT_RUN`) |
| Short soak | 34 batches / 408 tasks / ~5.3 min / 2 restarts | **660 s requested (11 min)**; 50 批 / 600 任务全部成功 / 5 次重启 / 51 采样 / 总 743.8 s（循环 660.6 s）; NOT 24 h |
| Trivy / open-source checks | Trivy NOT_VERIFIED; no LICENSE | Trivy 0.77.0 offline secret/misconfig scan done (0 runtime secrets/misconfigs; `p3-netlab` synthetic fixture; 2 HIGH + 5 LOW static lints); CVE scan NOT_VERIFIED; `LICENSE`, third-party notices, open-source checks |
| Verifier / tamper | 47 checks; 21/21 tamper | **54/54 checks；30/30 tamper** |
| RC.1 CHK01 anomaly | corrupt blob on already-SUCCEEDED task; preserved | preserved unchanged + archived under `artifacts/rc1-preservation/`; RC.2 CHK01 expected fail-closed task isolated on FAILED task (19/19 PASS) |
| Release artifacts | `p3-docker/artifacts/release-candidates/p3-docker-rc/` + tar hash `014d3738…` | `p3-docker/artifacts/release-candidates/p3-docker-rc.2/` + `p3-docker-rc-0.3.0-docker-rc.2.tar.gz`; count/size/hash 见 `MANIFEST.json` / 候选级 `SHA256SUMS.txt` |

**Already fixed in RC.1 (retained in RC.2):** PostgreSQL init deadlock (init server kept async; sync configured only for final server, `promote-standby.sh` resets sync after promotion); standby startup GUC fix (`primary_conninfo_keepalive` removed; `wal_receiver_timeout=30s`).

**Cancelled / not required for this release (non-blocking; documented in `KNOWN_LIMITATIONS.md` + `ROADMAP.md`):** 24 h soak, 3 real physical hosts, multi-host partition/power-off, production TLS/mTLS certification, production key rotation, enterprise HA/PITR. **Not claimed verified. P3 overall still BLOCKED.**

## 3. Verification summary (run `p3docker-rc2-20261220-223800`)

| Item | Result |
|---|---|
| Official run / clean deploy / 12-container health | `p3docker-rc2-20261220-223800`; 12/12 healthy; fresh `p3rc2-*` volumes; random `.env`; DB 0 tasks/100 agents/3 schedulers/counter 0 |
| Source multi-stage build (`Dockerfile`) | **UNVERIFIED / FAILED-in-env** — apt `Packages` download stalled twice; no cargo compile; `source-build.log` retained |
| Image used for official run | **`p3-runtime:local` via `Dockerfile.fast`** (rc.2 label fixed; rebuilt/redeployed after soak; DB persists); digest `sha256:6dbd9b05…`，label `0.3.0-docker-rc.2` |
| Container-level tests (`tests/container-suite.ps1`) | core **52/52 PASS**; scale checks 7/8 PASS at `-SoakSeconds 0` (the 8th, `short_soak.workflows_valid`, is covered by the separate soak run); soak 50 批 / 600 任务全部成功 / 5 次重启 / 51 采样（总 743.8 s，NOT 24h） |
| Scale 100 / 300 / 1000 | **100/100, 300/300, 1000/1000**; 0 failed/0 dup; 2,079 / 3,661 / 10,605 ms; 48.10 / 81.94 / 94.30 tasks/s; e2e 821.5/1,233.5/1,293.1, 1,661.1/2,720.2/2,810.1, 5,221.4/9,083.8/9,342.3 ms |
| Short soak (10–30 min; NOT 24 h) | 660 s requested from 22:54:45; 50 批 / 600 任务全部成功 / 5 次重启 / 51 采样 / 循环 660.6 s（总 743.8 s = 12.4 min） |
| Fault matrix (`DOCKER-*`) + C03/C04/LEASE03/CHK01 | **PASS 10 / FAIL 0 / NOT_RUN 8 / BLOCKED 0 (PARTIAL, `PASS_WITH_NOT_RUN`)**; C03 18/18 5,817 ms; C04 18/18 6,023 ms; LEASE03 10/10 1,240 ms; CHK01 19/19 12,845 ms; C01 6,290; C02 12,604; LEASE01 1,243; LEASE02 640; OUTBOX01 325; DUP01 1,231 ms; NOT_RUN NET01–04, PG01–03, NATS01 |
| Trivy / vulnerability scan | Trivy 0.77.0 offline secret+misconfig: runtime 0 secrets/0 misconfigs; FS 1 synthetic test string + 7 misconfigs (2 HIGH static Dockerfile root-user lints, 5 LOW HEALTHCHECK); **image CVE scan NOT_VERIFIED** (vuln DB download failed) |
| Security audit | **PASS_WITH_FINDINGS**; 20 checks = VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 (Trivy vuln DB) / FINDING 1 (DB least privilege) / FAIL 0; final rerun after `.env` moved out: `PASS_WITH_FINDINGS` 16/2/1/1/0, `env_file_present=false` |
| Independent verifier (`verify.py`) | **54/54 checks PASS；`local_docker_verdict=PASS`；`rc_verdict=READY_WITH_RESERVATIONS`；13 reservations** |
| Tamper (`tamper.py`) | **30/30 cases detected as expected；control clean PASS；source unchanged** |
| Baselines | P3 512/512; P0–P2 686/686; RC.1 manifest/tar intact; P1/P2 live DB untouched |
| RC.2 package (files/size/tar SHA-256) | dir `p3-docker-rc.2/` + `p3-docker-rc-0.3.0-docker-rc.2.tar.gz`; count/size/hash 权威值见 `MANIFEST.json` + 候选级 `SHA256SUMS.txt` |
| 24 h soak / real multi-host | **NOT_RUN / OUT OF SCOPE** (cancelled/not required) |

> Authoritative: `p3-docker-rc2/artifacts/verifier/verification.json`, `artifacts/faults/p3docker-rc2-20261220-223800/summary.json`, `artifacts/security/` + `artifacts/security/trivy/`, `docs/05`, `docs/06`, `docs/07`, `docs/09`.

## 4. Known issues / limitations (full list in `KNOWN_LIMITATIONS.md`)

- **24 h soak NOT_RUN**; short soak does not substitute; no long-duration memory/WAL/disk/fault-accumulation evidence.
- **Real multi-host not applicable** (cancelled/not required this release): all containers on one host/engine/kernel; host power-off stops the whole stack; no real cross-host network/clock/partition/HA. P3 overall remains **BLOCKED**.
- **Not production security certified.** TLS/mTLS STATIC_ONLY (PG/NATS plaintext in private bridge; NATS no auth/accounts); DB least privilege NOT_IMPLEMENTED (application superuser `p3`); no production secret manager/key rotation; no rootless/pids_limit/image digest pinning/central audit.
- **Outbox → NATS runtime relay/consumer NOT_IMPLEMENTED.** Outbox is DB-internal; pending rows are result/workflow event rows awaiting delivery; no delivery guarantee; pending rows are not cleared. NATS 3-node cluster is lab-tested availability-only and not in the fenced result path.
- **PG/NATS HA same-host lab only:** manual promotion, manual DSN cutover; no automatic failover, no enterprise HA/PITR; `synchronous_standby_names='*'` blocks primary writes when standby is absent (RPO=0 trade-off).
- **Source build: UNVERIFIED / FAILED-in-env.** In-Docker multi-stage build stalled on apt downloads; official image is the `Dockerfile.fast` fallback (same vendored source, rebuilt from RC.2 context). No reproducible in-Docker source build is claimed.
- **Fault coverage** may remain partial: any `NOT_RUN` scenario is not a pass. See `docs/06`.
- **No Git/publication:** no commit/tag/push, no image push, no package upload/announcement. Evidence is host-local files + SHA-256 manifests (no WORM/external anchoring).
- **P3 kernel limits inherited:** fencing is a DB-boundary guarantee; external side effects must honor fencing/idempotency; only `p3_checkpointable_chain` v1.0 is checkpointable; NATS at-least-once, no global exactly-once.
- **Stopping/restarting is not graceful drain by default:** `p3-node`/`p3-scheduler` handle SIGINT and `POST /admin/drain`; `docker stop` times out to SIGKILL; in-flight work recovers via lease expiry/takeover/checkpoint.

## 5. Upgrade / compatibility notes

- **From RC.1 to RC.2:** no schema or executor change (`build/workspace/sql/001_init.sql`, `p3_*` tables; `p3_checkpointable_chain` v1.0). RC.2 uses fresh `p3rc2-*` volumes and does **not** migrate RC.1 data; RC.1 is retained read-only. Compose project/container names are unchanged (`p3docker`), so do not run RC.1 and RC.2 stacks simultaneously against the same project names.
- **Revert:** RC.1 workspace and package are untouched; stop RC.2 and redeploy from `p3-docker/` if needed (RC.1 volumes are preserved).
- **Config:** `.env` variables per `docs/01` §3; deleting `.env` and re-running deploy regenerates random credentials (requires `--volumes` if DB already initialized). `deploy.sh`/`deploy.ps1` refuse placeholder credentials.
- **Release:** human approval required; see `RELEASE_CHECKLIST.md` and `docs/09`. **No release action has been executed.**

## 6. Not included / not performed

- Real 3-host deployment, cross-host network partition, host power-off, real NTP/clock faults, 24 h multi-host soak.
- Production TLS/mTLS certification, NATS accounts, DB least-privilege roles, secret manager/key rotation drills, enterprise HA/PITR.
- Automated Trivy/CI gate, automated license/SBOM CI (point-in-time Trivy scan result recorded separately); `p3-validator`/`p3-fault-controller` containers.
- Outbox→NATS runtime relay/consumer.
- Git repository/commit/tag/push, GitHub Release, Docker Hub/registry push, package publication, announcement.
