# 07 — Security Posture, Findings, and Non-Claims

**Run:** `p3docker-rc2-20261220-223800` · **Audit result:** **`PASS_WITH_FINDINGS`** — 20 checks: **VERIFIED 16 / STATIC_ONLY 2 / NOT_VERIFIED 1 / FINDING 1 / FAIL 0**.  
**This is an open-source research/development RC, NOT a production security certification.** P3 overall remains `BLOCKED`.

## 1. Verified controls (live audit)

The host-side `scripts/security-audit.ps1` inspects the running stack (`docker inspect`, image history/config, DB roles/`pg_hba`, logs, repo) and records VERIFIED / STATIC_ONLY / NOT_VERIFIED / FINDING states. Final RC.2 audit (`.env` moved out: `env_file_present=false`, repo secret hits 0):

| Area | Result |
|---|---|
| Service processes | 12/12 non-root: runtime UID 10001, NATS UID 10002, PostgreSQL entrypoint starts root then drops to `postgres` UID 999 |
| Privileges | No privileged containers; runtime/NATS `cap_drop: ALL`; `no-new-privileges` on all 12; PG only keeps the capabilities needed by its entrypoint |
| Filesystem | 7 runtime containers read-only rootfs; tmpfs for writable state; no host bind for application data |
| Resources | CPU/memory limits on 12/12; json-file logs capped at 10 MB × 3 |
| Network | 0 host-published ports; single private bridge `p3docker-net`; no `docker.sock` mounted anywhere |
| Health | 12/12 healthy with healthchecks |
| Secrets | No application secret in image history/config, repo, or container logs; 5 redacted fault raw files; public/RC package contains no `.env`; `.env.example` is placeholder-only |
| DB access | TCP `scram-sha-256` in `pg_hba`; replication restricted to the replication role; application role is currently owner/superuser (**F-DBROLE**) |
| P3 input limits | steps 10,000; step delay 60,000 ms; payload 1 MiB; checkpoint 512 KiB; output 256 KiB; fail-closed enforcement exists (STATIC_ONLY in this audit; not load-tested there) |
| Transport | TLS templates exist from P3, but **not enabled/live-verified** in this RC (STATIC_ONLY; `sslmode=disable`, NATS plaintext) |

Evidence: `p3-docker-rc2/artifacts/security/p3docker-rc2-20261220-223800/{summary.json,security-report.md,raw/,checksums.sha256}`.

## 2. Findings and limitations (not hidden)

### F-TLS — plaintext inside the private bridge (STATIC_ONLY)
- PostgreSQL `sslmode=disable`; NATS has no TLS, no authentication, no accounts.
- All traffic stays on the private `p3docker-net` bridge; no host ports are published. For a shared/untrusted host or network, this is insufficient.
- Production TLS/mTLS certification is **not implemented** and was cancelled/not required for this release; live TLS/mTLS is NOT VERIFIED.

### F-ENV — credentials injected as environment variables
- Local `.env` is generated with random DB/replication credentials and excluded from images/archives; but runtime credentials (`P3_DSN`, DB/replication passwords) are visible via `docker inspect` to anyone with Docker access on the host.
- This is a local-RC design; it is **not** a secret manager. Production key management/rotation is not implemented.

### F-DBROLE — least privilege not applied
- The application role `p3` is owner/superuser of the RC database and owns the P3 tables; `roles.sql` was not applied.
- The audit records FINDING (`SEC-D01`); production least-privilege roles and `REVOKE CONNECT ... FROM PUBLIC` remain on the roadmap.

### Other non-claims
- No production rootless mode, `pids_limit`, seccomp/AppArmor hardening profile, image signing, digest pinning, centralized audit logging, or CI vulnerability gate.
- No SBOM / `cargo-deny` / `cargo-audit` gate in this RC.
- No internet-facing deployment: the RC assumes a single trusted local host.

## 3. Trivy 0.77.0 scans — what ran and what did not

| Scan | Result |
|---|---|
| Runtime image offline secret + misconfig (`p3-runtime.tar`) | 0 secrets, 0 misconfigs |
| NATS image offline secret + misconfig | 0 secrets, 0 misconfigs |
| Filesystem scan (RC.2 source/config/docs) | 1 secret finding = synthetic `PRIVATE KEY` format/test string in `p3-netlab` redaction tests (**not a real key**); 7 misconfigurations = 2 HIGH + 5 LOW Dockerfile lints |
| PostgreSQL image offline scan | **not completed** (skipped/slow; NOT_VERIFIED) |
| Image **CVE / vulnerability database** scan | **NOT_VERIFIED** — vulnerability DB download did not complete over the available network (~149 MB mirror, stalled/timeout) |

**2 HIGH static Dockerfile lints:**
1. `deploy/postgres/Dockerfile` — no `USER`; this is the upstream PostgreSQL entrypoint pattern: it starts as root to initialize/chown and then drops to `postgres` (UID 999). Runtime processes are non-root (verified live); the static lint remains documented.
2. `deploy/netfault/Dockerfile` — test-only sidecar requiring network-admin capabilities; it is not part of the default stack. Excluded from the runtime path but still present in the repository for fault tests.

**5 LOW lints:** no Dockerfile `HEALTHCHECK` in the Dockerfiles; health checks are defined at the Compose layer (12/12 healthy verified).

**We do not claim "no vulnerabilities".** No CVE scan completed; a current scan with a working vulnerability DB, SBOM/dependency audit and image digest pinning should be completed before any shared/production use. Trivy evidence is under `p3-docker-rc2/artifacts/security/trivy/`.

## 4. Secret / evidence hygiene

- No `.env` in the public tree or accepted RC archives; `.env` is generated locally by deploy scripts and excluded by `.gitignore`, `.dockerignore` and packaging.
- `.env.example` contains placeholders only (`change-me-local-...`); deploy scripts refuse to start with placeholders.
- RC.2 live secret scan of workspace/evidence: 524 files checked for the live local DB/replication values → **0 hits**. The public package scan also found 0 `.env` / 0 `.pem` / `.key` files.
- Fault evidence raw DSNs were redacted; `container-inspect.json` stores only a sanitized security projection (no `Config.Env`/`Args`); `security-audit` logs are redacted.
- **Never commit** `.env`, credentials, personal paths, or raw unredacted `docker inspect` output. If you regenerate evidence, scan it before sharing.

## 5. Container image / runtime posture

- Official runtime image: `p3-runtime:local`, built from **`Dockerfile.fast`** (prebuilt binaries from the vendored Rust workspace; not source-built in Docker). Label `0.3.0-docker-rc.2`; digest `sha256:6dbd9b05d5cbbcb0c6611d83a3f2055000f925c9b4e8fab7d2ed6cb38ede8f58`; ~351 MB.
- Runtime container: non-root UID 10001, read-only rootfs, tmpfs, all capabilities dropped, no-new-privileges, no host ports, no docker.sock, resource limits.
- PostgreSQL: upstream `postgres:16` + local entrypoint/init; `pg_hba` requires SCRAM over TCP; replication restricted. `postgres` runs as UID 999 after entrypoint. `F-DBROLE` applies.
- NATS: `alpine:3.20` + NATS 2.15.4, UID 10002, `cap_drop ALL`, no auth/TLS; auxiliary only, not in fenced result path.
- `p3-netfault:local`: test-only sidecar with network-admin capabilities; not in default stack.
- Official image build path caveat: **multi-stage source build (`Dockerfile`) UNVERIFIED**; `Dockerfile.fast` uses prebuilt binaries.

## 6. `PASS_WITH_FINDINGS` — what it means

- `FAIL = 0`: no failed security control in the audit's checks; the two HIGH Trivy findings are static Dockerfile lints, not exploit confirmations, and are documented above.
- `FINDING = 1` in check counts (`SEC-D01` DB least privilege) plus findings `F-TLS`, `F-ENV`, `F-DBROLE`; `STATIC_ONLY = 2` (TLS, P3 limits); `NOT_VERIFIED = 1` (Trivy CVE DB).
- This is **not** a production security certification or a penetration test. It is a point-in-time, single-host review of the RC.2 deployment with explicit non-claims.
- Before any shared/production use: enable/live-test TLS/mTLS and NATS auth/accounts, implement secret management/rotation, apply least-privilege DB roles, run a current CVE scan/SBOM, add image signing/pinning, and complete real multi-host security review.

## 7. Reporting

Security reports or questions: **Lei Meng · evangel2022@163.com**. Do not include secrets, credentials, or private environment details in public issues. There is no formal security response SLA for this research/development RC.
