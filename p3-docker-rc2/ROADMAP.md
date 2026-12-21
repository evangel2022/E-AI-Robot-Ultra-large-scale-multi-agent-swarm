# P3 Docker RC — Roadmap (planned future work)

**Applies to:** `0.3.0-docker-rc.2` (research/development release; not production security certified)
**Status:** planning document only. **No dates are promised and no item below is claimed as done or scheduled.** Items are listed in rough dependency order, not by deadline.

This RC is a single-host Docker multi-container research release. The following work was **cancelled / not required for this release** and is explicitly carried forward as future work. None of it is a claim of verification for RC.2.

## 1. Endurance and scale

- **24h+ soak** — continuous multi-hour (≥24 h) soak with periodic fault injection, memory/RSS/WAL/disk growth curves, checkpoint/outbox retention, and leak detection. RC.2 runs a short soak only (see `docs/05`); short soak never substitutes for 24 h.
- **Extended scale tuning** — repeat 100/300/1000-agent baselines with sustained load and tuned lease TTL / renew / claim batch; explore 3,000+ agents; capture continuous CPU/RSS/cgroup series and capacity envelopes.
- **Full fault matrix** — complete DOCKER-NET01–04, PG01–03, NATS01, OUTBOX01, DUP01 and re-run container/lease/checkpoint scenarios under repeatable harness conditions; publish per-scenario raw evidence and independent verification.

## 2. Real multi-host deployment

- **Real 3 physical hosts / independent failure domains** — deploy nodes, schedulers, PostgreSQL, and NATS across three real hosts; re-run baseline, scale, and fault acceptance. P3 overall remains **BLOCKED** on this.
- **Multi-host network partition / clock skew / power-off faults** — real cross-host link loss, asymmetric partition, host power-off/reboot, NTP loss and real clock skew; no longer simulated or container-scoped.
- **Multi-host PostgreSQL automatic failover** — managed promotion / failover orchestration, application DSN failover, split-brain prevention, and rejoin procedure (RC.2 has a same-host manual lab only).
- **Multi-host observability and deployment automation** — per-host provisioning, host-level metrics/logs, and host-loss runbooks.

## 3. Security and supply chain

- **Production TLS/mTLS certification** — enable and live-verify PG TLS (`hostssl`/`verify-full`), NATS client/route TLS + accounts + subject permissions, and admin endpoint auth/TLS; certificate rotation and negative-handshake tests. RC.2 is `STATIC_ONLY` here.
- **Production key/secret rotation** — external secret manager (Vault/KMS or Docker secrets), credential rotation drills, remove plaintext `.env`/env-injected credentials, short-lived DB credentials and certificate auth. RC.2's random `.env` is a local-only hygiene improvement, not secret management.
- **Least-privilege database roles** — apply P3 `roles.sql` to the Docker RC database; separate node/scheduler/tools/verifier roles, remove superuser from the application path, `REVOKE CONNECT ... FROM PUBLIC`, statement timeouts.
- **Automated Trivy/CI** — Trivy scans in CI with a maintained vulnerability DB, severity gates, SBOM generation, image digest pinning and signing; RC.2 records a point-in-time Trivy scan (see `docs/04`) and does not claim a CI gate or production certification.
- **Automated open-source security checks in CI** — dependency/license audit (`cargo-deny`/`cargo-audit`), secret scanning, static analysis, and reproducible-build checks; RC.2 includes a one-off open-source checks record and license provenance (`LICENSE`, `THIRD_PARTY_NOTICES.md`).
- **Source multi-stage build in CI** — build `p3-runtime:local` from `Dockerfile` in CI with working apt/rustup mirrors, compare resulting binaries/image against the release, and remove the prebuilt-binary fallback (`Dockerfile.fast`) from the official path. RC.2 records the actual source-build outcome in `docs/05`/`docs/08`.

## 4. Runtime and messaging integration

- **Outbox → NATS runtime relay/consumer** — implement a real runtime-side outbox relay and NATS consumer (ack/retry/DLQ) and prove delivery behavior. **RC.2 semantics:** outbox = DB-internal persistent records; pending = result/workflow event rows awaiting delivery; there is **no** Outbox→NATS runtime relay/consumer in RC.2 and **no delivery guarantee**; pending rows are not cleared off the DB. NATS 3-node cluster is deployed and independently lab-tested but is not in the fenced result path.
- **NATS authentication/accounts and stream design** — apply the P3 accounts/mTLS templates, define JetStream streams/subjects for runtime, and test consumer recovery under real faults.
- **Outbox retention/archival policy** — decide when pending rows are acknowledged/archived without weakening the fenced ledger; document reconciliation.

## 5. Packaging and open-source project maturity

- **Community files** — `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue/PR templates, support policy, release/signing process, and a public CHANGELOG. (RC.2 adds `LICENSE`, `THIRD_PARTY_NOTICES.md`, `ROADMAP.md`, `COMMIT_REVIEW.md`, `PROPOSED_COMMIT_MESSAGE.md`; it does not yet include the rest.)
- **Published release process** — human release approval, signed tag/commit, GitHub Release, image registry publication, and announcement. **RC.2 performs none of these**; no Git commit/tag/push, no Docker Hub push, no publication.
- **License/SBOM automation** — per-crate license inventory and SPDX/CycloneDX SBOM in CI.
- **Documentation localization/consistency** — maintain RC docs (currently primarily Chinese with English identifiers) and make release notes/checklists bilingual where useful.

## 6. Release-candidate-specific follow-ups (if this RC is promoted)

- Finish/repeat the RC.2 fault-suite fixes and full matrix under a stable harness; resolve any `NOT_RUN` or partial scenario honestly.
- Re-run independent verifier and tamper suite on the final RC.2 package; confirm RC.1 preservation and baseline hashes.
- Address open verifier reservations and any findings recorded in `KNOWN_LIMITATIONS.md` before a 1.0/production-track decision.
- Decide whether the prebuilt-binary fallback remains acceptable for a stable release; a stable release should build from source in CI and be reproducible from the tagged tree.

*No dates, staffing, or commitments are implied. Items may be reordered or dropped as research priorities change.*
