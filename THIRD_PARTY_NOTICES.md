# Third-Party Notices & License Provenance

**Release:** `0.3.0-docker-rc.2` — P3 Docker Release Candidate (research/development release; **not** a production security certification, **not** published).
**Date:** 2026-12-20 (Asia/Shanghai)

This file explains the license provenance of the code and third-party components in this release candidate. It is an explanation of provenance, not legal advice; downstream distributors should review the actual license texts shipped with each third-party crate.

## 1. Project-owned code in this RC

- **No `LICENSE` file existed in the repository before this RC.** The pre-existing P3 local baseline and the P0–P2 historical baselines had no top-level license file; this RC does not retroactively relicense them.
- The project-owned **P3 node and scheduler** crates declare `license = "MIT"` in their own Cargo metadata:
  - `build/workspace/crates/p3-node/Cargo.toml` → `license = "MIT"`
  - `build/workspace/crates/p3-scheduler/Cargo.toml` → `license = "MIT"`
- Consistent with that existing metadata, this RC adds a root **`LICENSE`** (MIT) for the project-owned code and documentation delivered in this RC:
  `Copyright (c) 2026 Ultra-large-scale multi-agent swarm contributors`.
- The added root `LICENSE` covers the project-owned P3 Docker RC material in this directory (deployment configs, scripts, Dockerfiles, docs, verifier, and the project-owned P3 source copy under `build/workspace/crates/`, including `p3-node` and `p3-scheduler`). Where a file carries its own license header or a third-party license file, that license governs that file.
- Other project-owned crates in this workspace (`p3-core`, `p3-store`, `p3-bench`, `p3-verify`, `p3-tests`, `p3-docker-tools`, `p3-netlab`, `p3-nats-lab`) do **not** individually declare a `license` field in their Cargo.toml in this snapshot. They are included as part of the project-owned code under the root MIT `LICENSE` added by this RC; this is a release-level licensing decision for this RC, not a change to those crates' metadata.
- **P0–P2 historical code** (the P0/P1/P2 historical workspaces and their baselines) is **not relicensed by this RC** and is not part of the public release tree. It remains untouched in the project archive and was only referenced by hash for baseline protection. This RC makes no claim about the licensing status of that historical code beyond what its own files state.

## 2. Third-party vendored crates

- `build/workspace/vendor/` contains **175 vendored crates** (the dependency closure used for offline `cargo build --release --offline`).
- Those crates **retain their own license files, copyright notices, and metadata untouched**. There are **304 `LICENSE*` files** under `build/workspace/vendor/` (307 files matching `LICENSE*`, `COPYING*`, or `NOTICE*` at the time of packaging). This RC did **not** relicense, strip, or rewrite any vendored crate license or notice.
- Vendored crates include permissive licenses (e.g. MIT, Apache-2.0, BSD-2/3-Clause, ISC, Unicode-3.0, Zlib) and may include dual-license `MIT OR Apache-2.0` terms. **The authoritative license for each crate is the `license`/`license-file` field in its own `Cargo.toml` and the license text shipped in its directory.** This notice does not attempt to enumerate or re-classify every crate; it does not replace any crate's license text.
- Vendored crates are **unmodified copies** of the upstream crates as recorded by their `.cargo-checksum.json`; the RC did not edit vendor sources or license files. The `.cargo-checksum.json` files remain the integrity record for vendored content.
- Some vendored crates may ship multiple license options (dual licensing). A downstream user must choose and comply with one applicable license per crate; nothing in this RC's root `LICENSE` grants additional rights to third-party code.

## 3. Non-Cargo third-party components shipped or referenced

- **NATS Server 2.15.4** (`deploy/nats/nats-server`, linux-amd64 binary; container image `p3-nats:local`). NATS Server is a third-party product distributed under the Apache License 2.0 by Synadia Communications / the NATS authors. Its own license and notices apply; it is not covered by this RC's MIT `LICENSE`. Verify the applicable upstream license/notice before redistribution.
- **Base container images** used to build the local images (not redistributed in the RC tarball): `debian:bookworm-slim`, `postgres:16`, `alpine:3.20`. Their licenses and notices are those of the upstream distributions/images.
- **Rust toolchain 1.100.1** (builder stage / build-time), Debian packages (`ca-certificates`, `curl`, `build-essential`, `pkg-config`), and **PostgreSQL 16** (in `postgres:16` image) are third-party components governed by their own licenses (e.g. MIT/Apache-2.0 for Rust; PostgreSQL License; Debian package licenses). They are not bundled into the RC source tree except as noted.
- **Trivy** (`aquasec/trivy` scanned locally; not redistributed) is a third-party scanner under its own license; scan reports are evidence, not a warranty.

## 4. What this RC does not do

- It does **not** change the license of any vendored crate or third-party component.
- It does **not** relicense P0–P2 historical code or any file outside the project-owned RC material.
- It does **not** assert that the dependency closure is limited to the licenses listed above; a per-crate license inventory (e.g. `cargo metadata` / SPDX SBOM / `cargo-deny`) is planned future work (see `ROADMAP.md`).
- It does **not** provide a legal warranty or certification of license compliance; it records provenance and available metadata honestly.

## 5. Reproduce the provenance check

```bash
# count vendored license files (WSL/bash from RC root)
find build/workspace/vendor -type f -name 'LICENSE*' | wc -l     # 304
find build/workspace/vendor -maxdepth 1 -mindepth 1 -type d | wc -l   # 175
# declared license metadata of project-owned node/scheduler crates
grep -n '^license' build/workspace/crates/p3-node/Cargo.toml build/workspace/crates/p3-scheduler/Cargo.toml
# per-crate license fields (requires cargo; planned automation)
# cargo metadata --format-version 1 --no-deps | jq '.packages[] | {name, license}'
```
