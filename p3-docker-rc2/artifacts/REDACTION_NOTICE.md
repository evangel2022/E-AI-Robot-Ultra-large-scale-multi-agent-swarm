# Public Evidence — Redaction Notice

The accepted RC.2 evidence under this `artifacts/` directory is a **public, path-redacted copy** of the original acceptance evidence. It was prepared for open-source distribution without changing measured results or raw database rows.

## What was normalized in this public copy

- Local absolute workspace paths (for example `/mnt/e/...`, `E:\...`) were replaced with `<workspace>`, `<project-archive>`, or `<host-temp>` placeholders in text/JSON/log files.
- The acceptance host name was replaced with `<acceptance-host>`; local user directory paths were replaced with `<host-user>`/`<host-temp>`.
- Two docstring usage examples in `verify.py`/`tamper.py` and stale path comments/examples in public scripts were normalized (`p3-docker-rc2` paths).
- Public-only files added: `verify/check_public_evidence.py` (new public sanity checker), this notice, and a public `README.md`/`tools/README.md`.

## What was not changed

- **Raw database exports** (`docker-run/<runid>/db_export/p3_*.jsonl`, `stats.json`) are unchanged; task/result/effect/checkpoint/workflow/outbox facts are identical to the original archive.
- Numeric results (core 52/52, scale 100/300/1000, fault 10/0/8, soak 50 batches/600 tasks/5 restarts/51 samples, security 16/2/1/1/0, verifier 54/54, tamper 30/30, recheck 11/11) are unchanged.
- `verification.json` / `tamper_summary.json` / reports preserve the original results and check IDs; only local paths/host names were normalized. Commitments/hashes that refer to the **original archive or original evidence bytes** (e.g. `rc2_tar_sha256`, `source_hashes`, original root manifest checksums) still describe the original archive, not this redacted copy.
- The original, unmodified RC.1 and RC.2 archives are preserved in the project archive as the authoritative chain-of-custody evidence; this public copy does not modify or replace them.

## What this means for verification

- `verify/check_public_evidence.py` runs against this public copy: **24/24 PASS**. It checks raw-export facts, verifier/tamper/recheck summary fields (not original path strings).
- The **full independent verifier** (54/54) was run against the original RC.1/RC.2 archive layout, not against this pared public tree. Its authoritative output is preserved here (redacted for local paths). Re-running the full verifier requires the original archives; see `docs/04-VERIFICATION.md` §6.
- Original `pg-nats-lab/checksums.sha256` and RC.2 package `SHA256SUMS.txt` describe the original archive bytes; they are included as historical integrity evidence and will not validate against path-redacted copies in this public tree. Do not edit or "fix" them; use the original archive for checksum validation.
- If you redistribute or quote this evidence, keep this notice and the scope/limitation statements with it. **Not production ready; not production-security-certified; single-host only; 24h soak NOT RUN; real multi-host NOT RUN; P3 overall BLOCKED.**
