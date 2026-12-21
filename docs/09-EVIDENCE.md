# 09 — Evidence Map, Archive Integrity, and Audit Trail

**Run:** `p3docker-rc2-20261220-223800` · **Accepted RC.2 archive:** 9,055 covered files, 437,319,208 bytes; tar 93,676,995 bytes, SHA-256 `1ca63d429219d96a794c0d99d0441616b05310c627ebc7d8b19709f66ce8ccb8`.  
**Original RC.1 archive:** 8,916 covered entries (8,918 files on disk), SHA256SUMS SHA-256 `14da30e8d82d51749b295a9bdb8f7f838427046a6ec37032909371b99b305515`; tar SHA-256 `014d37384149bd91feb9b927ae677b3fbddfbb51d5fb19c4941faa4dc245cbe2` (91,805,594 bytes) — intact, not overwritten.  
**P3 baseline:** 512/512; manifest SHA-256 `99fbe8bddb6d6aa7f1b5ca9d40dd1a6563adc31603338036e561ad165db05d0d`. **P0–P2:** 686/686; manifest SHA-256 `f560c4991ae2c07cdd0c47e9c08c21fb8cd8f0842baa8607f7027962f4f26f2a`. All unchanged by open-source preparation.

## 1. What is public and what stays in the archive

The **public release tree** (`public-release/`, delivered as `public-release.tar.gz`) contains the user-facing repository: bilingual READMEs, docs + images, LICENSE/THIRD_PARTY_NOTICES, RELEASE_NOTES/KNOWN_LIMITATIONS/ROADMAP, runtime source/build/deploy/tests/verify, and the **accepted RC.2 evidence** listed below plus the read-only RC.1 preservation bundle. It excludes P0–P2 historical research trees, the full RC.1 package/archive, internal audit/engineering notes, release-engineering scripts, tuning/failed runs, temporary logs, personal machine paths, and secrets.

The **original RC.1 and RC.2 archives** remain untouched in the project archive (not modified or deleted by open-source preparation). Public tree = curated copy; original archive = immutable reference and chain of custody. The full verifier's RC.1-retention/manifest/tar checks are meaningful against the original archive layout, not against the pared public tree — see [docs/04-VERIFICATION.md](04-VERIFICATION.md).

**Redaction notice:** the public tree's accepted evidence is a curated copy with local absolute workspace paths, host name and local user-directory paths normalized to placeholders; raw DB exports and numeric results are unchanged. Original unmodified RC.1/RC.2 archives remain authoritative. See `p3-docker-rc2/artifacts/REDACTION_NOTICE.md`.

Public whitelist/exclusion rules, credential-scan report, link/command checks, pre-commit change list and proposed commit message are delivered as release-review artifacts outside the public tree (`release-review/`); they are not part of the user-facing repository.

## 2. RC.2 accepted evidence map (`p3-docker-rc2/artifacts/`)

| Path | Content | Key results |
|---|---|---|
| `docker-run/p3docker-rc2-20261220-223800/` | Official run: `core.json`, `scale.json` (+ `short_soak`), `soak.json`, `soak-samples.jsonl`, `fault-extra.json`, `db_export/` (16 JSONL tables + stats/schema hashes), `summary.json`, `run_meta.json`, containers/images/network/volumes, logs | core **52/52**; scale **100/100, 300/300, 1000/1000**; soak **50 batches / 600 tasks / 5 restarts / 51 samples** (12.4 min, NOT 24 h); DB **2,449 tasks = 2,448 SUCCEEDED + 1 CHK01 FAILED**, 2,448 results/effects, 71 workflows, outbox 2,519 (2,495 pending), counter 2,515 |
| `faults/p3docker-rc2-20261220-223800/` | `summary.json/.md`, per-fault JSON, raw logs, DB snapshots, external evidence, checksums | **10 PASS / 0 FAIL / 8 NOT_RUN**; CHK01 one FAILED `checkpoint_corrupt` task, corrupt blob isolated; harness corrections documented; raw originals retained |
| `security/p3docker-rc2-20261220-223800/` | `summary.json`, `security-report.md`, redacted raw scans, checksums | **PASS_WITH_FINDINGS** 16 VERIFIED / 2 STATIC_ONLY / 1 NOT_VERIFIED / 1 FINDING / 0 FAIL; `env_file_present=false`; repo hits 0 |
| `security/trivy/` | Trivy 0.77.0 JSON scan outputs (offline runtime/NATS secret+misconfig, filesystem) | runtime + NATS 0 secrets/0 misconfigs; FS 1 synthetic test string + 7 lints; **CVE scan NOT_VERIFIED** (DB unavailable); postgres image scan not completed; raw scanner tars/cache excluded from public tree |
| `verifier/` | `verification.json`, `verification.md`, `REPORT.md`, `tamper_summary.json`, `tamper_run.log`, `tamper_console_final.log`, `rc2-recheck.json`, `tamper-subset/`, initial 27/30 tamper records | **54/54 PASS** (`local PASS`, `READY_WITH_RESERVATIONS`, 13 reservations); tamper **30/30 detected**, control clean, source unchanged; recheck **11/11 PASS** |
| `pg-nats-lab/` | Isolated same-host PG/NATS lab evidence (carried from RC.1, same images/configs; not rerun in RC.2) | PG 10/10 (RTO 644 ms); NATS 25/25 (leader 334 ms, rejoin 2,920 ms); backup/restore PASS; **external evidence only, not fenced path** |
| `rc1-preservation/` | Read-only RC.1 CHK01 anomaly bundle: `ANOMALY.md`, RC.1 export rows, RC.1 verifier report, RC.1 manifest/tar checksums | task `p3df2-193310-chk01-task-001`, checkpoint `e345fa81…` v10, sha mismatch 1; **RC.1 originals untouched**; RC.2 CHK01 does not repeat the anomaly |
| `rc2-extract/` | Final RC.2 archive re-extraction evidence: checksum log, compose config, extracted deploy/health logs, summary | **9,055/9,055** checksum OK; compose config exit 0; extracted deploy exit 0; health 12/12; DB unchanged (2,449 / 2,448 / counter 2,515) |
| `logs/` | Source-build attempt logs, fast-build logs, deploy/core/scale/soak/fault/security/finalize console logs | source multi-stage build UNVERIFIED (apt stalls); official fast build OK; image label fix rebuild log |
| `tmp/` | Drafts/tuning — **not acceptance evidence** (excluded from public tree) | not used |

## 3. Integrity checks performed on the original RC.2 archive

- RC.2 package manifest coverage **9,055/9,055**; MANIFEST `file_count=9055`, `total_bytes=437,319,208`, `sha256sums_sha256=0f27504756ebf0443584f608eccd97420a4493b1f2ed6d5579b63224106f5b4a`; tar SHA-256 `1ca63d429219d96a794c0d99d0441616b05310c627ebc7d8b19709f66ce8ccb8`; sidecar matches.
- Final package recheck **11/11 PASS** (`rc2-recheck.json`): RC.1 retention, RC.2 manifest/tar, workspace hygiene, packaged verifier source equality, embedded verifier/tamper output equality, prior verdict/tamper identity.
- Re-extraction: **9,055/9,055** checks OK (LF SHA256SUMS); `docker compose config` exit 0; extracted `deploy.ps1 -NoBuild -Wait` exit 0; `health.ps1` 12/12 healthy; DB counts unchanged.
- **RC.1 retention:** 8,916/8,916 covered checksums OK; SHA256SUMS SHA-256 `14da30e8…`; tar SHA-256 `014d3738…` unchanged.
- **Baselines:** P3 512/512 and P0–P2 686/686 unchanged; P1 DB `3|100|10600|12126|12126`; P2 DB `2909|2897|18|0`; P2 control 2500/2500. P0–P2 and P3 historical files were not modified.
- **Final DB totals** (post soak + fault-extra) in `db_export/stats.json`: 2,449 tasks (2,448 SUCCEEDED, 1 expected CHK01 FAILED), 2,448 results, 2,448 effects, 71 workflows (70 SUCCEEDED, 1 FAILED), 2,519 outbox rows (2,495 pending, 24 published), counter 2,515, active leases 0.
- **Live capture 2026-12-21 08:23 CST** (after restarting Docker Desktop): 12/12 healthy; DB unchanged 2,449/2,448/2,515/2,495 pending; image label `0.3.0-docker-rc.2`, digest `sha256:6dbd9b05…`. Recorded in `release-review/evidence/live-capture-20261221.txt` and rendered in `docs/images/rc2-live-evidence.png` (actual captured output rendered to an image, explicitly not a screen recording).

## 4. What the public evidence checker verifies

`python3 p3-docker-rc2/verify/check_public_evidence.py` → **24/24 PASS**:

- verifier identity, 54/54 with 0 failed, PASS + READY_WITH_RESERVATIONS, tamper 30/30 all-passed/control/source-unchanged, recheck 11/11;
- DB counts and the single expected FAILED CHK01 task; workflow status; one result & one effect per SUCCEEDED task; no result/effect for CHK01;
- fencing token equality for every result/effect (no stale-token effective rows); zero duplicate result/effect rows;
- checkpoint contiguous versions (11,287 checkpoints); exactly one corrupt blob, on CHK01 FAILED task; zero corrupt blobs on SUCCEEDED tasks; 17 CHK01 checkpoints; fail-closed rejection present;
- outbox persistent pending not cleared (2,519 / 2,495 / 24);
- scale 100/300/1000 with 0 failed; soak actual ≥ 600 s, 50 batches, 600 tasks, 51 samples, span 650,399 ms, 5 restarts, `is_24h=false`;
- fault matrix 10/0/8; security PASS_WITH_FINDINGS / FAIL 0 / env absent; Trivy CVE not claimed as verified.

See [docs/04-VERIFICATION.md](04-VERIFICATION.md) for what the full 54-check verifier adds (full digest chains, lease history, manifest/tar/RC.1 retention, etc.).

## 5. RC.1 anomaly — preserved, not repeated

- RC.1 CHK01 raced: a checkpoint was corrupted on a task that had already reached SUCCEEDED (corrupt blob never loaded; result still recomputed; workflow's strict checkpoint check failed). RC.1 recorded this as a harness-partial reservation; the anomaly blob was **not deleted**.
- RC.2 fixed the scenario: the current checkpoint of a RUNNING task is corrupted while the owner is held down; takeover **fails closed** to a FAILED task with no result/effect and the corrupt blob isolated.
- RC.1 originals remain untouched; the preservation bundle under `p3-docker-rc2/artifacts/rc1-preservation/` includes `ANOMALY.md`, the RC.1 manifest/tar checksums, RC.1 DB rows, and RC.1 verifier report. Do not delete or rewrite this evidence.

## 6. Audit trail and change control

- Original P0–P3/P0–P2 baselines, RC.1 package/evidence, and RC.2 acceptance package/evidence were **not modified** by open-source preparation.
- New public work: bilingual READMEs, `docs/images/`, `docs/01`–`09`, public LICENSE/THIRD_PARTY_NOTICES/VERSION/RELEASE_NOTES/KNOWN_LIMITATIONS/ROADMAP, `p3-docker-rc2/verify/check_public_evidence.py`, public tree copy, and release-review artifacts (Git discovery, whitelist/exclusions, credential scan, SHA-256 manifest, link check, pre-commit review, proposed commit message).
- The existing RC.2 runtime core code was **not changed** for documentation acceptance. `verify.py`/`tamper.py`/`make_report.py` remain the verified RC.2 versions; only the additive `check_public_evidence.py` checker and public docs/tree were added.
- Git operations: read-only discovery only. No local Git repository was found; the expected remote is private and empty. **No `git init`, clone, add, commit, tag, push, release or image push** was performed. See `release-review/GIT_REPOSITORY_DISCOVERY.md`.
- The original RC.2 archive (`p3-docker-rc-0.3.0-docker-rc.2.tar.gz`) and RC.1 archive remain the immutable acceptance references. Publication and commit decisions are reserved for the author.

## 7. Reproduce integrity checks

```powershell
# original RC.2 manifest
cd <project-archive>/p3-docker/artifacts/release-candidates/p3-docker-rc.2
sha256sum -c SHA256SUMS.txt
# RC.1 retention
cd ../p3-docker-rc
sha256sum -c SHA256SUMS.txt
```
```bash
# public evidence sanity check (works from the public tree)
python3 p3-docker-rc2/verify/check_public_evidence.py
```

For the full independent verification command, see [docs/04-VERIFICATION.md](04-VERIFICATION.md) §6. Do not edit manifests/checksums in place.
