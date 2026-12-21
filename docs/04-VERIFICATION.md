# 04 — Independent Verification & Tamper Detection

**Run:** `p3docker-rc2-20261220-223800` · **Result:** `verify.py` **54/54 checks PASS**, `local_docker_verdict=PASS`, `rc_verdict=PASS_WITH_RESERVATIONS`, `commit_review_verdict=READY_WITH_RESERVATIONS`, 13 reservations; `tamper.py` **30/30 detected as expected**; package recheck **11/11 PASS**; public evidence checker **24/24 PASS**.

The verifier is independent of the benchmark/lead/tools/runtime code. It does not trust harness PASS flags; it recomputes from the raw database export and fault/security evidence. The tamper suite mutates copies of the evidence and requires the expected checks to fail.

## 1. Three levels of checking

| Level | Tool | Needs Docker? | What it proves | RC.2 result |
|---|---|---|---|---|
| Public evidence sanity check | `p3-docker-rc2/verify/check_public_evidence.py` | No | Re-checks core counts, token equality, checkpoint digests/isolation, CHK01 fail-closed, scale/soak shapes, security/fault summaries and verifier/tamper/recheck summaries from shipped evidence | **24/24 PASS** |
| Full independent verifier | `p3-docker-rc2/verify/verify.py` | No (offline; reads raw export + evidence + archives) | Recomputes digest chains, lease/fencing history, checkpoint chain, results/effects, workflows, outbox, scale/soak, security/Trivy, RC manifest/tar, RC.1 retention, baselines | **54/54 PASS** |
| Tamper suite | `p3-docker-rc2/verify/tamper.py` | No | Mutates copies in 30 ways and requires the expected independent check(s) to fail; control copy must remain clean; source must be unchanged | **30/30 detected** |

> The full verifier and tamper suite are **archival acceptance tools**: their defaults and checks expect the original RC.1/RC.2 archive layout (`--rc-dir`, `--rc1-dir`, both tarballs, `--rc2-workspace`). The public tree deliberately does not republish the full RC.1 package or the original tar context, so `check_public_evidence.py` is the runnable check in the public tree. The accepted outputs of the full run are shipped under `p3-docker-rc2/artifacts/verifier/`; the original archives remain unchanged.

## 2. Run the public check

```bash
# from repository root; Python 3.8+, standard library only
python3 p3-docker-rc2/verify/check_public_evidence.py
python3 p3-docker-rc2/verify/check_public_evidence.py --json
```

RC.2 output summary:

```
[PASS] db.counts               tasks=2449 succeeded=2448 failed=1 results=2448 effects=2448
[PASS] db.only_expected_failed_task failed=[('rc2df-2249-chk01-task-001', 'checkpoint_corrupt')]
[PASS] workflows.status        workflows=71 statuses={'FAILED': 1, 'SUCCEEDED': 70}
[PASS] results.one_per_succeeded_task / effects.one_per_succeeded_task
[PASS] fencing.no_stale_token_effective_rows  result token mismatches=0; effect token mismatches=0
[PASS] checkpoints.contiguous_versions        tasks with non-contiguous versions=0 (checkpoints=11287)
[PASS] checkpoints.only_chk01_blob_corrupt    corrupt checkpoint blobs=1 tasks=['rc2df-2249-chk01-task-001']
[PASS] checkpoints.no_corrupt_on_succeeded_task  corrupt blobs on SUCCEEDED tasks=0
[PASS] chk01.checkpoint_versions / chk01.fail_closed_rejection
[PASS] outbox.persistent_pending_not_cleared  outbox=2519 pending=2495 published=24
[PASS] scale.100_300_1000      [(100,100,100,100,100,0), (300,...), (1000,...)]
[PASS] soak.10_30min_not_24h   actual_ms=743788 batches=50 tasks=600 samples=51 span_ms=650399 restarts=5
[PASS] faults.matrix_honest    PASS=10 FAIL=0 NOT_RUN=8
[PASS] security.audit          PASS_WITH_FINDINGS; FAIL=0; env_file_present=False
[PASS] security.trivy_cve_not_claimed  run=false (CVE scan NOT_VERIFIED; no clean claim)
...
Public evidence check: 24/24 passed, 0 failed
```

This checker is not a substitute for the full independent verifier; it covers the highest-value public facts and is intentionally readable.

## 3. What the full verifier recomputes (54 checks)

The authoritative machine-readable result is `p3-docker-rc2/artifacts/verifier/verification.json`; the human-readable report is `verification.md` and `REPORT.md`. Categories include:

- **Artifacts/manifest**: expected run id, files present, DB export schema, checksums, RC.1 preservation, RC.2 manifest/tar.
- **Leases/fencing**: token monotonicity/uniqueness, counter = grants/max token, final owner/task/lease/result consistency, renewals before expiry, old-token rejections, zero old-token effective result/effect rows.
- **Checkpoints**: contiguous versions, pointers, blob/content/state digest chain, step recomputation, fence windows, takeover resume; exactly one expected corrupt CHK01 blob isolated on the FAILED task; no corrupt blob on SUCCEEDED tasks.
- **Results/effects**: one result per SUCCEEDED task, no result/effect for non-succeeded tasks, one effect per result, output/input/state digest recomputation, effect payload digest, duplicate detection.
- **Workflows/events/outbox**: workflow status and aggregate digest recomputed from raw rows; outbox set consistent with `RESULT_COMMITTED` + `WORKFLOW_FINALIZED` events (pending allowed and expected — no runtime relay).
- **Scale/soak**: agent/task totals, distinct agents with results, 0 failed/duplicate, latency/throughput recomputed from DB timestamps; soak duration, samples, restarts; labels confirm NOT 24h.
- **Faults/security/container**: fault counts honest (10/0/8), external evidence reconciled but not counted as PASS; security audit 20 checks / 16 VERIFIED / 2 STATIC_ONLY / 1 NOT_VERIFIED / 1 FINDING / 0 FAIL; Trivy CVE NOT_VERIFIED; 12 healthy containers.
- **Labels/baselines**: single-host label, P3 512/512, P0–P2 686/686, RC.1 checksums/tar unchanged.
- **Verdict**: never a bare PASS; `commit_review_verdict=READY_WITH_RESERVATIONS`; **13 reservations** (24h NOT_RUN, real multi-host out of scope, live TLS static-only, source build NOT verified, Trivy CVE NOT_VERIFIED, partial fault matrix, same-host PG/NATS lab only, DB least privilege not applied, NATS not in fenced path/no outbox relay, short soak not 24h, CHK01 expected FAILED task, etc.).

## 4. Tamper suite

- **30 cases** = 21 inherited from RC.1 + 9 RC.2-specific: RC.2 manifest, RC.2 tar, RC.1 retention (SHA256SUMS + tar), `.env` present, `.env.example` real secret, evidence secret leak, Trivy HIGH/CRITICAL finding, short-soak duration, plus lease/fencing/checkpoint/result/effect/workflow/outbox mutations.
- Each case copies the run/evidence, mutates one thing, runs the verifier on the copy, and expects the specified check(s) to fail. The control copy must verify clean (54/54); source files are hashed before/after and must be unchanged.
- **RC.2 result: 30/30 detected as expected; control clean; source unchanged.**
- **Transparent harness history:** the first full run detected 27/30; the three non-detections were Python-3.8 bugs in the tamper mutations (`Path.write_text(newline=)` used in manifest/RC.1-retention cases, missing `import re` in the `.env.example` secret case), not verifier/product failures. The harness was fixed and only those three cases were rerun against the same candidate: 3/3 detected. Raw original summary/log (`tamper_summary.full-27of30-before-harness-fix.json`, `tamper-subset/`) are preserved under `artifacts/verifier/`; no assertion was lowered.
- Evidence: `artifacts/verifier/tamper_summary.json`, `tamper_run.log`, `tamper_console_final.log`.

## 5. Final package recheck (11/11)

`rc2-recheck.json` records the final package check after the verifier/tamper outputs were embedded and the tar rebuilt:

- RC.1 retention (8,916 checksums + tar SHA `014d3738…`) unchanged;
- RC.2 manifest coverage **9,055/9,055**, file_count/total_bytes match; tar **SHA-256 `1ca63d42…`**, structure/embedded manifest/checksums match;
- workspace hygiene (`.env` absent, VERSION `0.3.0-docker-rc.2`);
- packaged verifier sources and embedded `evidence/verifier/{verification.json,tamper_summary.json}` byte-identical to authoritative copies;
- prior verdict identity (`PASS`, `READY_WITH_RESERVATIONS`, 54/54) and prior tamper all-passed (30/30).
- Note: `verification.json` was produced against the candidate before embedding the verifier outputs; the final tar differs only by those embedded outputs/audit update, and the recheck confirms the embedded copies are identical to the verified ones. `evidence/verifier/rc2-recheck.json` in the project workspace records the final check.

## 6. How to reproduce the full acceptance verification (with original archives)

If you have the original RC.1 and RC.2 archives preserved in the project archive layout (`p3-docker/artifacts/release-candidates/{p3-docker-rc,p3-docker-rc.2}` and the two tarballs), the full verifier command used for RC.2 is:

```bash
python3 p3-docker-rc2/verify/verify.py \
  --run-dir p3-docker-rc2/artifacts/docker-run/p3docker-rc2-20261220-223800 \
  --evidence-root p3-docker-rc2/artifacts \
  --repo-root . \
  --rc-dir p3-docker/artifacts/release-candidates/p3-docker-rc.2 \
  --rc1-dir p3-docker/artifacts/release-candidates/p3-docker-rc \
  --rc2-tar p3-docker/artifacts/release-candidates/p3-docker-rc-0.3.0-docker-rc.2.tar.gz \
  --rc1-tar p3-docker/artifacts/release-candidates/p3-docker-rc-0.3.0-docker-rc.1.tar.gz \
  --rc2-workspace p3-docker-rc2 \
  --expected-runid p3docker-rc2-20261220-223800 \
  --out-dir p3-docker-rc2/artifacts/verifier \
  --write
```

(Exact original commands are recorded in the project archive / `release-review`; this public tree is not the archive layout.)

Tamper (same layout): `python3 p3-docker-rc2/verify/tamper.py ... --jobs 24 --write`. Recheck: add `--recheck --expected-rc2-tar-sha <final tar sha>`.

## 7. Interpreting results honestly

- A `PASS` for `local_docker_verdict` means the local Docker core/evidence checks passed **for this single-host RC**; it does **not** upgrade P3 overall from `BLOCKED`.
- `rc_verdict=PASS_WITH_RESERVATIONS` and `commit_review_verdict=READY_WITH_RESERVATIONS` mean **not** a clean, reservation-free release. The 13 reservations are listed in `verification.json` and mirrored in [KNOWN_LIMITATIONS.md](../KNOWN_LIMITATIONS.md).
- Expected CHK01 fail-closed task is not an unexplained failure: exactly one FAILED task, no result/effect, corrupt blob isolated. Any additional FAILED task, corrupt blob on a SUCCEEDED task, duplicate result/effect, or old-token effective row fails the verifier/checker.
- If you modify any evidence, manifest, or doc in the accepted archive, re-run the full verification, tamper and package recheck; never edit only the checksums.
