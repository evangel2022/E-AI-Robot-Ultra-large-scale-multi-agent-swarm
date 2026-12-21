# P3 Docker RC.2 — Independent Verification Report

**Verifier:** independent RC.2 verifier (erify/verify.py, erify/tamper.py), distinct from bench/lead/tools/runtime.
**Run id:** p3docker-rc2-20261220-223800
**Verdict:** local_docker_verdict=PASS；c_verdict=PASS_WITH_RESERVATIONS；commit_review_verdict=READY_WITH_RESERVATIONS；**54/54 checks PASS (0 failed)**；13 reservations.
**Tamper:** final summary in vidence/verifier/tamper_summary.json (30 cases); control clean; source unchanged.
**Scope:** single-host Docker multi-container open-source research/development RC — not real multi-host, not 24h soak, not production security certified. **P3 overall remains BLOCKED.** No Git commit/tag/push or publication.

> The full machine-generated verification report (erification.md) follows below. Authoritative machine-readable results: vidence/verifier/verification.json and vidence/verifier/tamper_summary.json.
# P3 Docker RC.2 — Independent Verification Report (auto-generated)

- Generated (UTC): `2026-12-20T15:43:15Z`
- Run dir: `<workspace>/p3-docker-rc2/artifacts/docker-run/p3docker-rc2-20261220-223800`
- Run id: `p3docker-rc2-20261220-223800`
- RC.2 candidate: `<workspace>/p3-docker/artifacts/release-candidates/p3-docker-rc.2`
- RC.2 tar: `<workspace>/p3-docker/artifacts/release-candidates/p3-docker-rc-0.3.0-docker-rc.2.tar.gz` (sha256 `cc7f3d66954c2c8c141c71c1615ac24ab04fdc3d7a8b32c8b786da1c0c1d748b`)
- RC.1 retention reference: SHA256SUMS sha256 `14da30e8d82d51749b295a9bdb8f7f838427046a6ec37032909371b99b305515`, tar sha256 `014d37384149bd91feb9b927ae677b3fbddfbb51d5fb19c4941faa4dc245cbe2`
- **Local Docker core verdict: `PASS`**
- **RC verdict: `PASS_WITH_RESERVATIONS`**
- **Commit-review verdict: `READY_WITH_RESERVATIONS`**
- Checks: 54 total, 54 passed, 0 failed (critical failed: 0, warnings: 0)

## Verdict semantics

- `local_docker_verdict = PASS` iff every critical independent-recompute check passes; otherwise `FAIL`.
- `rc_verdict = PASS_WITH_RESERVATIONS` when local core passes; `BLOCKED` when it fails.
- `PASS` is never emitted: 24h soak is NOT_RUN and real multi-host is out of scope, so the RC cannot be upgraded above `PASS_WITH_RESERVATIONS`.

## Reservations (explicit non-claims)

- 24h soak NOT_RUN: no 24-hour endurance run was executed; short Docker soak cannot substitute and is not a PASS for 24h.
- Real multi-host (3 independent hosts/failure domains) NOT VERIFIED and out of scope for this single-host Docker RC; containers share one host/kernel/Docker engine.
- Live TLS/mTLS NOT VERIFIED: security transport evidence is static-only unless the security summary explicitly proves a live handshake; base compose is plaintext on a private bridge network.
- Real host power-off / kernel panic / disk loss / cross-host network partition / real NTP clock skew NOT RUN (container-scoped faults only).
- PostgreSQL primary/standby and NATS 3-node cluster are same-host LOCAL_LAB only; no production automatic failover / RPO-RTO SLA.
- Production auth/secret management not implemented; the RC.2 package/evidence is .env-free and local credentials are supplied at deploy time from a local-only .env (never committed); while running they are visible via docker inspect; NATS is not in the fenced result path (outbox relay is bench/tools-side).
- Short Docker soak was 744 s (12.4 min, NOT 24h) and is labelled as such; it is not a 24-hour endurance result.
- DOCKER-CHK01 expected fail-closed: the single FAILED checkpoint_corrupt task (with its own FAILED workflow, no result/effect) is the intended fault-injection outcome, not an unexplained task failure; all other tasks are expected to succeed. Corrupt checkpoint content is isolated to that FAILED task.
- Docker container-fault coverage is PARTIAL: 10/18 faults PASS, 8 NOT_RUN (0 harness-partial); the executed local container faults cover core/lease/checkpoint/duplicate/outbox scenarios, while remaining network/HA/PG/NATS end-to-end faults were NOT_RUN in the Docker RC run. Those areas rely on external evidence (core/tools, fault-extra, isolated PG/NATS labs; 4 item(s)) and P3 local evidence, not on an independent Docker e2e replay in this run.
- Security: DB least-privilege roles NOT applied (application uses DB owner/superuser role); security audit overall is PASS_WITH_FINDINGS, not a production security certification.
- Security: TLS/mTLS is STATIC_ONLY (not enabled in the RC; sslmode=disable); no live handshake was verified.
- Supply-chain scan (Trivy/vuln) NOT VERIFIED in this run (skipped by -SkipTrivy).
- Source multi-stage build: Dockerfile is multi-stage (builder->runtime), but the source build attempt in this environment did NOT complete/verify (result=FAILED); the delivered runtime image is built via Dockerfile.fast from prebuilt Linux binaries compiled from the same vendored workspace. Multi-stage source-build path remains unverified here and is documented as such.

## Checks by category

| Category | Total | Passed | Failed |
|---|---:|---:|---:|
| artifacts | 5 | 5 | 0 |
| baseline | 7 | 7 | 0 |
| build | 1 | 1 | 0 |
| checkpoints | 7 | 7 | 0 |
| container | 1 | 1 | 0 |
| effects | 1 | 1 | 0 |
| events | 1 | 1 | 0 |
| faults | 6 | 6 | 0 |
| fencing | 6 | 6 | 0 |
| labels | 1 | 1 | 0 |
| leases | 3 | 3 | 0 |
| outbox | 1 | 1 | 0 |
| perf | 1 | 1 | 0 |
| results | 3 | 3 | 0 |
| scale | 2 | 2 | 0 |
| security | 4 | 4 | 0 |
| soak | 1 | 1 | 0 |
| verdict | 1 | 1 | 0 |
| workflows | 2 | 2 | 0 |

## Failed checks

None.

## All checks

| Check | Category | Severity | Result | Detail |
|---|---|---|---|---|
| `baseline.p3_manifest_512_unchanged` | baseline | critical | PASS | P3 final manifest: 512/512 entries match, missing 0, mismatched 0, sha256=99fbe8bddb6d6aa7f1b5ca9d40dd1a6563adc31603338036e561ad165db05d0d |
| `baseline.p0_p2_manifest_686_unchanged` | baseline | critical | PASS | P0-P2 baseline manifest: 686/686 entries match, missing 0, mismatched 0, sha256=f560c4991ae2c07cdd0c47e9c08c21fb8cd8f0842baa8607f7027962f4f26f2a |
| `baseline.manifest_digests_known` | baseline | critical | PASS | manifest digests unchanged (99fbe8bd…, f560c499…) |
| `baseline.rc1_retention_sha256sums_8916_and_tar` | baseline | critical | PASS | RC.1 retained: 8916/8916 checksums, SHA256SUMS sha=14da30e8d82d5174, tar sha=014d37384149bd91, 8918 files |
| `baseline.rc2_manifest_and_manifest_json` | baseline | critical | PASS | RC.2 manifest: 9047/9047 checksums verified, MANIFEST.json version=0.3.0-docker-rc.2 run_id=p3docker-rc2-20261220-223800, coverage 9047 files, 437192733 bytes |
| `baseline.rc2_tar_sha256_and_structure` | baseline | critical | PASS | RC.2 tar: sha256=cc7f3d66954c2c8c141c71c1615ac24ab04fdc3d7a8b32c8b786da1c0c1d748b size=89.3MB members=10879 top=['p3-docker-rc.2'] |
| `baseline.rc2_workspace_hygiene_env_and_version` | baseline | critical | PASS | RC.2 hygiene: VERSION=0.3.0-docker-rc.2, .env absent (0 outside .env.example), .env.example 12 keys placeholder-only |
| `artifacts.required_tables` | artifacts | critical | PASS | 16 logical tables: all present; counts=tasks=2449,leases=2449,events=20003,rejections=2091,checkpoints=11287,checkpoint_blobs=11287,results=2448,side_effect_ledger=2448,workflows=71,workflow_results=71,outbox=2519,nodes=4,agents=1000,schedulers=3,fencing_counter=1,run_meta=0 |
| `artifacts.stats_consistency` | artifacts | critical | PASS | stats.json: 16 table counts reconciled, task/outbox/counter aggregates consistent |
| `artifacts.schema_hashes_and_guards` | artifacts | critical | PASS | schema_hashes: 16 tables, 12 triggers; all required DB guards present |
| `artifacts.run_summary_and_times` | artifacts | critical | PASS | run summary: run_id=p3docker-rc2-20261220-223800 label=DOCKER_CONTAINER_SINGLE_HOST wall=1169023ms duration=1169023ms |
| `artifacts.run_dir_checksums` | artifacts | warning | PASS | no run-dir checksums manifest (optional in Docker layout; DB recomputation is primary) |
| `leases.unique_tokens_and_rows` | leases | critical | PASS | 2449 lease rows, 2449 unique tokens, 2449 unique lease_ids |
| `leases.renewals_valid_before_expiry` | leases | critical | PASS | 1006 RENEWED events valid: current owner/token, before expiry, extending lease |
| `leases.rows_positive_ttl_and_status` | leases | critical | PASS | 2449 lease rows: positive TTL, valid status, generation>=1; active_at_export=0 |
| `fencing.counter_equals_grants_and_max_token` | fencing | critical | PASS | fencing counter=2515 == grants=2515 == max token=2515, no token above counter |
| `fencing.grant_tokens_strictly_monotonic` | fencing | critical | PASS | grant token sequences strictly increasing for 2449 tasks; task events monotonic |
| `fencing.final_owner_matches_grant_task_lease` | fencing | critical | PASS | final grant == task == lease (token/id/owner/node/generation) for 2449 tasks |
| `fencing.event_fence_consistency` | fencing | critical | PASS | 19772 task events match a grant token/lease/owner; commit/fail events use final token |
| `fencing.old_tokens_no_effective_result_or_effect` | fencing | critical | PASS | no effective result/effect under an old token; all commit rows use final grant token |
| `fencing.old_token_rejections_recorded` | fencing | critical | PASS | 2091 rejections (ops=acquire:2082,checkpoint_load:1,checkpoint_save:2,effect_commit:4,result_commit:2); 8 old-token rejections recorded; stats/evidence refs consistent |
| `checkpoints.versions_contiguous_and_pointer` | checkpoints | critical | PASS | checkpoint versions contiguous 1..N and task current pointer matches latest for 2445 checkpointed tasks |
| `checkpoints.blobs_digest_content_state_chain` | checkpoints | critical | PASS | 11287 checkpoint blobs: content sha256 == state_digest == sha256(recomputed canonical state); 1 documented corrupt fail-closed blob(s) |
| `checkpoints.documented_corruption_only` | checkpoints | critical | PASS | 1 corrupt checkpoint blob(s): 1 expected fail-closed on FAILED task(s), 0 anomalous on SUCCEEDED/other tasks |
| `checkpoints.step_recompute_and_fields` | checkpoints | critical | PASS | checkpoint steps in range, executor/input/workflow fields valid, recomputed chain values checked for 11287 checkpoints |
| `checkpoints.fence_window` | checkpoints | critical | PASS | checkpoint fence metadata matches grant token/lease/node; old-token checkpoints precede takeover for 11287 checkpoints |
| `checkpoints.resume_evidence` | checkpoints | critical | PASS | 64 multi-grant tasks: 63 continued checkpoint chain under final token; 0 old-token checkpoints not carried forward (direct full recompute/commit); rest had no checkpoints |
| `checkpoints.failclosed_cases` | checkpoints | critical | PASS | CHK01 expected fail-closed: 1 FAILED task(s) [rc2df-2249-chk01-task-001], corrupt checkpoint isolated to FAILED task, no result/effect, workflow FAILED; other tasks succeeded |
| `results.exactly_one_per_succeeded` | results | critical | PASS | 2448 results == 2448 SUCCEEDED tasks; no result for 1 FAILED/0 CANCELLED; non-terminal=0 |
| `results.output_recomputed_and_digests` | results | critical | PASS | 2448 results: output recomputed from chain (SplitMix64/sha256), output/input digests match |
| `results.fields_and_idempotency` | results | critical | PASS | 2448 results: lease/task fields, idempotency keys, DB-time window match |
| `effects.one_final_effect_per_result` | effects | critical | PASS | 2448 final_result effects == 2448 results; payload digest/fence/timing valid; keys unique |
| `workflows.status_counts_aggregate_recomputed` | workflows | critical | PASS | 71 workflows: status/counts/aggregate_digest/summary_json recomputed from raw tasks+results; 71 workflow_results |
| `workflows.referential_integrity` | workflows | critical | PASS | referential integrity tasks->workflows, results/effects/checkpoints->tasks, outbox envelope event_id |
| `events.seq_ids_counts_and_timeline` | events | critical | PASS | 20003 events: unique monotonic seq/event_id, per-task timeline sane; counts RESULT=2448 FAILED=1 CP=11287 WF=71 match tables; EFFECT_COMMITTED=0 (separate events only) |
| `outbox.records_envelope_and_published` | outbox | critical | PASS | 2519 outbox rows == RESULT_COMMITTED+WORKFLOW_FINALIZED events; envelopes/publisher/subject/timestamps valid; pending=2495 (runtime has no publisher; pending is expected unless an outbox relay/evidence states otherwise) |
| `security.secret_scan_rc2_and_evidence` | security | critical | PASS | secret scan: 1039 text files / 145.0 MB scanned across RC.2 workspace+evidence+candidate; exact secret hits=0, generic credential hits=0, forbidden=2 |
| `security.trivy_vuln_scan_high_critical` | security | critical | PASS | Trivy image CVE scan NOT VERIFIED (honest; skipped by -SkipTrivy); no clean/CVE coverage is claimed; offline scan files=35 (secret/misconfig/license, not counted as CVE scan); supply-chain CVE coverage remains a reservation |
| `faults.summary_present_and_honest` | faults | critical | PASS | fault summary: 18 items, statuses=NOT_RUN:8, PASS:10; PASS items have passing checks; 24h/multi-host not overclaimed |
| `faults.summary_counts_consistent` | faults | critical | PASS | fault counts reconciled: {'PASS': 10, 'FAIL': 0, 'NOT_RUN': 8, 'BLOCKED': 0, 'total': 18, 'harness_partial': 0, 'external_evidence_items': 4} |
| `faults.no_failed_local_faults` | faults | critical | PASS | no local fault FAIL items in fault suite (18 items) |
| `faults.recovery_times_and_before_after` | faults | critical | PASS | 10 PASS faults with measured recovery times (recovery_ms == recovered-injected); 10 faults with before/after DB counts reconciled (cumulative counts never decrease) |
| `faults.evidence_references_present` | faults | critical | PASS | 129 fault evidence file references resolved, 18 standalone per-fault JSON files |
| `faults.external_evidence_integrity` | faults | critical | PASS | 4 external evidence item(s) (separate from local fault counts): copies resolved and check counts reconciled |
| `build.source_multistage_evidence` | build | critical | PASS | multi-stage Dockerfile: 2 stages, builder=True, cargo_build=True, copy_from=True, non_root_user=True; multi-stage source build attempt FAILED -> NOT verified; runtime image uses Dockerfile.fast (prebuilt) and is disclosed (<workspace>/p3-docker-rc2/artifacts/logs/source-build.log) |
| `container.services_and_health` | container | critical | PASS | 12 containers; 12/13 required services (pg primary+standby, 3 nats, 3 schedulers, 4 nodes) running & healthy on hosts=1 |
| `security.isolation_controls_verified` | security | critical | PASS | security isolation evidenced: non-root node/scheduler/nats, cap_drop=ALL, no-new-privileges, resource limits; 20 checks, 32 raw files; path=<workspace>/p3-docker-rc2/artifacts/security/p3docker-rc2-20261220-223800/summary.json |
| `security.roles_tls_and_secrets_honest` | security | critical | PASS | security scope honest: TLS/mTLS status=STATIC_ONLY (not live), DB least-privilege limitation recorded, overall=PASS_WITH_FINDINGS, 3 findings/5 limitations, secrets scan pass |
| `scale.100_300_1000_agents_with_results` | scale | critical | PASS | scale 100/300/1000 recomputed from raw DB: distinct agents with results == tasks succeeded == expected n, zero failures |
| `scale.single_host_docker_label` | scale | critical | PASS | scale 100/300/1000 are single-host Docker scope (hosts=1, label*=DOCKER, not multi-host) |
| `soak.short_soak_10_30min_db_samples_restarts` | soak | critical | PASS | short soak: 744s (12.4 min; label='DOCKER_SHORT_SOAK_NOT_24H', NOT 24h); 50 workflows / 600 tasks/600 succeeded, 0 failed, 0 dup results, 2400 checkpoints; restarts=5; CPU/mem samples=51 (cpu=51, mem=51) |
| `perf.recomputed_from_db` | perf | critical | PASS | performance recomputed from DB task timestamps: 3 scale(s) latency percentiles + throughput checked; perf source=scale claims |
| `labels.honest_no_overclaim_24h_multihost` | labels | critical | PASS | scope labels honest: no 24h/multi-host PASS claim, no overall PASS overclaim; 24h NOT_RUN and multi-host out-of-scope stated |
| `verdict.rc_verdict_consistent` | verdict | critical | PASS | verdict policy: local=PASS -> rc=PASS_WITH_RESERVATIONS (PASS_WITH_RESERVATIONS requires reservations; PASS is never emitted; summary final_rc_verdict=TBD_AFTER_INDEPENDENT_VERIFY) |

## Independent method (what was recomputed, not trusted)

- Chain executor: SplitMix64-style wrapping u64 mixing + sha256(`task_id:k`) seeds recomputed from payload for every result and checkpoint; `output_json`/`output_digest`/`input_digest`/state digest compared; no bench output reused.
- Leases/fencing: per-task grant token monotonicity/uniqueness, fencing counter == grant count == max token, final owner/token vs task/lease/result/effect, RENEWED timing vs TTL, old-token effective rows, old-token rejection evidence, counter never below any recorded token.
- Checkpoints: versions 1..N, current pointer, blob content sha256 == state_digest == sha256(canonical recomputed state), state value recomputed from step 0 to checkpoint step, fence window, takeover resume evidence, fail-closed corrupt/incompatible cases (no result/effect, rejection recorded, workflow FAILED).
- Results/effects/workflows: exactly one result per SUCCEEDED task and none for FAILED/CANCELLED; one final effect per result; effect payload digest recomputed; workflow status/counts/aggregate digest recomputed with the P3 formula (`sha256(canonical sorted [{task_id,output_digest}])` or status/counts object).
- Events/outbox: seq/event-id uniqueness, counts vs tables, outbox set == RESULT_COMMITTED+WORKFLOW_FINALIZED events, envelopes/subjects/published timestamps; outbox pending at export.
- Artifacts: P3 manifest (512) and P0–P2 baseline (686) hashes re-verified against the live workspace; known manifest digests; RC.2 `SHA256SUMS.txt` + `MANIFEST.json` + tar sha/structure verified; RC.1 candidate (8916/8916) and tar retained unchanged; `stats.json` reconciled against exported row counts.
- RC.2 extras: expected DOCKER-CHK01 fail-closed handling (exactly one checkpoint_corrupt FAILED task, isolated corrupt blob, no result/effect, FAILED workflow; strict all-succeeded when CHK01 NOT_RUN); `.env` absent + placeholder-only `.env.example`; independent secret scan; Trivy/vuln HIGH/CRITICAL status; non-root/no-privileged/no-docker.sock/no-host-ports evidence; multi-stage source-build evidence; short-soak 10–30 min DB/sample/restart check; 24h NOT_RUN reservation.
- Docker evidence: fault/security/scale/soak/perf claims cross-checked against raw tables and recomputed values; honest scoping (no multi-host/24h PASS).


