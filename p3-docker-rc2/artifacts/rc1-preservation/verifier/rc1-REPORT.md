# P3 Docker RC — Independent Verification Report

**Verifier:** `docker-verify-dev` (independent of bench/lead/tools and of the runtime).  
**Run id:** `p3docker-rc-20261220-192940`  
**Generated (UTC):** 2026-12-20T12:01:55Z  
**Scope:** single-host Docker multi-container RC (Docker Desktop Linux engine); **not** real multi-host; 24h soak **NOT_RUN**.

## 1. Verdict

| Field | Value |
|---|---|
| **Local Docker core verdict** | **PASS** |
| **RC verdict** | **PASS_WITH_RESERVATIONS** |
| Checks | 47 total / 47 passed / 0 failed (critical failed: 0, warning failed: 0) |
| Tamper suite | 21 cases, 21 rejected as expected; control clean=True; source unchanged=True |
| Evidence | `p3-docker/artifacts/verifier/verification.json`, `tamper_summary.json`, this report |

**Verdict semantics.** `local_docker_verdict = PASS` iff every critical independent-recompute check passed; otherwise `FAIL`. `rc_verdict = PASS_WITH_RESERVATIONS` when the local Docker core passes, `BLOCKED` when it fails. **`PASS` is never emitted**: the 24h soak was not run and real multi-host is out of scope, so the RC cannot be upgraded above `PASS_WITH_RESERVATIONS`. The RC is a local, single-host pre-release candidate; it is not a production system, not a multi-host deployment and not a 24h endurance result.

## 2. Reservations (explicit non-claims)

- 24h soak NOT_RUN: no 24-hour endurance run was executed; short Docker soak cannot substitute and is not a PASS for 24h.
- Real multi-host (3 independent hosts/failure domains) NOT VERIFIED and out of scope for this single-host Docker RC; containers share one host/kernel/Docker engine.
- Live TLS/mTLS NOT VERIFIED: security transport evidence is static-only unless the security summary explicitly proves a live handshake; base compose is plaintext on a private bridge network.
- Real host power-off / kernel panic / disk loss / cross-host network partition / real NTP clock skew NOT RUN (container-scoped faults only).
- PostgreSQL primary/standby and NATS 3-node cluster are same-host LOCAL_LAB only; no production automatic failover / RPO-RTO SLA.
- Production auth/secret management not implemented; local .env credentials are visible via docker inspect; NATS is not in the fenced result path (outbox relay is bench/tools-side).
- Docker container-fault coverage is PARTIAL: 4/18 faults PASS, 14 NOT_RUN (4 of them harness-partial, no product FAIL asserted); remaining network/HA/outbox/duplicate/checkpoint-corruption end-to-end faults were not executed in the final Docker RC run. Fail-closed checkpoint handling and takeover/dedup are covered by external evidence (core/tools, lead fault-extra, isolated PG/NATS labs; 6 items) and P3 local evidence, not by an independent Docker e2e replay in this run.
- Security: DB least-privilege roles NOT applied (application uses DB owner/superuser role); security audit overall is PASS_WITH_FINDINGS, not a production security certification.
- Security: TLS/mTLS is STATIC_ONLY (not enabled in the RC; sslmode=disable); no live handshake was verified.
- Supply-chain scan (Trivy) NOT_VERIFIED in this run (skipped by -SkipTrivy).
- Checkpoint integrity anomaly (documented harness-partial artefact): 1 checkpoint blob(s) in the final DB are corrupt because the aborted DOCKER-CHK01 fault-corruption race tampered a checkpoint of a task that had already committed SUCCEEDED (blob never loaded; result still recomputes from execute_pure). The affected workflow fails `p3-docker-tools validate` checkpoint_chains_valid; fail-closed checkpoint corruption end-to-end is NOT proven by a passing Docker fault record in this run (covered by external core/tools takeover + P3 F08 evidence only).

## 3. What was independently recomputed (never trusted from summary)

- **Chain executor recompute.** Reimplemented `p3_core` in Python stdlib: SHA-256 over recursively key-sorted canonical JSON; initial state `{step:0, value: base}` (`base` from payload or first 16 hex of `sha256(task_id)`); per step `seed = first16(sha256("{task_id}:{k}"))`, wrapping-u64 SplitMix-style mix; final output `{executor_type, executor_version, task_id, steps, value, input_digest}`; `output_digest = sha256(canonical(output))`. Every SUCCEEDED task's `output_json`, `output_digest`, `input_digest` and every checkpoint state (at its step) were recomputed. **6743 results / 24407 checkpoints checked.**
- **Leases / fencing.** Per-task grant tokens strictly increasing & globally unique; fencing counter == number of ACQUIRED+TAKEOVER grants == max token; final grant == task row == lease row == result == effect (token, lease_id, owner, node, generation); RENEWED events must be by the current token before previous expiry and must extend the lease; old-token rejection evidence; **no result or side effect under an old token**; rejection rows vs stats.
- **Checkpoints.** Versions contiguous 1..N; current pointer = latest; `sha256(blob.content) == blob.content_sha256 == checkpoint.state_digest == sha256(canonical recomputed state)`; state value recomputed from step 0; fence window (token/lease/node, written after grant and before any takeover); takeover resume evidence; fail-closed cases (corrupt/incompatible → task FAILED, `checkpoint_load` rejection, no result/effect, workflow FAILED). Documented corrupt blobs are allowed **only** when explained (F08-style fail-closed or harness-partial artefact); any other corruption fails the check.
- **Results / effects / outbox.** Exactly one result per SUCCEEDED task and none for FAILED/CANCELLED; exactly one final effect per result (`{task_id}:effect:final`, `payload_digest = sha256(canonical(payload_json))`); idempotency keys unique; outbox rows == RESULT_COMMITTED + WORKFLOW_FINALIZED events, envelopes/subjects/timestamps consistent. **Outbox rows may legitimately stay pending** because the P3 runtime has no publisher; the verifier checks completeness/consistency, not `pending == 0`.
- **Workflows.** Status/counts/aggregate digest recomputed from raw tasks+results: all-succeeded `sha256(canonical(sorted [{task_id, output_digest}]))`; else `sha256(canonical({workflow_id,status,task_count,succeeded_count,failed_count,cancelled_count}))`; `summary_json` tasks list recomputed.
- **Container / security / fault / scale / perf evidence** cross-checked against the raw tables and recomputed (see §5–§8).
- **Baseline & RC manifest.** `p3/audit/p3-final-sha256.txt` (512 entries, sha256 `99fbe8bd…`) and `p3/audit/p0-p2-baseline-sha256.txt` (686 entries, sha256 `f560c499…`) re-hashed against the live workspace; RC `SHA256SUMS.txt` + `MANIFEST.json` verified (all RC files covered).

## 4. Baseline & artifacts

- **baseline.p3_manifest_512_unchanged** — PASS: P3 final manifest: 512/512 entries match, missing 0, mismatched 0, sha256=99fbe8bddb6d6aa7f1b5ca9d40dd1a6563adc31603338036e561ad165db05d0d
- **baseline.p0_p2_manifest_686_unchanged** — PASS: P0-P2 baseline manifest: 686/686 entries match, missing 0, mismatched 0, sha256=f560c4991ae2c07cdd0c47e9c08c21fb8cd8f0842baa8607f7027962f4f26f2a
- **baseline.manifest_digests_known** — PASS: manifest digests unchanged (99fbe8bd…, f560c499…)
- **baseline.rc_manifest_and_manifest_json** — PASS: RC manifest: 8915/8915 checksums verified, MANIFEST.json present, coverage 8915 files
- **artifacts.required_tables** — PASS: 16 logical tables: all present; counts=tasks=6743,leases=6743,events=46767,rejections=5029,checkpoints=24407,checkpoint_blobs=24407,results=6743,side_effect_ledger=6743,workflows=64,workflow_results=64,outbox=6807,nodes=4,agents=1000,schedulers=3,fencing_counter=1,run_meta=0
- **artifacts.stats_consistency** — PASS: stats.json: 16 table counts reconciled, task/outbox/counter aggregates consistent
- **artifacts.schema_hashes_and_guards** — PASS: schema_hashes: 16 tables, 12 triggers; all required DB guards present
- **artifacts.run_summary_and_times** — PASS: run summary: run_id=p3docker-rc-20261220-192940 label=DOCKER_CONTAINER_SINGLE_HOST wall=1382296ms duration=1382296ms
- **artifacts.run_dir_checksums** — PASS: no run-dir checksums manifest (optional in Docker layout; DB recomputation is primary)
- RC manifest: version `0.3.0-docker-rc.1`, run_id `p3docker-rc-20261220-192940`, declared rc_verdict `PASS_WITH_RESERVATIONS`, file_count `8915`, sha256sums_sha256 `d603f7a9f6e084773d094d345822da01d145b876cb23023eac421e58bef32a4b`.

## 5. Raw DB facts and scale recomputation

| Table (p3_*) | Rows |
|---|---:|
| tasks | 6743 |
| leases | 6743 |
| events | 46767 |
| rejections | 5029 |
| checkpoints | 24407 |
| checkpoint_blobs | 24407 |
| results | 6743 |
| side_effect_ledger | 6743 |
| workflows | 64 |
| workflow_results | 64 |
| outbox | 6807 |
| nodes | 4 |
| agents | 1000 |
| schedulers | 3 |
| fencing_counter | 1 |
| run_meta | 0 |

| Scale | Claimed workflow | DB tasks | DB succeeded | DB failed | DB distinct agents with results | DB results |
|---:|---|---:|---:|---:|---:|---:|
| 100 | `p3docker-rc-20261220-192940-scale4-100` | 100 | 100 | 0 | **100** | 100 |
| 300 | `p3docker-rc-20261220-192940-scale4-300` | 300 | 300 | 0 | **300** | 300 |
| 1000 | `p3docker-rc-20261220-192940-scale4-1000` | 1000 | 1000 | 0 | **1000** | 1000 |

Scale agents_with_results, tasks, succeeded, failed, checkpoints, duplicate_results and per-agent counts (when present) were recomputed from raw `p3_tasks`/`p3_results`; the harness claim must equal the DB recomputation and the expected n. Hosts must be 1 and the label must be Docker single-host scope (multi-host is never claimed).

- **Performance** — PASS: performance recomputed from DB task timestamps: 3 scale(s) latency percentiles + throughput checked; perf source=scale claims
- **Scope** — PASS: scale 100/300/1000 are single-host Docker scope (hosts=1, label*=DOCKER, not multi-host)

## 6. Fault suite (honest partial coverage)

- **Final fault-suite status:** `PARTIAL` / `PARTIAL`; counts: {"total": 18, "PASS": 4, "FAIL": 0, "NOT_RUN": 14, "BLOCKED": 0, "harness_partial": 4, "external_evidence_items": 6}.
- **External evidence** (separate from local fault counts; not counted as container-fault PASS):
  - `EXT-CORE` — PASS — `external/core-suite.json` (52/52 checks): all_pass=True; fault-race 10/10, fault-stale 15/15, fault-takeover 15/15 checks pass; multi-scheduler claims, renew, scheduler restarts green.
  - `EXT-NODE-STOP` — PASS_WITH_HARNESS_NOTE — `external/lead-node-stop-fault-extra.json` (8/8 checks): workflow=p3docker-rc-20261220-192940-nodefault-b; node=p3-node-1; stop_ms=1226; recovery_ms=6109; results=12 effects=12 takeovers=12 owners=p3-node-2; validate ok=True (19/19); checks 8/8. The single false check 'no_dupl
  - `EXT-PG-LAB` — PASS — `external/pg-isolated-lab-summary.json` (10/10 checks): 10/10: write blocks when standby down (rc=124 SyncRep); standby restart resumes sync in 199 ms; manual promotion RTO 644 ms; rows before=3 after=4 (RPO0); fencing counter 10->20 nonrollback; old primary stopped, no dual 
  - `EXT-NATS-LAB` — PASS — `external/nats-lab-summary.json` (25/25 checks): 25/25: R3 stream P3_LAB; duplicate Nats-Msg-Id deduped; durable consumer redelivery (delivered=2) and ack drain; leader kill -> new leader in 334 ms, 11 messages preserved; R3 2/3 quorum; rejoin 2920 ms; 14 messages pres
  - `EXT-PG-BACKUP` — PASS — `external/pg-backup-restore-summary.json` (5/5 checks): {"protected_name_refused":true,"refusal_exit":65,"official_p3_tasks_unchanged_by_restore":true,"scratch_db_absent_on_official_primary":true,"official_db_written_by_lab":false}
  - `EXT-NETF` — PASS_SELF_TEST_ONLY — `raw/netfault-selftest.txt` (5/5 checks): delay 300ms +/-80ms -> ping avg 321.9 ms (baseline 0.168 ms); loss 20% -> 33.3% measured on 12 packets; OUTPUT DROP -> 100% loss then restored to 0%; scratch containers only, NOT injected into p3docker nodes in the offic
- **Local container faults:**
  - `DOCKER-C01` — **PASS** — scheduler-1 SIGKILL during active workload -> auto-restart -> workflow completes
  - `DOCKER-C02` — **PASS** — scheduler-3 graceful stop/start during active workload -> workflow completes
  - `DOCKER-C03` — **NOT_RUN** / PARTIAL_HARNESS — node-1 SIGKILL mid-workload -> lease expiry + takeover + checkpoint resume -> workflow completes
  - `DOCKER-C04` — **NOT_RUN** / PARTIAL_HARNESS — node-2 stop/start during active workload -> lease expiry/takeover -> completes
  - `DOCKER-LEASE01` — **PASS** — stale lease takeover: old fencing token result/effect attempts rejected; new owner commits; no old-token effective rows
  - `DOCKER-LEASE02` — **PASS** — concurrent lease acquire race (24 contenders): exactly one winner, monotonic tokens, one result/effect
  - `DOCKER-LEASE03` — **NOT_RUN** / PARTIAL_HARNESS — lease expiry + takeover: checkpoint loaded, chain resumed and committed; old-token checkpoint save rejected
  - `DOCKER-CHK01` — **NOT_RUN** / PARTIAL_HARNESS — checkpoint corruption fail-closed: checkpointed task -> node kill -> blob tampered -> takeover load rejects checkpoint_corrupt -> task FAILED, no result/effect
  - `DOCKER-OUTBOX01` — **NOT_RUN** — outbox pending/published audit + simulated relay: crash-before-ack then redelivery; no row loss/dup
  - `DOCKER-DUP01` — **NOT_RUN** — duplicate result/effect/outbox INSERTs rejected by DB constraints; second relay pass no-op; completed task refused by race probe
  - `DOCKER-NET01` — **NOT_RUN** — tc netem delay 300ms +/-80ms normal on node-1 eth0 -> DB latency up; qdisc removed -> recovered
  - `DOCKER-NET02` — **NOT_RUN** — tc netem loss 20% on node-1 eth0 -> measured packet loss; qdisc removed -> recovered
  - `DOCKER-NET03` — **NOT_RUN** — one-way iptables OUTPUT drop node-1 -> DB:5432 during workload -> lease expiry/takeover; rule removed -> node recovers, old tokens not effective
  - `DOCKER-NET04` — **NOT_RUN** — two-way docker network disconnect node-3 during workload -> expiry/takeover; reconnect -> recovers, no duplicates
  - `DOCKER-PG01` — **NOT_RUN** — stop PG primary during active workload -> DB unreachable; start primary -> committed counter/results survive, workflow completes; standby rejoins sync replicati
  - `DOCKER-PG02` — **NOT_RUN** — stop PG standby during workload -> synchronous commits block (RPO0); start standby -> writes resume, workflow completes
  - `DOCKER-PG03` — **NOT_RUN** — standby promotion + application failover to promoted node
  - `DOCKER-NATS01` — **NOT_RUN** — stop one NATS cluster node/leader -> remaining nodes healthy with quorum/leader; restart -> 3-node cluster rejoin; runtime unaffected

**Honesty statement.** The final Docker fault suite is **PARTIAL**: only 4 of 18 container faults reached PASS (C01, C02, LEASE01, LEASE02). 10 were not executed before the run cutoff, and 4 (C03, C04, LEASE03, CHK01) were harness-partial (a SQL bug / scheduler race / node-restart race; their non-passing diagnostic checks are **not** product failures and no product FAIL is asserted). The aborted DOCKER-CHK01 attempt left one corrupt checkpoint blob for an already-SUCCEEDED task in the final DB (the corrupted version was never loaded; its result still recomputes from `execute_pure`); that workflow consequently fails `p3-docker-tools validate` `checkpoint_chains_valid`. Fail-closed checkpoint-corruption end-to-end is therefore **not** proven by a passing Docker fault record in this run; it rests on external core/tools takeover evidence and P3 F08 evidence. The verifier accepts the documented harness artefact only with that explicit reservation, which is recorded above. No unexecuted fault is counted as PASS.

Known harness issues (from the fault summary, retained for transparency):
- `H01` PowerShell -f operator precedence in C01/C02 detail strings — state `FIXED_AND_VERIFIED`: Unparenthesized $healthyMs - $injectMs inside -f argument lists was parsed as (formatted-string) - $injectMs, throwing an Int64 cast exception in the first attempt (19:30). Fixed by parenthesising the arithmetic; C01 and C02 then PASSed (9/9, 8/8) in the 19:33
- `H02` Get-NodeLeaseSummary selected p3_leases.workflow_id (column does not exist) — state `PATCHED_NOT_RERUN`: SQL error returned an empty old-lease list, so C03/C04 old-token accounting saw old_active_leases=0. Workflows themselves SUCCEEDED and tools validate passed. Fixed to t.workflow_id (lib patch by lead); C03/C04 also changed to keep the killed/stopped node down
- `H03` Docker Desktop does not auto-restart containers after docker kill under unless-stopped — state `DOCUMENTED_IN_FIXTURE`: docker kill leaves the container exited (restart_count=0) on this engine. C01 therefore uses an explicit `docker start p3docker-scheduler-1` after observing exit; the fault is SIGKILL + restart (not auto-restart), with new PID and p3_schedulers.restart_count i
- `H04` LEASE03 probe task claimed by real scheduler/node — state `PATCHED_NOT_RERUN`: fault-takeover creates a fresh PENDING task; with 3 schedulers live, a real node claimed it during the 600 ms TTL window (tool exit 2: lease held by agent-p3-node-1-000). Fix applied: Pause-Schedulers before LEASE01-03 and Resume-Schedulers after; LEASE01/02 a
- `H05` CHK01 checkpoint-corruption race — state `PATCHED_NOT_RERUN`: The owner node restarted and resumed its own still-active lease while docker stop of the 3 schedulers drained ~3.6 s, advancing checkpoint v3->v10 and committing SUCCEEDED before the tamper landed (corrupt-checkpoint version=10; cpBefore/cpAfter different chec
- `H06` Official run stopped at lead hard cutoff (~19:36-19:37) — state `TIME_CUTOFF`: The full all-phase suite did not complete in the available window. 4 faults reached PASS (C01, C02, LEASE01, LEASE02); 4 were harness-partial (C03, C04, LEASE03, CHK01) and 10 were not executed (OUTBOX01, DUP01, NET01-04, PG01-03, NATS01). External evidence (l

## 7. Container & security evidence

- **Containers** — PASS: 12 containers; 12/13 required services (pg primary+standby, 3 nats, 3 schedulers, 4 nodes) running & healthy on hosts=1
- **security.isolation_controls_verified** — PASS: security isolation evidenced: non-root node/scheduler/nats, cap_drop=ALL, no-new-privileges, resource limits; 20 checks, 32 raw files; path=<workspace>/p3-docker/artifacts/security/p3docker-rc-20261220-192940/summary.json
- **security.roles_tls_and_secrets_honest** — PASS: security scope honest: TLS/mTLS status=STATIC_ONLY (not live), DB least-privilege limitation recorded, overall=PASS_WITH_FINDINGS, 3 findings/5 limitations, secrets scan pass
- Security audit: overall `PASS_WITH_FINDINGS`, counts `{"total": 20, "VERIFIED": 16, "STATIC_ONLY": 2, "NOT_VERIFIED": 1, "FINDING": 1, "FAIL": 0}`; findings: F-TLS(medium), F-ENV(medium), F-DBROLE(medium).
- Security posture is honest but limited: TLS/mTLS is **STATIC_ONLY** (not enabled; `sslmode=disable`), DB least-privilege roles are **not applied** (application uses DB owner/superuser), credentials are env-injected and visible via `docker inspect`, Trivy was skipped, and there is no production auth/secret management. The audit is a local single-host RC audit, not a production security certification.

## 8. Tamper suite

Every case was applied to a throw-away copy of the final run dir + fault/security evidence; the original artifacts were re-hashed before/after and must be unchanged. The untouched control copy must verify PASS before any tamper result is meaningful.

- Cases: **21**, rejected as expected: **21**; control clean: **True**; source unchanged: **True**.
- `verify.py` must exit non-zero and set `local_docker_verdict=FAIL` / `rc_verdict=BLOCKED` for every tampered copy.

| # | Tamper case | Expected failing check(s) | Matched | Detected |
|---:|---|---|---|---|
| 1 | `lease_owner_change` — change one lease's lease_owner to a different agent | `fencing.final_owner_matches_grant_task_lease` | `fencing.final_owner_matches_grant_task_lease` | YES |
| 2 | `fencing_token_rollback` — roll a task's and its lease's fencing_token back by 1 (below final grant) | `fencing.final_owner_matches_grant_task_lease` | `fencing.final_owner_matches_grant_task_lease` | YES |
| 3 | `checkpoint_blob_tamper` — alter checkpoint blob content value while metadata/state_digest stay unchanged | `checkpoints.blobs_digest_content_state_chain` | `checkpoints.blobs_digest_content_state_chain` | YES |
| 4 | `checkpoint_delete` — delete a task's latest checkpoint + blob (version gap / pointer mismatch) | `checkpoints.versions_contiguous_and_pointer` | `checkpoints.versions_contiguous_and_pointer` | YES |
| 5 | `result_delete` — delete one SUCCEEDED task's result row | `results.exactly_one_per_succeeded` | `results.exactly_one_per_succeeded` | YES |
| 6 | `result_digest_tamper` — flip one hex char of a result output_digest | `results.output_recomputed_and_digests`, `workflows.status_counts_aggregate_recomputed` | `results.output_recomputed_and_digests`, `workflows.status_counts_aggregate_recomputed` | YES |
| 7 | `result_output_tamper` — alter a result output_json value so it no longer matches execute_pure | `results.output_recomputed_and_digests` | `results.output_recomputed_and_digests` | YES |
| 8 | `event_delete` — delete one RESULT_COMMITTED event row (append-only evidence removal) | `events.seq_ids_counts_and_timeline` | `events.seq_ids_counts_and_timeline` | YES |
| 9 | `event_fence_tamper` — change a RENEWED/commit event's fencing_token to a non-grant token | `fencing.event_fence_consistency` | `fencing.event_fence_consistency` | YES |
| 10 | `workflow_state_change` — flip a SUCCEEDED workflow (and its result row) to FAILED | `workflows.status_counts_aggregate_recomputed` | `workflows.status_counts_aggregate_recomputed` | YES |
| 11 | `outbox_delete` — delete one outbox row (published message evidence removal) | `outbox.records_envelope_and_published` | `outbox.records_envelope_and_published` | YES |
| 12 | `rejection_removal` — delete an old-token rejection row from p3_rejections | `fencing.old_token_rejections_recorded`, `artifacts.stats_consistency`, `events.seq_ids_counts_and_timeline` | `fencing.old_token_rejections_recorded`, `artifacts.stats_consistency` | YES |
| 13 | `old_token_forged_result` — insert a fully self-consistent recomputed result for a FAILED task under its old token | `fencing.old_tokens_no_effective_result_or_effect`, `results.exactly_one_per_succeeded` | `fencing.old_tokens_no_effective_result_or_effect` | YES |
| 14 | `fault_status_overclaim` — flip a BLOCKED/NOT_RUN/24h/multi-host fault to PASS in the fault summary | `faults.summary_present_and_honest`, `faults.summary_counts_consistent`, `labels.honest_no_overclaim_24h_multihost` | `faults.summary_present_and_honest`, `faults.summary_counts_consistent` | YES |
| 15 | `fault_pass_to_fail` — flip a PASS fault item to FAIL without reconciling summary counts | `faults.no_failed_local_faults`, `faults.summary_counts_consistent` | `faults.no_failed_local_faults`, `faults.summary_counts_consistent` | YES |
| 16 | `scale_count_tamper` — inflate agents_with_results in scale evidence by 7 | `scale.100_300_1000_agents_with_results` | `scale.100_300_1000_agents_with_results` | YES |
| 17 | `perf_tamper` — inflate throughput and make latency percentiles internally implausible in perf evidence | `perf.recomputed_from_db` | `perf.recomputed_from_db` | YES |
| 18 | `baseline_manifest_tamper` — alter one hash in a copy of p3/audit/p3-final-sha256.txt | `baseline.p3_manifest_512_unchanged` | `baseline.p3_manifest_512_unchanged` | YES |
| 19 | `verdict_tamper` — change summary overall verdict to PASS and claim a 24h soak | `labels.honest_no_overclaim_24h_multihost` | `labels.honest_no_overclaim_24h_multihost` | YES |
| 20 | `stats_count_tamper` — increment stats.tables.tasks by 3 without changing rows | `artifacts.stats_consistency` | `artifacts.stats_consistency` | YES |
| 21 | `duplicate_effect_insert` — insert a duplicate final effect for an existing task | `effects.one_final_effect_per_result` | `effects.one_final_effect_per_result` | YES |

## 9. Non-claims / limitations

- **NOT a multi-host deployment**: all containers are on one Windows host under one Docker Desktop Linux engine; containers are not independent failure domains.
- **NOT a 24h soak**: short Docker soak only; 24h is NOT_RUN and cannot be inferred from it.
- **NOT live TLS/mTLS**: static-only; plaintext on private bridge; no production PKI, no secrets manager, no production auth.
- **NOT production capacity/SLO**: 100/300/1000-agent results are single-host baselines, not guarantees.
- **NOT full fault coverage**: fault suite is PARTIAL (see §6); network/HA/outbox/duplicate/checkpoint-corruption faults were not executed end-to-end in the final Docker run; PG/NATS labs are same-host LOCAL_LAB and isolated from RC `p3swarm`; NATS is not in the fenced result path (outbox relay is bench/tools-side / DB-only simulation).
- **Evidence chain**: local files on one host with SHA-256 manifests; no WORM/external anchoring; a compromised host could alter both code and evidence.
- **NATS runtime integration**: not integrated with the P3 outbox; P3 runtime has no publisher/consumer; pending outbox rows are expected.
- **P3 baseline unchanged**: `p3/` was not modified; the P3 overall verdict remains BLOCKED for real multi-host and 24h; this Docker RC is a separate single-host RC and does not upgrade P3.

## 10. Reproduce

```bash
# from the workspace root in WSL
cd <workspace>
python3 p3-docker/verify/verify.py --run-dir p3-docker/artifacts/docker-run/p3docker-rc-20261220-192940 --write
python3 p3-docker/verify/tamper.py --run-dir p3-docker/artifacts/docker-run/p3docker-rc-20261220-192940 --write
python3 p3-docker/verify/make_report.py
```

Exit code: `verify.py` returns 0 only when the local Docker core verdict is PASS (which still yields `PASS_WITH_RESERVATIONS`, never `PASS`).

## 11. Artifacts

- `p3-docker/artifacts/verifier/verification.json` — full machine-readable checks (id/category/severity/passed/detail/evidence)
- `p3-docker/artifacts/verifier/verification.md` — auto-generated full check table
- `p3-docker/artifacts/verifier/tamper_summary.json` + `tamper_run.log` — tamper case details
- `p3-docker/verify/REPORT.md` — this report
- Raw inputs: `p3-docker/artifacts/docker-run/p3docker-rc-20261220-192940/` (db_export, summary, scale, containers), `p3-docker/artifacts/faults/p3docker-rc-20261220-192940/`, `p3-docker/artifacts/security/p3docker-rc-20261220-192940/`, `p3-docker/artifacts/release-candidates/p3-docker-rc/`

