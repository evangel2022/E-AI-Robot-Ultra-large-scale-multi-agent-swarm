# RC.1 CHK01 Anomaly — Preserved Evidence (Read-Only Copy)

This directory is a **read-only preservation copy** of the RC.1 evidence relevant to the
CHK01 anomaly reported in RC.1 (`KNOWN_LIMITATIONS` / `docs/06`). The RC.1 originals under
`p3-docker/artifacts/**` and the RC.1 package under
`p3-docker/artifacts/release-candidates/p3-docker-rc/` are **untouched**; this is a copy only.

## What happened in RC.1
- RC.1's fault suite CHK01 raced: the owner node auto-restarted and its task advanced checkpoints
  while the harness was corrupting a checkpoint; the out-of-context corrupt blob was left on a
  task that had already reached **SUCCEEDED**.
- The corrupt blob was **never loaded** by an executor. The SUCCEEDED task's result/output digest
  still recomputes correctly (`execute_pure` == stored result), and fencing/old-token invariants
  hold. However strict checkpoint-chain validation of that workflow legitimately fails because a
  blob digest no longer matches metadata.
- RC.1 recorded this as a harness-partial reservation (not a product correctness failure); the
  anomaly blob was not deleted, so the evidence remains auditable.

## Exact RC.1 anomaly (independently re-identified from RC.1 `db_export`)
| Field | Value |
|---|---|
| task_id | `p3df2-193310-chk01-task-001` |
| checkpoint_id | `e345fa81-d74b-425a-a3c8-255575327942` |
| checkpoint_version | 10 |
| fencing_token | 708 |
| state_digest (metadata) | `4bc92c909cab0afc06ff42b606855f4804ee3c05e66b8dbdc993c61f6707eace` |
| sha256(serialized_state content) | `23c121f535024a6f20f52a8542b9a8dd54605c62801695d4db5ecd0590152dae` |
| task final status | SUCCEEDED (result digest still valid) |
| corrupt blob count in RC.1 export | **1** (this checkpoint only) |

The preserved `db_export/p3_checkpoint_blobs.jsonl` and `p3_checkpoints.jsonl` allow the above
mismatch to be recomputed independently. RC.1 `verification.json`/`REPORT.md`, run summary, fault
summaries, and RC.1 package `SHA256SUMS.txt`/`MANIFEST.json` + tar `.sha256` are copied alongside
for chain-of-custody (RC.1 originals remain authoritative and unchanged).

## RC.2 handling (isolation, not deletion)
- RC.2 fixes CHK01 deterministically: schedulers stopped; owner node `restart=no` + stopped;
  task confirmed RUNNING with a stable current checkpoint; **that current checkpoint** corrupted;
  takeover then loads it → **fail-closed** (`checkpoint_corrupt`, task FAILED, no result/effect,
  rejection `checkpoint_load`/`checkpoint_corrupt`, workflow FAILED).
- RC.2's corrupt blob is therefore isolated to the **FAILED** CHK01 task
  (`rc2df-2249-chk01-task-001`), never to a SUCCEEDED task; it is preserved in RC.2 evidence and
  independently verified (exactly one FAILED task, one corrupt blob on it, all other tasks
  SUCCEEDED; entries for the FAILED workflow aggregate status context).
- RC.1 evidence was **not modified or deleted**; RC.1 manifest/tar SHA-256 remain
  `14da30e8…` / `014d3738…` (rechecked by RC.2 verifier).
