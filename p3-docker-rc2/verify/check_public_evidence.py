#!/usr/bin/env python3
"""Public evidence sanity checker for the P3 Docker RC.2 open-source release.

This is a lightweight, dependency-free companion to the full independent verifier
(`verify.py`). It re-checks the most important acceptance facts directly from the
publicly shipped raw JSONL DB export and the verifier/tamper summaries:

  * task/result/effect/workflow counts and consistency (CHK01 is the only FAILED task);
  * no duplicate result/effect per task; no stale-token effective result/effect rows;
  * checkpoint version continuity and content-vs-state digest validation
    (the one corrupt checkpoint blob must be isolated on the expected FAILED CHK01 task);
  * CHK01 fail-closed rejection evidence and workflow status;
  * 100 / 300 / 1000 scale rows and short-soak duration/samples/restarts;
  * verifier 54/54, tamper 30/30, package recheck 11/11 and security/fault summaries.

It does NOT replace the full independent verifier run recorded in
`artifacts/verifier/` (that run also validates lease/fencing history, digest chains,
manifest/tar/RC.1-retention and many more invariants). It is intended for users who
want to sanity-check the public evidence in a few seconds.

Usage (from the repository root, Python 3.8+):
    python3 p3-docker-rc2/verify/check_public_evidence.py
    python3 p3-docker-rc2/verify/check_public_evidence.py --json
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

RUNID = "p3docker-rc2-20261220-223800"
CHK01_TASK = "rc2df-2249-chk01-task-001"
CHK01_WORKFLOW = "rc2df-2249-chk01"


def load_json(p):
    with open(p, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def load_jsonl(p):
    out = []
    with open(p, "r", encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def main():
    ap = argparse.ArgumentParser(description="Public evidence sanity checker for P3 Docker RC.2")
    ap.add_argument("--json", action="store_true", help="print JSON result")
    ap.add_argument("--artifacts", default=None, help="artifacts dir (default: <script>/../artifacts)")
    args = ap.parse_args()
    art = Path(args.artifacts).resolve() if args.artifacts else Path(__file__).resolve().parent.parent / "artifacts"
    checks = []

    def add(cid, ok, detail):
        checks.append({"id": cid, "passed": bool(ok), "detail": str(detail)})

    run = art / "docker-run" / RUNID
    db = run / "db_export"
    ver = load_json(art / "verifier" / "verification.json")
    tam = load_json(art / "verifier" / "tamper_summary.json")
    try:
        rec = load_json(art / "verifier" / "rc2-recheck.json")
    except Exception:
        rec = {}

    # --- independent verifier / tamper / recheck summaries -------------------
    add("verifier.identity", ver.get("run_id") == RUNID and ver.get("expected_runid") == RUNID,
        "run_id=%r expected_runid=%r" % (ver.get("run_id"), ver.get("expected_runid")))
    add("verifier.checks", ver.get("checks_failed") == 0 and ver.get("checks_passed") == ver.get("checks_total") and (ver.get("checks_total") or 0) >= 54,
        "checks=%s/%s failed=%s" % (ver.get("checks_passed"), ver.get("checks_total"), ver.get("checks_failed")))
    add("verifier.verdicts", ver.get("local_docker_verdict") == "PASS" and ver.get("commit_review_verdict") == "READY_WITH_RESERVATIONS",
        "local=%r rc=%r commit_review=%r reservations=%s" % (ver.get("local_docker_verdict"), ver.get("rc_verdict"), ver.get("commit_review_verdict"), len(ver.get("reservations") or [])))
    add("tamper.all_passed", tam.get("all_passed") is True and tam.get("case_count") == 30 and tam.get("cases_detected") == 30 and tam.get("control_clean_pass") is True and tam.get("source_unchanged") is True,
        "cases=%s/%s detected; control_clean=%r; source_unchanged=%r" % (tam.get("cases_detected"), tam.get("case_count"), tam.get("control_clean_pass"), tam.get("source_unchanged")))
    add("recheck.passed", rec.get("recheck_passed") is True and rec.get("checks_failed") == 0 and (rec.get("checks_total") or 0) >= 11,
        "recheck_passed=%r checks=%s/%s failed=%s" % (rec.get("recheck_passed"), rec.get("checks_passed"), rec.get("checks_total"), rec.get("checks_failed")))

    # --- DB export facts ------------------------------------------------------
    tasks = load_jsonl(db / "p3_tasks.jsonl")
    results = load_jsonl(db / "p3_results.jsonl")
    effects = load_jsonl(db / "p3_side_effect_ledger.jsonl")
    workflows = load_jsonl(db / "p3_workflows.jsonl")
    cps = load_jsonl(db / "p3_checkpoints.jsonl")
    blobs = load_jsonl(db / "p3_checkpoint_blobs.jsonl")
    rejections = load_jsonl(db / "p3_rejections.jsonl")
    tmap = {t["task_id"]: t for t in tasks}

    failed = [t for t in tasks if t["status"] == "FAILED"]
    succeeded = [t for t in tasks if t["status"] == "SUCCEEDED"]
    add("db.counts", len(tasks) == 2449 and len(succeeded) == 2448 and len(failed) == 1 and len(results) == 2448 and len(effects) == 2448,
        "tasks=%d succeeded=%d failed=%d results=%d effects=%d" % (len(tasks), len(succeeded), len(failed), len(results), len(effects)))
    add("db.only_expected_failed_task", len(failed) == 1 and failed[0]["task_id"] == CHK01_TASK and "checkpoint_corrupt" in (failed[0].get("last_error") or ""),
        "failed=%s" % [(t["task_id"], t.get("last_error")) for t in failed])
    add("workflows.status", len(workflows) == 71 and sum(1 for w in workflows if w["status"] == "SUCCEEDED") == 70 and sum(1 for w in workflows if w["status"] == "FAILED") == 1,
        "workflows=%d statuses=%s" % (len(workflows), {s: sum(1 for w in workflows if w["status"] == s) for s in sorted({w["status"] for w in workflows})}))
    wf_by_id = {w["workflow_id"]: w for w in workflows}
    bad_wf = [t["task_id"] for t in succeeded if wf_by_id.get(t["workflow_id"], {}).get("status") != "SUCCEEDED"]
    add("workflows.succeeded_tasks_in_succeeded_workflows", not bad_wf,
        "succeeded tasks in non-succeeded workflows=%d" % len(bad_wf))
    add("workflows.chk01_failed", wf_by_id.get(CHK01_WORKFLOW, {}).get("status") == "FAILED",
        "chk01 workflow status=%r" % wf_by_id.get(CHK01_WORKFLOW, {}).get("status"))

    # results / effects: exactly one per SUCCEEDED task, none for failed task
    r_by = {}
    for r in results:
        r_by.setdefault(r["task_id"], []).append(r)
    e_by = {}
    for e in effects:
        e_by.setdefault(e["task_id"], []).append(e)
    dup_r = [k for k, v in r_by.items() if len(v) != 1]
    dup_e = [k for k, v in e_by.items() if len(v) != 1]
    add("results.one_per_succeeded_task", not dup_r and set(r_by) == {t["task_id"] for t in succeeded},
        "tasks with !=1 result=%d; result task set matches SUCCEEDED=%r" % (len(dup_r), set(r_by) == {t["task_id"] for t in succeeded}))
    add("effects.one_per_succeeded_task", not dup_e and set(e_by) == set(r_by),
        "tasks with !=1 effect=%d; effect task set == result task set=%r" % (len(dup_e), set(e_by) == set(r_by)))
    stale_r = [r["task_id"] for r in results if r["fencing_token"] != tmap[r["task_id"]]["fencing_token"]]
    stale_e = [e["task_id"] for e in effects if e["fencing_token"] != tmap[e["task_id"]]["fencing_token"]]
    add("fencing.no_stale_token_effective_rows", not stale_r and not stale_e,
        "result token mismatches=%d; effect token mismatches=%d" % (len(stale_r), len(stale_e)))

    # checkpoints: contiguous versions, digest-vs-content validation, isolation of corrupt blob
    cp_by_task = {}
    for c in cps:
        cp_by_task.setdefault(c["task_id"], []).append(c)
    noncontig = []
    for tid, lst in cp_by_task.items():
        vers = sorted(c["checkpoint_version"] for c in lst)
        if vers != list(range(1, len(vers) + 1)):
            noncontig.append((tid, vers))
    add("checkpoints.contiguous_versions", not noncontig, "tasks with non-contiguous versions=%d (checkpoints=%d)" % (len(noncontig), len(cps)))
    blob_map = {b["checkpoint_id"]: b for b in blobs}
    corrupt_tasks = []
    for c in cps:
        b = blob_map.get(c["checkpoint_id"])
        if not b or "content" not in b:
            corrupt_tasks.append((c["task_id"], c["checkpoint_id"], "missing blob"))
            continue
        actual = hashlib.sha256(b["content"].encode("utf-8")).hexdigest()
        if actual != c["state_digest"] or actual != b.get("content_sha256"):
            corrupt_tasks.append((c["task_id"], c["checkpoint_id"]))
    add("checkpoints.only_chk01_blob_corrupt", len(corrupt_tasks) == 1 and corrupt_tasks[0][0] == CHK01_TASK,
        "corrupt checkpoint blobs=%d tasks=%s" % (len(corrupt_tasks), sorted({x[0] for x in corrupt_tasks})))
    corrupt_on_succeeded = [c["task_id"] for c in cps if tmap.get(c["task_id"], {}).get("status") == "SUCCEEDED" and any(x[1] == c["checkpoint_id"] for x in corrupt_tasks)]
    add("checkpoints.no_corrupt_on_succeeded_task", not corrupt_on_succeeded, "corrupt blobs on SUCCEEDED tasks=%d" % len(corrupt_on_succeeded))
    cp_chk = [c for c in cps if c["task_id"] == CHK01_TASK]
    add("chk01.checkpoint_versions", len(cp_chk) == 17 and sorted(c["checkpoint_version"] for c in cp_chk) == list(range(1, 18)),
        "chk01 checkpoints=%d versions=%s" % (len(cp_chk), sorted(c["checkpoint_version"] for c in cp_chk)))

    rej = [r for r in rejections if r.get("task_id") == CHK01_TASK]
    rej_ok = any(r.get("operation") == "checkpoint_load" and r.get("reason") == "checkpoint_corrupt" for r in rej)
    add("chk01.fail_closed_rejection", rej_ok and CHK01_TASK not in r_by and CHK01_TASK not in e_by,
        "checkpoint_corrupt rejection=%r; failed task has result=%r effect=%r" % (rej_ok, CHK01_TASK in r_by, CHK01_TASK in e_by))

    outbox = load_jsonl(db / "p3_outbox.jsonl")
    pending = sum(1 for o in outbox if not o.get("published_at"))
    add("outbox.persistent_pending_not_cleared", len(outbox) == 2519 and pending == 2495,
        "outbox=%d pending=%d published=%d (runtime has no NATS relay; pending is expected)" % (len(outbox), pending, len(outbox) - pending))

    # --- scale / soak / faults / security summaries ---------------------------
    scale = load_json(run / "scale.json")
    sc = scale.get("scales") or []
    sc_ok = len(sc) == 3 and all(r["agents_with_results"] == r["agents_expected"] and r["succeeded"] == r["tasks"] and r["failed"] == 0 and r.get("validate_ok") for r in sc)
    add("scale.100_300_1000", sc_ok, "scales=%s" % [(r.get("scale"), r.get("agents_with_results"), r.get("agents_expected"), r.get("tasks"), r.get("succeeded"), r.get("failed")) for r in sc])
    soak = scale.get("short_soak") or {}
    att = {}
    try:
        att = load_json(run / "soak.json")
    except Exception:
        pass
    sample_count = soak.get("sample_count") or att.get("sample_count") or len(soak.get("samples") or [])
    span = soak.get("samples_span_ms") or att.get("samples_span_ms") or 0
    soak_ok = (soak.get("all_pass") is True and soak.get("is_24h") is False and (soak.get("actual_duration_ms") or 0) >= 600000
               and soak.get("batches") == 50 and (soak.get("db_stats") or {}).get("soak_tasks") == 600
               and (soak.get("db_stats") or {}).get("succeeded") == 600 and (soak.get("db_stats") or {}).get("failed") == 0
               and sample_count >= 10 and span >= 600000 and len(soak.get("restarts") or []) == 5)
    add("soak.10_30min_not_24h", soak_ok,
        "actual_ms=%s batches=%s tasks=%s samples=%s span_ms=%s restarts=%s label=%r is_24h=%r" % (
            soak.get("actual_duration_ms"), soak.get("batches"), (soak.get("db_stats") or {}).get("soak_tasks"), sample_count, span, len(soak.get("restarts") or []), soak.get("label"), soak.get("is_24h")))

    fsum = load_json(art / "faults" / RUNID / "summary.json")
    fc = fsum.get("counts") or {}
    add("faults.matrix_honest", fc.get("PASS") == 10 and fc.get("FAIL") == 0 and fc.get("NOT_RUN") == 8,
        "fault counts=%s" % fc)
    ssum = load_json(art / "security" / RUNID / "summary.json")
    scounts = ssum.get("counts") or {}
    add("security.audit", ssum.get("overall") == "PASS_WITH_FINDINGS" and scounts.get("FAIL") == 0 and (ssum.get("secrets_scan") or {}).get("env_file_present") is False,
        "overall=%r counts=%s env_file_present=%r" % (ssum.get("overall"), scounts, (ssum.get("secrets_scan") or {}).get("env_file_present")))
    trivy = ssum.get("trivy") or {}
    add("security.trivy_cve_not_claimed", trivy.get("cve_scan_verified") is not True or trivy.get("run") is False or trivy.get("db_ok") is False,
        "trivy fields=%s (CVE scan is NOT_VERIFIED; no 'no vulnerabilities' claim)" % json.dumps({k: trivy.get(k) for k in ("run", "db_ok", "cve_scan_verified", "status") if k in trivy}, ensure_ascii=False)[:240])

    failed_checks = [c for c in checks if not c["passed"]]
    result = {"ok": not failed_checks, "checks_total": len(checks), "checks_passed": len(checks) - len(failed_checks),
              "checks_failed": len(failed_checks), "checks": checks}
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for c in checks:
            print("[%s] %-46s %s" % ("PASS" if c["passed"] else "FAIL", c["id"], c["detail"]))
        print("=" * 78)
        print("Public evidence check: %d/%d passed, %d failed" % (result["checks_passed"], result["checks_total"], result["checks_failed"]))
        print("NOTE: this is the public evidence sanity check. The full independent verifier result is")
        print("      %s/%s (local PASS, READY_WITH_RESERVATIONS) in artifacts/verifier/verification.json." % (ver.get("checks_passed"), ver.get("checks_total")))
        print("      CVE scan NOT_VERIFIED; 24h soak NOT_RUN; real multi-host NOT RUN; P3 overall BLOCKED.")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
