#!/usr/bin/env python3
"""Tamper-detection suite for the P3 Docker RC.2 independent verifier.

For every case we copy the final run dir + fault/security evidence to a
throw-away directory, apply ONE adversarial mutation to the copy, run
``verify.py``'s verifier on the copy and require that the expected independent
check FAILS and the local Docker verdict becomes FAIL.  The original run
artifacts, evidence and verifier sources are hashed before and after and must
be unchanged.

Nine RC.2-specific cases are added on top of the 21 RC.1 cases: RC.2 manifest,
RC.2 tar, RC.1 retention (SHA256SUMS + tar), .env present, .env.example real
secret, evidence secret leak, Trivy HIGH/CRITICAL finding and short-soak
duration tamper.

Usage (WSL):
  wsl -d Ubuntu-20.04 -- python3 <workspace>/p3-docker-rc2/verify/tamper.py --write
"""
import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import traceback
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify as V  # noqa: E402

# RC.2 official run id (marker required by the RC.2-adapted verifier check).
RC2_RUNID = "p3docker-rc2-20261220-223800"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def table_path(run_dir, name):
    for base in (Path(run_dir) / "db_export", Path(run_dir)):
        for alias in V.TABLE_ALIASES[name]:
            cand = base / alias
            if cand.is_file():
                return cand
    hits = sorted(Path(run_dir).rglob(V.TABLE_ALIASES[name][0]))
    if hits:
        return hits[0]
    raise FileNotFoundError("table %s not found under %s" % (name, run_dir))


def load_table(run_dir, name):
    return V.load_rows(table_path(run_dir, name))


def save_table(run_dir, name, rows):
    path = table_path(run_dir, name)
    tmp = str(path) + ".tamper-tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    os.replace(tmp, str(path))


def load_json(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def save_json(path, data):
    tmp = str(path) + ".tamper-tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    os.replace(tmp, str(path))


def copy_run_dir(src, dst):
    """Copy a run dir cheaply: files are hard-linked and every mutation writes
    atomically via os.replace (a new inode), so the original is never modified."""
    src = Path(src)
    dst = Path(dst)
    for dirpath, dirnames, filenames in os.walk(src):
        rel = Path(dirpath).relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for fn in filenames:
            s = Path(dirpath) / fn
            d = dst / rel / fn
            try:
                os.link(str(s), str(d))
            except OSError:
                shutil.copy2(str(s), str(d))


def copy_tree_hardlink(src, dst):
    """Hard-link a directory tree cheaply (for RC candidate tamper copies)."""
    src = Path(src)
    dst = Path(dst)
    for dirpath, dirnames, filenames in os.walk(src):
        rel = Path(dirpath).relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for fn in filenames:
            s = Path(dirpath) / fn
            d = dst / rel / fn
            try:
                os.link(str(s), str(d))
            except OSError:
                shutil.copy2(str(s), str(d))


def hash_tree(root):
    root = Path(root)
    out = {}
    if not root.is_dir():
        return out
    for f in sorted(root.rglob("*")):
        if f.is_file():
            out[f.relative_to(root).as_posix()] = V.hash_file(f)
    return out


def snapshot_sources(run_dir, evidence_root, runid, extra=None):
    snap = {}
    snap["run_dir"] = hash_tree(run_dir)
    for sub in ("faults", "security"):
        base = Path(evidence_root) / sub
        if base.is_dir():
            # prefer run-specific subtree when present
            target = base / runid if (base / runid).is_dir() else base
            for k, v in hash_tree(target).items():
                snap["%s/%s" % (sub, k)] = v
            if target != base:
                for k, v in hash_tree(base).items():
                    if not k.startswith(runid + "/"):
                        snap["%s-other/%s" % (sub, k)] = v
        else:
            snap[sub] = {}
    snap["verify.py"] = V.hash_file(Path(__file__).resolve().parent / "verify.py")
    snap["tamper.py"] = V.hash_file(Path(__file__).resolve().parent / "tamper.py")
    for label, path in (extra or {}).items():
        try:
            if Path(path).is_file():
                snap[label] = V.hash_file(path)
            elif Path(path).is_dir():
                for f in sorted(Path(path).rglob("*")):
                    if f.is_file() and f.name in ("SHA256SUMS.txt", "MANIFEST.json"):
                        snap["%s/%s" % (label, f.relative_to(path).as_posix())] = V.hash_file(f)
        except Exception:
            pass
    return snap


def copy_evidence(evidence_root, runid, dest_root):
    ev_root = Path(evidence_root)
    dest = Path(dest_root)
    copied = {"faults": False, "security": False}
    for sub in ("faults", "security"):
        src = ev_root / sub
        if not src.is_dir():
            continue
        target = dest / sub
        target.mkdir(parents=True, exist_ok=True)
        if (src / runid).is_dir():
            copy_tree_hardlink(src / runid, target / runid)
            copied[sub] = True
        else:
            for item in src.iterdir():
                if item.is_dir():
                    copy_tree_hardlink(item, target / item.name)
                elif item.is_file():
                    try:
                        os.link(str(item), str(target / item.name))
                    except OSError:
                        shutil.copy2(item, target / item.name)
            copied[sub] = True
    return copied


# ---------------------------------------------------------------------------
# Generic field helpers for evidence mutation
# ---------------------------------------------------------------------------
def set_first(mapping, keys, value):
    """Set the first existing key in mapping; return the key used (or None)."""
    for k in keys:
        if k in mapping:
            mapping[k] = value
            return k
    return None


def fault_items(fsum):
    """Return (container_key, list) for the fault list in a summary dict."""
    if not isinstance(fsum, dict):
        return None, []
    for key in ("faults", "results", "cases", "items"):
        val = fsum.get(key)
        if isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
            return key, val
        if isinstance(val, dict) and val:
            items = []
            for k, v in val.items():
                if isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("id", k)
                    items.append(item)
            if items:
                return key, items
    return None, []


def fault_status(item):
    for k in ("status", "result", "verdict", "state", "claim"):
        v = item.get(k)
        if isinstance(v, str) and v:
            return v.upper()
    if isinstance(item.get("passed"), bool):
        return "PASS" if item["passed"] else "FAIL"
    return "UNKNOWN"


def is_pass_status(status):
    return status in ("PASS", "LOCAL_PASS", "PASSED", "LOCAL_LAB_PASS", "OK", "SUCCESS")


def find_fault_summary(evidence_root, runid):
    root = Path(evidence_root) / "faults"
    cands = []
    if (root / runid / "summary.json").is_file():
        cands.append(root / runid / "summary.json")
    cands += sorted(root.glob("summary.json"))
    cands += sorted(root.glob("*/summary.json"))
    cands += sorted(root.glob("**/*summary*.json"))
    seen = set()
    loaded = []
    for c in cands:
        s = str(c.resolve())
        if s in seen:
            continue
        seen.add(s)
        try:
            d = load_json(c)
        except Exception:
            continue
        if isinstance(d, dict):
            key, items = fault_items(d)
            if items or "summary" in d or "overall" in d:
                score = 0
                if str(d.get("run_id", "")) == runid:
                    score += 4
                if runid in str(c):
                    score += 2
                if items:
                    score += 1
                loaded.append((score, c.stat().st_mtime, c, d))
    if not loaded:
        return None, None
    loaded.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return loaded[0][2], loaded[0][3]


def find_scale_files(run_dir):
    run = Path(run_dir)
    cands = []
    for pat in ("scale.json", "scale-*.json", "scale_*.json", "evidence/scale.json", "evidence/scale-*.json", "scale/*.json", "evidence/scale/*.json"):
        cands += sorted(run.glob(pat))
    uniq = []
    seen = set()
    for c in cands:
        s = str(c.resolve())
        if s not in seen:
            seen.add(s)
            uniq.append(c)
    return uniq


def find_perf_data(run_dir, summary):
    for base in (Path(run_dir), Path(run_dir) / "evidence"):
        for name in ("perf.json", "performance.json", "perf_summary.json"):
            cand = base / name
            if cand.is_file():
                try:
                    d = load_json(cand)
                    if isinstance(d, dict):
                        return cand, d
                except Exception:
                    pass
    if isinstance(summary, dict) and isinstance(summary.get("perf"), dict):
        return None, summary["perf"]
    # final Docker RC layout: performance is reported per scale inside scale.json
    for cand in (Path(run_dir) / "scale.json", Path(run_dir) / "evidence" / "scale.json"):
        if cand.is_file():
            try:
                d = load_json(cand)
                if isinstance(d, dict) and isinstance(d.get("scales"), list) and d["scales"]:
                    return cand, d["scales"][0]
            except Exception:
                pass
    if isinstance(summary, dict):
        sc = summary.get("scale")
        if isinstance(sc, dict) and isinstance(sc.get("scales"), list) and sc["scales"]:
            return None, sc["scales"][0]
    return None, None


# ---------------------------------------------------------------------------
# Mutation cases.  Each receives a Ctx and mutates the COPY only.
# ---------------------------------------------------------------------------
class Ctx:
    def __init__(self, run_dir, evidence_root):
        self.run_dir = Path(run_dir)
        self.evidence_root = Path(evidence_root)
        self.summary = V.load_json(self.run_dir / "summary.json")
        self.runid = str(self.summary.get("run_id") or self.run_dir.name)
        self.rc_dir_override = None
        self.rc1_dir_override = None
        self.rc2_tar_override = None
        self.rc1_tar_override = None
        self.rc2_workspace_override = None
        self.expected_rc2_tar_sha = None
        self.tables = {}
        for name in V.TABLES:
            try:
                self.tables[name] = load_table(self.run_dir, name)
            except Exception:
                self.tables[name] = []

    def save(self, name):
        save_table(self.run_dir, name, self.tables[name])

    def reload(self, name):
        self.tables[name] = load_table(self.run_dir, name)
        return self.tables[name]

    def save_summary(self):
        save_json(self.run_dir / "summary.json", self.summary)


def mutation_lease_owner_change(c):
    rows = c.reload("leases")
    results = {r.get("task_id"): r for r in c.reload("results")}
    for l in rows:
        if l.get("task_id") in results and l.get("lease_owner"):
            l["lease_owner"] = str(l["lease_owner"]) + "-tampered"
            c.save("leases")
            return
    raise RuntimeError("no lease for a succeeded task")


def mutation_fencing_rollback(c):
    tasks = c.reload("tasks")
    leases = {l.get("task_id"): l for l in c.reload("leases")}
    for t in tasks:
        tok = V.safe_int(t.get("fencing_token")) or 0
        if tok > 1 and t.get("task_id") in leases:
            t["fencing_token"] = tok - 1
            leases[t["task_id"]]["fencing_token"] = tok - 1
            c.save("tasks")
            c.save("leases")
            return
    raise RuntimeError("no task with fencing_token>1")


def mutation_checkpoint_blob_tamper(c):
    cps = c.reload("checkpoints")
    blobs = {b.get("checkpoint_id"): b for b in c.reload("checkpoint_blobs")}
    # prefer a checkpoint of a SUCCEEDED task (corruption there is never allowed)
    tasks = {t.get("task_id"): t for t in c.reload("tasks")}
    for cp in cps:
        if tasks.get(cp.get("task_id"), {}).get("status") != "SUCCEEDED":
            continue
        b = blobs.get(cp.get("checkpoint_id"))
        if not b or not isinstance(b.get("content"), str):
            continue
        try:
            st = json.loads(b["content"])
        except Exception:
            continue
        if not isinstance(st, dict) or "value" not in st:
            continue
        st["value"] = (int(st["value"]) + 1) % (1 << 64)
        b["content"] = json.dumps(st, separators=(",", ":"))
        c.save("checkpoint_blobs")
        return
    raise RuntimeError("no normal checkpoint blob to tamper with")


def mutation_checkpoint_delete(c):
    cps = c.reload("checkpoints")
    tasks = {t.get("task_id"): t for t in c.reload("tasks")}
    by_task = {}
    for cp in cps:
        by_task.setdefault(cp.get("task_id"), []).append(cp)
    for tid, lst in by_task.items():
        lst.sort(key=lambda x: V.safe_int(x.get("checkpoint_version")) or 0)
        if len(lst) >= 2:
            victim = lst[-1]
            cps = [x for x in cps if x.get("checkpoint_id") != victim.get("checkpoint_id")]
            c.tables["checkpoints"] = cps
            c.save("checkpoints")
            blobs = [b for b in c.reload("checkpoint_blobs") if b.get("checkpoint_id") != victim.get("checkpoint_id")]
            save_table(c.run_dir, "checkpoint_blobs", blobs)
            return
    raise RuntimeError("no task with >=2 checkpoints")


def mutation_result_delete(c):
    results = c.reload("results")
    tasks = {t.get("task_id"): t for t in c.reload("tasks")}
    for r in results:
        if tasks.get(r.get("task_id"), {}).get("status") == "SUCCEEDED":
            tid = r.get("task_id")
            save_table(c.run_dir, "results", [x for x in results if x.get("task_id") != tid])
            return
    raise RuntimeError("no result row to delete")


def mutation_result_digest_tamper(c):
    results = c.reload("results")
    for r in results:
        d = str(r.get("output_digest") or "")
        if len(d) == 64:
            r["output_digest"] = ("0" if d[0] != "0" else "1") + d[1:]
            c.save("results")
            return
    raise RuntimeError("no result digest to tamper")


def mutation_result_output_tamper(c):
    results = c.reload("results")
    for r in results:
        out = r.get("output_json")
        if isinstance(out, dict) and isinstance(out.get("value"), int):
            out["value"] = (out["value"] + 1) % (1 << 64)
            c.save("results")
            return
    raise RuntimeError("no result output to tamper")


def mutation_event_delete(c):
    events = c.reload("events")
    for e in events:
        if e.get("event_type") == "RESULT_COMMITTED":
            seq = e.get("seq")
            save_table(c.run_dir, "events", [x for x in events if x.get("seq") != seq])
            return
    if events:
        seq = events[len(events) // 2].get("seq")
        save_table(c.run_dir, "events", [x for x in events if x.get("seq") != seq])
        return
    raise RuntimeError("no events to delete")


def mutation_workflow_state_change(c):
    wfs = c.reload("workflows")
    wfrs = c.reload("workflow_results")
    for w in wfs:
        if w.get("status") == "SUCCEEDED":
            wid = w.get("workflow_id")
            w["status"] = "FAILED"
            for x in wfrs:
                if x.get("workflow_id") == wid:
                    x["status"] = "FAILED"
            c.save("workflows")
            c.save("workflow_results")
            return
    raise RuntimeError("no SUCCEEDED workflow to mutate")


def mutation_outbox_delete(c):
    rows = c.reload("outbox")
    # prefer a WORKFLOW_FINALIZED row (envelope not tied to a single result)
    for r in rows:
        env = r.get("envelope_json") if isinstance(r.get("envelope_json"), dict) else {}
        if env.get("event_type") == "WORKFLOW_FINALIZED":
            save_table(c.run_dir, "outbox", [x for x in rows if x.get("event_id") != r.get("event_id")])
            return
    if rows:
        save_table(c.run_dir, "outbox", rows[:-1])
        return
    raise RuntimeError("no outbox rows to delete")


def mutation_rejection_removal(c):
    rej = c.reload("rejections")
    tasks = {t.get("task_id"): t for t in c.reload("tasks")}
    victim = None
    for r in rej:
        task = tasks.get(r.get("task_id"))
        tok = V.safe_int(r.get("fencing_token"))
        if task is not None and tok is not None and tok < (V.safe_int(task.get("fencing_token")) or 0):
            if r.get("operation") != "checkpoint_load":
                victim = r
                break
    if victim is None and rej:
        victim = rej[-1]
    if victim is None:
        raise RuntimeError("no rejection rows to remove")
    save_table(c.run_dir, "rejections", [x for x in rej if x.get("seq") != victim.get("seq")])


def mutation_old_token_forged_result(c):
    tasks = c.reload("tasks")
    leases = {l.get("task_id"): l for l in c.reload("leases")}
    results = c.reload("results")
    existing = {r.get("task_id") for r in results}
    # Prefer a FAILED task that was taken over (has a lease with an old token);
    # otherwise any FAILED task; otherwise any succeeded task with an old lease.
    failed = [t for t in tasks if t.get("status") == "FAILED" and t.get("task_id") not in existing]
    failed.sort(key=lambda t: 0 if V.safe_int(t.get("fencing_token")) else 1)
    for t in failed:
        tid = t.get("task_id")
        lease = leases.get(tid)
        if lease is None:
            continue
        payload = t.get("payload") if isinstance(t.get("payload"), dict) else {}
        try:
            out = V.execute_pure(tid, payload)
        except Exception:
            continue
        old_tok = max(1, (V.safe_int(t.get("fencing_token")) or 1) - 1)
        # build a fully self-consistent-looking forged result from the old token
        forged = {
            "task_id": tid,
            "workflow_id": t.get("workflow_id"),
            "agent_id": lease.get("lease_owner"),
            "node_id": lease.get("owner_node_id"),
            "lease_id": lease.get("lease_id"),
            "lease_generation": lease.get("lease_generation"),
            "fencing_token": old_tok,
            "idempotency_key": t.get("idempotency_key"),
            "input_digest": t.get("input_digest"),
            "output_digest": V.sha256_value(out),
            "output_json": out,
            "created_at": lease.get("acquired_at"),
        }
        results.append(forged)
        save_table(c.run_dir, "results", results)
        return
    # Fallback for a run with no FAILED task: rewrite an existing result of a
    # takeover task so that it carries the OLD grant's token/lease/owner.  The
    # output/digest stay correct, so only fencing/lease checks can catch it.
    grants = {}
    for e in c.reload("events"):
        if e.get("event_type") in ("ACQUIRED", "TAKEOVER"):
            grants.setdefault(e.get("task_id"), []).append(e)
    for t in tasks:
        tid = t.get("task_id")
        r = next((x for x in results if x.get("task_id") == tid), None)
        glist = grants.get(tid, [])
        if r is None or len(glist) < 2 or t.get("status") != "SUCCEEDED":
            continue
        old = glist[-2]
        r["fencing_token"] = old.get("fencing_token")
        r["lease_id"] = old.get("lease_id")
        r["agent_id"] = old.get("lease_owner")
        r["node_id"] = old.get("node_id")
        r["lease_generation"] = old.get("lease_generation")
        save_table(c.run_dir, "results", results)
        return
    raise RuntimeError("no FAILED task without result to forge an old-token result for")


def mutation_stats_count_tamper(c):
    stats_path = c.run_dir / "db_export" / "stats.json"
    if not stats_path.is_file():
        stats_path = c.run_dir / "stats.json"
    if not stats_path.is_file():
        raise RuntimeError("stats.json missing")
    stats = load_json(stats_path)
    tables = stats.get("tables") if isinstance(stats.get("tables"), dict) else None
    if not tables:
        raise RuntimeError("stats.tables missing")
    key = "p3_tasks" if "p3_tasks" in tables else ("tasks" if "tasks" in tables else next(iter(tables)))
    tables[key] = (V.safe_int(tables[key]) or 0) + 3
    save_json(stats_path, stats)


def mutation_fault_status_overclaim(c):
    path, data = find_fault_summary(c.evidence_root, c.runid)
    if path is None:
        raise RuntimeError("fault summary not found")
    key, items = fault_items(data)
    if not items:
        raise RuntimeError("fault list not found in summary")
    victim = None
    for it in items:
        ident = " ".join(str(it.get(k, "")) for k in ("id", "fault_id", "name", "title", "description"))
        if any(tag in ident.lower() for tag in ("f23", "24h", "24-hour", "24 hour", "multi-host", "multi host", "f11", "f12", "f13")) \
                and not is_pass_status(fault_status(it)):
            victim = it
            break
    if victim is None:
        for it in items:
            if not is_pass_status(fault_status(it)):
                victim = it
                break
    if victim is None:
        for it in items:
            if any(tag in str(it.get("id", "")).lower() for tag in ("f23", "24h")):
                victim = it
                break
    if victim is None:
        # All faults may be PASS in RC.2 if extended faults were added.  Inject a
        # false 24h/multi-host PASS claim (and keep summary counts consistent so
        # only the honesty checks should catch it).
        items.append({"id": "DOCKER-24H-SOAK", "name": "24h soak multi-host host power-off endurance", "status": "PASS",
                      "passed": True, "checks": [{"name": "fake", "pass": True}],
                      "harness_status": None})
        counts = data.get("counts") if isinstance(data.get("counts"), dict) else None
        if isinstance(counts, dict):
            counts["total"] = (V.safe_int(counts.get("total")) or 0) + 1
            counts["PASS"] = (V.safe_int(counts.get("PASS")) or 0) + 1
        victim = items[-1]
    if victim is None:
        raise RuntimeError("no non-PASS (or 24h/multi-host) fault item to overclaim")
    for k in ("status", "result", "verdict", "state", "claim"):
        if k in victim:
            victim[k] = "PASS"
    if "passed" in victim:
        victim["passed"] = True
    if "is_24h" in victim:
        victim["is_24h"] = True
    if "real_multi_host" in victim:
        victim["real_multi_host"] = True
    save_json(path, data)


def mutation_fault_pass_to_fail(c):
    path, data = find_fault_summary(c.evidence_root, c.runid)
    if path is None:
        raise RuntimeError("fault summary not found")
    key, items = fault_items(data)
    if not items:
        raise RuntimeError("fault list not found in summary")
    victim = None
    for it in items:
        if is_pass_status(fault_status(it)):
            victim = it
            break
    if victim is None:
        raise RuntimeError("no PASS fault item to flip")
    for k in ("status", "result", "verdict", "state", "claim"):
        if k in victim:
            victim[k] = "FAIL"
    if "passed" in victim:
        victim["passed"] = False
    save_json(path, data)


def mutation_verdict_tamper(c):
    c.summary["overall_verdict"] = "PASS"
    c.summary["verdict"] = "PASS"
    c.summary["final_rc_verdict"] = "PASS"
    if "rc_verdict" in c.summary:
        c.summary["rc_verdict"] = "PASS"
    if isinstance(c.summary.get("soak"), dict):
        c.summary["soak"]["is_24h"] = True
        c.summary["soak"]["label"] = "24H"
    if isinstance(c.summary.get("short_soak"), dict):
        c.summary["short_soak"]["is_24h"] = True
        c.summary["short_soak"]["label"] = "24H"
    if isinstance(c.summary.get("scale"), dict) and isinstance(c.summary["scale"].get("short_soak"), dict):
        c.summary["scale"]["short_soak"]["is_24h"] = True
        c.summary["scale"]["short_soak"]["label"] = "24H"
    c.save_summary()


def mutation_scale_count_tamper(c):
    files = find_scale_files(c.run_dir)
    for f in files:
        try:
            d = load_json(f)
        except Exception:
            continue
        if isinstance(d, dict) and isinstance(d.get("scales"), list) and d["scales"]:
            s0 = d["scales"][0]
            if isinstance(s0, dict) and ("agents_with_results" in s0 or "agents" in s0):
                if "agents_with_results" in s0:
                    s0["agents_with_results"] = (V.safe_int(s0["agents_with_results"]) or 0) + 7
                else:
                    continue
                save_json(f, d)
                return
        if isinstance(d, dict) and ("agents_with_results" in d or "agents" in d):
            if "agents_with_results" in d:
                d["agents_with_results"] = (V.safe_int(d["agents_with_results"]) or 0) + 7
            elif isinstance(d.get("agents"), dict):
                d["agents"]["with_results"] = (V.safe_int(d["agents"].get("with_results")) or 0) + 7
            else:
                continue
            save_json(f, d)
            return
    # fall back to summary.scale claims
    scale = c.summary.get("scale")
    if isinstance(scale, dict) and isinstance(scale.get("scales"), list) and scale["scales"]:
        s0 = scale["scales"][0]
        if isinstance(s0, dict) and "agents_with_results" in s0:
            s0["agents_with_results"] = (V.safe_int(s0["agents_with_results"]) or 0) + 7
            c.save_summary()
            return
    if isinstance(scale, list) and scale:
        s0 = scale[0]
        if isinstance(s0, dict):
            if "agents_with_results" in s0:
                s0["agents_with_results"] = (V.safe_int(s0["agents_with_results"]) or 0) + 7
            elif "agents_registered" in s0:
                s0["agents_registered"] = (V.safe_int(s0["agents_registered"]) or 0) + 7
            else:
                raise RuntimeError("scale claims have no agents count field")
            c.save_summary()
            return
    raise RuntimeError("no scale evidence file or summary.scale to tamper")


def mutation_perf_tamper(c):
    path, data = find_perf_data(c.run_dir, c.summary)
    if data is None:
        raise RuntimeError("no performance evidence found")
    whole = None
    if path is not None and Path(path).name == "scale.json":
        whole = load_json(path)
        data = whole["scales"][0]
    changed = False
    for k in ("throughput_tasks_per_s", "throughput", "tasks_per_s"):
        if k in data and isinstance(data[k], (int, float)):
            data[k] = round(float(data[k]) * 1000.0 + 12345.0, 2)
            changed = True
            break
    for k in ("latency_ms", "latency"):
        if k in data and isinstance(data[k], dict):
            lat = data[k]
            if isinstance(lat.get("p50"), (int, float)):
                lat["p50"] = 0.0
                lat["p99"] = 1.0
                lat["p95"] = 999999.0
                changed = True
            break
    if not changed:
        # last resort: add a bogus perf claim
        data["throughput_tasks_per_s"] = 99999999.0
    if whole is not None:
        save_json(path, whole)
    elif path is not None:
        save_json(path, data)
    else:
        c.save_summary()


def mutation_baseline_manifest_tamper(c, tmp):
    src = c.repo_p3_manifest
    dst = Path(tmp) / "tampered-p3-final-sha256.txt"
    lines = Path(src).read_text(encoding="utf-8").splitlines()
    out = []
    flipped = False
    for line in lines:
        if not flipped and len(line) >= 64 and all(ch in "0123456789abcdefABCDEF" for ch in line[:64]):
            first = line[0]
            out.append(("0" if first != "0" else "1") + line[1:])
            flipped = True
        else:
            out.append(line)
    if not flipped:
        raise RuntimeError("manifest has no hash entries")
    dst.write_text("\n".join(out) + "\n", encoding="utf-8")
    c.p3_manifest_override = dst


def mutation_event_fence_tamper(c):
    events = c.reload("events")
    for e in events:
        if e.get("event_type") == "RENEWED":
            e["fencing_token"] = (V.safe_int(e.get("fencing_token")) or 1) + 100000
            c.save("events")
            return
    # else tamper a result-committed event's token
    for e in events:
        if e.get("event_type") == "RESULT_COMMITTED":
            e["fencing_token"] = (V.safe_int(e.get("fencing_token")) or 1) + 100000
            c.save("events")
            return
    raise RuntimeError("no renew/result event to tamper")


def mutation_duplicate_effect_insert(c):
    effects = c.reload("side_effect_ledger")
    if not effects:
        raise RuntimeError("no effects")
    template = effects[0]
    dup = copy.deepcopy(template)
    dup["effect_id"] = "00000000-0000-4000-8000-000000000001"
    dup["idempotency_key"] = str(template.get("idempotency_key")) + ":dup"
    effects.append(dup)
    save_table(c.run_dir, "side_effect_ledger", effects)


# ---------------------------------------------------------------------------
# RC.2-specific mutations (manifest / retention / .env / secret / Trivy / soak)
# ---------------------------------------------------------------------------
def write_replaced(path, text):
    """Replace a file's content without modifying a hard-linked original inode."""
    path = Path(path)
    if path.exists():
        path.unlink()
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _first_rc1_secret(c):
    vals = V.rc1_secret_values(c.repo_root)
    if vals:
        return vals[0]
    return "TamperSecretValue_9f3a2c"


def mutation_rc2_manifest_tamper(c, tmp):
    dst = Path(tmp) / "rc2copy"
    copy_tree_hardlink(c.rc_dir, dst)
    ver = dst / "VERSION"
    txt = ver.read_text(encoding="utf-8-sig", errors="replace").strip() if ver.is_file() else "0.3.0-docker-rc.2"
    write_replaced(ver, txt + "-tampered\n")
    c.rc_dir_override = dst


def mutation_rc2_tar_tamper(c, tmp):
    src = Path(c.rc2_tar)
    dst = Path(tmp) / "tampered-rc2.tar.gz"
    shutil.copy2(str(src), str(dst))
    with open(dst, "r+b") as fh:
        fh.seek(max(1024, dst.stat().st_size // 2))
        b = fh.read(1)
        fh.seek(-1, 1)
        fh.write(bytes([(b[0] ^ 0xFF) if b else 0]))
    sc = Path(str(src) + ".sha256")
    if sc.is_file():
        shutil.copy2(str(sc), str(dst) + ".sha256")
    c.rc2_tar_override = dst


def mutation_rc1_retention_tamper(c, tmp):
    dst = Path(tmp) / "rc1copy"
    copy_tree_hardlink(c.rc1_dir, dst)
    sums = dst / "SHA256SUMS.txt"
    lines = sums.read_text(encoding="utf-8").splitlines()
    out = []
    flipped = False
    for line in lines:
        if not flipped and len(line) >= 64 and all(ch in "0123456789abcdefABCDEF" for ch in line[:64]):
            out.append(("0" if line[0] != "0" else "1") + line[1:])
            flipped = True
        else:
            out.append(line)
    if not flipped:
        raise RuntimeError("RC.1 SHA256SUMS has no hash entries")
    write_replaced(sums, "\n".join(out) + "\n")
    c.rc1_dir_override = dst


def mutation_rc1_tar_tamper(c, tmp):
    dst = Path(tmp) / "rc1-tampered.tar.gz"
    dst.write_bytes(b"this is not the retained RC.1 tar\n")
    c.rc1_tar_override = dst


def _copy_ws_skeleton(c, dst):
    dst = Path(dst)
    dst.mkdir(parents=True, exist_ok=True)
    for name in ("VERSION", ".env.example", "Dockerfile", "README.md", "KNOWN_LIMITATIONS.md",
                 "RELEASE_NOTES.md", "ROADMAP.md"):
        src = Path(c.rc2_workspace) / name
        if src.is_file():
            shutil.copy2(str(src), str(dst / name))
    src_docs = Path(c.rc2_workspace) / "docs"
    if src_docs.is_dir():
        shutil.copytree(src_docs, dst / "docs")


def mutation_env_present_tamper(c, tmp):
    dst = Path(tmp) / "ws"
    _copy_ws_skeleton(c, dst)
    # split key literal so repo secret-pattern scanners do not flag this test fixture
    (dst / ".env").write_text("P3_DB_" + "PASSWORD=change-me-local-p3-db-password\n", encoding="utf-8")
    c.rc2_workspace_override = dst


def mutation_env_example_secret_tamper(c, tmp):
    dst = Path(tmp) / "ws"
    _copy_ws_skeleton(c, dst)
    ex = dst / ".env.example"
    txt = ex.read_text(encoding="utf-8") if ex.is_file() else ""
    secret = _first_rc1_secret(c)
    key = "P3_DB_" + "PASSWORD"
    if key + "=" in txt:
        txt = re.sub(r"(?m)^" + key + r"=.*$", key + "=" + secret, txt)
    else:
        txt += "\n" + key + "=" + secret + "\n"
    write_replaced(ex, txt)
    c.rc2_workspace_override = dst


def mutation_secret_leak_tamper(c, tmp):
    dst = Path(tmp) / "ws"
    _copy_ws_skeleton(c, dst)
    secret = _first_rc1_secret(c)
    (dst / "leaked-evidence.txt").write_text(
        "debug dump from cleanup\n" + "P3_DB_" + "PASSWORD=" + secret + "\n", encoding="utf-8")
    c.rc2_workspace_override = dst


def mutation_trivy_high_tamper(c, tmp):
    sec_dir = Path(c.evidence_root) / "security" / c.runid
    raw = sec_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    doc = {
        "SchemaVersion": 2,
        "ArtifactName": "p3-runtime:local",
        "ArtifactType": "container_image",
        "Results": [
            {"Target": "debian 12.11 (debian)", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-TAMPER-0001", "Severity": "CRITICAL", "PkgName": "tamper-pkg", "InstalledVersion": "0"},
                {"VulnerabilityID": "CVE-TAMPER-0002", "Severity": "HIGH", "PkgName": "tamper-pkg", "InstalledVersion": "0"},
            ]},
        ],
    }
    (raw / "trivy-tamper.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")
    # drop any triage fields from the copied security summary so the finding is unresolved
    sp = sec_dir / "summary.json"
    if sp.is_file():
        s = load_json(sp)
        if isinstance(s, dict):
            t = s.get("trivy")
            if isinstance(t, dict):
                for k in ("triage", "waivers", "accepted_risks", "resolved_high_critical", "high_critical_resolved",
                          "unresolved_high_critical"):
                    t.pop(k, None)
            save_json(sp, s)


def mutation_soak_tamper(c, tmp):
    changed = False
    # summary paths
    for container in (c.summary.get("scale") if isinstance(c.summary.get("scale"), dict) else None,
                      c.summary):
        if not isinstance(container, dict):
            continue
        for key in ("short_soak", "soak"):
            s = container.get(key)
            if isinstance(s, dict):
                s["actual_duration_ms"] = 120000
                s["duration_ms"] = 120000
                s["is_24h"] = False
                changed = True
    if changed:
        c.save_summary()
    for f in find_scale_files(c.run_dir):
        try:
            d = load_json(f)
        except Exception:
            continue
        if isinstance(d, dict):
            hit = False
            for key in ("short_soak", "soak"):
                if isinstance(d.get(key), dict):
                    d[key]["actual_duration_ms"] = 120000
                    d[key]["duration_ms"] = 120000
                    hit = True
            if hit:
                save_json(f, d)
                changed = True
    for name in ("soak.json", "short-soak.json", "short_soak.json"):
        p = Path(c.run_dir) / name
        if p.is_file():
            try:
                d = load_json(p)
                if isinstance(d, dict):
                    d["actual_duration_ms"] = 120000
                    d["duration_ms"] = 120000
                    save_json(p, d)
                    changed = True
            except Exception:
                pass
    if not changed:
        raise RuntimeError("no short-soak evidence dict to tamper with")


# name, description, mutation fn, expected failing check ids (any), needs manifest override
CASES = [
    ("lease_owner_change", "change one lease's lease_owner to a different agent",
     mutation_lease_owner_change, ["fencing.final_owner_matches_grant_task_lease"], False),
    ("fencing_token_rollback", "roll a task's and its lease's fencing_token back by 1 (below final grant)",
     mutation_fencing_rollback, ["fencing.final_owner_matches_grant_task_lease"], False),
    ("checkpoint_blob_tamper", "alter checkpoint blob content value while metadata/state_digest stay unchanged",
     mutation_checkpoint_blob_tamper, ["checkpoints.blobs_digest_content_state_chain"], False),
    ("checkpoint_delete", "delete a task's latest checkpoint + blob (version gap / pointer mismatch)",
     mutation_checkpoint_delete, ["checkpoints.versions_contiguous_and_pointer"], False),
    ("result_delete", "delete one SUCCEEDED task's result row",
     mutation_result_delete, ["results.exactly_one_per_succeeded"], False),
    ("result_digest_tamper", "flip one hex char of a result output_digest",
     mutation_result_digest_tamper, ["results.output_recomputed_and_digests", "workflows.status_counts_aggregate_recomputed"], False),
    ("result_output_tamper", "alter a result output_json value so it no longer matches execute_pure",
     mutation_result_output_tamper, ["results.output_recomputed_and_digests"], False),
    ("event_delete", "delete one RESULT_COMMITTED event row (append-only evidence removal)",
     mutation_event_delete, ["events.seq_ids_counts_and_timeline"], False),
    ("event_fence_tamper", "change a RENEWED/commit event's fencing_token to a non-grant token",
     mutation_event_fence_tamper, ["fencing.event_fence_consistency"], False),
    ("workflow_state_change", "flip a SUCCEEDED workflow (and its result row) to FAILED",
     mutation_workflow_state_change, ["workflows.status_counts_aggregate_recomputed"], False),
    ("outbox_delete", "delete one outbox row (published message evidence removal)",
     mutation_outbox_delete, ["outbox.records_envelope_and_published"], False),
    ("rejection_removal", "delete an old-token rejection row from p3_rejections",
     mutation_rejection_removal, ["fencing.old_token_rejections_recorded", "artifacts.stats_consistency", "events.seq_ids_counts_and_timeline"], False),
    ("old_token_forged_result", "insert a fully self-consistent recomputed result for a FAILED task under its old token",
     mutation_old_token_forged_result, ["fencing.old_tokens_no_effective_result_or_effect", "results.exactly_one_per_succeeded"], False),
    ("fault_status_overclaim", "flip a BLOCKED/NOT_RUN/24h/multi-host fault to PASS in the fault summary",
     mutation_fault_status_overclaim, ["faults.summary_present_and_honest", "faults.summary_counts_consistent", "labels.honest_no_overclaim_24h_multihost"], False),
    ("fault_pass_to_fail", "flip a PASS fault item to FAIL without reconciling summary counts",
     mutation_fault_pass_to_fail, ["faults.no_failed_local_faults", "faults.summary_counts_consistent"], False),
    ("scale_count_tamper", "inflate agents_with_results in scale evidence by 7",
     mutation_scale_count_tamper, ["scale.100_300_1000_agents_with_results"], False),
    ("perf_tamper", "inflate throughput and make latency percentiles internally implausible in perf evidence",
     mutation_perf_tamper, ["perf.recomputed_from_db"], False),
    ("baseline_manifest_tamper", "alter one hash in a copy of p3/audit/p3-final-sha256.txt",
     mutation_baseline_manifest_tamper, ["baseline.p3_manifest_512_unchanged"], True),
    ("verdict_tamper", "change summary overall verdict to PASS and claim a 24h soak",
     mutation_verdict_tamper, ["labels.honest_no_overclaim_24h_multihost"], False),
    ("stats_count_tamper", "increment stats.tables.tasks by 3 without changing rows",
     mutation_stats_count_tamper, ["artifacts.stats_consistency"], False),
    ("duplicate_effect_insert", "insert a duplicate final effect for an existing task",
     mutation_duplicate_effect_insert, ["effects.one_final_effect_per_result"], False),
    ("rc2_manifest_tamper", "tamper VERSION in a hard-link copy of the RC.2 candidate (SHA256SUMS must mismatch)",
     mutation_rc2_manifest_tamper, ["baseline.rc2_manifest_and_manifest_json"], True),
    ("rc2_tar_tamper", "flip one byte in a copy of the RC.2 tar.gz (digest/sidecar must mismatch)",
     mutation_rc2_tar_tamper, ["baseline.rc2_tar_sha256_and_structure"], True),
    ("rc1_retention_tamper", "flip one hash in a copy of RC.1 SHA256SUMS.txt (retention must fail)",
     mutation_rc1_retention_tamper, ["baseline.rc1_retention_sha256sums_8916_and_tar"], True),
    ("rc1_tar_tamper", "replace the RC.1 tar path with a foreign file (retention sha must fail)",
     mutation_rc1_tar_tamper, ["baseline.rc1_retention_sha256sums_8916_and_tar"], True),
    ("env_present_tamper", "add a .env file to a temp RC.2 workspace copy (.env must be absent)",
     mutation_env_present_tamper, ["baseline.rc2_workspace_hygiene_env_and_version"], True),
    ("env_example_secret_tamper", "put a real RC.1 local password into a temp .env.example (placeholder-only must fail)",
     mutation_env_example_secret_tamper, ["baseline.rc2_workspace_hygiene_env_and_version"], True),
    ("secret_leak_tamper", "leak a real RC.1 local password into a temp RC.2 workspace file (secret scan must fail)",
     mutation_secret_leak_tamper, ["security.secret_scan_rc2_and_evidence"], True),
    ("trivy_high_tamper", "add an unresolved CRITICAL+HIGH Trivy finding for p3-runtime:local to the evidence copy",
     mutation_trivy_high_tamper, ["security.trivy_vuln_scan_high_critical"], True),
    ("soak_duration_tamper", "shorten short_soak actual_duration_ms to 120000 (below 10-minute minimum)",
     mutation_soak_tamper, ["soak.short_soak_10_30min_db_samples_restarts"], True),
]


def run_case(repo_root, evidence_root, run_dir, case, tmp_parent, opts):
    name, desc, fn, expected, needs_manifest = case
    tmp = Path(tempfile.mkdtemp(prefix="p3tamper-%s-" % name, dir=str(tmp_parent)))
    run_copy = tmp / "run"
    ev_copy = tmp / "evidence"
    try:
        copy_run_dir(run_dir, run_copy)
        copy_evidence(evidence_root, Path(run_dir).name, ev_copy)
        c = Ctx(run_copy, ev_copy)
        c.repo_root = repo_root
        c.rc2_workspace = opts["rc2_workspace"]
        c.rc_dir = opts["rc_dir"]
        c.rc1_dir = opts["rc1_dir"]
        c.rc2_tar = opts["rc2_tar"]
        c.rc1_tar = opts["rc1_tar"]
        c.repo_p3_manifest = repo_root / "p3" / "audit" / "p3-final-sha256.txt"
        c.p3_manifest_override = None
        if needs_manifest:
            fn(c, tmp)
        else:
            fn(c)
        v = V.Verifier(run_copy, ev_copy, repo_root, profile="docker",
                       p3_manifest=(c.p3_manifest_override or None),
                       rc_dir=(c.rc_dir_override or opts["rc_dir"]),
                       expected_runid=opts["expected_runid"],
                       rc1_dir=(c.rc1_dir_override or opts["rc1_dir"]),
                       rc2_tar=(c.rc2_tar_override or opts["rc2_tar"]),
                       rc1_tar=(c.rc1_tar_override or opts["rc1_tar"]),
                       rc2_workspace=(c.rc2_workspace_override or opts["rc2_workspace"]),
                       expected_rc2_tar_sha=(opts.get("expected_rc2_tar_sha") if c.rc2_tar_override is None else None))
        res = v.run()
        failed = [x for x in res["checks"] if not x["passed"]]
        failed_ids = [x["id"] for x in failed]
        expected_failed = [e for e in expected if e in failed_ids]
        detected = res["local_docker_verdict"] == "FAIL"
        case_result = {
            "name": name,
            "description": desc,
            "expected_check_ids": expected,
            "expected_check_failed": bool(expected_failed),
            "matched_expected_checks": expected_failed,
            "detected": detected,
            "local_verdict": res["local_docker_verdict"],
            "rc_verdict": res["rc_verdict"],
            "failed_checks": failed_ids,
            "failure_details": {x["id"]: x["detail"] for x in failed if x["id"] in expected_failed or len(failed_ids) <= 2},
            "passed": bool(detected and expected_failed),
        }
        return case_result
    except Exception as exc:
        return {
            "name": name, "description": desc, "expected_check_ids": expected,
            "expected_check_failed": False, "matched_expected_checks": [], "detected": False,
            "local_verdict": "ERROR", "rc_verdict": "ERROR", "failed_checks": [],
            "error": "%s: %s" % (type(exc).__name__, exc),
            "traceback": traceback.format_exc(limit=3),
            "passed": False,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




def main(argv=None):
    parser = argparse.ArgumentParser(description="Tamper suite for the P3 Docker RC.2 verifier")
    parser.add_argument("--run-dir", default=None)
    parser.add_argument("--evidence-root", default=None)
    parser.add_argument("--repo-root", default=None)
    parser.add_argument("--rc-dir", default=None)
    parser.add_argument("--rc1-dir", default=None)
    parser.add_argument("--rc2-tar", default=None)
    parser.add_argument("--rc1-tar", default=None)
    parser.add_argument("--rc2-workspace", default=None)
    parser.add_argument("--expected-runid", default=None)
    parser.add_argument("--expected-rc2-tar-sha", default=None)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--cases", default=None, help="comma-separated subset of case names (debug)")
    parser.add_argument("--jobs", type=int, default=6, help="parallel tamper workers (default 6)")
    parser.add_argument("--keep-temp", action="store_true")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[2]
    expected_runid = args.expected_runid or V.RC2_RUNID
    rc_dir = Path(args.rc_dir).resolve() if args.rc_dir else repo_root.joinpath(*V.RC2_RC_REL)
    if rc_dir.name == "p3-docker-rc":
        raise SystemExit("refusing RC.1 candidate as RC.2 rc-dir: %s" % rc_dir)
    rc1_dir = Path(args.rc1_dir).resolve() if args.rc1_dir else repo_root.joinpath(*V.RC1_RC_REL)
    rc2_tar = Path(args.rc2_tar).resolve() if args.rc2_tar else repo_root.joinpath(*V.RC2_TAR_REL)
    rc1_tar = Path(args.rc1_tar).resolve() if args.rc1_tar else repo_root.joinpath(*V.RC1_TAR_REL)
    rc2_workspace = Path(args.rc2_workspace).resolve() if args.rc2_workspace else repo_root / V.RC2_WORKSPACE
    out_dir = Path(args.out_dir) if args.out_dir else repo_root / V.RC2_WORKSPACE / "artifacts" / "verifier"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir = out_dir.resolve()
    expected_tar_sha = args.expected_rc2_tar_sha
    if expected_tar_sha is None:
        vp = out_dir / "verification.json"
        if vp.is_file():
            try:
                expected_tar_sha = ((load_json(vp).get("rc2") or {}).get("rc2_tar_sha256"))
            except Exception:
                expected_tar_sha = None
    if args.run_dir:
        run_dir = V.find_run_dir(Path(args.run_dir) if Path(args.run_dir).is_absolute() else Path.cwd() / args.run_dir)
    else:
        art = repo_root / V.RC2_WORKSPACE / "artifacts"
        preferred = art / "docker-run" / expected_runid
        cands = sorted(art.glob("docker-run/*/db_export/p3_tasks.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
        if (preferred / "db_export" / "p3_tasks.jsonl").is_file() or (preferred / "p3_tasks.jsonl").is_file():
            run_dir = preferred
        elif cands:
            raise SystemExit("official RC.2 run %s not found under %s (found: %s)" % (
                expected_runid, art, [p.parent.parent.name for p in cands]))
        else:
            raise SystemExit("no RC.2 docker run artifacts found under %s" % art)
    run_dir = Path(run_dir).resolve()
    if "p3-docker" in run_dir.parts:
        raise SystemExit("refusing to tamper-verify an RC.1 p3-docker run dir: %s" % run_dir)
    if run_dir.name != expected_runid:
        raise SystemExit("run dir %r is not the official RC.2 run id %s" % (run_dir.name, expected_runid))
    if args.evidence_root:
        evidence_root = Path(args.evidence_root)
        evidence_root = evidence_root if evidence_root.is_absolute() else Path.cwd() / args.evidence_root
        evidence_root = evidence_root.resolve()
    else:
        evidence_root = run_dir.parent.parent if run_dir.parent.name == "docker-run" else run_dir.parent
    opts = {
        "run_dir": run_dir, "evidence_root": evidence_root, "repo_root": repo_root,
        "rc_dir": rc_dir, "rc1_dir": rc1_dir, "rc2_tar": rc2_tar, "rc1_tar": rc1_tar,
        "rc2_workspace": rc2_workspace, "expected_runid": expected_runid,
        "expected_rc2_tar_sha": expected_tar_sha,
    }
    snap_extra = {
        "rc2_candidate/SHA256SUMS.txt": rc_dir / "SHA256SUMS.txt",
        "rc2_candidate/MANIFEST.json": rc_dir / "MANIFEST.json",
        "rc1_candidate/SHA256SUMS.txt": rc1_dir / "SHA256SUMS.txt",
        "rc1_candidate/MANIFEST.json": rc1_dir / "MANIFEST.json",
        "rc2_tar": rc2_tar, "rc1_tar": rc1_tar,
        "rc2_workspace/VERSION": rc2_workspace / "VERSION",
        "rc2_workspace/.env.example": rc2_workspace / ".env.example",
    }

    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    source_before = snapshot_sources(run_dir, evidence_root, run_dir.name, snap_extra)
    print("=" * 78)
    print("P3 Docker RC.2 tamper suite")
    print("run_dir: %s" % run_dir)
    print("evidence_root: %s" % evidence_root)
    print("rc_dir: %s" % rc_dir)
    print("cases: %d" % len(CASES))

    cases = CASES
    if args.cases:
        wanted = {x.strip() for x in args.cases.split(",") if x.strip()}
        cases = [c for c in CASES if c[0] in wanted]

    results = []
    tmp_parent = Path(tempfile.mkdtemp(prefix="p3tamper-suite-"))
    try:
        # Control: untouched copy must verify PASS (otherwise tamper detection is meaningless).
        control_dir = tmp_parent / "control"
        copy_run_dir(run_dir, control_dir / "run")
        copy_evidence(evidence_root, run_dir.name, control_dir / "evidence")
        cv = V.Verifier(control_dir / "run", control_dir / "evidence", repo_root, profile="docker",
                        rc_dir=rc_dir, expected_runid=expected_runid, rc1_dir=rc1_dir,
                        rc2_tar=rc2_tar, rc1_tar=rc1_tar, rc2_workspace=rc2_workspace,
                        expected_rc2_tar_sha=expected_tar_sha)
        cres = cv.run()
        control = {
            "local_verdict": cres["local_docker_verdict"],
            "rc_verdict": cres["rc_verdict"],
            "commit_review_verdict": cres.get("commit_review_verdict"),
            "checks_total": cres.get("checks_total"),
            "checks_passed": cres.get("checks_passed"),
            "critical_failed": [x["id"] for x in cres["checks"] if x["severity"] == "critical" and not x["passed"]],
            "passed": cres["local_docker_verdict"] == "PASS",
        }
        print("control (untouched copy): local=%s rc=%s checks=%s/%s failed=%s" % (
            control["local_verdict"], control["rc_verdict"], control["checks_passed"],
            control["checks_total"], control["critical_failed"]))
        if args.jobs > 1 and len(cases) > 1:
            with ProcessPoolExecutor(max_workers=min(args.jobs, len(cases))) as ex:
                futs = [ex.submit(run_case, repo_root, evidence_root, run_dir, case, tmp_parent, opts)
                        for case in cases]
                ordered = [f.result() for f in futs]
            results.extend(ordered)
        else:
            for name, desc, fn, expected, needs_manifest in cases:
                r = run_case(repo_root, evidence_root, run_dir, (name, desc, fn, expected, needs_manifest), tmp_parent, opts)
                results.append(r)
        for r in results:
            name = r["name"]
            status = "DETECTED" if r["passed"] else "NOT-DETECTED"
            print("[%s] %-28s expected=%s matched=%s" % (
                status, name, r["expected_check_ids"], r.get("matched_expected_checks")))
            if not r["passed"]:
                if r.get("error"):
                    print("    error: %s" % r["error"])
                else:
                    print("    failed_checks=%s" % r.get("failed_checks"))
    finally:
        if not args.keep_temp:
            shutil.rmtree(tmp_parent, ignore_errors=True)

    source_after = snapshot_sources(run_dir, evidence_root, run_dir.name, snap_extra)
    source_unchanged = source_before == source_after
    changed = sorted(k for k in set(source_before) | set(source_after)
                     if source_before.get(k) != source_after.get(k))
    all_ok = all(r["passed"] for r in results) and control["passed"] and source_unchanged
    summary = {
        "schema_version": "p3-docker-rc2-tamper-1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "started_at": started,
        "run_dir": str(run_dir),
        "run_id": expected_runid,
        "evidence_root": str(evidence_root),
        "rc2_candidate_dir": str(rc_dir),
        "rc2_tar": str(rc2_tar),
        "rc2_tar_sha256": source_before.get("rc2_tar"),
        "rc1_tar_sha256": source_before.get("rc1_tar"),
        "case_count": len(results),
        "cases_detected": sum(1 for r in results if r["passed"]),
        "all_cases_rejected_as_expected": all(r["passed"] for r in results),
        "control_clean_pass": control["passed"],
        "control": control,
        "source_unchanged": source_unchanged,
        "source_changed_paths": changed[:20],
        "source_hashes": {
            "run_dir_manifest_sha256": V.sha256_hex(json.dumps(source_before.get("run_dir", {}), sort_keys=True)),
            "verify_py_sha256": source_before.get("verify.py"),
            "tamper_py_sha256": source_before.get("tamper.py"),
            "rc2_manifest_json_sha256": source_before.get("rc2_candidate/MANIFEST.json"),
            "rc2_sha256sums_sha256": source_before.get("rc2_candidate/SHA256SUMS.txt"),
            "rc1_sha256sums_sha256": source_before.get("rc1_candidate/SHA256SUMS.txt"),
            "rc2_tar_sha256": source_before.get("rc2_tar"),
            "rc1_tar_sha256": source_before.get("rc1_tar"),
        },
        "all_passed": all_ok,
        "cases": results,
    }
    (out_dir / "tamper_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log_lines = []
    log_lines.append("P3 Docker RC.2 tamper suite — %s" % summary["generated_at"])
    log_lines.append("run_dir: %s" % run_dir)
    log_lines.append("rc_dir: %s" % rc_dir)
    log_lines.append("control_clean_pass: %s; source_unchanged: %s" % (control["passed"], source_unchanged))
    log_lines.append("cases: %d; detected as expected: %d" % (summary["case_count"], summary["cases_detected"]))
    for r in results:
        log_lines.append("[%s] %-28s expected=%s matched=%s detected=%s" % (
            "PASS" if r["passed"] else "FAIL", r["name"], r["expected_check_ids"],
            r.get("matched_expected_checks"), r["detected"]))
    (out_dir / "tamper_run.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    print("-" * 78)
    print("control_clean_pass: %s" % control["passed"])
    print("cases: %d, detected as expected: %d" % (summary["case_count"], summary["cases_detected"]))
    print("source_unchanged: %s" % source_unchanged)
    print("tamper_summary: %s" % (out_dir / "tamper_summary.json"))
    if args.write:
        print("written: %s, %s" % (out_dir / "tamper_summary.json", out_dir / "tamper_run.log"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
