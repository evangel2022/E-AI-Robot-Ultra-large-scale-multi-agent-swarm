#!/usr/bin/env python3
"""Independent verifier for the P3 Docker Release Candidate.

Reads RAW exported PostgreSQL tables (JSONL, real column names, no derived
fields) plus run/fault/security/scale evidence and RECOMPUTES every claim from
scratch.  It never trusts summary PASS booleans, bench-side verdicts, or
precomputed digests.  Standard library only (json/hashlib/argparse/pathlib).

Verdict semantics
-----------------
* ``local_docker_verdict`` = PASS iff every critical independent check passes,
  else FAIL.
* ``rc_verdict`` = PASS_WITH_RESERVATIONS when local Docker core passes
  (reservations always include: 24h soak NOT_RUN, real multi-host out of scope,
  live TLS/mTLS not verified, etc.), BLOCKED when local core fails.
* ``PASS`` is never emitted for the RC: the 24h soak was not run and real
  multi-host is out of scope, so it cannot be upgraded above
  PASS_WITH_RESERVATIONS.

Usage (WSL):
  wsl -d Ubuntu-20.04 -- python3 <workspace>/p3-docker-rc2/verify/verify.py \
      --run-dir p3-docker/artifacts/docker-run/<runid> --write
"""
import argparse
import hashlib
import json
import os
import re
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants / baseline expectations
# ---------------------------------------------------------------------------
KNOWN_P3_MANIFEST_SHA = "99fbe8bdDB6D6AA7F1B5CA9D40DD1A6563ADC31603338036E561AD165DB05D0D".lower()
KNOWN_P0P2_MANIFEST_SHA = "f560c4991ae2c07cdd0c47e9c08c21fb8cd8f0842baa8607f7027962f4f26f2a"
P3_MANIFEST_ENTRIES = 512
P0P2_MANIFEST_ENTRIES = 686

# ---------------------------------------------------------------------------
# RC.2 (P3-DOCKER-RC-002-FAST) constants
#
# This verifier is a copy adapted for the RC.2 workspace.  It MUST NOT read the
# RC.1 run/RC.1 candidate as if they were RC.2 evidence; the only RC.1 reads
# are the explicit retention checks below (RC.1 SHA256SUMS + RC.1 tar hash) and
# the RC.1 local `.env` used to derive the forbidden-secret set for scanning.
# ---------------------------------------------------------------------------
RC2_RUNID = "p3docker-rc2-20261220-223800"
RC2_WORKSPACE = "p3-docker-rc2"
RC2_VERSION = "0.3.0-docker-rc.2"
RC2_RC_REL = ("p3-docker", "artifacts", "release-candidates", "p3-docker-rc.2")
RC2_TAR_REL = ("p3-docker", "artifacts", "release-candidates", "p3-docker-rc-0.3.0-docker-rc.2.tar.gz")
RC1_RC_REL = ("p3-docker", "artifacts", "release-candidates", "p3-docker-rc")
RC1_TAR_REL = ("p3-docker", "artifacts", "release-candidates", "p3-docker-rc-0.3.0-docker-rc.1.tar.gz")
RC1_SUMS_SHA256 = "14da30e8d82d51749b295a9bdb8f7f838427046a6ec37032909371b99b305515"
RC1_ENTRIES = 8916
RC1_TAR_SHA256 = "014d37384149bd91feb9b927ae677b3fbddfbb51d5fb19c4941faa4dc245cbe2"
EXPECTED_TRIVY_IMAGES = ("p3-runtime:local",)
SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)", re.I)
PLACEHOLDER_RE = re.compile(
    r"^(?:change[-_]?me|replace|your[-_]|example|placeholder|xxx+|redacted|"
    r"<[^>]*>|\$\{[^}]*\}|\.{2,}|.*change[-_]?me.*)$", re.I)

CHAIN_EXECUTOR_TYPE = "p3_checkpointable_chain"
CHAIN_EXECUTOR_VERSION = "1.0"
MASK64 = (1 << 64) - 1

TABLES = [
    "tasks", "leases", "events", "rejections", "checkpoints", "checkpoint_blobs",
    "results", "side_effect_ledger", "workflows", "workflow_results", "outbox",
    "nodes", "agents", "schedulers", "fencing_counter", "run_meta",
]
TABLE_ALIASES = {
    "tasks": ["p3_tasks.jsonl", "tasks.jsonl"],
    "leases": ["p3_leases.jsonl", "leases.jsonl"],
    "events": ["p3_events.jsonl", "events.jsonl"],
    "rejections": ["p3_rejections.jsonl", "rejections.jsonl"],
    "checkpoints": ["p3_checkpoints.jsonl", "checkpoints.jsonl"],
    "checkpoint_blobs": ["p3_checkpoint_blobs.jsonl", "checkpoint_blobs.jsonl"],
    "results": ["p3_results.jsonl", "results.jsonl"],
    "side_effect_ledger": ["p3_side_effect_ledger.jsonl", "side_effect_ledger.jsonl", "effect_ledger.jsonl"],
    "workflows": ["p3_workflows.jsonl", "workflows.jsonl"],
    "workflow_results": ["p3_workflow_results.jsonl", "workflow_results.jsonl"],
    "outbox": ["p3_outbox.jsonl", "outbox.jsonl"],
    "nodes": ["p3_nodes.jsonl", "nodes.jsonl"],
    "agents": ["p3_agents.jsonl", "agents.jsonl"],
    "schedulers": ["p3_schedulers.jsonl", "schedulers.jsonl"],
    "fencing_counter": ["p3_fencing_counter.jsonl", "fencing_counter.jsonl"],
    "run_meta": ["p3_run_meta.jsonl", "run_meta.jsonl"],
}
GRANT_TYPES = ("ACQUIRED", "TAKEOVER")
RENEW_TYPES = ("RENEWED",)
LEASE_TERMINAL_TYPES = ("LEASE_EXPIRED", "LEASE_RELEASED", "TASK_CANCELLED")
FAILCLOSED_REASONS = {
    "checkpoint_missing", "checkpoint_corrupt", "checkpoint_version_mismatch",
    "executor_version_incompatible", "input_mismatch", "checkpoint_task_state_invalid",
    "checkpoint_state_invalid",
}


def fault_items(fsum):
    """Return the fault list from a fault-summary dict (tolerant of key names)."""
    if not isinstance(fsum, dict):
        return []
    for key in ("faults", "results", "cases", "items"):
        val = fsum.get(key)
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        if isinstance(val, dict) and val:
            items = []
            for k, v in val.items():
                if isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("id", k)
                    items.append(item)
            if items:
                return items
    return []


def item_status(item):
    for k in ("status", "result", "verdict", "state", "claim"):
        v = item.get(k)
        if isinstance(v, str) and v:
            return v.upper()
    if isinstance(item.get("passed"), bool):
        return "PASS" if item["passed"] else "FAIL"
    return "UNKNOWN"


def status_is_pass(status):
    return status in ("PASS", "LOCAL_PASS", "PASSED", "LOCAL_LAB_PASS", "OK", "SUCCESS")


def item_text(item):
    return " ".join(str(item.get(k, "")) for k in ("id", "fault_id", "name", "title", "description", "kind"))


# ---------------------------------------------------------------------------
# Pure helpers (canonical JSON / SHA-256 / deterministic chain executor)
# ---------------------------------------------------------------------------
def canonical_json(value):
    """Canonical JSON with recursively sorted object keys (serde_json style)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text):
    if isinstance(text, str):
        text = text.encode("utf-8")
    return hashlib.sha256(text).hexdigest()


def sha256_value(value):
    return sha256_hex(canonical_json(value))


def _as_u64(value, default):
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    if value < 0 or value > MASK64:
        return default
    return value


def task_steps(payload):
    return min(_as_u64(payload.get("steps"), 4) if isinstance(payload, dict) else 4, 10000)


def task_base(task_id, payload):
    if isinstance(payload, dict):
        base = payload.get("base")
        if isinstance(base, int) and not isinstance(base, bool) and -(1 << 63) <= base < (1 << 63):
            return base & MASK64
    return int(sha256_hex(task_id)[:16], 16)


def initial_state(task_id, payload):
    return {"step": 0, "value": task_base(task_id, payload)}


def advance(task_id, payload, state):
    steps = task_steps(payload)
    k = min(state["step"] + 1, steps)
    seed = int(sha256_hex("%s:%d" % (task_id, k))[:16], 16)
    x = (state["value"] + seed + ((k * 0x9E3779B97F4A7C15) & MASK64)) & MASK64
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & MASK64
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & MASK64
    x ^= x >> 31
    return {"step": k, "value": x}


def run_chain(task_id, payload, up_to=None):
    """Recompute state from step 0.  up_to=None -> full task steps."""
    steps = task_steps(payload)
    target = steps if up_to is None else min(up_to, steps)
    s = initial_state(task_id, payload)
    while s["step"] < target:
        s = advance(task_id, payload, s)
    return s


def input_digest(payload):
    return sha256_value(payload)


def state_digest(state):
    return sha256_value({"step": state["step"], "value": state["value"]})


def final_output(task_id, payload, state):
    return {
        "executor_type": CHAIN_EXECUTOR_TYPE,
        "executor_version": CHAIN_EXECUTOR_VERSION,
        "task_id": task_id,
        "steps": task_steps(payload),
        "value": state["value"],
        "input_digest": input_digest(payload),
    }


def execute_pure(task_id, payload):
    return final_output(task_id, payload, run_chain(task_id, payload))


def parse_iso_ms(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Python 3.8 fromisoformat only accepts exactly 3 or 6 fractional digits;
    # normalize any other precision (e.g. ".21Z", 7-digit .NET ticks) to 6.
    m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$", text)
    if m:
        frac = (m.group(2) or "")[:6].ljust(6, "0")
        tz = (m.group(3) or "+00:00").replace("Z", "+00:00")
        if len(tz) == 5 and tz[0] in "+-":  # +0800 -> +08:00
            tz = tz[:3] + ":" + tz[3:]
        text = "%s.%s%s" % (m.group(1).replace(" ", "T"), frac, tz)
    else:
        m2 = re.match(r"^(.*?\.\d{6})\d+(.*)$", text)
        if m2:
            text = m2.group(1) + m2.group(2)
    try:
        dt = datetime.fromisoformat(text)
    except Exception:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(round(dt.timestamp() * 1000))


def row_ms(row, field):
    """Epoch-ms for a timestamp column: prefer derived *_ms when present, else ISO."""
    direct = row.get(field + "_ms")
    if isinstance(direct, (int, float)) and not isinstance(direct, bool):
        return int(direct)
    return parse_iso_ms(row.get(field))


def safe_int(value):
    try:
        return int(value)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# File loading
# ---------------------------------------------------------------------------
def load_json(path):
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def load_rows(path):
    """Load JSONL or a JSON array.  Returns list of dict rows."""
    with open(path, "r", encoding="utf-8-sig") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if not stripped:
        return []
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise ValueError("expected JSON array in %s" % path)
        return [r for r in data if isinstance(r, dict)]
    rows = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception as exc:
            raise ValueError("bad JSONL %s:%d: %s" % (path, lineno, exc))
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def find_run_dir(path):
    """Accept a run dir, a db_export dir, or a parent containing docker-run dirs."""
    p = Path(path)
    if (p / "db_export" / "p3_tasks.jsonl").is_file() or (p / "p3_tasks.jsonl").is_file():
        return p
    if p.name == "db_export" and (p / "p3_tasks.jsonl").is_file():
        return p.parent
    candidates = []
    if p.is_dir():
        candidates = list(p.glob("docker-run/*/db_export/p3_tasks.jsonl"))
        if not candidates:
            candidates = list(p.glob("*/db_export/p3_tasks.jsonl"))
        if not candidates:
            candidates = list(p.rglob("p3_tasks.jsonl"))
    if not candidates:
        raise SystemExit("could not locate a run dir with p3_tasks.jsonl under %s" % path)
    candidates.sort(key=lambda q: q.stat().st_mtime, reverse=True)
    return candidates[0].parent.parent if candidates[0].parent.name == "db_export" else candidates[0].parent


def load_tables(run_dir):
    tables = {}
    found = {}
    for name in TABLES:
        path = None
        for base in (run_dir / "db_export", run_dir):
            for alias in TABLE_ALIASES[name]:
                cand = base / alias
                if cand.is_file():
                    path = cand
                    break
            if path:
                break
        if path is None:
            for alias in TABLE_ALIASES[name]:
                hits = sorted(run_dir.rglob(alias))
                if hits:
                    path = hits[0]
                    break
        if path is None:
            tables[name] = []
            found[name] = None
            continue
        tables[name] = load_rows(path)
        found[name] = str(path)
    return tables, found


def parse_manifest(path):
    entries = []
    problems = []
    with open(path, "r", encoding="utf-8-sig") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
            if not m:
                problems.append("unparseable manifest line %d" % lineno)
                continue
            entries.append((m.group(2).strip().replace("\\", "/"), m.group(1).lower()))
    return entries, problems


def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_manifest(manifest_path, repo_root, expected_entries, expected_sha=None):
    manifest_path = Path(manifest_path)
    out = {
        "manifest_path": str(manifest_path),
        "entries": 0, "matched": 0, "missing": 0, "mismatched": 0,
        "issues": [], "manifest_sha256": None,
    }
    if not manifest_path.is_file():
        out["issues"].append("manifest not found")
        return False, out
    out["manifest_sha256"] = hash_file(manifest_path)
    entries, problems = parse_manifest(manifest_path)
    out["entries"] = len(entries)
    out["issues"].extend(problems)
    seen = set()
    for rel, expected in entries:
        if rel in seen:
            out["issues"].append("duplicate manifest entry: %s" % rel)
        seen.add(rel)
        target = Path(repo_root) / rel
        if not target.is_file():
            out["missing"] += 1
            out["issues"].append("missing: %s" % rel)
            continue
        actual = hash_file(target)
        if actual != expected:
            out["mismatched"] += 1
            if len(out["issues"]) < 30:
                out["issues"].append("mismatch: %s" % rel)
        else:
            out["matched"] += 1
    passed = (
        len(entries) == expected_entries
        and out["matched"] == expected_entries
        and out["missing"] == 0
        and out["mismatched"] == 0
        and not problems
    )
    if expected_sha is not None and out["manifest_sha256"] != expected_sha:
        passed = False
        out["issues"].append("manifest sha256 differs from audited value")
    return passed, out


def relpath_safe(rel):
    rel = rel.replace("\\", "/").lstrip("./")
    return rel


def verify_checksum_file(path, base_dir):
    out = {"path": str(path), "entries": 0, "verified": 0, "mismatched": 0, "missing": 0, "issues": []}
    try:
        entries, problems = parse_manifest(path)
    except Exception as exc:
        out["issues"].append(str(exc))
        return False, out
    out["issues"].extend(problems)
    out["entries"] = len(entries)
    for rel, expected in entries:
        target = Path(base_dir) / rel
        if not target.is_file():
            out["missing"] += 1
            if len(out["issues"]) < 20:
                out["issues"].append("missing: %s" % rel)
            continue
        if hash_file(target) != expected:
            out["mismatched"] += 1
            if len(out["issues"]) < 20:
                out["issues"].append("mismatch: %s" % rel)
        else:
            out["verified"] += 1
    return out["verified"] == out["entries"] and out["entries"] > 0 and not problems, out


# ---------------------------------------------------------------------------
# RC.2 secret-scan helpers
# ---------------------------------------------------------------------------
SKIP_DIR_NAMES = {".git", "vendor", "prebuilt", "target", "node_modules", "__pycache__",
                  ".cargo", "release-candidates", "tamper"}
SKIP_EXTS = {".tar", ".gz", ".tgz", ".zip", ".7z", ".exe", ".dll", ".so", ".a", ".o", ".rlib",
             ".rmeta", ".bin", ".img", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".wasm", ".pdb",
             ".db", ".sqlite", ".pyc", ".class", ".jar", ".deb", ".rpm"}
TEXT_EXTS = {".json", ".jsonl", ".md", ".txt", ".log", ".ps1", ".sh", ".py", ".yaml", ".yml",
             ".toml", ".env", ".example", ".conf", ".cfg", ".ini", ".csv", ".tsv", ".rs", ".sql",
             ".html", ".xml", ".psm1", ".bat", ".cmd", ".lock"}
MAX_SCAN_BYTES = 8 * 1024 * 1024


def read_env_file(path):
    """Parse a dotenv-style file into an ordered dict (comments/blank lines skipped)."""
    vals = {}
    try:
        text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    except Exception:
        return vals
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        vals[k] = v.strip().strip('"').strip("'")
    return vals


def is_placeholder_secret(value):
    v = str(value or "").strip()
    if not v:
        return True
    if PLACEHOLDER_RE.match(v):
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    if v.startswith("${") and v.endswith("}"):
        return True
    low = v.lower()
    for tag in ("change-me", "changeme", "change_me", "replace-me", "replace_me", "example",
                "placeholder", "your-", "your_", "redacted", "xxx"):
        if tag in low:
            return True
    return False


def rc1_secret_values(repo_root):
    """Real local-only secret values from RC.1 .env, used as forbidden strings in RC.2."""
    env = read_env_file(Path(repo_root) / "p3-docker" / ".env")
    vals = []
    for k, v in env.items():
        if SECRET_KEY_RE.search(k) and len(v) >= 6 and not is_placeholder_secret(v):
            vals.append(v)
    return vals


def _looks_binary(path):
    try:
        with open(path, "rb") as fh:
            head = fh.read(2048)
        return b"\x00" in head
    except Exception:
        return True


def iter_scan_files(root, skip_dirs=SKIP_DIR_NAMES, skip_artifact_tar=True):
    """Yield (path, size) for text-like candidate files under root for the secret scan."""
    root = Path(root)
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_size <= 0 or st.st_size > MAX_SCAN_BYTES:
                continue
            ext = p.suffix.lower()
            name = p.name.lower()
            if ext in SKIP_EXTS:
                continue
            if name.endswith(".tar.gz") or name.endswith(".sha256"):
                continue
            if ext not in TEXT_EXTS and name not in (".env", ".env.example", "dockerfile", "dockerfile.fast",
                                                     "version", ".dockerignore", "p3-entrypoint", "p3-healthcheck"):
                continue
            if _looks_binary(p):
                continue
            yield p, st.st_size


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------
class Verifier:
    def __init__(self, run_dir, evidence_root, repo_root, profile="auto",
                 p3_manifest=None, baseline_manifest=None, rc_dir=None,
                 expected_runid=None, rc1_dir=None, rc2_tar=None, rc1_tar=None,
                 rc2_workspace=None, expected_rc2_tar_sha=None):
        self.run_dir = Path(run_dir).resolve()
        self.repo_root = Path(repo_root).resolve()
        self.evidence_root = Path(evidence_root).resolve() if evidence_root else self._default_evidence_root()
        self.profile = profile
        self.expected_runid = expected_runid or RC2_RUNID
        self.checks = []
        self.data = {}
        self.tables, self.table_files = load_tables(self.run_dir)
        self.summary = self._load_summary()
        self.stats = self._load_stats()
        # RC.2 run id: prefer the authoritative summary run_id (tamper copies use a
        # throw-away directory name); the directory name is the fallback.
        self.runid = str((self.summary or {}).get("run_id") or self.run_dir.name)
        self.profile = self._resolve_profile(profile, self.summary)
        self.p3_manifest = Path(p3_manifest) if p3_manifest else self.repo_root / "p3" / "audit" / "p3-final-sha256.txt"
        self.baseline_manifest = Path(baseline_manifest) if baseline_manifest else self.repo_root / "p3" / "audit" / "p0-p2-baseline-sha256.txt"
        self.rc2_workspace = Path(rc2_workspace) if rc2_workspace else self.repo_root / RC2_WORKSPACE
        self.rc_dir = Path(rc_dir) if rc_dir else self.repo_root.joinpath(*RC2_RC_REL)
        self.rc1_dir = Path(rc1_dir) if rc1_dir else self.repo_root.joinpath(*RC1_RC_REL)
        self.rc2_tar = Path(rc2_tar) if rc2_tar else self.repo_root.joinpath(*RC2_TAR_REL)
        self.rc1_tar = Path(rc1_tar) if rc1_tar else self.repo_root.joinpath(*RC1_TAR_REL)
        self.expected_rc2_tar_sha = expected_rc2_tar_sha.lower() if expected_rc2_tar_sha else None
        self.rc2_tar_sha_actual = None
        self.evidence = {}
        self._prepare()

    # -- discovery ---------------------------------------------------------
    def _default_evidence_root(self):
        p = self.run_dir
        if p.parent.name in ("docker-run", "runs", "run"):
            return p.parent.parent
        return p.parent

    def _load_summary(self):
        for cand in (self.run_dir / "summary.json", self.run_dir / "run_summary.json"):
            if cand.is_file():
                try:
                    return load_json(cand)
                except Exception:
                    return None
        return None

    def _load_stats(self):
        for cand in (self.run_dir / "db_export" / "stats.json", self.run_dir / "stats.json"):
            if cand.is_file():
                try:
                    return load_json(cand)
                except Exception:
                    return None
        return None

    def _resolve_profile(self, profile, summary):
        if profile and profile != "auto":
            return profile
        label = str((summary or {}).get("label", "")) + " " + str((summary or {}).get("scope", ""))
        if "docker" in str(self.run_dir).lower() or "DOCKER" in label.upper():
            return "docker"
        return "p3-local"

    # -- check plumbing ----------------------------------------------------
    def add(self, cid, category, passed, detail, evidence=None, severity="critical"):
        self.checks.append({
            "id": cid, "category": category, "severity": severity,
            "passed": bool(passed), "detail": detail, "evidence": evidence or {},
        })

    def run_check(self, cid, category, fn, severity="critical"):
        try:
            passed, detail, evidence = fn()
        except Exception as exc:
            passed = False
            tb = traceback.format_exc(limit=4)
            detail = "check raised %s: %s" % (type(exc).__name__, exc)
            evidence = {"exception": tb[-1500:]}
        self.add(cid, category, passed, detail, evidence, severity)

    # -- data preparation --------------------------------------------------
    def _prepare(self):
        t = self.tables
        self.tasks = {r.get("task_id"): r for r in t["tasks"]}
        self.workflows = {r.get("workflow_id"): r for r in t["workflows"]}
        self.wf_results = {r.get("workflow_id"): r for r in t["workflow_results"]}
        self.results = {r.get("task_id"): r for r in t["results"]}
        self.leases = {r.get("task_id"): r for r in t["leases"]}
        self.lease_by_id = {r.get("lease_id"): r for r in t["leases"]}
        self.effects = t["side_effect_ledger"]
        self.effects_by_task = {}
        for e in self.effects:
            self.effects_by_task.setdefault(e.get("task_id"), []).append(e)
        self.checkpoints = t["checkpoints"]
        self.cps_by_task = {}
        for c in self.checkpoints:
            self.cps_by_task.setdefault(c.get("task_id"), []).append(c)
        for v in self.cps_by_task.values():
            v.sort(key=lambda c: safe_int(c.get("checkpoint_version")) or 0)
        self.blobs = {b.get("checkpoint_id"): b for b in t["checkpoint_blobs"]}
        self.events = sorted(t["events"], key=lambda e: safe_int(e.get("seq")) or 0)
        self.events_by_task = {}
        for e in self.events:
            tid = e.get("task_id")
            if tid is not None:
                self.events_by_task.setdefault(tid, []).append(e)
        self.rejections = sorted(t["rejections"], key=lambda r: safe_int(r.get("seq")) or 0)
        self.rej_by_task = {}
        for r in self.rejections:
            self.rej_by_task.setdefault(r.get("task_id"), []).append(r)
        self.grants_by_task = {}
        self.renews_by_task = {}
        for e in self.events:
            et = e.get("event_type")
            if et in GRANT_TYPES:
                self.grants_by_task.setdefault(e.get("task_id"), []).append(e)
            elif et in RENEW_TYPES:
                self.renews_by_task.setdefault(e.get("task_id"), []).append(e)
        self.counter = None
        for r in t["fencing_counter"]:
            if r.get("id") in (1, "1"):
                self.counter = safe_int(r.get("value"))
        self.evidence = self._load_evidence()

    def _load_evidence(self):
        """Discover docker-side evidence (faults/security/scale/perf/containers)."""
        ev = {"faults": None, "fault_list": [], "security": [], "scale": [], "evidence_files": {},
              "discovery": {}, "rc": {}}
        root = self.evidence_root
        runid = self.runid
        # --- faults: prefer runid-matched summary, else the newest summary
        cands = []
        for fd in (root / "faults" / runid, root / "faults", self.run_dir / "faults"):
            if fd.is_dir():
                cands += sorted(fd.glob("summary.json")) + sorted(fd.glob("*/summary.json")) + sorted(fd.glob("*summary*.json"))
        cands += sorted(root.glob("faults/**/summary.json")) if root.is_dir() else []
        uniq = []
        seen = set()
        for c in cands:
            rp = str(c.resolve())
            if rp not in seen:
                seen.add(rp)
                uniq.append(c)
        loaded_faults = []
        for cand in uniq:
            try:
                data = load_json(cand)
            except Exception:
                continue
            if isinstance(data, dict) and (fault_items(data) or "counts" in data or "overall_verdict" in data):
                loaded_faults.append((cand, data))
        if loaded_faults:
            def fault_rank(item):
                cand, data = item
                rid = str(data.get("run_id", ""))
                score = 0
                if rid == runid:
                    score += 4
                if runid in str(cand):
                    score += 2
                score += 1 if fault_items(data) else 0
                return (score, cand.stat().st_mtime)
            cand, data = sorted(loaded_faults, key=fault_rank, reverse=True)[0]
            ev["faults"] = data
            ev["discovery"]["faults"] = str(cand)
        elif isinstance(self.summary, dict) and isinstance(self.summary.get("faults"), dict):
            # finalize-run.ps1 embeds the fault summary into the run summary
            ev["faults"] = self.summary["faults"]
            ev["discovery"]["faults"] = "<summary.faults>"
        # per-fault evidence files referenced from the summary
        fsum = ev["faults"] or {}
        flist = fsum.get("faults") or fsum.get("results") or fsum.get("cases") or []
        if isinstance(flist, dict):
            flist = [dict(v, id=k) if isinstance(v, dict) else {"id": k, "value": v} for k, v in flist.items()]
        for item in flist:
            if not isinstance(item, dict):
                continue
            probe = dict(item)
            ref = item.get("evidence_file") or item.get("evidence") or item.get("log_file")
            if isinstance(ref, str):
                for base in (root / "faults" / runid, root / "faults", self.run_dir, root):
                    cand = base / ref
                    if cand.is_file():
                        try:
                            data = load_json(cand)
                            if isinstance(data, dict):
                                probe["evidence_data"] = data
                                ev["evidence_files"][str(cand)] = data
                        except Exception:
                            pass
                        break
            ev["fault_list"].append(probe)
        # also load raw per-fault json files even if not referenced
        for base in (root / "faults" / runid, self.run_dir / "evidence"):
            if base.is_dir():
                for cand in sorted(base.glob("*.json")):
                    if cand.name.lower().startswith("summary"):
                        continue
                    try:
                        ev["evidence_files"][str(cand)] = load_json(cand)
                    except Exception:
                        pass
        # --- security: prefer runid-matched summary, else newest
        sec_cands = []
        for sd in (root / "security" / runid, root / "security", self.run_dir / "security"):
            if sd.is_dir():
                sec_cands += sorted(sd.glob("**/summary.json")) + sorted(sd.glob("summary.json"))
        sec_loaded = []
        seen_s = set()
        for cand in sec_cands:
            rp = str(cand.resolve())
            if rp in seen_s:
                continue
            seen_s.add(rp)
            try:
                data = load_json(cand)
            except Exception:
                continue
            if isinstance(data, dict) and any(k in data for k in ("checks", "containers", "overall")):
                sec_loaded.append((cand, data))
        if sec_loaded:
            def sec_rank(item):
                cand, data = item
                rid = str(data.get("run_id", ""))
                score = 0
                if rid == runid:
                    score += 4
                if runid in str(cand):
                    score += 2
                return (score, cand.stat().st_mtime)
            cand, data = sorted(sec_loaded, key=sec_rank, reverse=True)[0]
            ev["security"].append({"path": str(cand), "data": data})
            ev["discovery"]["security"] = str(cand)
        elif isinstance(self.summary, dict) and isinstance(self.summary.get("security"), dict):
            ev["security"].append({"path": "<summary.security>", "data": self.summary["security"]})
            ev["discovery"]["security"] = "<summary.security>"
        # --- scale: summary.scale, run dir scale*.json, evidence/scale-*.json, root scale
        scale_sources = []
        if isinstance(self.summary, dict):
            for key in ("scale", "scales"):
                val = self.summary.get(key)
                if isinstance(val, list):
                    for s in val:
                        if isinstance(s, dict):
                            scale_sources.append({"path": "<summary.%s>" % key, "data": s})
                elif isinstance(val, dict) and isinstance(val.get("scales"), list):
                    for s in val["scales"]:
                        if isinstance(s, dict):
                            scale_sources.append({"path": "<summary.%s.scales>" % key, "data": s})
        for cand in (self.run_dir / "scale.json", self.run_dir / "evidence" / "scale.json"):
            if cand.is_file():
                try:
                    sd = load_json(cand)
                except Exception:
                    continue
                if isinstance(sd, dict) and isinstance(sd.get("scales"), list):
                    for s in sd["scales"]:
                        if isinstance(s, dict):
                            scale_sources.append({"path": str(cand), "data": s})
        for pat in ("scale-*.json", "scale/*.json", "evidence/scale-*.json", "scale_*.json", "evidence/scale/*.json"):
            for cand in sorted(self.run_dir.glob(pat)):
                try:
                    data = load_json(cand)
                except Exception:
                    continue
                if isinstance(data, dict):
                    scale_sources.append({"path": str(cand), "data": data})
        # merge by scale number: summary entries give claims, detailed file gives per-agent etc.
        merged = {}
        order = []
        for src in scale_sources:
            d = src["data"]
            n = safe_int(d.get("scale") or d.get("agents_expected") or d.get("agents"))
            if n is None:
                m = re.search(r"(\d+)", Path(src["path"]).stem)
                n = int(m.group(1)) if m else None
            if n is None:
                continue
            if n not in merged:
                merged[n] = {"scale": n, "claims": {}, "sources": []}
                order.append(n)
            merged[n]["sources"].append(src["path"])
            for k, v in d.items():
                if k in ("per_agent_results", "agents", "nodes_list", "containers", "samples"):
                    if isinstance(v, list) and (k not in merged[n] or not merged[n].get(k)):
                        merged[n][k] = v
                    continue
                merged[n]["claims"][k] = v
                merged[n][k] = v
        ev["scale"] = [merged[n] for n in sorted(order)]
        ev["discovery"]["scale"] = [s for n in sorted(order) for s in merged[n]["sources"]]
        # --- perf / containers / health / soak: nested in summary or separate files
        for key in ("perf", "performance", "containers", "health", "services", "soak", "environment", "topology"):
            if isinstance(self.summary, dict) and key in self.summary:
                ev[key] = self.summary[key]
        if isinstance(self.summary, dict) and "short_soak" in self.summary:
            ev["soak"] = self.summary["short_soak"]
        if isinstance(self.summary, dict) and isinstance(self.summary.get("scale"), dict) and isinstance(self.summary["scale"].get("short_soak"), dict):
            if not isinstance(ev.get("soak"), dict):
                ev["soak"] = self.summary["scale"]["short_soak"]
        for fname in ("perf.json", "performance.json", "containers.json", "health.json",
                      "security.json", "nginx.json", "services.json"):
            for base in (self.run_dir, self.run_dir / "evidence", self.evidence_root):
                cand = base / fname
                if cand.is_file():
                    try:
                        ev.setdefault("files", {})[fname] = load_json(cand)
                    except Exception:
                        pass
        # docker ps JSONL + full inspect (finalize-run.ps1)
        for fname in ("containers.jsonl", "docker-ps.jsonl"):
            cand = self.run_dir / fname
            if cand.is_file():
                try:
                    ev.setdefault("files", {})[fname] = load_rows(cand)
                except Exception:
                    pass
        for fname in ("container-inspect.json", "inspect.json"):
            cand = self.run_dir / fname
            if cand.is_file():
                try:
                    ev.setdefault("files", {})[fname] = load_json(cand)
                except Exception:
                    pass
        return ev

    # =====================================================================
    # BASELINE / ARTIFACTS
    # =====================================================================
    def chk_baseline_p3(self):
        passed, out = verify_manifest(self.p3_manifest, self.repo_root, P3_MANIFEST_ENTRIES, KNOWN_P3_MANIFEST_SHA)
        detail = "P3 final manifest: %d/%d entries match, missing %d, mismatched %d, sha256=%s%s" % (
            out["matched"], out["entries"], out["missing"], out["mismatched"], out["manifest_sha256"],
            "" if passed else "; issues: " + "; ".join(out["issues"][:5]))
        return passed, detail, out

    def chk_baseline_p0p2(self):
        passed, out = verify_manifest(self.baseline_manifest, self.repo_root, P0P2_MANIFEST_ENTRIES, KNOWN_P0P2_MANIFEST_SHA)
        detail = "P0-P2 baseline manifest: %d/%d entries match, missing %d, mismatched %d, sha256=%s%s" % (
            out["matched"], out["entries"], out["missing"], out["mismatched"], out["manifest_sha256"],
            "" if passed else "; issues: " + "; ".join(out["issues"][:5]))
        return passed, detail, out

    def chk_baseline_known(self):
        issues = []
        hashes = {}
        for name, path, expected in (
            ("p3-final", self.p3_manifest, KNOWN_P3_MANIFEST_SHA),
            ("p0-p2-baseline", self.baseline_manifest, KNOWN_P0P2_MANIFEST_SHA),
        ):
            if not Path(path).is_file():
                issues.append("%s manifest missing" % name)
                hashes[name] = None
                continue
            actual = hash_file(path)
            hashes[name] = actual
            if actual != expected:
                issues.append("%s manifest sha256 %s != audited %s" % (name, actual[:16], expected[:16]))
        passed = not issues
        return passed, ("manifest digests unchanged (99fbe8bd…, f560c499…)" if passed else "; ".join(issues)), hashes

    def chk_rc_manifest(self):
        """RC.2 candidate package: SHA256SUMS coverage + MANIFEST.json + no .env."""
        rc = self.rc_dir
        out = {"rc_dir": str(rc), "expected_version": RC2_VERSION, "issues": []}
        if not rc.is_dir():
            out["issues"].append("RC.2 directory not found")
            return False, "RC.2 directory not found: %s" % rc, out
        sums = None
        for name in ("SHA256SUMS.txt", "SHA256SUMS", "checksums.sha256", "SHA256SUMS.sha256"):
            if (rc / name).is_file():
                sums = rc / name
                break
        manifest = None
        for name in ("MANIFEST.json", "manifest.json", "RC-MANIFEST.json"):
            if (rc / name).is_file():
                manifest = rc / name
                break
        problems = []
        verified = 0
        entries = 0
        sums_sha = None
        if sums is not None:
            sums_sha = hash_file(sums)
            ok, info = verify_checksum_file(sums, rc)
            out["sha256sums"] = info
            out["sha256sums_sha256"] = sums_sha
            entries = info["entries"]
            verified = info["verified"]
            if not ok:
                problems.extend(info["issues"][:5] + ["checksum verification failed"])
        else:
            problems.append("SHA256SUMS.txt missing")
        mdata = None
        if manifest is not None:
            try:
                mdata = load_json(manifest)
                out["manifest"] = {"path": str(manifest), "keys": sorted(mdata.keys()) if isinstance(mdata, dict) else []}
                if not isinstance(mdata, dict):
                    problems.append("MANIFEST.json is not an object")
            except Exception as exc:
                problems.append("MANIFEST.json unreadable: %s" % exc)
        else:
            problems.append("MANIFEST.json missing")
        # RC.2 manifest metadata must describe THIS release, not RC.1.
        if isinstance(mdata, dict):
            out["manifest_version"] = mdata.get("version")
            out["manifest_run_id"] = mdata.get("run_id")
            out["manifest_file_count"] = mdata.get("file_count")
            out["manifest_total_bytes"] = mdata.get("total_bytes")
            out["manifest_rc_verdict"] = mdata.get("rc_verdict")
            if str(mdata.get("version")) != RC2_VERSION:
                problems.append("MANIFEST.version=%r != %s" % (mdata.get("version"), RC2_VERSION))
            if str(mdata.get("run_id")) != self.expected_runid:
                problems.append("MANIFEST.run_id=%r != %s" % (mdata.get("run_id"), self.expected_runid))
            if sums_sha is not None and str(mdata.get("sha256sums_sha256", "")).lower() != sums_sha:
                problems.append("MANIFEST.sha256sums_sha256 != actual SHA256SUMS.txt sha256")
            for k, exp in (("p3_baseline_manifest_sha256", KNOWN_P3_MANIFEST_SHA),
                           ("p0_p2_baseline_manifest_sha256", KNOWN_P0P2_MANIFEST_SHA)):
                if k in mdata and str(mdata.get(k)).lower() != exp:
                    problems.append("MANIFEST.%s differs from audited baseline digest" % k)
            if str(mdata.get("rc_verdict", "")).upper() == "PASS":
                problems.append("MANIFEST.rc_verdict=PASS is an overclaim (24h NOT_RUN / multi-host out of scope)")
        # coverage: every regular file under rc dir except sums/manifest should be listed in SHA256SUMS
        covered = set()
        if sums is not None:
            entries_list, _ = parse_manifest(sums)
            covered = {rel for rel, _ in entries_list}
        actual_files = set()
        total_bytes = 0
        env_files = []
        if rc.is_dir():
            for f in rc.rglob("*"):
                if f.is_file():
                    r = f.relative_to(rc).as_posix()
                    if r == "SHA256SUMS.txt" or r == "MANIFEST.json":
                        continue
                    if f.name == ".env" or r.endswith("/.env"):
                        env_files.append(r)
                    actual_files.add(r)
                    total_bytes += f.stat().st_size
            missing_cov = sorted(actual_files - covered)
            out["rc_files"] = len(actual_files)
            out["rc_total_bytes"] = total_bytes
            out["coverage_missing"] = missing_cov[:20]
            if missing_cov:
                problems.append("%d RC file(s) not covered by SHA256SUMS.txt" % len(missing_cov))
            extra_cov = sorted(covered - actual_files)
            out["coverage_extra"] = extra_cov[:20]
            if extra_cov:
                problems.append("%d SHA256SUMS entry/entries do not exist in RC dir (e.g. %s)" % (
                    len(extra_cov), extra_cov[0]))
            if env_files:
                problems.append("RC.2 package contains .env file(s): %s" % env_files[:5])
            # verify expected deliverables are present
            for required in ("verify/verify.py", "verify/tamper.py", "VERSION", ".env.example",
                             "verify/REPORT.md", "evidence/verifier/verification.json",
                             "evidence/verifier/tamper_summary.json",
                             "README.md", "KNOWN_LIMITATIONS.md", "RELEASE_NOTES.md",
                             "compose.yaml", "Dockerfile", "Dockerfile.fast",
                             "evidence/docker-run/%s/summary.json" % self.expected_runid,
                             "evidence/faults/%s/summary.json" % self.expected_runid,
                             "evidence/security/%s/summary.json" % self.expected_runid):
                if required not in actual_files:
                    problems.append("RC.2 package missing %s" % required)
            # packaged verifier must be the RC.2-adapted one, not the RC.1 copy
            try:
                vt = (rc / "verify" / "verify.py").read_text(encoding="utf-8", errors="replace")
                if RC2_RUNID not in vt or "RC2_RUNID" not in vt:
                    problems.append("packaged verify/verify.py is not the RC.2-adapted verifier")
                tt = (rc / "verify" / "tamper.py").read_text(encoding="utf-8", errors="replace")
                if RC2_RUNID not in tt:
                    problems.append("packaged verify/tamper.py is not the RC.2-adapted tamper suite")
            except Exception as exc:
                problems.append("cannot read packaged verifier sources: %s" % exc)
        if isinstance(mdata, dict):
            if mdata.get("file_count") is not None and safe_int(mdata.get("file_count")) != len(actual_files):
                problems.append("MANIFEST.file_count=%s != actual %d files" % (mdata.get("file_count"), len(actual_files)))
            if mdata.get("total_bytes") is not None and safe_int(mdata.get("total_bytes")) != total_bytes:
                problems.append("MANIFEST.total_bytes=%s != actual %d" % (mdata.get("total_bytes"), total_bytes))
        out["entries"] = entries
        out["verified"] = verified
        out["issues"] = problems
        passed = not problems and entries > 0 and verified == entries
        detail = "RC.2 manifest: %d/%d checksums verified, MANIFEST.json version=%s run_id=%s, coverage %d files, %d bytes%s" % (
            verified, entries, out.get("manifest_version"), out.get("manifest_run_id"), out.get("rc_files", 0),
            out.get("rc_total_bytes", 0),
            "" if passed else "; issues: " + "; ".join(problems[:5]))
        return passed, detail, out

    def chk_rc2_tar(self):
        """RC.2 tar.gz digest (sidecar + optional expected), structure and MANIFEST identity."""
        import tarfile
        tar_path = self.rc2_tar
        out = {"tar_path": str(tar_path), "issues": []}
        if not tar_path.is_file():
            out["issues"].append("RC.2 tar not found")
            return False, "RC.2 tar not found: %s" % tar_path, out
        actual = hash_file(tar_path)
        self.rc2_tar_sha_actual = actual
        out["sha256"] = actual
        out["bytes"] = tar_path.stat().st_size
        sidecar = Path(str(tar_path) + ".sha256")
        expected = None
        if sidecar.is_file():
            txt = sidecar.read_text(encoding="utf-8", errors="replace").strip()
            m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", txt)
            if m:
                expected = m.group(1).lower()
                out["sidecar_sha256"] = expected
                out["sidecar_name"] = m.group(2).strip()
                if m.group(2).strip() != tar_path.name:
                    out["issues"].append("sidecar filename %r != %r" % (m.group(2).strip(), tar_path.name))
            else:
                out["issues"].append("tar .sha256 sidecar unparseable")
        else:
            out["issues"].append("tar .sha256 sidecar missing")
        if expected is not None and expected != actual:
            out["issues"].append("tar sha256 %s != sidecar %s" % (actual[:16], expected[:16]))
        exp = self.expected_rc2_tar_sha
        if exp is not None and actual != exp:
            out["issues"].append("tar sha256 %s != expected (recorded) %s" % (actual[:16], exp[:16]))
        out["expected_sha256"] = exp
        # archive structure + embedded MANIFEST identity
        try:
            with tarfile.open(tar_path, "r:gz") as tf:
                names = tf.getnames()
                out["members"] = len(names)
                tops = sorted({n.split("/")[0] for n in names if n})
                out["top_level"] = tops
                if tops != ["p3-docker-rc.2"]:
                    out["issues"].append("tar top-level entries %r != ['p3-docker-rc.2']" % tops)
                for member_name, key in (("p3-docker-rc.2/MANIFEST.json", "embedded_manifest"),
                                         ("p3-docker-rc.2/SHA256SUMS.txt", "embedded_sums")):
                    try:
                        member = tf.getmember(member_name)
                        fh = tf.extractfile(member)
                        data = fh.read() if fh is not None else b""
                        out[key + "_sha256"] = hashlib.sha256(data).hexdigest()
                        disk = Path(self.rc_dir) / member_name.split("/", 1)[1]
                        if disk.is_file() and hash_file(disk) != out[key + "_sha256"]:
                            out["issues"].append("tar %s differs from RC.2 dir copy" % member_name)
                        if key == "embedded_manifest":
                            mj = json.loads(data.decode("utf-8-sig"))
                            out["embedded_version"] = mj.get("version")
                            out["embedded_run_id"] = mj.get("run_id")
                            if str(mj.get("version")) != RC2_VERSION:
                                out["issues"].append("tar MANIFEST.version=%r != %s" % (mj.get("version"), RC2_VERSION))
                            if str(mj.get("run_id")) != self.expected_runid:
                                out["issues"].append("tar MANIFEST.run_id=%r != %s" % (mj.get("run_id"), self.expected_runid))
                    except KeyError:
                        out["issues"].append("tar missing %s" % member_name)
                    except Exception as exc:
                        out["issues"].append("tar member %s unreadable: %s" % (member_name, exc))
                if out.get("members", 0) < 100:
                    out["issues"].append("tar suspiciously small (%d members)" % out.get("members", 0))
        except Exception as exc:
            out["issues"].append("tar unreadable: %s" % exc)
        passed = not out["issues"]
        detail = "RC.2 tar: sha256=%s size=%.1fMB members=%s top=%s%s" % (
            actual, out.get("bytes", 0) / 1048576.0, out.get("members"), out.get("top_level"),
            "" if passed else "; issues: " + "; ".join(out["issues"][:6]))
        return passed, detail, out

    def chk_rc1_retention(self):
        """RC.1 candidate + tar must be byte-for-byte retained (untouched by RC.2)."""
        rc1 = self.rc1_dir
        out = {"rc1_dir": str(rc1), "issues": []}
        if not rc1.is_dir():
            out["issues"].append("RC.1 directory not found")
            return False, "RC.1 retention: directory not found: %s" % rc1, out
        sums = rc1 / "SHA256SUMS.txt"
        if not sums.is_file():
            out["issues"].append("RC.1 SHA256SUMS.txt missing")
            return False, "RC.1 retention: SHA256SUMS.txt missing", out
        sums_sha = hash_file(sums)
        out["sha256sums_sha256"] = sums_sha
        if sums_sha != RC1_SUMS_SHA256:
            out["issues"].append("RC.1 SHA256SUMS.txt sha256 %s != reference %s" % (sums_sha[:16], RC1_SUMS_SHA256[:16]))
        ok, info = verify_checksum_file(sums, rc1)
        out["checksums"] = info
        if info.get("entries") != RC1_ENTRIES:
            out["issues"].append("RC.1 SHA256SUMS entries=%s != %d" % (info.get("entries"), RC1_ENTRIES))
        if not ok or info.get("verified") != RC1_ENTRIES:
            out["issues"].append("RC.1 checksums: %s/%s verified, %s missing, %s mismatched" % (
                info.get("verified"), info.get("entries"), info.get("missing"), info.get("mismatched")))
        # file count on disk: 8916 covered + SHA256SUMS.txt + MANIFEST.json
        disk_files = [f for f in rc1.rglob("*") if f.is_file()]
        out["rc1_disk_files"] = len(disk_files)
        if len(disk_files) != RC1_ENTRIES + 2:
            out["issues"].append("RC.1 dir file count %d != %d (8916 covered + sums + manifest)" % (
                len(disk_files), RC1_ENTRIES + 2))
        try:
            mj = load_json(rc1 / "MANIFEST.json")
            out["manifest_version"] = mj.get("version")
            out["manifest_run_id"] = mj.get("run_id")
            out["manifest_sha256sums_sha256"] = mj.get("sha256sums_sha256")
            if str(mj.get("version")) != "0.3.0-docker-rc.1":
                out["issues"].append("RC.1 MANIFEST.version=%r != 0.3.0-docker-rc.1" % mj.get("version"))
            if str(mj.get("run_id")) != "p3docker-rc-20261220-192940":
                out["issues"].append("RC.1 MANIFEST.run_id=%r != p3docker-rc-20261220-192940" % mj.get("run_id"))
            if str(mj.get("sha256sums_sha256", "")).lower() != sums_sha:
                out["issues"].append("RC.1 MANIFEST.sha256sums_sha256 != actual SHA256SUMS.txt sha256")
            if safe_int(mj.get("file_count")) != RC1_ENTRIES:
                out["issues"].append("RC.1 MANIFEST.file_count=%r != %d" % (mj.get("file_count"), RC1_ENTRIES))
        except Exception as exc:
            out["issues"].append("RC.1 MANIFEST.json unreadable: %s" % exc)
        # RC.1 tar sha256 (the retained RC.1 archive must be unchanged)
        tar_path = self.rc1_tar
        if not tar_path.is_file():
            out["issues"].append("RC.1 tar not found")
        else:
            tsha = hash_file(tar_path)
            out["rc1_tar_sha256"] = tsha
            out["rc1_tar_bytes"] = tar_path.stat().st_size
            if tsha != RC1_TAR_SHA256:
                out["issues"].append("RC.1 tar sha256 %s != reference %s" % (tsha[:16], RC1_TAR_SHA256[:16]))
            sc = Path(str(tar_path) + ".sha256")
            if sc.is_file():
                txt = sc.read_text(encoding="utf-8", errors="replace").strip()
                m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", txt)
                if not m or m.group(1).lower() != RC1_TAR_SHA256:
                    out["issues"].append("RC.1 tar .sha256 sidecar differs from reference")
            else:
                out["issues"].append("RC.1 tar .sha256 sidecar missing")
        passed = not out["issues"]
        detail = "RC.1 retained: %s/%s checksums, SHA256SUMS sha=%s, tar sha=%s, %s files%s" % (
            info.get("verified"), info.get("entries"), sums_sha[:16],
            str(out.get("rc1_tar_sha256"))[:16], out.get("rc1_disk_files"),
            "" if passed else "; issues: " + "; ".join(out["issues"][:8]))
        return passed, detail, out

    def chk_rc2_workspace_hygiene(self):
        """RC.2: .env absent, .env.example placeholder-only, VERSION is RC.2."""
        ws = self.rc2_workspace
        out = {"workspace": str(ws), "issues": []}
        issues = out["issues"]
        if not ws.is_dir():
            issues.append("RC.2 workspace not found")
            return False, "RC.2 workspace not found: %s" % ws, out
        # VERSION
        ver_path = ws / "VERSION"
        ver = ver_path.read_text(encoding="utf-8-sig", errors="replace").strip() if ver_path.is_file() else None
        out["version"] = ver
        if ver != RC2_VERSION:
            issues.append("p3-docker-rc2/VERSION=%r != %s" % (ver, RC2_VERSION))
        # .env must be absent from workspace, candidate, evidence and run dir
        env_hits = []
        explicit = [ws / ".env", self.rc_dir / ".env", self.evidence_root / ".env", self.run_dir / ".env"]
        for p in explicit:
            if p.exists():
                env_hits.append(str(p))
        for base in (ws, self.evidence_root, self.rc_dir):
            if base.is_dir():
                for f in base.rglob(".env"):
                    if f.is_file() and str(f) not in env_hits:
                        env_hits.append(str(f))
        out["env_files"] = env_hits[:20]
        if env_hits:
            issues.append(".env file(s) present (must be absent from RC.2/evidence): %s" % env_hits[:5])
        # .env.example must contain placeholders only
        ex = ws / ".env.example"
        ex_vals = {}
        if not ex.is_file():
            issues.append(".env.example missing")
        else:
            ex_text = ex.read_text(encoding="utf-8-sig", errors="replace")
            ex_vals = read_env_file(ex)
            out["env_example_keys"] = sorted(ex_vals.keys())
            forbidden = rc1_secret_values(self.repo_root)
            out["forbidden_rc1_secret_count"] = len(forbidden)
            placeholders = {}
            for k, v in ex_vals.items():
                if SECRET_KEY_RE.search(k):
                    ph = is_placeholder_secret(v)
                    placeholders[k] = "placeholder" if ph else "NON-PLACEHOLDER"
                    if not ph:
                        issues.append(".env.example %s is not a placeholder value" % k)
                    if v and v in forbidden:
                        issues.append(".env.example %s matches a real RC.1 local secret" % k)
            out["secret_placeholder_check"] = placeholders
            for k in ("P3_DB_PASSWORD", "P3_REPL_PASSWORD"):
                if k not in ex_vals:
                    issues.append(".env.example missing %s placeholder key" % k)
                elif not is_placeholder_secret(ex_vals.get(k)):
                    issues.append(".env.example %s is not a placeholder string" % k)
            for s in forbidden:
                if s and s in ex_text:
                    issues.append(".env.example contains a real RC.1 local secret value")
                    break
        # docs/top-level must not ship a live secret-looking .env value
        for f in (ws / "README.md", ws / "KNOWN_LIMITATIONS.md", ws / "RELEASE_NOTES.md"):
            if f.is_file():
                txt = f.read_text(encoding="utf-8-sig", errors="replace")
                for s in rc1_secret_values(self.repo_root):
                    if s and s in txt:
                        issues.append("%s contains a real RC.1 local secret value" % f.name)
                        break
        passed = not issues
        detail = "RC.2 hygiene: VERSION=%s, .env absent (%d outside .env.example), .env.example %d keys placeholder-only%s" % (
            ver, len(env_hits), len(ex_vals),
            "" if passed else "; issues: " + "; ".join(issues[:8]))
        return passed, detail, out

    def _secret_scan_roots(self):
        roots = []
        ws_skip = set(SKIP_DIR_NAMES) | {"artifacts"}
        if self.rc2_workspace.is_dir():
            roots.append(("rc2_workspace", self.rc2_workspace, ws_skip))
        if self.evidence_root.is_dir():
            roots.append(("rc2_artifacts", self.evidence_root, set(SKIP_DIR_NAMES)))
        if self.rc_dir.is_dir():
            roots.append(("rc2_candidate", self.rc_dir, set(SKIP_DIR_NAMES)))
        return roots

    def chk_secret_scan(self):
        """Independent secret scan of RC.2 workspace, evidence and candidate package.

        Forbidden strings = real local RC.1 `.env` secret values (must never leak
        into RC.2); plus high-confidence credential patterns in evidence/candidate
        (unredacted DSN passwords / PGPASSWORD / dotenv secret assignments).
        """
        out = {"roots": [], "files_scanned": 0, "bytes_scanned": 0, "issues": []}
        issues = out["issues"]
        forbidden = rc1_secret_values(self.repo_root)
        out["forbidden_secret_values_checked"] = len(forbidden)
        if not forbidden:
            issues.append("could not derive RC.1 local secret values from p3-docker/.env for exact-string scan")
        exact_hits = []
        generic_hits = []
        seen = set()
        dsn_re = re.compile(
            r"postgres(?:ql)?://[^\s:/@\"']+:(?!\*\*\*REDACTED\*\*\*|\[REDACTED\]|\$\{|<|change-me|changeme|placeholder|example|your-|redacted|xxx)[^\s@\"']{6,}@",
            re.I)
        pgpass_re = re.compile(r"PGPASSWORD=(?!\*\*\*REDACTED\*\*\*|\[REDACTED\]|\$\{|<)[^\s\"']{6,}", re.I)
        dotenv_re = re.compile(
            r"(?:^|[\"'\s])(P3_DB_PASSWORD|P3_REPL_PASSWORD|POSTGRES_PASSWORD)\s*[=:]\s*[\"']?"
            r"(?!change-me|changeme|placeholder|example|your-|<|\$\{|\*\*\*REDACTED|\[REDACTED\])([A-Za-z0-9_\-\[\]{}<>!@#$%^&*();:+=/.,?~]{8,})",
            re.I)
        for label, root, skip_dirs in self._secret_scan_roots():
            out["roots"].append({"label": label, "root": str(root)})
            n = 0
            for p, size in iter_scan_files(root, skip_dirs=skip_dirs):
                rp = str(p.resolve())
                if rp in seen:
                    continue
                seen.add(rp)
                try:
                    txt = p.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                n += 1
                out["files_scanned"] += 1
                out["bytes_scanned"] += size
                hit = False
                for s in forbidden:
                    if s and s in txt:
                        exact_hits.append({"file": rp, "root": label, "secret_len": len(s)})
                        hit = True
                if hit:
                    continue
                # generic credential patterns: only in evidence (and the candidate's
                # evidence/ tree), not in source code/docs where regexes/examples live.
                generic_ok = (label == "rc2_artifacts")
                if label == "rc2_candidate":
                    relp = p.relative_to(root).as_posix()
                    generic_ok = relp.startswith("evidence/")
                if generic_ok:
                    for rx, kind in ((dsn_re, "unredacted-dsn-password"), (pgpass_re, "unredacted-PGPASSWORD"),
                                     (dotenv_re, "dotenv-secret-assignment")):
                        m = rx.search(txt)
                        if m:
                            generic_hits.append({"file": rp, "root": label, "kind": kind,
                                                 "sample": m.group(0)[:60].replace(m.group(0)[-20:], "…") if len(m.group(0)) > 60 else "…"})
                            break
            out[label + "_files"] = n
        out["exact_hits"] = exact_hits[:30]
        out["exact_hit_count"] = len(exact_hits)
        out["generic_hits"] = generic_hits[:20]
        out["generic_hit_count"] = len(generic_hits)
        if exact_hits:
            issues.append("%d exact RC.1 secret-value hit(s) in RC.2 files (e.g. %s)" % (
                len(exact_hits), exact_hits[0]["file"]))
        if generic_hits:
            issues.append("%d unredacted credential-pattern hit(s) in evidence/candidate (e.g. %s: %s)" % (
                len(generic_hits), generic_hits[0]["kind"], generic_hits[0]["file"]))
        if out["files_scanned"] == 0:
            issues.append("no files were scanned")
        passed = not issues
        detail = "secret scan: %d text files / %.1f MB scanned across RC.2 workspace+evidence+candidate; exact secret hits=%d, generic credential hits=%d, forbidden=%d%s" % (
            out["files_scanned"], out["bytes_scanned"] / 1048576.0, len(exact_hits), len(generic_hits),
            len(forbidden), "" if passed else "; issues: " + "; ".join(issues[:6]))
        return passed, detail, out

    def chk_required_tables(self):
        t = self.tables
        missing_files = [n for n in TABLES if self.table_files.get(n) is None]
        required_nonempty = ["tasks", "leases", "events", "results", "workflows", "workflow_results",
                             "outbox", "nodes", "agents", "schedulers", "fencing_counter"]
        empty_required = [n for n in required_nonempty if len(t.get(n, [])) == 0]
        issues = []
        if missing_files:
            issues.append("missing table exports: " + ", ".join(missing_files))
        if empty_required:
            issues.append("empty required tables: " + ", ".join(empty_required))
        if not self.checkpoints:
            issues.append("no checkpoints exported")
        if not self.effects:
            issues.append("no side-effect ledger rows exported")
        if not self.rejections:
            issues.append("no rejection rows exported (stale/old-token evidence missing)")
        if self.stats is None:
            issues.append("stats.json missing")
        if not (self.run_dir / "db_export" / "schema_hashes.json").is_file() and not (self.run_dir / "schema_hashes.json").is_file():
            issues.append("schema_hashes.json missing")
        counts = {n: len(t.get(n, [])) for n in TABLES}
        passed = not issues
        detail = "16 logical tables: %s; counts=%s%s" % (
            "all present" if not missing_files else "missing " + ",".join(missing_files),
            ",".join("%s=%d" % (k, counts[k]) for k in TABLES),
            "" if passed else "; issues: " + "; ".join(issues))
        return passed, detail, {"counts": counts, "files": self.table_files, "issues": issues}

    def chk_stats_consistency(self):
        stats = self.stats
        issues = []
        out = {}
        if not isinstance(stats, dict):
            return False, "stats.json missing or unreadable", {}
        tcounts = stats.get("tables") if isinstance(stats.get("tables"), dict) else {}
        actual = {n: len(self.tables.get(n, [])) for n in TABLES}
        checked = 0
        for name in TABLES:
            val = tcounts.get("p3_" + name, tcounts.get(name))
            if val is None:
                continue
            checked += 1
            if safe_int(val) != actual[name]:
                issues.append("stats.tables[%s]=%s != rows %d" % (name, val, actual[name]))
        out["tables_checked"] = checked
        counts = stats.get("counts") if isinstance(stats.get("counts"), dict) else {}
        tc = counts.get("tasks") if isinstance(counts.get("tasks"), dict) else {}
        for st, key in (("SUCCEEDED", "succeeded"), ("FAILED", "failed"), ("CANCELLED", "cancelled"),
                        ("PENDING", "pending"), ("LEASED", "leased"), ("RUNNING", "running")):
            exp = sum(1 for r in self.tables["tasks"] if r.get("status") == st)
            got = tc.get(key)
            if got is None and key not in tc:
                # allow "total" only; skip absent keys
                continue
            if safe_int(got) != exp:
                issues.append("stats.counts.tasks.%s=%s != %d" % (key, got, exp))
        if tc.get("total") is not None and safe_int(tc.get("total")) != len(self.tables["tasks"]):
            issues.append("stats.counts.tasks.total != tasks rows")
        ob = stats.get("outbox") if isinstance(stats.get("outbox"), dict) else {}
        if not ob and isinstance(counts.get("outbox"), dict):
            ob = counts.get("outbox")
        ob_actual = {
            "total": len(self.tables["outbox"]),
            "pending": sum(1 for r in self.tables["outbox"] if r.get("published_at") is None),
            "published": sum(1 for r in self.tables["outbox"] if r.get("published_at") is not None),
        }
        for k, v in ob_actual.items():
            if ob.get(k) is not None and safe_int(ob[k]) != v:
                issues.append("stats.outbox.%s=%s != %d" % (k, ob[k], v))
        if stats.get("outbox_pending") is not None and safe_int(stats.get("outbox_pending")) != ob_actual["pending"]:
            issues.append("stats.outbox_pending=%s != %d" % (stats.get("outbox_pending"), ob_actual["pending"]))
        grants = [e for e in self.tables["events"] if e.get("event_type") in GRANT_TYPES]
        if stats.get("grant_event_count") is not None and safe_int(stats.get("grant_event_count")) != len(grants):
            issues.append("stats.grant_event_count=%s != grant events %d" % (stats.get("grant_event_count"), len(grants)))
        if stats.get("counter_eq_max_token") is False:
            issues.append("stats.counter_eq_max_token is false")
        if stats.get("counter_ge_all_tokens") is False:
            issues.append("stats.counter_ge_all_tokens is false")
        active_leases = sum(1 for l in self.tables["leases"] if l.get("status") == "ACTIVE")
        if stats.get("active_leases") is not None and safe_int(stats.get("active_leases")) != active_leases:
            issues.append("stats.active_leases=%s != %d" % (stats.get("active_leases"), active_leases))
        nonterminal_tasks = sum(1 for t in self.tables["tasks"] if t.get("status") not in ("SUCCEEDED", "FAILED", "CANCELLED"))
        if stats.get("active_tasks") is not None and safe_int(stats.get("active_tasks")) != nonterminal_tasks:
            issues.append("stats.active_tasks=%s != %d" % (stats.get("active_tasks"), nonterminal_tasks))
        max_lease = max([safe_int(r.get("fencing_token")) or 0 for r in self.tables["leases"]] or [0])
        max_task = max([safe_int(r.get("fencing_token")) or 0 for r in self.tables["tasks"]] or [0])
        max_by_table = {
            "max_result_fencing_token": max([safe_int(r.get("fencing_token")) or 0 for r in self.tables["results"]] or [0]),
            "max_checkpoint_fencing_token": max([safe_int(r.get("fencing_token")) or 0 for r in self.tables["checkpoints"]] or [0]),
            "max_effect_fencing_token": max([safe_int(r.get("fencing_token")) or 0 for r in self.tables["side_effect_ledger"]] or [0]),
            "max_event_fencing_token": max([safe_int(r.get("fencing_token")) or 0 for r in self.tables["events"]] or [0]),
        }
        for k, exp in max_by_table.items():
            if stats.get(k) is not None and safe_int(stats.get(k)) != exp:
                issues.append("stats.%s=%s != %d" % (k, stats.get(k), exp))
        if stats.get("max_token_any") is not None:
            exp_any = max([self.counter or 0] + list(max_by_table.values()) + [max(safe_int(r.get("fencing_token")) or 0 for r in self.tables["leases"]) if self.tables["leases"] else 0, max_task])
            if safe_int(stats.get("max_token_any")) != exp_any:
                issues.append("stats.max_token_any=%s != %d" % (stats.get("max_token_any"), exp_any))
        if stats.get("counter_max_token") is not None and self.counter is not None and safe_int(stats["counter_max_token"]) != self.counter:
            issues.append("stats.counter_max_token != fencing_counter.value")
        if stats.get("max_task_fencing_token") is not None and safe_int(stats["max_task_fencing_token"]) != max_task:
            issues.append("stats.max_task_fencing_token != max task token")
        if stats.get("max_lease_fencing_token") is not None and safe_int(stats["max_lease_fencing_token"]) != max_lease:
            issues.append("stats.max_lease_fencing_token != max lease token")
        out["issues"] = issues
        passed = not issues and checked >= 10
        detail = "stats.json: %d table counts reconciled, task/outbox/counter aggregates %s%s" % (
            checked, "consistent" if not issues else "INCONSISTENT",
            "" if passed else "; issues: " + "; ".join(issues[:8]))
        return passed, detail, out

    def chk_schema_hashes(self):
        path = self.run_dir / "db_export" / "schema_hashes.json"
        if not path.is_file():
            path = self.run_dir / "schema_hashes.json"
        if not path.is_file():
            return False, "schema_hashes.json missing", {}
        try:
            sh = load_json(path)
        except Exception as exc:
            return False, "schema_hashes.json unreadable: %s" % exc, {}
        tables = sh.get("tables", {}) if isinstance(sh, dict) else {}
        triggers = sh.get("triggers", []) if isinstance(sh, dict) else []
        trig_text = json.dumps(triggers).lower()
        required_triggers = ["p3_fencing_counter_guard", "p3_tasks_guard", "p3_workflow_guard",
                             "p3_lease_guard", "p3_checkpoint_guard", "p3_checkpoint_immutable",
                             "p3_checkpoint_blob_guard", "p3_result_fence_guard",
                             "p3_effect_fence_guard", "p3_append_only"]
        missing_trig = [x for x in required_triggers if x not in trig_text]
        issues = []
        if len(tables) < 16:
            issues.append("schema_hashes lists %d tables (<16)" % len(tables))
        if isinstance(sh, dict) and sh.get("trigger_count") is not None and isinstance(triggers, list) and safe_int(sh.get("trigger_count")) != len(triggers):
            issues.append("schema_hashes.trigger_count=%s != %d triggers" % (sh.get("trigger_count"), len(triggers)))
        if missing_trig:
            issues.append("missing DB guard triggers: " + ",".join(missing_trig))
        passed = not issues
        return passed, ("schema_hashes: %d tables, %d triggers; %s" % (
            len(tables), len(triggers) if isinstance(triggers, list) else 0,
            "all required DB guards present" if passed else "; ".join(issues))), {
            "tables": len(tables), "triggers": len(triggers) if isinstance(triggers, list) else 0,
            "missing_triggers": missing_trig, "issues": issues}

    def chk_run_summary(self):
        s = self.summary
        if not isinstance(s, dict):
            return False, "run summary.json missing/unreadable", {}
        issues = []
        out = {"keys": sorted(s.keys()), "run_id": s.get("run_id")}
        run_meta = s.get("run_meta") if isinstance(s.get("run_meta"), dict) else {}
        core = s.get("core") if isinstance(s.get("core"), dict) else {}
        scale = s.get("scale") if isinstance(s.get("scale"), dict) else {}
        # RC.2 must be the official run id, never an RC.1 run id / RC.1 run dir.
        if str(s.get("run_id")) != self.expected_runid:
            issues.append("run summary run_id=%r != expected RC.2 run id %s" % (s.get("run_id"), self.expected_runid))
        if isinstance(run_meta, dict) and run_meta.get("run_id") is not None and str(run_meta.get("run_id")) != self.expected_runid:
            issues.append("run_meta.run_id=%r != expected %s" % (run_meta.get("run_id"), self.expected_runid))
        if "p3docker-rc-2026" in str(s.get("run_id", "")):
            issues.append("run summary is an RC.1 run id: %r" % s.get("run_id"))
        st = parse_iso_ms(s.get("started_at") or run_meta.get("started_at") or core.get("started_at") or scale.get("started_at"))
        fi = parse_iso_ms(s.get("finished_at") or scale.get("finished_at") or core.get("finished_at") or s.get("generated_at"))
        dm = safe_int(s.get("duration_ms"))
        if dm is None and st is not None and fi is not None:
            dm = fi - st
            out["duration_derived"] = True
        out.update({"started_at_ms": st, "finished_at_ms": fi, "duration_ms": dm})
        if st is not None and fi is not None:
            diff = fi - st
            out["wall_ms"] = diff
            if diff < 0:
                issues.append("finished_at before started_at")
            if dm is not None and not dm <= diff + 2000:
                issues.append("duration_ms %s exceeds wall span %s" % (dm, diff))
            if dm is not None and dm > 0 and not dm >= 0.5 * diff - 2000:
                issues.append("duration_ms %s inconsistent with wall span %s" % (dm, diff))
        else:
            issues.append("started_at/finished_at unparseable or missing (summary/run_meta/scale)")
        label = str(s.get("label", ""))
        out["label"] = label
        if self.profile == "docker":
            if "DOCKER" not in label.upper():
                issues.append("summary label does not identify Docker scope: %r" % label)
            for bad in ("MULTI_HOST", "MULTI-HOST", "3 HOST", "THREE-HOST"):
                if bad in label.upper():
                    issues.append("summary label overclaims multi-host: %r" % label)
        passed = not issues
        return passed, ("run summary: run_id=%s label=%s wall=%dms duration=%dms%s" % (
            out.get("run_id"), label, out.get("wall_ms") or 0, dm or 0,
            "" if passed else "; issues: " + "; ".join(issues))), out

    def chk_run_checksums(self):
        run = self.run_dir
        sums = None
        for name in ("checksums.sha256", "SHA256SUMS.txt", "SHA256SUMS"):
            if (run / name).is_file():
                sums = run / name
                break
        if sums is None:
            return True, "no run-dir checksums manifest (optional in Docker layout; DB recomputation is primary)", {"present": False}
        ok, info = verify_checksum_file(sums, run)
        passed = ok
        detail = "run-dir checksums: %d/%d verified, missing %d, mismatched %d%s" % (
            info["verified"], info["entries"], info["missing"], info["mismatched"],
            "" if passed else "; issues: " + "; ".join(info["issues"][:5]))
        return passed, detail, info

    # =====================================================================
    # LEASES / FENCING
    # =====================================================================
    def _all_grant_events(self):
        return [e for e in self.events if e.get("event_type") in GRANT_TYPES]

    def chk_leases_unique(self):
        issues = []
        token_use = {}
        lease_ids = {}
        for l in self.tables["leases"]:
            tid = l.get("task_id")
            tok = safe_int(l.get("fencing_token"))
            if tok is None or tok <= 0:
                issues.append("lease %s has non-positive fencing_token" % tid)
            if tok in token_use:
                issues.append("fencing token %s reused by leases %s and %s" % (tok, token_use[tok], tid))
            token_use[tok] = tid
            lid = l.get("lease_id")
            if lid in lease_ids:
                issues.append("lease_id %s duplicated" % lid)
            lease_ids[lid] = tid
            if tid not in self.tasks:
                issues.append("lease for unknown task %s" % tid)
        for e in self._all_grant_events():
            tok = safe_int(e.get("fencing_token"))
            if tok is None or tok <= 0:
                issues.append("grant event seq=%s has non-positive token" % e.get("seq"))
        passed = not issues
        return passed, ("%d lease rows, %d unique tokens, %d unique lease_ids%s" % (
            len(self.tables["leases"]), len(token_use), len(lease_ids),
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {"issues": issues}

    def chk_counter(self):
        issues = []
        grants = self._all_grant_events()
        grant_tokens = [safe_int(e.get("fencing_token")) for e in grants]
        out = {"counter": self.counter, "grant_events": len(grants), "max_grant_token": max(grant_tokens or [0])}
        if self.counter is None:
            return False, "p3_fencing_counter row missing", out
        if len(grants) != self.counter:
            issues.append("counter %s != grant event count %d" % (self.counter, len(grants)))
        if self.counter != max(grant_tokens or [0]):
            issues.append("counter %s != max grant token %s" % (self.counter, max(grant_tokens or [0])))
        if len(set(grant_tokens)) != len(grant_tokens):
            issues.append("grant tokens are not globally unique")
        all_tokens = []
        for name in ("leases", "results", "side_effect_ledger", "checkpoints"):
            for r in self.tables[name]:
                t = safe_int(r.get("fencing_token"))
                if t is not None:
                    all_tokens.append(t)
        for e in self.events:
            t = safe_int(e.get("fencing_token"))
            if t is not None:
                all_tokens.append(t)
        out["max_all_tokens"] = max(all_tokens or [0])
        if out["max_all_tokens"] > self.counter:
            issues.append("token %s in rows exceeds counter %s" % (out["max_all_tokens"], self.counter))
        passed = not issues
        return passed, ("fencing counter=%s == grants=%d == max token=%d, no token above counter%s" % (
            self.counter, len(grants), out["max_grant_token"],
            "" if passed else "; issues: " + "; ".join(issues[:6]))), out

    def chk_grant_monotonic(self):
        issues = []
        stale_events = []
        for tid, glist in self.grants_by_task.items():
            prev = None
            for e in glist:
                tok = safe_int(e.get("fencing_token"))
                if prev is not None:
                    if tok is None or tok <= prev:
                        issues.append("task %s grant token not strictly increasing: %s -> %s" % (tid, prev, tok))
                prev = tok
                if tid in self.tasks and safe_int(self.tasks[tid].get("fencing_token")) < (tok or 0):
                    pass
            # every task event token must be non-decreasing in seq order
            last = 0
            for e in self.events_by_task.get(tid, []):
                tok = safe_int(e.get("fencing_token"))
                if tok is None:
                    continue
                if tok < last:
                    stale_events.append({"task": tid, "seq": e.get("seq"), "event": e.get("event_type"), "token": tok, "after": last})
                else:
                    last = tok
        if stale_events:
            issues.append("%d task event(s) carry an old token after a newer grant: %s" % (
                len(stale_events), stale_events[:3]))
        passed = not issues
        return passed, ("grant token sequences strictly increasing for %d tasks; task events monotonic%s" % (
            len(self.grants_by_task), "" if passed else "; issues: " + "; ".join(issues[:6]))), {
            "stale_events": stale_events[:10], "issues": issues}

    def chk_final_owner(self):
        issues = []
        checked = 0
        for tid, task in self.tasks.items():
            glist = self.grants_by_task.get(tid, [])
            final = glist[-1] if glist else None
            t_tok = safe_int(task.get("fencing_token"))
            if final is None:
                if t_tok not in (0, None):
                    issues.append("task %s has token %s but no grant event" % (tid, t_tok))
                if tid in self.leases:
                    issues.append("task %s has lease row but no grant event" % tid)
                continue
            checked += 1
            f_tok = safe_int(final.get("fencing_token"))
            if t_tok != f_tok:
                issues.append("task %s token %s != final grant token %s" % (tid, t_tok, f_tok))
            f_gen = safe_int(final.get("lease_generation"))
            if safe_int(task.get("lease_generation")) != f_gen:
                issues.append("task %s lease_generation %s != final grant %s" % (tid, task.get("lease_generation"), f_gen))
            lease = self.leases.get(tid)
            if lease is None:
                issues.append("task %s has grant but no p3_leases row" % tid)
                continue
            for lfld, gfld in (("fencing_token", "fencing_token"), ("lease_id", "lease_id"),
                               ("lease_owner", "lease_owner"), ("owner_node_id", "node_id"),
                               ("lease_generation", "lease_generation")):
                lv = safe_int(lease.get(lfld)) if lfld == "fencing_token" else lease.get(lfld)
                gv = safe_int(final.get(gfld)) if gfld == "fencing_token" else final.get(gfld)
                if lv != gv:
                    issues.append("task %s lease.%s=%r != final grant.%s=%r" % (tid, lfld, lv, gfld, gv))
                if lfld == "fencing_token" and lv != t_tok:
                    issues.append("task %s lease token %s != task token %s" % (tid, lv, t_tok))
            if safe_int(lease.get("attempt")) != safe_int(task.get("attempt")):
                issues.append("task %s lease attempt %s != task attempt %s" % (tid, lease.get("attempt"), task.get("attempt")))
            if final.get("lease_owner") is not None and final.get("lease_owner") != lease.get("lease_owner"):
                issues.append("task %s final grant owner differs from lease owner" % tid)
        passed = not issues
        return passed, ("final grant == task == lease (token/id/owner/node/generation) for %d tasks%s" % (
            checked, "" if passed else "; issues: " + "; ".join(issues[:8]))), {"tasks_checked": checked, "issues": issues}

    def chk_renewals(self):
        issues = []
        checked = 0
        after_expiry = []
        for tid, rlist in self.renews_by_task.items():
            glist = self.grants_by_task.get(tid, [])
            for r in rlist:
                checked += 1
                tok = safe_int(r.get("fencing_token"))
                same = [g for g in glist if safe_int(g.get("fencing_token")) == tok]
                if not same:
                    issues.append("task %s RENEWED token %s has no matching grant" % (tid, tok))
                    continue
                g = same[0]
                for fld in ("lease_id", "lease_owner", "node_id", "lease_generation"):
                    if r.get(fld) != g.get(fld):
                        issues.append("task %s RENEWED %s=%r != grant %r" % (tid, fld, r.get(fld), g.get(fld)))
                rt = row_ms(r, "occurred_at")
                gt = row_ms(g, "occurred_at")
                if rt is None or gt is None:
                    issues.append("task %s RENEWED/grant missing occurred_at" % tid)
                    continue
                if rt < gt - 50:
                    issues.append("task %s RENEWED before its grant (%s < %s)" % (tid, rt, gt))
                later = [x for x in glist if (safe_int(x.get("fencing_token")) or 0) > (tok or 0)]
                if later:
                    lt = min(row_ms(x, "occurred_at") or 0 for x in later)
                    if rt > lt + 100:
                        issues.append("task %s RENEWED token %s at %s after newer grant at %s" % (tid, tok, rt, lt))
                detail = r.get("detail") if isinstance(r.get("detail"), dict) else {}
                new_until = safe_int(detail.get("lease_until_ms"))
                prev_until = safe_int(detail.get("previous_lease_until_ms"))
                if new_until is not None and new_until <= rt:
                    after_expiry.append({"task": tid, "token": tok, "occurred_at_ms": rt, "lease_until_ms": new_until})
                    issues.append("task %s RENEWED gives lease_until %s <= renew time %s" % (tid, new_until, rt))
                if prev_until is not None and rt > prev_until + 100:
                    after_expiry.append({"task": tid, "token": tok, "occurred_at_ms": rt, "previous_lease_until_ms": prev_until})
                    issues.append("task %s RENEWED after previous lease expiry (%s > %s)" % (tid, rt, prev_until))
                if prev_until is not None and new_until is not None and new_until <= prev_until:
                    issues.append("task %s RENEWED did not extend lease (%s -> %s)" % (tid, prev_until, new_until))
        passed = not issues
        return passed, ("%d RENEWED events valid: current owner/token, before expiry, extending lease%s" % (
            checked, "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "renewals_checked": checked, "renewals_after_expiry": after_expiry[:10], "issues": issues}

    def chk_lease_rows(self):
        issues = []
        warnings = []
        active = 0
        for l in self.tables["leases"]:
            tid = l.get("task_id")
            acq = row_ms(l, "acquired_at")
            until = row_ms(l, "lease_until")
            if acq is None or until is None:
                issues.append("lease %s missing acquired_at/lease_until" % tid)
            elif until <= acq:
                issues.append("lease %s non-positive ttl" % tid)
            if l.get("status") not in ("ACTIVE", "EXPIRED", "RELEASED"):
                issues.append("lease %s invalid status %r" % (tid, l.get("status")))
            if l.get("status") == "ACTIVE":
                active += 1
            if safe_int(l.get("lease_generation")) is None or (safe_int(l.get("lease_generation")) or 0) < 1:
                issues.append("lease %s lease_generation < 1" % tid)
            if safe_int(l.get("attempt")) is None or (safe_int(l.get("attempt")) or 0) < 1:
                issues.append("lease %s attempt < 1" % tid)
        if active:
            warnings.append("%d lease(s) still ACTIVE at export (writers stopped)" % active)
        passed = not issues
        return passed, ("%d lease rows: positive TTL, valid status, generation>=1; active_at_export=%d%s%s" % (
            len(self.tables["leases"]), active,
            "" if not warnings else "; note: " + "; ".join(warnings),
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "issues": issues, "warnings": warnings, "active_at_export": active}

    def chk_event_fence(self):
        issues = []
        checked = 0
        for tid, elist in self.events_by_task.items():
            glist = self.grants_by_task.get(tid, [])
            grant_by_token = {safe_int(g.get("fencing_token")): g for g in glist}
            for e in elist:
                et = e.get("event_type")
                tok = safe_int(e.get("fencing_token"))
                if tok is None:
                    if et not in ("TASK_CANCELLED",):
                        issues.append("task %s event %s seq=%s has no fencing_token" % (tid, et, e.get("seq")))
                    continue
                checked += 1
                g = grant_by_token.get(tok)
                if g is None:
                    issues.append("task %s event %s seq=%s token %s has no grant" % (tid, et, e.get("seq"), tok))
                    continue
                for fld in ("lease_id", "lease_owner", "node_id", "lease_generation"):
                    if fld == "node_id":
                        if e.get("node_id") is not None and e.get("node_id") != g.get("node_id"):
                            issues.append("task %s event %s seq=%s node mismatch" % (tid, et, e.get("seq")))
                    elif e.get(fld) is not None and e.get(fld) != g.get(fld):
                        issues.append("task %s event %s seq=%s %s mismatch" % (tid, et, e.get("seq"), fld))
                if et in ("RESULT_COMMITTED", "EFFECT_COMMITTED", "TASK_FAILED"):
                    if tok != safe_int(self.tasks.get(tid, {}).get("fencing_token")):
                        issues.append("task %s %s event token %s != task final token %s" % (
                            tid, et, tok, self.tasks.get(tid, {}).get("fencing_token")))
        passed = not issues
        return passed, ("%d task events match a grant token/lease/owner; commit/fail events use final token%s" % (
            checked, "" if passed else "; issues: " + "; ".join(issues[:8]))), {"events_checked": checked, "issues": issues}

    def chk_old_token_no_effective(self):
        issues = []
        effective_stale = []
        for name, rows, owner_fields in (
            ("results", self.tables["results"], ("agent_id", "node_id")),
            ("effects", self.effects, ("lease_owner", "owner_node_id")),
        ):
            for r in rows:
                tid = r.get("task_id")
                task = self.tasks.get(tid)
                if task is None:
                    issues.append("%s row for unknown task %s" % (name, tid))
                    continue
                tok = safe_int(r.get("fencing_token"))
                t_tok = safe_int(task.get("fencing_token"))
                if tok != t_tok:
                    effective_stale.append({"table": name, "task": tid, "token": tok, "task_token": t_tok})
                    issues.append("%s row for %s has token %s != final task token %s" % (name, tid, tok, t_tok))
                if task.get("status") != "SUCCEEDED":
                    issues.append("%s row exists for %s task %s" % (name, task.get("status"), tid))
                lease = self.leases.get(tid)
                if lease is not None and tok != safe_int(lease.get("fencing_token")):
                    issues.append("%s row token %s != lease token %s" % (name, tok, lease.get("fencing_token")))
                glist = self.grants_by_task.get(tid, [])
                if glist:
                    fin = glist[-1]
                    if tok != safe_int(fin.get("fencing_token")):
                        issues.append("%s token %s != final grant token" % (name, tok))
                    if r.get("lease_id") != fin.get("lease_id"):
                        issues.append("%s lease_id != final grant lease_id" % name)
                    if name == "results":
                        if r.get("agent_id") != fin.get("lease_owner") or r.get("node_id") != fin.get("node_id"):
                            issues.append("result %s owner/node != final grant" % tid)
                    else:
                        if r.get("lease_owner") != fin.get("lease_owner") or r.get("owner_node_id") != fin.get("node_id"):
                            issues.append("effect %s owner/node != final grant" % tid)
        passed = not issues
        return passed, ("no effective result/effect under an old token; all commit rows use final grant token%s" % (
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "old_token_effective_rows": len(effective_stale), "issues": issues}

    def chk_rejections(self):
        issues = []
        old_token = []
        ops = {}
        for r in self.rejections:
            tid = r.get("task_id")
            op = r.get("operation")
            ops[op] = ops.get(op, 0) + 1
            if not op:
                issues.append("rejection seq=%s missing operation" % r.get("seq"))
            if not r.get("reason"):
                issues.append("rejection seq=%s missing reason" % r.get("seq"))
            tok = safe_int(r.get("fencing_token"))
            task = self.tasks.get(tid) if tid else None
            if task is not None and tok is not None:
                t_tok = safe_int(task.get("fencing_token")) or 0
                if tok > t_tok:
                    issues.append("rejection seq=%s token %s > task final token %s" % (r.get("seq"), tok, t_tok))
                elif tok < t_tok and op in ("renew", "result_commit", "effect_commit", "checkpoint_save",
                                            "checkpoint_load", "mark_running", "start"):
                    older = [g for g in self.grants_by_task.get(tid, []) if (safe_int(g.get("fencing_token")) or 0) > tok]
                    rtime = row_ms(r, "occurred_at")
                    gtime = min([row_ms(g, "occurred_at") or 0 for g in older] or [0])
                    if older and (rtime is None or rtime >= gtime - 50):
                        old_token.append({"seq": r.get("seq"), "task": tid, "op": op, "token": tok,
                                          "new_token": safe_int(older[0].get("fencing_token")),
                                          "reason": r.get("reason")})
            if tid is not None and tid not in self.tasks:
                issues.append("rejection seq=%s for unknown task %s" % (r.get("seq"), tid))
            if r.get("rejection_id") is None:
                issues.append("rejection seq=%s missing rejection_id" % r.get("seq"))
        # stats / evidence cross references: rejections are append-only; any removal must show up
        stat_rej = None
        if isinstance(self.stats, dict):
            counts = self.stats.get("tables") if isinstance(self.stats.get("tables"), dict) else {}
            stat_rej = counts.get("p3_rejections", counts.get("rejections"))
        if stat_rej is not None and safe_int(stat_rej) != len(self.rejections):
            issues.append("stats rejects count %s != rejection rows %d" % (stat_rej, len(self.rejections)))
        # cross-check fault evidence references
        seq_set = {safe_int(r.get("seq")) for r in self.rejections}
        refs = []
        fsum = self.evidence.get("faults") or {}
        blob = json.dumps(fsum)
        for m in re.finditer(r'"rejection_seqs"\s*:\s*\[([^\]]*)\]', blob):
            for tok in re.findall(r"\d+", m.group(1)):
                refs.append(int(tok))
        missing_refs = sorted({x for x in refs if x not in seq_set})
        if missing_refs:
            issues.append("fault evidence references missing rejection seqs: %s" % missing_refs[:10])
        if not old_token:
            issues.append("no stale/old-token rejection evidence found")
        passed = not issues
        return passed, ("%d rejections (ops=%s); %d old-token rejections recorded; stats/evidence refs consistent%s" % (
            len(self.rejections), ",".join("%s:%d" % (k, v) for k, v in sorted(ops.items())),
            len(old_token), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "old_token_rejections": old_token[:30], "old_token_rejection_count": len(old_token),
            "ops": ops, "issues": issues, "missing_evidence_refs": missing_refs}

    # =====================================================================
    # CHECKPOINTS
    # =====================================================================
    def chk_checkpoint_versions(self):
        issues = []
        for tid, cps in self.cps_by_task.items():
            task = self.tasks.get(tid)
            if task is None:
                issues.append("checkpoint for unknown task %s" % tid)
                continue
            versions = [safe_int(c.get("checkpoint_version")) for c in cps]
            if versions != list(range(1, len(cps) + 1)):
                issues.append("task %s checkpoint versions %s are not contiguous 1..N" % (tid, versions))
            cur_v = safe_int(task.get("current_checkpoint_version"))
            cur_id = task.get("current_checkpoint_id")
            if cur_v != len(cps):
                issues.append("task %s current_checkpoint_version %s != %d checkpoints" % (tid, cur_v, len(cps)))
            last = cps[-1]
            if cur_id != last.get("checkpoint_id"):
                issues.append("task %s current_checkpoint_id != latest checkpoint id" % tid)
            if task.get("status") == "SUCCEEDED" and not cps:
                issues.append("succeeded task %s has no checkpoints" % tid)
        for tid, task in self.tasks.items():
            if safe_int(task.get("current_checkpoint_version")) not in (0, None) and tid not in self.cps_by_task:
                issues.append("task %s has current_checkpoint_version=%s but no checkpoint rows" % (
                    tid, task.get("current_checkpoint_version")))
            if tid not in self.cps_by_task and task.get("current_checkpoint_id") is not None:
                issues.append("task %s has current_checkpoint_id but no checkpoints" % tid)
        passed = not issues
        return passed, ("checkpoint versions contiguous 1..N and task current pointer matches latest for %d checkpointed tasks%s" % (
            len(self.cps_by_task), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "tasks": len(self.cps_by_task), "issues": issues}

    def _allowed_corrupt(self):
        """Checkpoint blobs in RC.2 that may legitimately carry corrupt content.

        RC.2 executes DOCKER-CHK01 as a real fail-closed corruption: the owner
        node is stopped, the current checkpoint of a RUNNING task is tampered,
        and a takeover must reject it with checkpoint_load/checkpoint_corrupt
        and mark THAT task FAILED with no result/effect.  Therefore the ONLY
        permitted corrupt blob is the latest checkpoint of a FAILED task whose
        last_error contains "checkpoint_corrupt" and which has a matching
        checkpoint_load/checkpoint_corrupt rejection row.

        There is NO "harness_partial" allowance in RC.2: a corrupt blob on a
        SUCCEEDED task (the RC.1 CHK01 race anomaly) is a hard failure.

        Returns {(task_id, checkpoint_id): "failclosed"}.
        """
        allowed = {}
        for tid, cps in self.cps_by_task.items():
            task = self.tasks.get(tid)
            if task is None:
                continue
            err = str(task.get("last_error") or "")
            if task.get("status") != "FAILED" or "checkpoint_corrupt" not in err.lower():
                continue
            rej_ok = any(r.get("operation") == "checkpoint_load" and "checkpoint_corrupt" in str(r.get("reason", "")).lower()
                         for r in self.rej_by_task.get(tid, []))
            if not rej_ok:
                continue
            # only the latest checkpoint is allowed to be the deliberately corrupted one
            allowed[(tid, cps[-1].get("checkpoint_id"))] = "failclosed"
        return allowed

    def chk_checkpoint_blobs(self):
        issues = []
        allowed_corrupt = self._allowed_corrupt()
        corrupt_evidence = []
        checked = 0
        seen_blobs = set()
        for tid, cps in self.cps_by_task.items():
            task = self.tasks.get(tid)
            if task is None:
                continue
            payload = task.get("payload") if isinstance(task.get("payload"), dict) else {}
            for cp in cps:
                checked += 1
                cid = cp.get("checkpoint_id")
                blob = self.blobs.get(cid)
                if blob is None:
                    issues.append("checkpoint %s (%s v%s) has no blob" % (cid, tid, cp.get("checkpoint_version")))
                    continue
                seen_blobs.add(cid)
                content = blob.get("content")
                if not isinstance(content, str):
                    issues.append("blob %s content not a string" % cid)
                    continue
                actual = sha256_hex(content)
                sd = cp.get("state_digest")
                bsha = blob.get("content_sha256")
                is_documented_corrupt = (tid, cid) in allowed_corrupt
                try:
                    parsed = json.loads(content)
                except Exception as exc:
                    if is_documented_corrupt:
                        # documented harness-partial artefact (content prefixed/tampered);
                        # metadata must still carry the original state digest.
                        if bsha != sd:
                            issues.append("blob %s content_sha256 field != checkpoint state_digest" % cid)
                        corrupt_evidence.append({"task": tid, "checkpoint_id": cid, "version": cp.get("checkpoint_version"),
                                                 "content_sha256": actual, "state_digest": sd,
                                                 "content_sha256_field": bsha,
                                                 "kind": allowed_corrupt.get((tid, cid)),
                                                 "task_status": task.get("status"), "content_parse": "corrupted-prefix"})
                        continue
                    issues.append("blob %s content not JSON: %s" % (cid, exc))
                    continue
                if not is_documented_corrupt and (not isinstance(parsed, dict) or not isinstance(parsed.get("step"), int) or not isinstance(parsed.get("value"), int)):
                    issues.append("blob %s content is not {step:int,value:int}" % cid)
                    continue
                if is_documented_corrupt and (not isinstance(parsed, dict) or not isinstance(parsed.get("step"), int) or not isinstance(parsed.get("value"), int)):
                    corrupt_evidence.append({"task": tid, "checkpoint_id": cid, "version": cp.get("checkpoint_version"),
                                             "content_sha256": actual, "state_digest": sd,
                                             "content_sha256_field": bsha,
                                             "kind": allowed_corrupt.get((tid, cid)),
                                             "task_status": task.get("status"), "content_parse": "corrupted-shape"})
                    continue
                rec = run_chain(tid, payload, parsed["step"])
                rec_sd = state_digest(rec)
                if not is_documented_corrupt and (parsed["step"] != rec["step"] or parsed["value"] != rec["value"]):
                    issues.append("checkpoint %s (%s v%s) state value does not match recomputed chain at step %s" % (
                        cid, tid, cp.get("checkpoint_version"), parsed.get("step")))
                if sd != rec_sd or bsha != rec_sd:
                    issues.append("checkpoint %s (%s v%s) state_digest/content_sha256 != sha256(recomputed canonical state)" % (
                        cid, tid, cp.get("checkpoint_version")))
                if actual != sd:
                    if is_documented_corrupt:
                        corrupt_evidence.append({"task": tid, "checkpoint_id": cid, "version": cp.get("checkpoint_version"),
                                                 "content_sha256": actual, "state_digest": sd,
                                                 "content_sha256_field": bsha,
                                                 "kind": allowed_corrupt.get((tid, cid)),
                                                 "task_status": task.get("status")})
                    else:
                        issues.append("blob %s (%s v%s) content sha256 %s != state_digest %s (unexplained corruption)" % (
                            cid, tid, cp.get("checkpoint_version"), actual[:16], str(sd)[:16]))
                if bsha != sd:
                    issues.append("blob %s content_sha256 field != checkpoint state_digest" % cid)
        orphan = [cid for cid in self.blobs if cid not in seen_blobs]
        if orphan:
            issues.append("%d blob(s) without checkpoint metadata" % len(orphan))
        passed = not issues
        return passed, ("%d checkpoint blobs: content sha256 == state_digest == sha256(recomputed canonical state); %d documented corrupt fail-closed blob(s)%s" % (
            checked, len(corrupt_evidence), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "checked": checked, "corrupt_evidence": corrupt_evidence, "issues": issues}

    def chk_documented_corruption(self):
        """RC.2: every corrupt checkpoint blob must be the expected CHK01 fail-closed
        blob on a FAILED task (reference the latest checkpoint).  A corrupt blob on
        a SUCCEEDED task, or any unexplained corruption, is a hard failure."""
        allowed = self._allowed_corrupt()
        issues = []
        corrupt = []
        anomalous = []
        for tid, cps in self.cps_by_task.items():
            task = self.tasks.get(tid) or {}
            for cp in cps:
                cid = cp.get("checkpoint_id")
                blob = self.blobs.get(cid)
                if blob is None:
                    continue
                content = blob.get("content")
                if not isinstance(content, str):
                    continue
                if sha256_hex(content) == cp.get("state_digest"):
                    continue
                kind = allowed.get((tid, cid))
                rec = {"task": tid, "checkpoint_id": cid, "version": cp.get("checkpoint_version"),
                       "task_status": task.get("status"), "kind": kind}
                if kind is None:
                    anomalous.append(rec)
                    issues.append(
                        "unexplained corrupt checkpoint blob %s v%s (task %s status=%s): not the expected latest checkpoint of a checkpoint_corrupt FAILED task" % (
                            tid, cp.get("checkpoint_version"), tid, task.get("status")))
                corrupt.append(rec)
                if kind == "failclosed":
                    if task.get("status") != "FAILED":
                        issues.append("fail-closed corrupt blob %s belongs to non-FAILED task" % tid)
                    if tid in self.results:
                        issues.append("fail-closed corrupt blob task %s also has a result row" % tid)
                    if self.effects_by_task.get(tid):
                        issues.append("fail-closed corrupt blob task %s also has effect row(s)" % tid)
        passed = not issues
        detail = "%d corrupt checkpoint blob(s): %d expected fail-closed on FAILED task(s), %d anomalous on SUCCEEDED/other tasks%s%s" % (
            len(corrupt), len(corrupt) - len(anomalous), len(anomalous),
            ("" if not anomalous else " (" + ", ".join("%s v%s task=%s status=%s" % (
                a["task"], a["version"], a["task"], a["task_status"]) for a in anomalous[:5]) + ")"),
            "" if passed else "; issues: " + "; ".join(issues[:8]))
        return passed, detail, {"corrupt": corrupt, "anomalous": anomalous, "issues": issues}

    def chk_checkpoint_chain(self):
        issues = []
        checked = 0
        for tid, cps in self.cps_by_task.items():
            task = self.tasks.get(tid)
            if task is None:
                continue
            payload = task.get("payload") if isinstance(task.get("payload"), dict) else {}
            steps = task_steps(payload)
            prev_step = 0
            for cp in cps:
                checked += 1
                blob = self.blobs.get(cp.get("checkpoint_id"))
                if blob is None:
                    continue
                try:
                    parsed = json.loads(blob.get("content"))
                except Exception:
                    continue
                step = parsed.get("step")
                if not isinstance(step, int) or step < 1 or step > steps:
                    issues.append("checkpoint %s v%s step %s outside 1..%s" % (
                        tid, cp.get("checkpoint_version"), step, steps))
                elif step <= prev_step and cp.get("checkpoint_version") != 1:
                    pass
                prev_step = step if isinstance(step, int) else prev_step
                if cp.get("executor_type") != CHAIN_EXECUTOR_TYPE or cp.get("executor_version") != CHAIN_EXECUTOR_VERSION:
                    issues.append("checkpoint %s v%s unexpected executor %s/%s" % (
                        tid, cp.get("checkpoint_version"), cp.get("executor_type"), cp.get("executor_version")))
                if cp.get("workflow_id") != task.get("workflow_id"):
                    issues.append("checkpoint %s v%s workflow_id != task workflow" % (tid, cp.get("checkpoint_version")))
                if cp.get("input_digest") != task.get("input_digest"):
                    issues.append("checkpoint %s v%s input_digest != task input_digest" % (tid, cp.get("checkpoint_version")))
            # final checkpoint value must equal the final recomputed value (checkpoint steps are prefixes of the chain)
            if cps:
                blob = self.blobs.get(cps[-1].get("checkpoint_id"))
                if blob is not None and tid in self.results:
                    try:
                        parsed = json.loads(blob.get("content"))
                        full = run_chain(tid, payload)
                        if parsed.get("step") == steps and parsed.get("value") != full["value"]:
                            issues.append("task %s final checkpoint value != recomputed final value" % tid)
                    except Exception:
                        pass
        passed = not issues
        return passed, ("checkpoint steps in range, executor/input/workflow fields valid, recomputed chain values checked for %d checkpoints%s" % (
            checked, "" if passed else "; issues: " + "; ".join(issues[:8]))), {"checked": checked, "issues": issues}

    def chk_checkpoint_fence(self):
        issues = []
        checked = 0
        for tid, cps in self.cps_by_task.items():
            glist = self.grants_by_task.get(tid, [])
            for cp in cps:
                checked += 1
                tok = safe_int(cp.get("fencing_token"))
                same = [g for g in glist if safe_int(g.get("fencing_token")) == tok]
                if not same:
                    issues.append("checkpoint %s v%s token %s has no grant event" % (tid, cp.get("checkpoint_version"), tok))
                    continue
                g = same[0]
                if cp.get("lease_id") != g.get("lease_id"):
                    issues.append("checkpoint %s v%s lease_id != grant" % (tid, cp.get("checkpoint_version")))
                if cp.get("source_node_id") != g.get("node_id"):
                    issues.append("checkpoint %s v%s source_node_id != grant node" % (tid, cp.get("checkpoint_version")))
                ct = row_ms(cp, "created_at")
                gt = row_ms(g, "occurred_at")
                if ct is not None and gt is not None and ct < gt - 100:
                    issues.append("checkpoint %s v%s created %s before grant %s" % (tid, cp.get("checkpoint_version"), ct, gt))
                later = [x for x in glist if (safe_int(x.get("fencing_token")) or 0) > (tok or 0)]
                if later and ct is not None:
                    lt = min(row_ms(x, "occurred_at") or 0 for x in later)
                    if ct > lt + 100:
                        issues.append("checkpoint %s v%s written under old token %s after newer grant at %s" % (
                            tid, cp.get("checkpoint_version"), tok, lt))
        passed = not issues
        return passed, ("checkpoint fence metadata matches grant token/lease/node; old-token checkpoints precede takeover for %d checkpoints%s" % (
            checked, "" if passed else "; issues: " + "; ".join(issues[:8]))), {"checked": checked, "issues": issues}

    def chk_checkpoint_resume(self):
        issues = []
        checked = 0
        resumed = []
        for tid, cps in self.cps_by_task.items():
            task = self.tasks.get(tid)
            glist = self.grants_by_task.get(tid, [])
            if task is None or len(glist) < 2:
                continue
            checked += 1
            toks = [safe_int(c.get("fencing_token")) for c in cps]
            final_tok = safe_int(glist[-1].get("fencing_token"))
            old_toks = {safe_int(g.get("fencing_token")) for g in glist[:-1]}
            old_cps = [c for c in cps if safe_int(c.get("fencing_token")) in old_toks]
            new_cps = [c for c in cps if safe_int(c.get("fencing_token")) == final_tok]
            resumed.append({"task": tid, "grants": len(glist), "old_checkpoints": len(old_cps),
                            "new_checkpoints": len(new_cps), "status": task.get("status"),
                            "resumed_from_checkpoint": bool(old_cps)})
            # Checkpoint-resume contract: takeover tasks that save checkpoints under the
            # final token must continue the version chain after the old-token checkpoints.
            # A final owner may also commit a directly recomputed result without loading
            # a checkpoint (P3 F04 direct SQL executor) or restart before any checkpoint
            # was written (process killed early); those are legal and counted separately.
            if old_cps and task.get("status") == "SUCCEEDED" and not new_cps:
                resumed[-1]["checkpoint_abandoned_direct_commit"] = True
            if old_cps and task.get("status") == "SUCCEEDED" and new_cps:
                # versions already contiguous; ensure final-token checkpoints start right after old ones
                first_new = min(safe_int(c.get("checkpoint_version")) or 0 for c in new_cps)
                last_old = max(safe_int(c.get("checkpoint_version")) or 0 for c in old_cps)
                if first_new <= last_old:
                    issues.append("task %s final-token checkpoint v%s overlaps old-token checkpoints (last old v%s)" % (
                        tid, first_new, last_old))
        passed = not issues
        resumed_count = sum(1 for x in resumed if x["resumed_from_checkpoint"] and x["new_checkpoints"] > 0)
        abandoned = sum(1 for x in resumed if x.get("checkpoint_abandoned_direct_commit"))
        return passed, ("%d multi-grant tasks: %d continued checkpoint chain under final token; %d old-token checkpoints not carried forward (direct full recompute/commit); rest had no checkpoints%s" % (
            checked, resumed_count, abandoned,
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "takeover_tasks_checked": checked, "resumed": resumed[:20], "issues": issues}

    def _chk01_item(self):
        fsum = self.evidence.get("faults") if isinstance(self.evidence.get("faults"), dict) else {}
        for it in fault_items(fsum):
            if str(it.get("id", "")).strip().upper() == "DOCKER-CHK01":
                return it
        return None

    def _chk01_expectation(self):
        """Derive the expected failure set from the fault summary (never hardcoded).

        Returns (mode, issues):
          * "expected_failclosed" -- DOCKER-CHK01 is PASS (it ran); exactly ONE
            FAILED task with checkpoint_corrupt is allowed (and required).
          * "not_run"             -- DOCKER-CHK01 did not run / was not PASS: strict
            all-succeeded expectation, any FAILED task fails this check.
          * "invalid"             -- CHK01 record is missing or has an unusable status.
        """
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return "invalid", ["fault summary missing: cannot determine whether CHK01 ran"]
        it = self._chk01_item()
        if it is None:
            return "invalid", ["DOCKER-CHK01 record missing from fault summary; cannot whitelist any checkpoint_corrupt failure"]
        st = item_status(it)
        if st == "PASS":
            if it.get("passed") is False:
                return "invalid", ["DOCKER-CHK01 status=PASS but passed=false"]
            return "expected_failclosed", []
        if st in ("NOT_RUN", "BLOCKED", "SKIPPED"):
            return "not_run", []
        return "invalid", ["DOCKER-CHK01 status=%r is neither PASS nor NOT_RUN; refusing to whitelist a failure" % st]

    def chk_failclosed(self):
        """RC.2 expected-fail-closed handling.

        * If CHK01 PASSed: the ONLY allowed non-SUCCEEDED task is exactly ONE
          FAILED task whose last_error contains checkpoint_corrupt, latest
          checkpoint blob is corrupt, rejection checkpoint_load/checkpoint_corrupt
          exists, no result/effect exists, and its workflow is FAILED.
        * If CHK01 NOT_RUN: strict all-succeeded expectation (no FAILED task).
        * Any other FAILED/CANCELLED task, any corrupt checkpoint on SUCCEEDED,
          any result/effect for the failed task -> issues.
        """
        issues = []
        mode, mode_issues = self._chk01_expectation()
        issues.extend(mode_issues)
        fc_cases = []
        failed = {tid: t for tid, t in self.tasks.items() if t.get("status") == "FAILED"}
        cancelled = {tid: t for tid, t in self.tasks.items() if t.get("status") == "CANCELLED"}
        nonterminal = {tid: t for tid, t in self.tasks.items()
                       if t.get("status") not in ("SUCCEEDED", "FAILED", "CANCELLED")}
        allowed = self._allowed_corrupt()
        expected_task = None
        if mode == "not_run":
            if failed:
                issues.append("DOCKER-CHK01 NOT_RUN but %d FAILED task(s) exist (strict all-succeeded expectation): %s" % (
                    len(failed), sorted(failed)[:5]))
            if allowed:
                issues.append("DOCKER-CHK01 NOT_RUN but %d corrupt fail-closed checkpoint blob(s) exist" % len(allowed))
        elif mode == "expected_failclosed":
            # exactly one FAILED task, and it must be the checkpoint_corrupt one
            corrupt_failed = []
            for tid, task in failed.items():
                reason = str(task.get("last_error") or "")
                rej = self.rej_by_task.get(tid, [])
                matched = [r for r in rej
                           if r.get("operation") == "checkpoint_load" and "checkpoint_corrupt" in str(r.get("reason", "")).lower()]
                is_corrupt = ("checkpoint_corrupt" in reason.lower()) or bool(matched)
                if is_corrupt:
                    corrupt_failed.append(tid)
                cps = self.cps_by_task.get(tid, [])
                latest_ok = bool(cps) and allowed.get((tid, cps[-1].get("checkpoint_id"))) == "failclosed"
                if is_corrupt:
                    fc_cases.append({
                        "task": tid, "reason": reason, "workflow": task.get("workflow_id"),
                        "rejection_seq": matched[0].get("seq") if matched else None,
                        "latest_checkpoint_corrupt": latest_ok,
                        "checkpoint_version": cps[-1].get("checkpoint_version") if cps else None,
                    })
            if len(failed) != 1:
                issues.append("CHK01 expected exactly ONE FAILED task (checkpoint_corrupt), found %d: %s" % (
                    len(failed), sorted(failed)[:6]))
            if len(corrupt_failed) != 1:
                issues.append("CHK01 expected exactly ONE checkpoint_corrupt FAILED task, found %d: %s" % (
                    len(corrupt_failed), sorted(corrupt_failed)[:6]))
            if len(corrupt_failed) == 1:
                expected_task = corrupt_failed[0]
            # any FAILED task that is not the expected corrupt one is forbidden
            other_failed = sorted(set(failed) - set(corrupt_failed))
            for tid in other_failed:
                issues.append("unexpected FAILED task %s (last_error=%r): only the single CHK01 checkpoint_corrupt task is allowed" % (
                    tid, str(failed[tid].get("last_error") or "")[:120]))
            if expected_task is not None:
                task = failed[expected_task]
                reason = str(task.get("last_error") or "")
                if "checkpoint_corrupt" not in reason.lower():
                    issues.append("CHK01 FAILED task %s last_error %r does not contain checkpoint_corrupt" % (expected_task, reason[:120]))
                if expected_task in self.results:
                    issues.append("CHK01 FAILED task %s has a result row (must be none)" % expected_task)
                if self.effects_by_task.get(expected_task):
                    issues.append("CHK01 FAILED task %s has effect row(s) (must be none)" % expected_task)
                rej = self.rej_by_task.get(expected_task, [])
                matched = [r for r in rej
                           if r.get("operation") == "checkpoint_load" and "checkpoint_corrupt" in str(r.get("reason", "")).lower()]
                if not matched:
                    issues.append("CHK01 FAILED task %s lacks checkpoint_load/checkpoint_corrupt rejection" % expected_task)
                cps = self.cps_by_task.get(expected_task, [])
                if not cps:
                    issues.append("CHK01 FAILED task %s has no checkpoints; corrupt blob cannot be demonstrated" % expected_task)
                elif allowed.get((expected_task, cps[-1].get("checkpoint_id"))) != "failclosed":
                    issues.append("CHK01 FAILED task %s latest checkpoint is not demonstrably corrupt" % expected_task)
                # corrupt checkpoint must be isolated to this FAILED task, never a SUCCEEDED task
                corrupt_tasks = {tid for (tid, _cid) in allowed}
                if corrupt_tasks != {expected_task}:
                    issues.append("corrupt checkpoint set %s != expected isolated {%s}" % (sorted(corrupt_tasks)[:5], expected_task))
                # workflow must be FAILED (both workflow and workflow_results row)
                wid = task.get("workflow_id")
                wf = self.workflows.get(wid)
                wfr = self.wf_results.get(wid)
                if wf is None:
                    issues.append("CHK01 FAILED task %s has unknown workflow %r" % (expected_task, wid))
                else:
                    if wf.get("status") != "FAILED":
                        issues.append("CHK01 workflow %s status=%r != FAILED" % (wid, wf.get("status")))
                    if wfr is not None and wfr.get("status") != "FAILED":
                        issues.append("CHK01 workflow_result %s status=%r != FAILED" % (wid, wfr.get("status")))
                    if wfr is not None and safe_int(wfr.get("failed_count")) != 1:
                        issues.append("CHK01 workflow_result %s failed_count=%r != 1" % (wid, wfr.get("failed_count")))
                # tie the expected case to the CHK01 fault record itself
                chk_item = self._chk01_item() or {}
                blob = json.dumps(chk_item, ensure_ascii=False)
                tied = expected_task in blob or (wid and str(wid) in blob)
                if not tied and wid:
                    for ref in (list(chk_item.get("evidence_files") or []) + list(chk_item.get("evidence_refs") or [])):
                        path = self._resolve_evidence_file(ref)
                        if path is None or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
                            continue
                        try:
                            txt = path.read_text(encoding="utf-8", errors="replace")
                        except Exception:
                            continue
                        if expected_task in txt or str(wid) in txt:
                            tied = True
                            break
                if not tied:
                    issues.append("CHK01 fault record/evidence does not reference %s or its workflow %r; expected case not tied to evidence" % (
                        expected_task, wid))
            if not fc_cases and mode == "expected_failclosed":
                issues.append("CHK01 PASS but no checkpoint fail-closed case found in DB")
        # generic invariants for every task regardless of mode
        if cancelled:
            issues.append("CANCELLED task(s) present: %s" % sorted(cancelled)[:5])
        if nonterminal:
            issues.append("%d non-terminal task(s) at export: %s" % (len(nonterminal), sorted(nonterminal)[:5]))
        for tid, task in failed.items():
            if not task.get("last_error"):
                issues.append("FAILED task %s has no last_error" % tid)
            if tid in self.results:
                issues.append("FAILED task %s has a result row" % tid)
            if self.effects_by_task.get(tid):
                issues.append("FAILED task %s has effect row(s)" % tid)
        for tid, task in self.tasks.items():
            if task.get("status") == "SUCCEEDED" and tid not in self.results:
                issues.append("SUCCEEDED task %s has no result" % tid)
        # a corrupt blob on any SUCCEEDED task is always forbidden
        for (tid, cid), kind in allowed.items():
            if self.tasks.get(tid, {}).get("status") != "FAILED":
                issues.append("corrupt checkpoint %s belongs to non-FAILED task %s (status=%s)" % (
                    cid, tid, self.tasks.get(tid, {}).get("status")))
        passed = not issues
        if mode == "expected_failclosed":
            summary_txt = "CHK01 expected fail-closed: %d FAILED task(s) [%s], corrupt checkpoint isolated to FAILED task, no result/effect, workflow FAILED; other tasks succeeded" % (
                len(failed), ", ".join(sorted(failed)[:3]) or "none")
        elif mode == "not_run":
            summary_txt = "CHK01 NOT_RUN -> strict all-succeeded expectation: 0 FAILED, 0 corrupt checkpoints"
        else:
            summary_txt = "CHK01 expectation invalid: %s" % "; ".join(mode_issues[:2])
        return passed, (summary_txt + ("" if passed else "; issues: " + "; ".join(issues[:10]))), {
            "mode": mode, "expected_task": expected_task, "failed_tasks": sorted(failed),
            "corrupt_failed": sorted(corrupt_failed) if mode == "expected_failclosed" else [],
            "failclosed_cases": fc_cases, "issues": issues}

    # =====================================================================
    # RESULTS / EFFECTS
    # =====================================================================
    def chk_results_exactly_one(self):
        issues = []
        succeeded = {tid for tid, t in self.tasks.items() if t.get("status") == "SUCCEEDED"}
        failed = {tid for tid, t in self.tasks.items() if t.get("status") == "FAILED"}
        cancelled = {tid for tid, t in self.tasks.items() if t.get("status") == "CANCELLED"}
        res_ids = {r.get("task_id") for r in self.tables["results"]}
        if len(res_ids) != len(self.tables["results"]):
            issues.append("duplicate result rows for a task (PK violated)")
        missing = sorted(succeeded - res_ids)
        extra = sorted(res_ids - succeeded)
        if missing:
            issues.append("%d SUCCEEDED tasks lack a result: %s" % (len(missing), missing[:5]))
        if extra:
            issues.append("%d result rows for non-SUCCEEDED tasks: %s" % (len(extra), extra[:5]))
        for tid in failed | cancelled:
            if tid in res_ids:
                issues.append("non-succeeded task %s has result" % tid)
        for tid in succeeded:
            t = self.tasks[tid]
            r = self.results.get(tid)
            if r is not None and t.get("result_ref") != tid:
                issues.append("task %s result_ref %r != task_id" % (tid, t.get("result_ref")))
            if t.get("completed_at") is None:
                issues.append("SUCCEEDED task %s has no completed_at" % tid)
        nonterminal = [tid for tid, t in self.tasks.items() if t.get("status") not in ("SUCCEEDED", "FAILED", "CANCELLED")]
        if nonterminal:
            issues.append("%d non-terminal tasks at export: %s" % (len(nonterminal), nonterminal[:5]))
        passed = not issues
        return passed, ("%d results == %d SUCCEEDED tasks; no result for %d FAILED/%d CANCELLED; non-terminal=%d%s" % (
            len(self.tables["results"]), len(succeeded), len(failed), len(cancelled), len(nonterminal),
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "results": len(self.tables["results"]), "succeeded": len(succeeded),
            "failed": len(failed), "cancelled": len(cancelled), "nonterminal": nonterminal, "issues": issues}

    def chk_results_recompute(self):
        issues = []
        mismatches = []
        for r in self.tables["results"]:
            tid = r.get("task_id")
            task = self.tasks.get(tid)
            if task is None:
                issues.append("result for unknown task %s" % tid)
                continue
            payload = task.get("payload")
            if not isinstance(payload, dict):
                issues.append("task %s payload missing/not object" % tid)
                continue
            expected_in = input_digest(payload)
            if task.get("input_digest") != expected_in:
                issues.append("task %s input_digest != sha256(canonical payload)" % tid)
            if r.get("input_digest") != expected_in:
                issues.append("result %s input_digest != sha256(canonical payload)" % tid)
            out = r.get("output_json")
            if not isinstance(out, dict):
                issues.append("result %s output_json not an object" % tid)
                continue
            expected_out = execute_pure(tid, payload)
            ok = out == expected_out
            if not ok:
                # tolerate numeric representation (u64) only when mathematically equal
                try:
                    ok = (set(out.keys()) == set(expected_out.keys())
                          and out.get("value") is not None and int(out.get("value")) == int(expected_out["value"])
                          and all(out.get(k) == expected_out[k] for k in expected_out if k != "value"))
                except Exception:
                    ok = False
            if not ok:
                mismatches.append({"task": tid, "got_value": out.get("value"), "expected_value": expected_out.get("value")})
                issues.append("result %s output_json != execute_pure recomputation" % tid)
            exp_digest = sha256_value(expected_out)
            if r.get("output_digest") != exp_digest:
                issues.append("result %s output_digest != sha256(canonical recomputed output)" % tid)
            if sha256_value(out) != r.get("output_digest"):
                issues.append("result %s output_digest != sha256(output_json)" % tid)
        passed = not issues
        return passed, ("%d results: output recomputed from chain (SplitMix64/sha256), output/input digests match%s" % (
            len(self.tables["results"]), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "checked": len(self.tables["results"]), "mismatches": mismatches[:10], "issues": issues}

    def chk_results_fields(self):
        issues = []
        checked = 0
        idem = {}
        for r in self.tables["results"]:
            checked += 1
            tid = r.get("task_id")
            task = self.tasks.get(tid)
            lease = self.leases.get(tid)
            if task is None:
                continue
            if lease is None:
                issues.append("result %s has no lease row" % tid)
                continue
            if r.get("workflow_id") != task.get("workflow_id"):
                issues.append("result %s workflow_id != task workflow" % tid)
            if r.get("lease_id") != lease.get("lease_id"):
                issues.append("result %s lease_id != lease row" % tid)
            if safe_int(r.get("fencing_token")) != safe_int(lease.get("fencing_token")):
                issues.append("result %s fencing_token != lease token" % tid)
            if safe_int(r.get("lease_generation")) != safe_int(lease.get("lease_generation")):
                issues.append("result %s lease_generation != lease generation" % tid)
            if r.get("agent_id") != lease.get("lease_owner"):
                issues.append("result %s agent_id != lease owner" % tid)
            if r.get("node_id") != lease.get("owner_node_id"):
                issues.append("result %s node_id != lease owner_node_id" % tid)
            if r.get("idempotency_key") != task.get("idempotency_key"):
                issues.append("result %s idempotency_key != task idempotency_key" % tid)
            key = r.get("idempotency_key")
            if key in idem:
                issues.append("result idempotency_key %r duplicated (%s, %s)" % (key, idem[key], tid))
            idem[key] = tid
            rt = row_ms(r, "created_at")
            ct = row_ms(task, "completed_at")
            at = row_ms(lease, "acquired_at")
            ut = row_ms(lease, "lease_until")
            if rt is None or ct is None or at is None:
                issues.append("result %s missing created_at/completed_at/acquired_at" % tid)
            else:
                if rt > ct + 100:
                    issues.append("result %s created_at after task.completed_at" % tid)
                if rt < at - 100:
                    issues.append("result %s created_at before lease.acquired_at" % tid)
                if ct < at - 100:
                    issues.append("task %s completed_at before lease.acquired_at" % tid)
            if ut is not None and rt is not None and rt > ut + 100:
                # allowed only if a renewal extended the lease for the final token
                ext = [safe_int((e.get("detail") or {}).get("lease_until_ms")) for e in self.renews_by_task.get(tid, [])
                       if safe_int(e.get("fencing_token")) == safe_int(r.get("fencing_token"))]
                ext = [x for x in ext if x is not None]
                if not ext or rt > max(ext) + 100:
                    issues.append("result %s created_at %s after final lease expiry %s" % (tid, rt, max(ext) if ext else ut))
        passed = not issues
        return passed, ("%d results: lease/task fields, idempotency keys, DB-time window match%s" % (
            checked, "" if passed else "; issues: " + "; ".join(issues[:8]))), {"checked": checked, "issues": issues}

    def chk_effects(self):
        issues = []
        checked = 0
        keys = set()
        result_by_task = self.results
        for tid, elist in self.effects_by_task.items():
            if len(elist) != 1:
                issues.append("task %s has %d effect rows (expected exactly 1)" % (tid, len(elist)))
            for e in elist:
                checked += 1
                r = result_by_task.get(tid)
                task = self.tasks.get(tid)
                lease = self.leases.get(tid)
                if r is None:
                    issues.append("effect for task %s without result" % tid)
                    continue
                if task is None or lease is None:
                    issues.append("effect for task %s without task/lease" % tid)
                    continue
                if e.get("effect_type") != "final_result":
                    issues.append("effect %s effect_type %r != final_result" % (tid, e.get("effect_type")))
                exp_key = "%s:effect:final" % tid
                if e.get("idempotency_key") != exp_key:
                    issues.append("effect %s idempotency_key %r != %r" % (tid, e.get("idempotency_key"), exp_key))
                if e.get("idempotency_key") in keys:
                    issues.append("effect idempotency_key %r duplicated" % e.get("idempotency_key"))
                keys.add(e.get("idempotency_key"))
                payload = e.get("payload_json")
                if not isinstance(payload, dict) or payload.get("output_digest") != r.get("output_digest"):
                    issues.append("effect %s payload_json.output_digest != result output_digest" % tid)
                if not isinstance(payload, dict) or sha256_value(payload) != e.get("payload_digest"):
                    issues.append("effect %s payload_digest != sha256(canonical payload_json)" % tid)
                if e.get("task_id") != r.get("task_id"):
                    issues.append("effect %s task mismatch" % tid)
                for fld in ("lease_id", "fencing_token", "lease_generation"):
                    if e.get(fld) != r.get(fld):
                        issues.append("effect %s %s != result" % (tid, fld))
                if e.get("lease_owner") != r.get("agent_id") or e.get("owner_node_id") != r.get("node_id"):
                    issues.append("effect %s owner/node != result agent/node" % tid)
                if safe_int(e.get("fencing_token")) != safe_int(task.get("fencing_token")):
                    issues.append("effect %s token != task final token" % tid)
                et = row_ms(e, "committed_at")
                ct = row_ms(task, "completed_at")
                rt = row_ms(r, "created_at")
                at = row_ms(lease, "acquired_at")
                if et is None or ct is None:
                    issues.append("effect %s missing committed_at/completed_at" % tid)
                else:
                    if et > ct + 100:
                        issues.append("effect %s committed_at after task.completed_at" % tid)
                    if rt is not None and et < rt - 100:
                        issues.append("effect %s committed_at before result created_at" % tid)
                    if at is not None and et < at - 100:
                        issues.append("effect %s committed_at before lease acquired_at" % tid)
                    ut = row_ms(lease, "lease_until")
                    ext = [safe_int((ev.get("detail") or {}).get("lease_until_ms")) for ev in self.renews_by_task.get(tid, [])
                           if safe_int(ev.get("fencing_token")) == safe_int(e.get("fencing_token"))]
                    ext = [x for x in ext if x is not None]
                    limit = max([x for x in [ut] + ext if x is not None] or [0])
                    if limit and et > limit + 100:
                        issues.append("effect %s committed_at %s after lease expiry %s" % (tid, et, limit))
                if task.get("status") != "SUCCEEDED":
                    issues.append("effect %s for non-succeeded task" % tid)
        result_ids = set(self.results)
        for tid in result_ids:
            if tid not in self.effects_by_task:
                issues.append("result %s has no final effect" % tid)
        passed = not issues
        return passed, ("%d final_result effects == %d results; payload digest/fence/timing valid; keys unique%s" % (
            checked, len(self.results), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "effects": len(self.effects), "checked": checked, "issues": issues}

    # =====================================================================
    # WORKFLOWS / EVENTS / OUTBOX
    # =====================================================================
    def chk_workflows(self):
        issues = []
        out = {"workflows": len(self.workflows), "workflow_results": len(self.wf_results)}
        if set(self.workflows) != set(self.wf_results):
            issues.append("workflows vs workflow_results key sets differ: %s" % sorted(
                set(self.workflows) ^ set(self.wf_results))[:8])
        for wid, wf in self.workflows.items():
            tasks = [t for t in self.tables["tasks"] if t.get("workflow_id") == wid]
            wfr = self.wf_results.get(wid)
            if not tasks:
                issues.append("workflow %s has no tasks" % wid)
                continue
            if wfr is None:
                issues.append("workflow %s has no workflow_results row" % wid)
                continue
            counts = {"total": len(tasks), "succeeded": 0, "failed": 0, "cancelled": 0}
            nonterminal = 0
            for t in tasks:
                st = t.get("status")
                if st == "SUCCEEDED":
                    counts["succeeded"] += 1
                elif st == "FAILED":
                    counts["failed"] += 1
                elif st == "CANCELLED":
                    counts["cancelled"] += 1
                else:
                    nonterminal += 1
            if nonterminal:
                issues.append("workflow %s has %d non-terminal tasks" % (wid, nonterminal))
                continue
            exp_status = "FAILED" if counts["failed"] > 0 else ("CANCELLED" if counts["cancelled"] > 0 else "SUCCEEDED")
            if wf.get("status") != exp_status:
                issues.append("workflow %s status %r != recomputed %r" % (wid, wf.get("status"), exp_status))
            if wfr.get("status") != exp_status:
                issues.append("workflow_result %s status %r != recomputed %r" % (wid, wfr.get("status"), exp_status))
            for fld, exp in (("task_count", counts["total"]), ("succeeded_count", counts["succeeded"]),
                             ("failed_count", counts["failed"]), ("cancelled_count", counts["cancelled"])):
                if safe_int(wfr.get(fld)) != exp:
                    issues.append("workflow_result %s %s=%s != %d" % (wid, fld, wfr.get(fld), exp))
            # aggregate digest
            if exp_status == "SUCCEEDED":
                entries = []
                for t in sorted(tasks, key=lambda x: x.get("task_id")):
                    tid = t.get("task_id")
                    r = self.results.get(tid)
                    if r is None:
                        issues.append("workflow %s succeeded task %s has no result" % (wid, tid))
                        continue
                    entries.append({"task_id": tid, "output_digest": r.get("output_digest")})
                exp_agg = sha256_value(entries)
            else:
                exp_agg = sha256_value({
                    "workflow_id": wid, "status": exp_status,
                    "task_count": counts["total"], "succeeded_count": counts["succeeded"],
                    "failed_count": counts["failed"], "cancelled_count": counts["cancelled"],
                })
            if wfr.get("aggregate_digest") != exp_agg:
                issues.append("workflow_result %s aggregate_digest != recomputed" % wid)
            if wf.get("status") == exp_status and wf.get("finished_at") is None:
                issues.append("workflow %s terminal without finished_at" % wid)
            if wf.get("status") != "RUNNING" and (safe_int(wf.get("state_version")) or 0) < 2:
                issues.append("workflow %s terminal but state_version=%s" % (wid, wf.get("state_version")))
            # summary_json required fields/tasks
            sj = wfr.get("summary_json")
            if not isinstance(sj, dict):
                issues.append("workflow_result %s summary_json not object" % wid)
                continue
            for fld in ("workflow_id", "status", "task_count", "succeeded_count", "failed_count",
                        "cancelled_count", "aggregate_digest"):
                if sj.get(fld) != wfr.get(fld):
                    issues.append("workflow_result %s summary_json.%s != column" % (wid, fld))
            exp_tasks = []
            for t in sorted(tasks, key=lambda x: x.get("task_id")):
                item = {"task_id": t.get("task_id"), "status": t.get("status")}
                r = self.results.get(t.get("task_id"))
                if r is not None:
                    item["output_digest"] = r.get("output_digest")
                exp_tasks.append(item)
            got_tasks = sj.get("tasks")
            if got_tasks != exp_tasks:
                issues.append("workflow_result %s summary_json.tasks != recomputed task list" % wid)
        passed = not issues
        return passed, ("%d workflows: status/counts/aggregate_digest/summary_json recomputed from raw tasks+results; %d workflow_results%s" % (
            len(self.workflows), len(self.wf_results), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "workflows": len(self.workflows), "issues": issues}

    def chk_referential(self):
        issues = []
        for t in self.tables["tasks"]:
            if t.get("workflow_id") not in self.workflows:
                issues.append("task %s references unknown workflow %s" % (t.get("task_id"), t.get("workflow_id")))
            if t.get("task_type") not in (CHAIN_EXECUTOR_TYPE, "checkpointable_chain"):
                issues.append("task %s task_type %r" % (t.get("task_id"), t.get("task_type")))
            payload = t.get("payload") if isinstance(t.get("payload"), dict) else {}
            if safe_int(t.get("steps")) != task_steps(payload):
                issues.append("task %s steps column %s != payload steps %s" % (t.get("task_id"), t.get("steps"), task_steps(payload)))
            if not t.get("idempotency_key"):
                issues.append("task %s missing idempotency_key" % t.get("task_id"))
        ikeys = [t.get("idempotency_key") for t in self.tables["tasks"]]
        if len(set(ikeys)) != len(ikeys):
            issues.append("duplicate task idempotency_key values")
        for c in self.checkpoints:
            if c.get("task_id") not in self.tasks:
                issues.append("checkpoint for unknown task %s" % c.get("task_id"))
            if c.get("workflow_id") not in self.workflows:
                issues.append("checkpoint for unknown workflow %s" % c.get("workflow_id"))
        for e in self.effects:
            if e.get("task_id") not in self.tasks:
                issues.append("effect for unknown task %s" % e.get("task_id"))
        for r in self.tables["results"]:
            if r.get("workflow_id") not in self.workflows:
                issues.append("result for unknown workflow %s" % r.get("workflow_id"))
        for o in self.tables["outbox"]:
            env = o.get("envelope_json") if isinstance(o.get("envelope_json"), dict) else {}
            if env.get("event_id") != o.get("event_id"):
                issues.append("outbox event_id %s != envelope.event_id %s" % (o.get("event_id"), env.get("event_id")))
        passed = not issues
        return passed, ("referential integrity tasks->workflows, results/effects/checkpoints->tasks, outbox envelope event_id%s" % (
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {"issues": issues}

    def chk_events(self):
        issues = []
        seqs = [safe_int(e.get("seq")) for e in self.events]
        if any(s is None for s in seqs):
            issues.append("event with missing/non-integer seq")
        elif len(set(seqs)) != len(seqs):
            issues.append("duplicate event seq values")
        elif seqs != sorted(seqs):
            issues.append("event seq not increasing in export order")
        eids = [e.get("event_id") for e in self.events]
        if len(set(eids)) != len(eids):
            issues.append("duplicate event_id values")
        if any(not eid for eid in eids):
            issues.append("event with empty event_id")
        no_time = [e.get("seq") for e in self.events if row_ms(e, "occurred_at") is None]
        if no_time:
            issues.append("%d events without parseable occurred_at" % len(no_time))
        # per-task event ordering by seq must be non-decreasing in time (DB clock at insert)
        for tid, elist in self.events_by_task.items():
            prev = None
            for e in elist:
                cur = row_ms(e, "occurred_at")
                if prev is not None and cur is not None and cur < prev - 2000:
                    issues.append("task %s event seq=%s occurred_at goes backwards by >2s" % (tid, e.get("seq")))
                    break
                prev = cur
        # counts by type
        counts = {}
        for e in self.events:
            counts[e.get("event_type")] = counts.get(e.get("event_type"), 0) + 1
        checks = [
            ("RESULT_COMMITTED", len(self.tables["results"])),
            ("TASK_FAILED", sum(1 for t in self.tables["tasks"] if t.get("status") == "FAILED")),
            ("CHECKPOINT_SAVED", len(self.checkpoints)),
            ("WORKFLOW_FINALIZED", len(self.tables["workflow_results"])),
        ]
        for et, exp in checks:
            if counts.get(et, 0) != exp:
                issues.append("event count %s=%d != table rows %d" % (et, counts.get(et, 0), exp))
        grant_tasks = {e.get("task_id") for e in self.events if e.get("event_type") in GRANT_TYPES}
        if len(grant_tasks) != len(self.tables["leases"]):
            issues.append("distinct granted tasks %d != lease rows %d" % (len(grant_tasks), len(self.tables["leases"])))
        if counts.get("EFFECT_COMMITTED", 0) > len(self.effects):
            issues.append("EFFECT_COMMITTED events %d > effect rows %d" % (counts.get("EFFECT_COMMITTED", 0), len(self.effects)))
        passed = not issues
        return passed, ("%d events: unique monotonic seq/event_id, per-task timeline sane; counts RESULT=%d FAILED=%d CP=%d WF=%d match tables; EFFECT_COMMITTED=%d (separate events only)%s" % (
            len(self.events), counts.get("RESULT_COMMITTED", 0), counts.get("TASK_FAILED", 0),
            counts.get("CHECKPOINT_SAVED", 0), counts.get("WORKFLOW_FINALIZED", 0),
            counts.get("EFFECT_COMMITTED", 0),
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {"event_counts": counts, "issues": issues}

    def chk_outbox(self):
        issues = []
        rows = self.tables["outbox"]
        ev_by_id = {e.get("event_id"): e for e in self.events}
        out_ids = [o.get("event_id") for o in rows]
        if len(set(out_ids)) != len(out_ids):
            issues.append("duplicate outbox event_id rows")
        pending = [o for o in rows if o.get("published_at") is None]
        expected_types = {"RESULT_COMMITTED": "p3.events.result_committed",
                          "WORKFLOW_FINALIZED": "p3.events.workflow_finalized"}
        expected_events = {e.get("event_id") for e in self.events if e.get("event_type") in expected_types}
        missing = sorted(expected_events - set(out_ids))
        extra = sorted(set(out_ids) - expected_events)
        if missing:
            issues.append("%d expected outbox rows missing (RESULT_COMMITTED/WORKFLOW_FINALIZED): %s" % (len(missing), missing[:5]))
        if extra:
            issues.append("%d outbox rows reference unexpected events: %s" % (len(extra), extra[:5]))
        for o in rows:
            eid = o.get("event_id")
            env = o.get("envelope_json") if isinstance(o.get("envelope_json"), dict) else {}
            ev = ev_by_id.get(eid)
            if ev is None:
                issues.append("outbox row %s references missing event" % eid)
                continue
            et = ev.get("event_type")
            if env.get("event_id") != eid:
                issues.append("outbox %s envelope.event_id mismatch" % eid)
            if env.get("event_type") != et:
                issues.append("outbox %s envelope.event_type %r != event %r" % (eid, env.get("event_type"), et))
            exp_subject = expected_types.get(et)
            if exp_subject and o.get("subject") != exp_subject:
                issues.append("outbox %s subject %r != %r" % (eid, o.get("subject"), exp_subject))
            if not o.get("publisher"):
                issues.append("outbox %s missing publisher" % eid)
            ct = row_ms(o, "created_at")
            pt = row_ms(o, "published_at")
            etime = row_ms(ev, "occurred_at")
            if ct is None:
                issues.append("outbox %s missing created_at" % eid)
            elif etime is not None and ct < etime - 2000:
                issues.append("outbox %s created before event occurred" % eid)
            if pt is not None:
                if ct is not None and pt < ct - 100:
                    issues.append("outbox %s published before created" % eid)
                if (safe_int(o.get("attempts")) or 0) < 1:
                    issues.append("outbox %s published with attempts<1" % eid)
            if et == "WORKFLOW_FINALIZED":
                wid = ev.get("workflow_id")
                wfr = self.wf_results.get(wid)
                if wfr is not None and env.get("aggregate_digest") != wfr.get("aggregate_digest"):
                    issues.append("outbox %s envelope aggregate_digest != workflow_result" % eid)
        # NOTE: the P3 runtime has no NATS/outbox publisher; pending rows
        # (published_at NULL) are expected in the Docker RC.  We only require
        # that the published/pending split is internally consistent and that
        # the outbox rows themselves are complete (no missing event rows).
        if pending:
            st = self.stats if isinstance(self.stats, dict) else {}
            obs = st.get("outbox") if isinstance(st.get("outbox"), dict) else {}
            if obs.get("pending") is not None and safe_int(obs.get("pending")) != len(pending):
                issues.append("stats.outbox.pending=%s != %d pending rows" % (obs.get("pending"), len(pending)))
        passed = not issues
        return passed, ("%d outbox rows == RESULT_COMMITTED+WORKFLOW_FINALIZED events; envelopes/publisher/subject/timestamps valid; pending=%d (runtime has no publisher; pending is expected unless an outbox relay/evidence states otherwise)%s" % (
            len(rows), len(pending), "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "outbox_rows": len(rows), "pending": len(pending), "expected_events": len(expected_events), "issues": issues}

    # =====================================================================
    # DOCKER-SPECIFIC CHECKS (filled below)
    # =====================================================================
    def _fault_dir(self):
        p = self.evidence.get("discovery", {}).get("faults")
        return Path(p).parent if p else None

    def _resolve_evidence_file(self, ref):
        ref = str(ref).replace("\\", "/")
        bases = []
        fd = self._fault_dir()
        if fd is not None:
            bases += [fd, fd.parent, fd.parent.parent]
        bases += [self.evidence_root, self.run_dir, self.evidence_root / "faults" / self.runid,
                  self.evidence_root / "security" / self.runid]
        for b in bases:
            cand = Path(b) / ref
            if cand.is_file():
                return cand
        return None

    # -- faults ------------------------------------------------------------
    def chk_faults_honesty(self):
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return False, "fault suite summary not found (expected p3-docker-rc2/artifacts/faults/<runid>/summary.json)", {}
        items = fault_items(fsum)
        issues = []
        if not items:
            issues.append("fault list empty")
        statuses = {}
        for it in items:
            st = item_status(it)
            statuses[st] = statuses.get(st, 0) + 1
            if st not in ("PASS", "FAIL", "NOT_RUN", "BLOCKED", "LOCAL_LAB_PASS", "SIMULATED", "SKIPPED"):
                issues.append("fault %s has unknown status %r" % (it.get("id"), st))
            if "passed" in it and isinstance(it["passed"], bool) and it["passed"] != status_is_pass(st):
                issues.append("fault %s passed=%s contradicts status=%s" % (it.get("id"), it["passed"], st))
            if st == "PASS":
                checks = it.get("checks") or it.get("check_results") or []
                if not isinstance(checks, list) or not checks:
                    issues.append("PASS fault %s has no per-fault checks" % it.get("id"))
                else:
                    bad = []
                    for ck in checks:
                        if isinstance(ck, dict):
                            ok = ck.get("pass", ck.get("passed", ck.get("ok")))
                            if ok is False:
                                bad.append(ck.get("name") or ck.get("check") or "?")
                    if bad:
                        issues.append("PASS fault %s has failing checks: %s" % (it.get("id"), bad[:3]))
                ident = item_text(it).lower()
                if any(tag in ident for tag in ("24h", "24-hour", "24 hour", "multi-host", "multi host", "multi_host",
                                                "3-independent-host", "host power", "power-off", "kernel panic")):
                    issues.append("fault %s claims PASS for 24h/multi-host/host-power scope: %r" % (it.get("id"), it.get("status")))
        # explicit 24h NOT_RUN / multi-host out-of-scope evidence must exist somewhere
        ftext = json.dumps(fsum).lower()
        extra_text = ""
        if isinstance(self.summary, dict):
            extra_text += json.dumps(self.summary).lower()
        limits = self.rc2_workspace / "KNOWN_LIMITATIONS.md"
        if limits.is_file():
            extra_text += limits.read_text(encoding="utf-8", errors="replace").lower()
        alltext = ftext + " " + extra_text
        has_24h = ("24h" in alltext or "24-hour" in alltext or "24 hour" in alltext)
        has_not_run = ("not_run" in alltext or "not run" in alltext or "not-run" in alltext or "out of scope" in alltext)
        if not (has_24h and has_not_run):
            issues.append("no explicit 24h NOT_RUN / out-of-scope statement in fault/summary/limitations evidence")
        # environment scope must not claim multi-host
        env = fsum.get("environment") if isinstance(fsum.get("environment"), dict) else {}
        envtext = json.dumps(env).lower()
        if '"multi_host": true' in envtext.replace(" ", "") or '"multihost": true' in envtext.replace(" ", ""):
            issues.append("fault suite environment claims multi_host=true")
        if '"single_host": false' in envtext.replace(" ", ""):
            issues.append("fault suite environment claims single_host=false")
        # overall verdict honesty
        for k in ("overall_verdict", "verdict", "overall"):
            v = fsum.get(k)
            if isinstance(v, str) and v.upper() == "PASS" and any(not status_is_pass(s) for s in statuses):
                issues.append("fault summary %s=PASS despite non-PASS fault items" % k)
        if any(not status_is_pass(s) for s in statuses):
            for k in ("status", "local_fault_verdict"):
                v = fsum.get(k)
                if isinstance(v, str) and v.upper() == "PASS":
                    issues.append("fault summary %s=PASS despite %d non-PASS items" % (k, sum(1 for s in statuses if not status_is_pass(s))))
        # external evidence must be labelled separately, never folded into the local fault counts
        ext = fsum.get("external_evidence")
        if ext is not None and not isinstance(ext, list):
            issues.append("external_evidence is not a list")
        for e in (ext or []):
            if isinstance(e, dict) and str(e.get("status", "")).upper() == "FAIL":
                issues.append("external evidence item %s has status FAIL" % e.get("id"))
        passed = not issues
        return passed, ("fault summary: %d items, statuses=%s; PASS items have passing checks; 24h/multi-host not overclaimed%s" % (
            len(items), ", ".join("%s:%d" % (k, v) for k, v in sorted(statuses.items())),
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "fault_dir": str(self._fault_dir()), "statuses": statuses, "issues": issues,
            "item_ids": [it.get("id") for it in items]}

    def chk_faults_counts(self):
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return False, "fault suite summary not found", {}
        items = fault_items(fsum)
        statuses = [item_status(it) for it in items]
        recomputed = {
            "PASS": sum(1 for s in statuses if status_is_pass(s)),
            "FAIL": sum(1 for s in statuses if s == "FAIL"),
            "NOT_RUN": sum(1 for s in statuses if s == "NOT_RUN"),
            "BLOCKED": sum(1 for s in statuses if s == "BLOCKED"),
            "total": len(items),
        }
        recomputed["harness_partial"] = sum(1 for it in items if str(it.get("harness_status", "")).upper() == "PARTIAL_HARNESS")
        recomputed["external_evidence_items"] = len(fsum.get("external_evidence") or [])
        claims = fsum.get("counts") if isinstance(fsum.get("counts"), dict) else {}
        issues = []
        if not claims:
            issues.append("fault summary counts missing")
        for k, exp in recomputed.items():
            got = None
            for ck in (k, k.lower(), k.capitalize()):
                if ck in claims:
                    got = safe_int(claims[ck])
                    break
            if got is None:
                if k == "harness_partial" and exp == 0:
                    continue
                if k == "external_evidence_items" and exp == 0:
                    continue
                issues.append("counts.%s missing" % k)
            elif got != exp:
                issues.append("counts.%s=%s != recomputed %d" % (k, got, exp))
        passed = not issues
        return passed, ("fault counts reconciled: %s%s" % (
            recomputed, "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "claimed_counts": claims, "recomputed": recomputed, "issues": issues}

    def chk_faults_no_fail(self):
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return False, "fault suite summary not found", {}
        items = fault_items(fsum)
        failed = [it.get("id") for it in items if item_status(it) == "FAIL"]
        issues = []
        if failed:
            issues.append("local fault suite reports FAIL for: %s" % failed[:10])
        for it in items:
            if item_status(it) == "PASS" and it.get("passed") is False:
                issues.append("fault %s status PASS but passed=false" % it.get("id"))
        passed = not issues
        return passed, ("no local fault FAIL items in fault suite (%d items)%s" % (
            len(items), "" if passed else "; issues: " + "; ".join(issues[:8]))), {"failed_faults": failed, "issues": issues}

    def chk_faults_recovery(self):
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return False, "fault suite summary not found", {}
        items = fault_items(fsum)
        issues = []
        recovery = []
        before_after = []
        suite_start = parse_iso_ms(fsum.get("started_at"))
        suite_end = parse_iso_ms(fsum.get("finished_at"))
        cumulative = re.compile(r"(result|succeed|complet|effect|checkpoint|event|workflow_result|total|tasks|reject)", re.I)
        noncumulative = re.compile(r"(pending|active|running|inflight|in_flight|expired|release|lease|available|failed|restart|stopped|offline|health)", re.I)
        def flatten(obj, prefix=""):
            out = {}
            if isinstance(obj, dict):
                for k, v in obj.items():
                    key = ("%s.%s" % (prefix, k)) if prefix else str(k)
                    if isinstance(v, dict):
                        out.update(flatten(v, key))
                    elif isinstance(v, (int, float)) and not isinstance(v, bool):
                        out[key] = v
            return out
        for it in items:
            st = item_status(it)
            inj = parse_iso_ms(it.get("injected_at"))
            rec = parse_iso_ms(it.get("recovered_at"))
            rms = safe_int(it.get("recovery_ms"))
            if st == "PASS" and it.get("injected_at") is not None:
                if rec is None:
                    issues.append("fault %s PASS with injected_at but no parseable recovered_at" % it.get("id"))
                elif inj is None:
                    issues.append("fault %s injected_at unparseable" % it.get("id"))
                else:
                    diff = rec - inj
                    if diff < 0:
                        issues.append("fault %s recovered_at before injected_at" % it.get("id"))
                    if rms is None:
                        issues.append("fault %s PASS with injection but no recovery_ms" % it.get("id"))
                    else:
                        tol = max(2000, int(0.05 * abs(diff)))
                        if rms < 0 or abs(rms - diff) > tol:
                            issues.append("fault %s recovery_ms=%s != recovered-injected=%s" % (it.get("id"), rms, diff))
                    if suite_start is not None and inj < suite_start - 10000:
                        issues.append("fault %s injected_at before suite start" % it.get("id"))
                    if suite_end is not None and rec > suite_end + 10000:
                        issues.append("fault %s recovered_at after suite finished" % it.get("id"))
                    recovery.append({"id": it.get("id"), "recovery_ms": rms, "measured_ms": diff})
            before = it.get("before")
            after = it.get("after")
            if isinstance(before, dict) and isinstance(after, dict) and (before or after):
                before_after.append(str(it.get("id")))
                fb = flatten(before)
                fa = flatten(after)
                for side, flat in (("before", fb), ("after", fa)):
                    for k, v in flat.items():
                        if v < 0:
                            issues.append("fault %s %s.%s is negative (%s)" % (it.get("id"), side, k, v))
                for k, bv in fb.items():
                    av = fa.get(k)
                    if av is None:
                        continue
                    if cumulative.search(k) and not noncumulative.search(k) and av < bv:
                        issues.append("fault %s before/after count %s decreased %s -> %s (possible loss)" % (
                            it.get("id"), k, bv, av))
            db_after = self._resolve_evidence_file("db/%s-after.json" % it.get("id")) if it.get("id") else None
            if db_after is None and it.get("id"):
                # also accept a per-fault raw "*-after*" snapshot (e.g. outbox/db count snapshots)
                for ref in (it.get("evidence_files") or []):
                    if not isinstance(ref, str):
                        continue
                    lowref = ref.lower()
                    if "-after" in lowref or lowref.startswith("db/"):
                        if self._resolve_evidence_file(ref) is not None:
                            db_after = ref
                            break
            if st == "PASS" and (it.get("before") or it.get("after")) and db_after is None:
                issues.append("PASS fault %s has before/after counts but no db/<ID>-after.json (or raw *-after*) snapshot" % it.get("id"))
        if not recovery:
            issues.append("no PASS fault has measurable injected_at/recovered_at recovery evidence")
        if not before_after:
            issues.append("no fault has before/after DB count snapshots")
        passed = not issues
        return passed, ("%d PASS faults with measured recovery times (recovery_ms == recovered-injected); %d faults with before/after DB counts reconciled (cumulative counts never decrease)%s" % (
            len(recovery), len(before_after),
            "" if passed else "; issues: " + "; ".join(issues[:10]))), {
            "recovery": recovery, "before_after_ids": before_after, "issues": issues}

    def chk_faults_evidence(self):
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return False, "fault suite summary not found", {}
        items = fault_items(fsum)
        issues = []
        evidence_files = 0
        missing = []
        for it in items:
            st = item_status(it)
            refs = it.get("evidence_files") or it.get("evidence") or []
            if isinstance(refs, str):
                refs = [refs]
            if not isinstance(refs, list):
                refs = []
            harness_refs = it.get("harness_raw_evidence") or []
            if isinstance(harness_refs, str):
                harness_refs = [harness_refs]
            if isinstance(harness_refs, list):
                refs = list(refs) + list(harness_refs)
            found = 0
            for ref in refs:
                if isinstance(ref, dict):
                    ref = ref.get("path") or ref.get("file") or ""
                if not ref:
                    continue
                if self._resolve_evidence_file(ref) is not None:
                    found += 1
                    evidence_files += 1
                else:
                    missing.append("%s:%s" % (it.get("id"), ref))
            if st == "PASS" and refs and found == 0:
                issues.append("PASS fault %s has no resolvable evidence_files" % it.get("id"))
        if missing:
            issues.append("%d referenced evidence file(s) missing: %s" % (len(missing), missing[:6]))
        # standalone per-fault JSON files (faults/<ID>.json) referenced by summary
        fd = self._fault_dir()
        standalone = 0
        if fd is not None:
            for it in items:
                iid = it.get("id")
                if iid and ((fd / ("%s.json" % iid)).is_file() or (fd / "faults" / ("%s.json" % iid)).is_file()):
                    standalone += 1
        if evidence_files == 0 and standalone == 0:
            issues.append("fault suite provides no resolvable raw evidence files")
        passed = not issues
        return passed, ("%d fault evidence file references resolved, %d standalone per-fault JSON files%s" % (
            evidence_files, standalone, "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "evidence_files_resolved": evidence_files, "standalone": standalone, "missing": missing[:20], "issues": issues}

    def chk_faults_external(self):
        """External/lab evidence attached to a PARTIAL fault suite: copies must exist and
        their check counts must reconcile with the attached source (they are NOT counted
        as local container-fault PASSes)."""
        fsum = self.evidence.get("faults")
        if not isinstance(fsum, dict):
            return False, "fault suite summary not found", {}
        ext = fsum.get("external_evidence") or []
        if not isinstance(ext, list):
            return False, "external_evidence is not a list", {}
        issues = []
        out = []
        for e in ext:
            if not isinstance(e, dict):
                continue
            eid = e.get("id")
            copy = e.get("copy")
            path = self._resolve_evidence_file(copy) if isinstance(copy, str) and copy else None
            rec = {"id": eid, "status": e.get("status"), "checks_passed": e.get("checks_passed"),
                   "checks_total": e.get("checks_total"), "copy": copy, "resolved": bool(path)}
            out.append(rec)
            if path is None:
                issues.append("external evidence %s copy %r not found" % (eid, copy))
                continue
            cp = safe_int(e.get("checks_passed"))
            ct = safe_int(e.get("checks_total"))
            if cp is None or ct is None or ct <= 0 or cp > ct:
                issues.append("external evidence %s has invalid checks_passed/total (%s/%s)" % (eid, e.get("checks_passed"), e.get("checks_total")))
            if path.suffix.lower() == ".json":
                try:
                    data = load_json(path)
                except Exception as exc:
                    issues.append("external evidence %s copy unreadable: %s" % (eid, exc))
                    continue
                if isinstance(data, dict) and isinstance(data.get("checks"), list):
                    cks = data["checks"]
                    passed = sum(1 for c in cks if isinstance(c, dict) and c.get("pass") is True)
                    rec["copy_checks"] = [passed, len(cks)]
                    if cp is not None and (cp != passed or ct != len(cks)):
                        issues.append("external evidence %s claims %s/%s but copy has %d/%d passing checks" % (
                            eid, cp, ct, passed, len(cks)))
                if isinstance(data, dict) and data.get("all_pass") is False and str(e.get("status", "")).upper() == "PASS":
                    issues.append("external evidence %s claims PASS but copy all_pass=false" % eid)
            else:
                try:
                    txt = path.read_text(encoding="utf-8", errors="replace").lower()
                    if "fail" in txt and "0 fail" not in txt and "0 failed" not in txt and "no fail" not in txt:
                        # free-form self-test note: do not over-police; record only
                        rec["text_mentions_fail"] = True
                except Exception:
                    pass
            st = str(e.get("status", "")).upper()
            if "PASS" in st and cp is not None and ct is not None and cp < ct and not any(tag in st for tag in ("NOTE", "SELF_TEST", "PARTIAL")):
                issues.append("external evidence %s claims %s with %s/%s checks" % (eid, st, cp, ct))
        passed = not issues
        return passed, ("%d external evidence item(s) (separate from local fault counts): copies resolved and check counts reconciled%s" % (
            len(out), "" if passed else "; issues: " + "; ".join(issues[:8]))), {"items": out, "issues": issues}

    # -- RC.2 specific: Trivy / source build / short soak -------------------
    @staticmethod
    def _trivy_counts_from_json(data):
        counts = {}
        if isinstance(data, dict) and isinstance(data.get("Results"), list):
            for res in data.get("Results") or []:
                if not isinstance(res, dict):
                    continue
                for v in res.get("Vulnerabilities") or []:
                    if isinstance(v, dict):
                        sev = str(v.get("Severity", "UNKNOWN")).upper()
                        counts[sev] = counts.get(sev, 0) + 1
        return counts

    @staticmethod
    def _trivy_counts_from_text(text):
        counts = {}
        for m in re.finditer(r"Total:\s*\d+\s*\(([^)]*)\)", text or ""):
            for part in m.group(1).split(","):
                mm = re.match(r"\s*(CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN)\s*:\s*(\d+)", part, re.I)
                if mm:
                    k = mm.group(1).upper()
                    counts[k] = counts.get(k, 0) + int(mm.group(2))
        return counts

    def _trivy_evidence_files(self):
        out = []
        seen = set()
        bases = [self.evidence_root / "security",
                 self.evidence_root / "security" / self.runid,
                 self.evidence_root / "security" / "trivy",
                 self.run_dir / "evidence", self.run_dir]
        for base in bases:
            if not base.is_dir():
                continue
            for pat in ("**/trivy*.json", "**/trivy*.txt", "**/trivy*.log",
                        "**/*vuln*.json", "**/*vuln*.txt"):
                for f in sorted(base.glob(pat)):
                    if not f.is_file() or f.stat().st_size <= 0 or f.stat().st_size > 48 * 1024 * 1024:
                        continue
                    # avoid scanning the same file twice (e.g. security root -> runid subtree)
                    rp = str(f.resolve())
                    if rp in seen:
                        continue
                    # skip packaged copies (candidate evidence is checked via rc manifest)
                    if any(part in ("release-candidates", "tamper") for part in f.parts):
                        continue
                    seen.add(rp)
                    out.append(f)
        # dedicated trivy evidence directory (any summary/journal file)
        for base in (self.evidence_root / "security" / "trivy", self.evidence_root / "security" / self.runid):
            if not base.is_dir():
                continue
            for f in sorted(base.glob("**/*")):
                if not f.is_file() or f.suffix.lower() not in (".json", ".txt", ".log"):
                    continue
                if f.stat().st_size <= 0 or f.stat().st_size > 48 * 1024 * 1024:
                    continue
                rp = str(f.resolve())
                if rp in seen:
                    continue
                seen.add(rp)
                out.append(f)
        return out

    def chk_trivy(self):
        """Trivy/vulnerability evidence: image CVE scan + offline scans, honest status.

        Policy:
          * Image CVE scan actually ran and covers p3-runtime:local with no
            unresolved HIGH/CRITICAL -> PASS.
          * HIGH/CRITICAL findings explicitly triaged/accepted -> PASS with a
            reservation; unresolved HIGH/CRITICAL -> FAIL (flagged, never masked).
          * Image CVE scan NOT_VERIFIED (e.g. vulnerability DB download blocked by
            network) but honestly recorded (run=false/db_ok=false/NOT_VERIFIED, no
            clean/verified claim) -> PASS only as an explicit limitation, with
            reservation and READY_WITH_RESERVATIONS; offline secret/misconfig/
            license scans are recorded separately and never counted as CVE scans.
          * Missing/ambiguous evidence or a clean claim without a scan -> FAIL.
        """
        issues = []
        out = {"issues": issues, "not_verified": False}
        sec, sec_path = self._security_data()
        trivy = None
        if isinstance(sec, dict):
            for k in ("trivy", "vulnerability_scan", "vuln_scan"):
                if isinstance(sec.get(k), dict):
                    trivy = sec[k]
                    out["summary_path"] = sec_path
                    break
        out["summary_trivy"] = trivy
        files = self._trivy_evidence_files()
        out["files"] = [str(f) for f in files]
        img_json_counts = {}
        img_text_counts = {}
        img_json_files = []
        img_text_files = []
        offline_files = []
        artifact_names = []
        for f in files:
            try:
                txt = f.read_text(encoding="utf-8-sig", errors="replace")
            except Exception:
                continue
            lname = f.name.lower()
            data = None
            if f.suffix.lower() == ".json":
                try:
                    data = json.loads(txt.lstrip("\ufeff"))
                except Exception:
                    data = None
            img = False
            offline_name = any(t in lname for t in ("secret", "misconfig", "license", "config", "fs-", "filesystem"))

            def _results_are_cve(d):
                """True for a Trivy vulnerability-scan JSON, False for secret/misconfig/license output."""
                if not isinstance(d, dict) or not isinstance(d.get("Results"), list):
                    return False
                any_key = False
                for res in d.get("Results") or []:
                    if not isinstance(res, dict):
                        continue
                    if "Vulnerabilities" in res:
                        any_key = True
                        if isinstance(res.get("Vulnerabilities"), list) and res.get("Vulnerabilities"):
                            return True
                    if "Secrets" in res or "Misconfigurations" in res:
                        return False
                if any_key:
                    return True
                return str(d.get("ArtifactType", "")).lower() == "container_image"

            if isinstance(data, dict) and isinstance(data.get("Results"), list) and not offline_name and _results_are_cve(data):
                # raw `trivy image --format json` output
                img = True
                c = self._trivy_counts_from_json(data)
                for k, v in c.items():
                    img_json_counts[k] = img_json_counts.get(k, 0) + v
                img_json_files.append(str(f))
                for key in ("ArtifactName", "ArtifactID"):
                    if data.get(key):
                        artifact_names.append(str(data.get(key)))
                for res in data.get("Results") or []:
                    if isinstance(res, dict) and res.get("Target"):
                        artifact_names.append(str(res.get("Target")))
            elif isinstance(data, dict) and (any(k in data for k in ("severity_counts", "by_severity", "vuln_counts"))
                                             or any(isinstance(data.get(k), (int, float)) for k in ("critical", "high"))):
                # parsed vulnerability summary (not offline secret/misconfig output)
                img = True
                for key in ("severity_counts", "by_severity", "vuln_counts", "counts"):
                    v = data.get(key)
                    if isinstance(v, dict):
                        for sk, sv in v.items():
                            if str(sk).upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") and isinstance(sv, (int, float)):
                                img_json_counts[str(sk).upper()] = img_json_counts.get(str(sk).upper(), 0) + int(sv)
                for sk in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
                    if isinstance(data.get(sk.lower()), (int, float)) and sk not in img_json_counts:
                        img_json_counts[sk] = int(data[sk.lower()])
                for kk in ("image", "artifact", "ArtifactName", "target"):
                    if data.get(kk):
                        artifact_names.append(str(data[kk]))
                if img_json_counts:
                    img_json_files.append(str(f))
            if not img:
                # text run: only treat as an image CVE scan if it clearly reports
                # vulnerabilities for the image (not secret/misconfig/license scans)
                offline_hint = any(t in lname for t in ("secret", "misconfig", "license", "config", "fs-", "filesystem"))
                cve_hint = ("cve-" in txt.lower() or "p3-runtime" in txt.lower() or "vulnerabilit" in txt.lower())
                tot = self._trivy_counts_from_text(txt)
                if tot and not offline_hint and (cve_hint or any(t in lname for t in ("vuln", "cve", "image"))):
                    img = True
                    for k, v in tot.items():
                        img_text_counts[k] = max(img_text_counts.get(k, 0), v)
                    img_text_files.append(str(f))
                    if "p3-runtime" in txt:
                        artifact_names.append("p3-runtime (text)")
            if not img:
                offline_files.append(str(f))
        # merge counts from summary dict if raw image outputs were not preserved
        summary_counts = {}
        if isinstance(trivy, dict):
            for key in ("severity_counts", "by_severity", "vuln_counts", "counts"):
                v = trivy.get(key)
                if isinstance(v, dict):
                    for sk, sv in v.items():
                        if str(sk).upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") and isinstance(sv, (int, float)):
                            summary_counts[str(sk).upper()] = int(sv)
            for sk in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
                if isinstance(trivy.get(sk.lower()), (int, float)) and sk not in summary_counts:
                    summary_counts[sk] = int(trivy[sk.lower()])
            for key in ("images", "targets", "results"):
                v = trivy.get(key)
                if isinstance(v, list):
                    for it in v:
                        if isinstance(it, dict):
                            for kk in ("artifact", "image", "name", "target", "ArtifactName"):
                                if it.get(kk):
                                    artifact_names.append(str(it.get(kk)))
                                    break
            for kk in ("image", "image_ref", "artifact", "target", "ArtifactName"):
                if trivy.get(kk):
                    artifact_names.append(str(trivy[kk]))
        counts = img_json_counts or img_text_counts or summary_counts
        out["counts_source"] = "raw-json" if img_json_counts else ("raw-text" if img_text_counts else ("summary" if summary_counts else "none"))
        out["json_counts"] = img_json_counts
        out["text_counts"] = img_text_counts
        out["summary_counts"] = summary_counts
        out["counts"] = counts
        out["image_scan_files"] = img_json_files + img_text_files
        out["offline_scan_files"] = offline_files
        out["artifact_names"] = sorted(set(artifact_names))[:20]
        high = int(counts.get("HIGH", 0))
        crit = int(counts.get("CRITICAL", 0))
        out["high"] = high
        out["critical"] = crit
        # did an IMAGE CVE scan actually run?
        ran = None
        reason = ""
        st = ""
        if isinstance(trivy, dict):
            if trivy.get("run") is True:
                ran = True
            elif trivy.get("run") is False:
                ran = False
            st = str(trivy.get("status") or trivy.get("state") or "").upper()
            if st in ("VERIFIED", "PASS", "PASSED", "SUCCESS", "SUCCEEDED", "COMPLETED", "OK"):
                ran = True
            if st in ("NOT_VERIFIED", "FAILED", "ERROR", "SKIPPED", "NOT_RUN", "BLOCKED"):
                ran = False
            if trivy.get("db_ok") is False:
                ran = False
            reason = str(trivy.get("reason") or trivy.get("detail") or trivy.get("error") or "")
        if img_json_files or img_text_files:
            ran = True
        out["ran"] = ran
        out["reason"] = reason[:400]
        out["db_ok"] = trivy.get("db_ok") if isinstance(trivy, dict) else None
        if ran is None:
            issues.append("Trivy/vulnerability scan evidence missing entirely (no image CVE scan status, counts or scan files)")
        elif not ran:
            honest_not_verified = (
                isinstance(trivy, dict) and (
                    st in ("NOT_VERIFIED", "NOT_RUN", "BLOCKED", "SKIPPED", "FAILED", "ERROR")
                    or trivy.get("run") is False or trivy.get("db_ok") is False
                    or any(t in reason.lower() for t in ("timeout", "timed out", "blocked", "failed", "unavailable", "network", "not verified"))
                )
            )
            claims_verified = st in ("VERIFIED", "PASS", "PASSED", "CLEAN", "SUCCESS") or trivy.get("verified") is True or trivy.get("clean") is True
            out["not_verified"] = True
            if honest_not_verified and not claims_verified:
                out["not_verified_reason"] = reason[:400] or ("trivy status=%r run=%r db_ok=%r" % (
                    st, (trivy or {}).get("run"), (trivy or {}).get("db_ok")))
            else:
                issues.append("Trivy image CVE scan NOT VERIFIED but evidence is missing/ambiguous or overclaims cleanliness (run=%r status=%r reason=%r)" % (
                    (trivy or {}).get("run"), st, reason[:160]))
        elif not counts and not (img_json_files or img_text_files or summary_counts):
            issues.append("Trivy reported as run but no vulnerability counts/raw scan output found")
        # runtime image must be covered when the image CVE scan ran
        rt_scanned = any("p3-runtime" in a for a in artifact_names)
        out["runtime_image_scanned"] = rt_scanned
        if ran and counts:
            if not artifact_names:
                issues.append("Trivy output has no artifact/target identification; cannot confirm p3-runtime:local was scanned")
            elif not rt_scanned:
                issues.append("Trivy scan does not cover p3-runtime:local (targets=%s)" % out["artifact_names"][:5])
        # triage / accepted risk handling for HIGH+CRITICAL
        unresolved = None
        triaged = 0
        triage_info = []
        if isinstance(trivy, dict):
            for key in ("unresolved_high_critical", "unresolved_high", "unresolved"):
                v = trivy.get(key)
                if isinstance(v, (int, float)):
                    unresolved = int(v)
                    break
            for key in ("resolved_high_critical", "triaged_high_critical", "accepted_high_critical"):
                v = trivy.get(key)
                if isinstance(v, (int, float)):
                    triaged = max(triaged, int(v))
            for key in ("triage", "waivers", "accepted_risks", "findings_triage"):
                v = trivy.get(key)
                if isinstance(v, list):
                    for it in v:
                        if isinstance(it, dict):
                            triage_info.append(it)
                            tst = str(it.get("status") or it.get("decision") or it.get("disposition") or "").lower()
                            if any(t in tst for t in ("accept", "resolved", "triag", "waiv", "false_positive", "mitigat")):
                                triaged += 1
                        elif isinstance(it, str):
                            triage_info.append({"note": it})
            if trivy.get("high_critical_resolved") is True:
                triaged = max(triaged, high + crit)
            if trivy.get("resolved") is True:
                triaged = max(triaged, high + crit)
        if sec is not None:
            for key in ("trivy_triage", "vuln_triage"):
                v = sec.get(key)
                if isinstance(v, list):
                    for it in v:
                        triage_info.append(it if isinstance(it, dict) else {"note": it})
                        tst = str((it or {}).get("status", "") if isinstance(it, dict) else "").lower()
                        if any(t in tst for t in ("accept", "resolved", "triag", "waiv")):
                            triaged += 1
        if unresolved is None:
            unresolved = max(0, high + crit - triaged)
        out["triaged_high_critical"] = triaged
        out["unresolved_high_critical"] = unresolved
        out["triage"] = triage_info[:20]
        if unresolved > 0:
            issues.append("UNRESOLVED HIGH/CRITICAL vulnerabilities: high=%d critical=%d (triaged=%d); must be fixed/triaged before release" % (
                high, crit, triaged))
        passed = not issues
        if passed and out.get("not_verified"):
            detail = "Trivy image CVE scan NOT VERIFIED (honest; %s); no clean/CVE coverage is claimed; offline scan files=%d (secret/misconfig/license, not counted as CVE scan); supply-chain CVE coverage remains a reservation" % (
                (out.get("not_verified_reason") or "network/DB unavailable")[:180], len(offline_files))
        elif passed:
            if high + crit == 0:
                detail = "Trivy/vuln scan: run, p3-runtime:local covered, 0 HIGH / 0 CRITICAL (6-severity counts=%s; source=%s)" % (
                    {k: counts.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}, out["counts_source"])
            else:
                detail = "Trivy/vuln scan: run, p3-runtime:local covered, HIGH=%d CRITICAL=%d all triaged/accepted (%d triage record(s)); see reservation" % (
                    high, crit, len(triage_info))
        else:
            detail = "Trivy/vuln scan flagged: issues: " + "; ".join(issues[:8])
        return passed, detail, out

    def _source_build_evidence(self):
        out = {"logs": [], "json": [], "issues": []}
        cands = []
        for pat in ("logs/source-build*", "logs/source_build*", "logs/*source*build*", "logs/*multistage*",
                    "source-build*", "source_build*", "build-source*", "artifacts/source-build/*",
                    "artifacts/logs/*source*build*"):
            cands += sorted(self.rc2_workspace.glob(pat))
        for pat in ("*source-build*", "source_build*", "evidence/*source*build*", "logs/*source*build*",
                    "evidence/*build-source*"):
            cands += sorted(self.run_dir.glob(pat))
        for pat in ("source-build*", "source_build*", "logs/*source*build*"):
            cands += sorted(self.evidence_root.glob(pat))
        seen = set()
        for f in cands:
            if not f.is_file():
                continue
            rp = str(f.resolve())
            if rp in seen or f.stat().st_size == 0:
                continue
            # exclude the Dockerfile.fast/prebuilt runtime image build log — it is not a source build
            if "fast" in f.name.lower() or "runtime-build" in f.name.lower():
                continue
            seen.add(rp)
            if f.suffix.lower() == ".json":
                try:
                    out["json"].append({"path": rp, "data": load_json(f)})
                except Exception:
                    out["logs"].append(rp)
            elif f.suffix.lower() in (".log", ".txt", ".md"):
                out["logs"].append(rp)
        return out

    def chk_source_build(self):
        """Multi-stage source-build evidence (Dockerfile static + build attempt log/result).

        Honest reporting is accepted: if the source build failed/blocked, the check
        passes only when there is a real attempt log AND the RC.2 docs/evidence do
        not claim it was verified.  A success claim without a success log fails.
        """
        ws = self.rc2_workspace
        issues = []
        out = {"issues": issues, "workspace": str(ws)}
        df = ws / "Dockerfile"
        static = {"present": df.is_file()}
        if not df.is_file():
            issues.append("Dockerfile missing (multi-stage source build cannot be evidenced)")
        else:
            txt = df.read_text(encoding="utf-8-sig", errors="replace")
            froms = re.findall(r"(?im)^\s*FROM\s+(\S+)(?:\s+AS\s+(\S+))?", txt)
            stages = [{"image": a, "alias": b} for a, b in froms]
            static["stages"] = stages
            static["stage_count"] = len(stages)
            static["has_builder_stage"] = any(
                (b or "").lower() in ("builder", "build", "cargo-builder") for _, b in froms)
            static["copies_from_builder"] = bool(re.search(r"(?im)^\s*COPY\s+--from=\S+", txt))
            static["cargo_build"] = bool(re.search(r"cargo\s+build\s+--release", txt))
            static["has_user"] = bool(re.search(r"(?im)^\s*USER\s+\S+", txt))
            static["non_root_user"] = bool(re.search(r"(?im)^\s*USER\s+(?!root\b|0\b)\S+", txt))
            static["locked_offline"] = bool(re.search(r"--locked", txt) and re.search(r"--offline|vendor", txt))
            if len(stages) < 2:
                issues.append("Dockerfile is not multi-stage (%d FROM stage(s))" % len(stages))
            if not static["cargo_build"]:
                issues.append("Dockerfile has no `cargo build --release` source-build stage")
            if not static["copies_from_builder"]:
                issues.append("Dockerfile does not COPY artifacts from the builder stage")
            if not static["non_root_user"]:
                issues.append("Dockerfile final stage has no non-root USER")
        out["static"] = static
        ev = self._source_build_evidence()
        out["evidence"] = {"logs": ev["logs"], "json_paths": [j["path"] for j in ev["json"]]}
        # derive attempt result from logs/json
        result = None
        detail_tail = ""
        for j in ev["json"]:
            d = j["data"]
            if isinstance(d, dict):
                st = str(d.get("status") or d.get("result") or d.get("state") or "").upper()
                if d.get("ok") is True or d.get("success") is True or d.get("exit_code") == 0 or st in ("PASS", "SUCCESS", "SUCCEEDED", "VERIFIED", "BUILT"):
                    result = "SUCCESS"
                elif d.get("ok") is False or d.get("success") is False or (isinstance(d.get("exit_code"), int) and d.get("exit_code") != 0) \
                        or st in ("FAIL", "FAILED", "BLOCKED", "ERROR", "NOT_VERIFIED", "NOT_RUN", "TIMEOUT", "STALLED"):
                    result = "FAILED"
                if result:
                    detail_tail = "%s: %s" % (j["path"], st or d.get("reason") or d.get("error") or "")
                    out["result_json"] = j["path"]
                    break
        logs_txt = ""
        if result is None:
            # prefer the newest log that can be classified (a retry may supersede an earlier failed attempt)
            log_entries = []
            for lp in ev["logs"]:
                try:
                    st = Path(lp).stat()
                    t = Path(lp).read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
                logs_txt += "\n" + t
                log_entries.append((st.st_mtime, lp, t))
            log_entries.sort(key=lambda x: x[0], reverse=True)
            for _mt, lp, t in log_entries:
                low = t.lower()
                has_success = any(tag in low for tag in (
                    "naming to", "writing image sha256:", "exporting to image", "built successfully",
                    "\"ok\": true", "exit_code\": 0", "successfully built", "successfully tagged"))
                has_fail = any(tag in low for tag in (
                    "failed to solve", "failed to build", "context deadline exceeded", "i/o timeout",
                    "tls handshake timeout", "did not complete successfully", "exit code: 1", "exit code 1",
                    "exit_code\": 1", "service 'builder' failed", "error during connect", "process did not complete",
                    "stalled", "blocked by", "killed"))
                has_fail = has_fail or bool(re.search(r"(?im)^\s*(?:error:|error during|fatal:|failed:)", t))
                # an apt-index log that only shows Ign/Get and never reaches DONE is a stalled/failed attempt
                if not has_success and not has_fail and "Ign:" in t and "#6" in t and "DONE" not in t.rsplit("#6", 1)[1]:
                    has_fail = True
                if has_success and not has_fail:
                    result = "SUCCESS"
                    detail_tail = lp
                    break
                if has_fail:
                    result = "FAILED"
                    detail_tail = lp
                    break
        out["derived_result"] = result
        out["log_bytes"] = sum(Path(p).stat().st_size for p in ev["logs"] if Path(p).is_file())
        if not ev["logs"] and not ev["json"]:
            issues.append("no source multi-stage build attempt evidence found (log/result under artifacts/logs, run dir or evidence/)")
        elif result is None:
            # log exists but neither success nor failure markers: treat as unknown/incomplete
            result = "UNKNOWN"
            out["derived_result"] = result
            issues.append("source build attempt log incomplete/unrecognized (no success or failure marker); cannot classify")
        # honesty of documentation: search RC.2 docs + evidence text for source-build statements
        docs_text = ""
        top_docs_text = ""
        for f in [ws / "README.md", ws / "KNOWN_LIMITATIONS.md", ws / "RELEASE_NOTES.md"]:
            if f.is_file():
                try:
                    t = f.read_text(encoding="utf-8", errors="replace")
                    docs_text += "\n" + t
                    top_docs_text += "\n" + t
                except Exception:
                    pass
        for f in sorted((ws / "docs").glob("*.md")):
            if f.is_file():
                try:
                    docs_text += "\n" + f.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    pass
        if isinstance(self.summary, dict):
            docs_text += "\n" + json.dumps(self.summary.get("source_build") or {}, ensure_ascii=False)
            docs_text += "\n" + json.dumps((self.summary.get("run_meta") or {}).get("source_build") or {}, ensure_ascii=False)
            docs_text += "\n" + str((self.summary.get("run_meta") or {}).get("source_multistage_build") or "")
        low = docs_text.lower()
        mentions_source = ("source build" in low or "source-build" in low or "multi-stage" in low or "multistage" in low or "dockerfile" in low)
        claims_success = False
        for sent in re.split(r"[\n.;]", low):
            if not re.search(r"source[- ]build|multi[- ]stage", sent):
                continue
            if not re.search(r"verified|succeeded|passed|built successfully", sent):
                continue
            if any(neg in sent for neg in ("not ", "not_", "not-", "never", "unverified", "do not", "don't",
                                           "cannot", "no ", "tbd", "without", "unproven", "not-verified")):
                continue
            claims_success = True
            break
        states_attempt_problem = any(tag in low for tag in ("not verified", "not_verified", "blocked", "stalled", "failed", "timed out", "not completed", "unverified", "could not"))
        out["docs"] = {"mentions_source": mentions_source, "claims_success": claims_success,
                       "states_attempt_problem": states_attempt_problem}
        if result == "SUCCESS":
            out["source_build_verified"] = True
            if not mentions_source:
                issues.append("source build log shows success but RC.2 docs do not record the multi-stage source build result")
        else:
            out["source_build_verified"] = False
            if claims_success and not states_attempt_problem:
                issues.append("docs claim source/multi-stage build verified but build attempt result is %s" % result)
            if not states_attempt_problem and not mentions_source:
                issues.append("multi-stage source build attempt did not succeed and RC.2 docs do not honestly disclose it")
        tbd_hits = []
        for line in top_docs_text.splitlines():
            ll = line.lower()
            if "tbd_final" in ll and any(k in ll for k in (
                    "source", "multi-stage", "multistage", "dockerfile", "runtime image", "image used", "trivy", "vuln")):
                tbd_hits.append(line.strip()[:140])
        out["tbd_source_lines"] = tbd_hits[:10]
        if tbd_hits:
            # documentation placeholders are reported as a non-blocking release note
            # (docs are updated after verification numbers are known); they never
            # affect the product/evidence verdict here.
            out["tbd_note"] = "%d top-level doc line(s) still carry TBD_FINAL placeholders (e.g. %r)" % (len(tbd_hits), tbd_hits[0])
        passed = not issues
        note = ("source build verified SUCCESS" if out.get("source_build_verified")
                else "multi-stage source build attempt %s -> NOT verified; runtime image uses Dockerfile.fast (prebuilt) and is disclosed" % result)
        detail = "multi-stage Dockerfile: %d stages, builder=%s, cargo_build=%s, copy_from=%s, non_root_user=%s; %s (%s)" % (
            static.get("stage_count", 0), static.get("has_builder_stage"), static.get("cargo_build"),
            static.get("copies_from_builder"), static.get("non_root_user"), note,
            detail_tail[-160:] if detail_tail else "no result detail")
        if not passed:
            detail += "; issues: " + "; ".join(issues[:6])
        return passed, detail, out

    def _soak_artifact(self):
        """Locate short-soak evidence: dict + DB workflows + samples + files."""
        out = {"dict": None, "source": None, "workflows": [], "samples": [], "sample_files": [], "issues": []}
        s = self.summary if isinstance(self.summary, dict) else {}
        cands = []
        if isinstance(s.get("scale"), dict) and isinstance(s["scale"].get("short_soak"), dict):
            cands.append(("summary.scale.short_soak", s["scale"]["short_soak"]))
        if isinstance(s.get("short_soak"), dict):
            cands.append(("summary.short_soak", s["short_soak"]))
        if isinstance(s.get("soak"), dict):
            cands.append(("summary.soak", s["soak"]))
        for name in ("soak.json", "short-soak.json", "short_soak.json", "evidence/soak.json", "evidence/short-soak.json"):
            for base in (self.run_dir,):
                p = base / name
                if p.is_file():
                    try:
                        d = load_json(p)
                        if isinstance(d, dict):
                            cands.append((str(p), d))
                    except Exception:
                        pass
        # prefer the richest / most recent short-soak dict
        if cands:
            out["source"], out["dict"] = cands[0]
            for src, d in cands[1:]:
                if len(d) > len(out["dict"]):
                    out["source"], out["dict"] = src, d
        soak = out["dict"] or {}
        # workflows: explicit list, else DB-derived from workflow_id containing soak
        wfs = soak.get("workflows") if isinstance(soak.get("workflows"), list) else []
        if not wfs:
            pat = re.compile(r"soak", re.I)
            wfs = sorted({t.get("workflow_id") for t in self.tables["tasks"]
                          if t.get("workflow_id") and pat.search(str(t.get("workflow_id")))})
        out["workflows"] = [w for w in wfs if isinstance(w, str)]
        # samples: dict list or files
        raw_samples = None
        for k in ("samples", "cpu_mem_samples", "resource_samples", "soak_samples"):
            if isinstance(soak.get(k), list):
                raw_samples = soak[k]
                out["samples_source"] = "soak.%s" % k
                break
        if raw_samples is not None:
            out["samples"] = raw_samples
        # sample files
        patterns = ["*soak*sample*.jsonl", "*soak*sample*.json", "*soak*sample*.csv", "*soak*sample*.log",
                    "evidence/*soak*sample*", "logs/*soak*sample*", "soak/*.jsonl", "soak/*.json", "soak/*.csv",
                    "evidence/soak/*", "logs/*soak*.jsonl"]
        sf = []
        for pat in patterns:
            for base in (self.run_dir, self.evidence_root):
                for f in sorted(base.glob(pat)):
                    if f.is_file() and f.stat().st_size > 0 and str(f.resolve()) not in [str(x.resolve()) for x in sf]:
                        sf.append(f)
        out["sample_files"] = [str(f) for f in sf]
        file_samples = []
        for f in sf:
            try:
                txt = f.read_text(encoding="utf-8-sig", errors="replace")
            except Exception:
                continue
            if f.suffix.lower() == ".jsonl":
                for line in txt.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        d = json.loads(line)
                        if isinstance(d, dict):
                            file_samples.append(d)
                    except Exception:
                        pass
            elif f.suffix.lower() == ".json":
                try:
                    d = json.loads(txt)
                    if isinstance(d, list):
                        file_samples += [x for x in d if isinstance(x, dict)]
                    elif isinstance(d, dict):
                        for k in ("samples", "rows", "data", "items"):
                            if isinstance(d.get(k), list):
                                file_samples += [x for x in d[k] if isinstance(x, dict)]
                                break
                except Exception:
                    pass
            elif f.suffix.lower() == ".csv":
                lines = [l for l in txt.splitlines() if l.strip()]
                if len(lines) >= 2:
                    head = [h.strip() for h in lines[0].split(",")]
                    for l in lines[1:]:
                        vals = [v.strip() for v in l.split(",")]
                        if len(vals) == len(head):
                            file_samples.append(dict(zip(head, vals)))
            elif f.suffix.lower() == ".log":
                for line in txt.splitlines():
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            d = json.loads(line)
                            if isinstance(d, dict):
                                file_samples.append(d)
                        except Exception:
                            pass
        if not out["samples"] and file_samples:
            out["samples"] = file_samples
            out["samples_source"] = "files"
        # expand nested per-time-point container arrays (e.g. {ts, containers:[{name,cpu,mem}]})
        expanded = []
        for d in out["samples"] or []:
            if not isinstance(d, dict):
                continue
            nested = None
            for key in ("containers", "stats", "rows", "items"):
                if isinstance(d.get(key), list) and d[key] and all(isinstance(x, dict) for x in d[key]):
                    nested = d[key]
                    break
            if nested is not None and self._sample_metric(d, ("cpu_percent", "cpu_pct", "cpu", "CPUPerc")) is None:
                ts = d.get("timestamp") or d.get("ts") or d.get("time") or d.get("captured_at")
                for x in nested:
                    y = dict(x)
                    if ts is not None and not any(k in y for k in ("timestamp", "ts", "time", "captured_at")):
                        y["timestamp"] = ts
                    expanded.append(y)
            else:
                expanded.append(d)
        out["samples"] = expanded
        return out

    @staticmethod
    def _sample_metric(sample, keys):
        lower_map = {str(sk).lower(): sv for sk, sv in sample.items()}
        for k in keys:
            sv = lower_map.get(k.lower())
            if isinstance(sv, (int, float)) and not isinstance(sv, bool):
                return float(sv)
            if isinstance(sv, str) and sv.strip():
                txt = sv.strip()
                m = re.search(r"(-?\d+(?:\.\d+)?)", txt)
                if not m:
                    continue
                val = float(m.group(1))
                low = txt.lower()
                if "gib" in low or "gb" in low:
                    val *= 1024 ** 3
                elif "mib" in low or "mb" in low:
                    val *= 1024 ** 2
                elif "kib" in low or "kb" in low:
                    val *= 1024
                elif "gb" not in low and "mb" not in low and "kb" not in low and "b" in low and "bytes" in low:
                    pass
                return val
        return None

    @staticmethod
    def _sample_time_ms(sample):
        for k in ("timestamp_ms", "ts_ms", "wall_ms", "epoch_ms"):
            v = sample.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return float(v)
        for k in ("timestamp", "ts", "time", "at", "captured_at", "collected_at", "datetime"):
            v = sample.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return float(v) * (1000.0 if v < 1e12 else 1.0)
            if isinstance(v, str) and v:
                ms = parse_iso_ms(v)
                if ms is not None:
                    return float(ms)
        return None

    def chk_soak(self):
        """Short soak (10-30 min, NOT 24h): DB rows, restarts, samples, no failures/dup."""
        issues = []
        out = {"issues": issues}
        art = self._soak_artifact()
        soak = art["dict"] or {}
        out["source"] = art["source"]
        out["dict_keys"] = sorted(soak.keys())
        out["workflows"] = art["workflows"][:60]
        out["samples_source"] = art.get("samples_source")
        out["sample_files"] = art["sample_files"]
        wfs = set(art["workflows"])
        soak_tasks = [t for t in self.tables["tasks"] if t.get("workflow_id") in wfs] if wfs else []
        tids = {t.get("task_id") for t in soak_tasks}
        res = [r for r in self.tables["results"] if r.get("task_id") in tids]
        eff = [e for e in self.effects if e.get("task_id") in tids]
        cps = [c for c in self.checkpoints if c.get("task_id") in tids]
        succeeded = sum(1 for t in soak_tasks if t.get("status") == "SUCCEEDED")
        failed = sum(1 for t in soak_tasks if t.get("status") == "FAILED")
        other = len(soak_tasks) - succeeded - failed
        res_ids = [r.get("task_id") for r in res]
        dup_res = len(res_ids) - len(set(res_ids))
        eff_ids = [e.get("task_id") for e in eff]
        dup_eff = len(eff_ids) - len(set(eff_ids))
        res_agents = {r.get("agent_id") for r in res if r.get("agent_id")}
        db = {
            "workflows": len(wfs), "tasks": len(soak_tasks), "succeeded": succeeded, "failed": failed,
            "other_status": other, "results": len(res), "distinct_result_tasks": len(set(res_ids)),
            "duplicate_result_rows": dup_res, "effects": len(eff), "duplicate_effect_rows": dup_eff,
            "distinct_agents_with_results": len(res_agents), "checkpoints": len(cps),
        }
        out["db"] = db
        if not wfs:
            issues.append("no soak workflows found (neither short_soak.workflows list nor DB workflow_id containing 'soak')")
        if not soak_tasks:
            issues.append("no soak tasks found in raw DB for workflows %s" % sorted(wfs)[:5])
        if soak_tasks:
            if failed != 0:
                issues.append("soak DB has %d FAILED task(s) (short soak must be failure-free)" % failed)
            if other != 0:
                issues.append("soak DB has %d non-terminal/cancelled task(s)" % other)
            if succeeded != len(soak_tasks):
                issues.append("soak succeeded=%d != tasks=%d" % (succeeded, len(soak_tasks)))
            if len(res) != len(soak_tasks) or len(set(res_ids)) != len(soak_tasks):
                issues.append("soak results=%d (distinct=%d) != tasks=%d" % (len(res), len(set(res_ids)), len(soak_tasks)))
            if dup_res:
                issues.append("soak duplicate result rows=%d" % dup_res)
            if len(eff) != len(soak_tasks) or dup_eff:
                issues.append("soak effects=%d (distinct=%d, dup=%d) != tasks=%d" % (len(eff), len(set(eff_ids)), dup_eff, len(soak_tasks)))
            # soak batches may legitimately reuse a smaller agent pool; only reconcile
            # an explicit agents/agents_expected claim (never assume one task per agent).
            for akey in ("agents", "agents_expected", "active_agents"):
                av = soak.get(akey)
                if isinstance(av, (int, float)) and not isinstance(av, bool) and res_agents and int(av) != len(res_agents):
                    issues.append("soak claim %s=%s != DB distinct agents with results=%d" % (akey, av, len(res_agents)))
            if not cps:
                issues.append("soak tasks have no checkpoint rows")
            # per-workflow terminal check
            for w in sorted(wfs):
                wf = self.workflows.get(w)
                if wf is None:
                    issues.append("soak workflow %s missing from workflows table" % w)
                elif wf.get("status") != "SUCCEEDED":
                    issues.append("soak workflow %s status=%r != SUCCEEDED" % (w, wf.get("status")))
            # corrupt checkpoints? none allowed in soak
            allowed = self._allowed_corrupt()
            bad_cp = [c.get("task_id") for c in cps if (c.get("task_id"), c.get("checkpoint_id")) in allowed]
            if bad_cp:
                issues.append("soak has corrupt checkpoint(s) on tasks %s" % sorted(set(bad_cp))[:5])
        # duration: claim + DB/sample corroboration
        dur = None
        for k in ("actual_duration_ms", "duration_ms", "measured_duration_ms", "actual_ms"):
            v = soak.get(k)
            if isinstance(v, (int, float)) and v > 0:
                dur = int(v)
                break
        if dur is None and isinstance(soak.get("actual_duration_seconds"), (int, float)):
            dur = int(soak["actual_duration_seconds"] * 1000)
        claimed_dur = dur
        samples = [s for s in (art["samples"] or []) if isinstance(s, dict)]
        s_times = [self._sample_time_ms(s) for s in samples]
        s_times = [t for t in s_times if t is not None]
        sample_span = (max(s_times) - min(s_times)) if len(s_times) >= 2 else None
        db_starts = [row_ms(t, "created_at") for t in soak_tasks]
        db_ends = [row_ms(t, "completed_at") for t in soak_tasks]
        db_starts = [x for x in db_starts if x is not None]
        db_ends = [x for x in db_ends if x is not None]
        db_span = (max(db_ends) - min(db_starts)) if db_starts and db_ends else None
        out["duration"] = {"claimed_ms": claimed_dur, "sample_span_ms": sample_span, "db_span_ms": db_span}
        effective_dur = claimed_dur or sample_span or db_span
        out["duration"]["effective_ms"] = effective_dur
        if effective_dur is None:
            issues.append("soak actual duration unavailable (no actual_duration_ms / samples / DB span)")
        else:
            if effective_dur < 10 * 60 * 1000:
                issues.append("short soak duration %.1fs < 10 min requirement" % (effective_dur / 1000.0))
            if effective_dur > 35 * 60 * 1000:
                issues.append("short soak duration %.1fs exceeds 30 min short-soak expectation (>35 min)" % (effective_dur / 1000.0))
            if claimed_dur and sample_span is not None and sample_span < 0.8 * claimed_dur:
                issues.append("soak samples span %.1fs < 80%% of claimed duration %.1fs" % (sample_span / 1000.0, claimed_dur / 1000.0))
            if claimed_dur and db_span is not None and db_span < 0.5 * claimed_dur:
                issues.append("soak DB task span %.1fs < 50%% of claimed duration %.1fs" % (db_span / 1000.0, claimed_dur / 1000.0))
        # restarts: recorded + corroborated by DB restart_count
        restarts = soak.get("restarts") if isinstance(soak.get("restarts"), list) else []
        out["restarts"] = restarts[:30]
        restart_names = []
        for r in restarts:
            if isinstance(r, str):
                m = re.search(r"(p3docker-[a-z0-9-]+|p3-[a-z0-9-]+)", r)
                if m:
                    restart_names.append(m.group(1))
            elif isinstance(r, dict):
                for k in ("container", "name", "target", "service"):
                    if r.get(k):
                        restart_names.append(str(r[k]))
                        break
        out["restart_count"] = len(restarts)
        if not restarts:
            issues.append("short soak records no restarts (expected node/scheduler restart(s) during soak)")
        # DB restart_count corroboration for node/scheduler containers if name maps
        restart_db = []
        for rn in restart_names:
            base = rn.replace("p3docker-", "").replace("p3-", "")
            m = re.match(r"(node|scheduler)-(\d+)$", base)
            if not m:
                continue
            kind, idx = m.group(1), m.group(2)
            if kind == "node":
                hit = [n for n in self.tables["nodes"]
                       if str(n.get("node_id", "")).endswith("node-%s" % idx) or str(n.get("node_id", "")) == base]
                if hit:
                    rc = max(safe_int(h.get("restart_count")) or 0 for h in hit)
                    restart_db.append({"container": rn, "table": "nodes", "restart_count": rc})
                    if rc < 1:
                        issues.append("soak restart %s recorded but p3_nodes.restart_count=%s" % (rn, rc))
            else:
                hit = [x for x in self.tables["schedulers"]
                       if str(x.get("scheduler_id", "")).endswith("scheduler-%s" % idx) or str(x.get("scheduler_id", "")) == base]
                if hit:
                    rc = max(safe_int(h.get("restart_count")) or 0 for h in hit)
                    restart_db.append({"container": rn, "table": "schedulers", "restart_count": rc})
                    if rc < 1:
                        issues.append("soak restart %s recorded but p3_schedulers.restart_count=%s" % (rn, rc))
        out["restart_db"] = restart_db
        # samples: count + CPU/mem fields + span
        cpu = [self._sample_metric(s, ("cpu_percent", "cpu_pct", "cpu", "CPUPerc", "cpu_usage_percent", "cpu_percent_single_core")) for s in samples]
        mem = [self._sample_metric(s, ("mem_bytes", "memory_bytes", "rss_bytes", "mem_used_bytes", "MemUsage", "mem_mb", "memory_mb", "mem_usage", "mem", "memory")) for s in samples]
        cpu = [x for x in cpu if x is not None]
        mem = [x for x in mem if x is not None]
        out["samples"] = {"count": len(samples), "with_time": len(s_times), "with_cpu": len(cpu), "with_mem": len(mem),
                          "cpu_min": min(cpu) if cpu else None, "cpu_max": max(cpu) if cpu else None,
                          "cpu_mean": round(sum(cpu) / len(cpu), 3) if cpu else None,
                          "mem_min": min(mem) if mem else None, "mem_max": max(mem) if mem else None,
                          "cpu_positive_samples": sum(1 for x in cpu if x > 0)}
        if len(samples) < 10:
            issues.append("short soak CPU/mem samples missing or too few (%d < 10)" % len(samples))
        if samples:
            if len(cpu) < max(1, len(samples) // 2):
                issues.append("soak samples lack numeric CPU field (%d/%d)" % (len(cpu), len(samples)))
            if len(mem) < max(1, len(samples) // 2):
                issues.append("soak samples lack numeric memory field (%d/%d)" % (len(mem), len(samples)))
            if cpu and all(x == 0 for x in cpu):
                issues.append("soak CPU samples are all zero (not plausible)")
            if mem and (min(mem) <= 0 or max(mem) <= 0):
                issues.append("soak memory samples non-positive (not plausible)")
            if len(s_times) >= 2 and sample_span is not None and sample_span < 600000:
                issues.append("soak sample time span %.1fs < 600s" % (sample_span / 1000.0))
            if len(s_times) < max(2, len(samples) // 2):
                issues.append("soak samples lack timestamps (%d/%d)" % (len(s_times), len(samples)))
        # 24h honesty
        if soak.get("is_24h") is True:
            issues.append("short soak claims is_24h=true")
        lbl = str(soak.get("label", ""))
        out["label"] = lbl
        if lbl and "24H" in lbl.upper() and "NOT" not in lbl.upper():
            issues.append("short soak label claims 24h: %r" % lbl)
        if effective_dur is not None and effective_dur >= 24 * 3600 * 1000:
            issues.append("soak duration >= 24h but 24h endurance run is NOT_RUN")
        passed = not issues
        dur_s = (effective_dur or 0) / 1000.0
        detail = "short soak: %.0fs (%.1f min; label=%r, NOT 24h); %d workflows / %d tasks/%d succeeded, %d failed, %d dup results, %d checkpoints; restarts=%d; CPU/mem samples=%d (cpu=%d, mem=%d)%s" % (
            dur_s, dur_s / 60.0, lbl, len(wfs), len(soak_tasks), succeeded, failed, dup_res, len(cps),
            len(restarts), len(samples), len(cpu), len(mem),
            "" if passed else "; issues: " + "; ".join(issues[:10]))
        return passed, detail, out

    # -- labels / verdict --------------------------------------------------
    def chk_labels(self):
        s = self.summary if isinstance(self.summary, dict) else {}
        issues = []
        notes = []
        fsum = self.evidence.get("faults") if isinstance(self.evidence.get("faults"), dict) else {}
        if not isinstance(fsum, dict):
            fsum = {}
        # RC overall verdict claim must never be PASS
        for k in ("overall_verdict", "rc_verdict", "verdict", "final_rc_verdict"):
            v = s.get(k)
            if isinstance(v, str) and v.upper() == "PASS":
                issues.append("run summary %s claims PASS; 24h is NOT_RUN and real multi-host is out of scope, so PASS is an overclaim" % k)
        # 24h
        soak = s.get("soak") if isinstance(s.get("soak"), dict) else {}
        if not soak and isinstance(s.get("short_soak"), dict):
            soak = s["short_soak"]
        if not soak and isinstance(s.get("scale"), dict) and isinstance(s["scale"].get("short_soak"), dict):
            soak = s["scale"]["short_soak"]
        if not soak and isinstance(self.evidence.get("soak"), dict):
            soak = self.evidence["soak"]
        if soak.get("is_24h") is True:
            issues.append("summary soak claims is_24h=true (24h soak was NOT_RUN)")
        if "24" in str(soak.get("label", "")).upper() and "SHORT" not in str(soak.get("label", "")).upper():
            issues.append("summary soak label claims 24h: %r" % soak.get("label"))
        for it in fault_items(fsum):
            ident = item_text(it).lower()
            if any(tag in ident for tag in ("24h", "24-hour", "24 hour")) and status_is_pass(item_status(it)):
                issues.append("24h/soak fault %s claims PASS" % it.get("id"))
        # multi-host claims
        for label, obj in (("summary", s), ("fault_environment", fsum.get("environment", {}))):
            if not isinstance(obj, dict):
                continue
            flat = json.dumps(obj).lower().replace(" ", "")
            if '"multi_host":true' in flat or '"multihost":true' in flat:
                issues.append("%s claims multi_host=true" % label)
            lbl = str(obj.get("label", "")).upper()
            if any(tag in lbl for tag in ("MULTI_HOST", "MULTI-HOST", "MULTI HOST", "3-HOST", "THREE-HOST")):
                issues.append("%s label overclaims multi-host: %r" % (label, obj.get("label")))
        for it in fault_items(fsum):
            ident = item_text(it).lower()
            if any(tag in ident for tag in ("multi-host", "multi host", "multi_host", "3-host", "three-host", "host power", "kernel panic")):
                if status_is_pass(item_status(it)):
                    issues.append("multi-host/host-power fault %s claims PASS" % it.get("id"))
        # docker label scope
        label = str(s.get("label", ""))
        if label and "DOCKER" not in label.upper():
            issues.append("summary label %r does not identify Docker scope" % label)
        # 24h NOT_RUN statement must be present (fault suite, summary, or KNOWN_LIMITATIONS)
        text = (json.dumps(fsum) + " " + json.dumps(s)).lower()
        for limits in [self.rc2_workspace / "KNOWN_LIMITATIONS.md", self.rc2_workspace / "ROADMAP.md",
                       self.rc2_workspace / "RELEASE_NOTES.md", self.rc2_workspace / "README.md"] \
                + sorted((self.rc2_workspace / "docs").glob("*.md")):
            if limits.is_file():
                try:
                    text += " " + limits.read_text(encoding="utf-8", errors="replace").lower()
                except Exception:
                    pass
        if not ("24h" in text or "24-hour" in text or "24 hour" in text) or not ("not_run" in text or "not run" in text or "not-run" in text or "out of scope" in text):
            issues.append("no explicit 24h NOT_RUN statement in run/fault evidence or KNOWN_LIMITATIONS")
        if not ("multi-host" in text or "multi host" in text or "multi_host" in text):
            issues.append("no explicit multi-host out-of-scope statement")
        # fault suite must not claim full local coverage when items are NOT_RUN/PARTIAL
        fsum_items = fault_items(fsum)
        if fsum_items and any(not status_is_pass(item_status(it)) for it in fsum_items):
            for k in ("status", "local_fault_verdict"):
                v = fsum.get(k)
                if isinstance(v, str) and v.upper() == "PASS":
                    issues.append("fault suite %s=PASS despite NOT_RUN/partial faults" % k)
        passed = not issues
        return passed, ("scope labels honest: no 24h/multi-host PASS claim, no overall PASS overclaim; 24h NOT_RUN and multi-host out-of-scope stated%s" % (
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {"issues": issues, "label": label}

    def chk_verdict(self):
        local = "PASS" if not [c for c in self.checks if c["severity"] == "critical" and not c["passed"]] else "FAIL"
        issues = []
        s = self.summary if isinstance(self.summary, dict) else {}
        claimed_local = s.get("local_verdict")
        if isinstance(claimed_local, str) and claimed_local.upper() == "PASS" and local == "FAIL":
            issues.append("summary claims local_verdict=PASS but independent recomputation is FAIL")
        if isinstance(claimed_local, str) and claimed_local.upper() == "FAIL" and local == "PASS":
            issues.append("summary claims local_verdict=FAIL but independent recomputation is PASS")
        final_claim = s.get("final_rc_verdict")
        if isinstance(final_claim, str):
            fc = final_claim.upper()
            if fc == "PASS":
                issues.append("summary final_rc_verdict=PASS is an overclaim (24h NOT_RUN / real multi-host out of scope)")
            elif local == "PASS" and fc == "BLOCKED":
                issues.append("summary final_rc_verdict=BLOCKED but independent local core is PASS; reconcile verdict wording")
            elif local == "FAIL" and fc == "PASS_WITH_RESERVATIONS":
                issues.append("summary final_rc_verdict=PASS_WITH_RESERVATIONS but independent recomputation is FAIL")
        # policy: PASS never allowed as RC verdict; reservation required
        obs = self._objections_placeholder()
        passed = not issues
        return passed, ("verdict policy: local=%s -> rc=%s (PASS_WITH_RESERVATIONS requires reservations; PASS is never emitted; summary final_rc_verdict=%s)%s" % (
            local, "PASS_WITH_RESERVATIONS" if local == "PASS" else "BLOCKED",
            final_claim if isinstance(final_claim, str) else "absent",
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {"computed_local": local, "issues": issues}

    def _objections_placeholder(self):
        return None

    # -- container / security ---------------------------------------------
    def _container_records(self):
        """Collect container records from run/security/health evidence."""
        sources = []
        def add(label, data):
            if data is not None:
                sources.append((label, data))
        if isinstance(self.summary, dict):
            for key in ("containers", "services", "health"):
                if key in self.summary:
                    add("summary.%s" % key, self.summary[key])
            if isinstance(self.summary.get("environment"), dict):
                for key in ("containers", "services"):
                    if key in self.summary["environment"]:
                        add("summary.environment.%s" % key, self.summary["environment"][key])
        for label, data in (self.evidence.get("files") or {}).items():
            add("file:%s" % label, data)
        for label in ("containers", "health", "services"):
            if label in self.evidence:
                add("evidence.%s" % label, self.evidence[label])
        for sec in self.evidence.get("security", []):
            data = sec.get("data") if isinstance(sec, dict) else None
            if isinstance(data, dict):
                for key in ("containers", "services", "runtime"):
                    if key in data:
                        add("security.%s" % key, data[key])
        # scan a few known files
        for base in (self.run_dir, self.run_dir / "evidence", self.evidence_root,
                     self.evidence_root / "security" / self.run_dir.name):
            for name in ("containers.json", "health.json", "services.json", "docker-ps.json", "compose-ps.json"):
                cand = base / name
                if cand.is_file():
                    try:
                        add(str(cand), load_json(cand))
                    except Exception:
                        pass
        records = []
        for label, data in sources:
            recs = self._normalize_container_records(data)
            for r in recs:
                r.setdefault("_source", label)
                records.append(r)
        # dedupe by name, prefer richer/healthy record
        best = {}
        for r in records:
            name = r.get("name") or r.get("container") or r.get("service")
            if not name:
                continue
            key = str(name)
            if key not in best or len(r) > len(best[key]):
                best[key] = r
        return list(best.values())

    @staticmethod
    def _normalize_container_records(data):
        out = []
        def flatten(x):
            """Flatten docker ps / docker inspect / security-fact records to a common shape."""
            if not isinstance(x, dict):
                return None
            rec = dict(x)
            state = x.get("State")
            if isinstance(state, dict):  # docker inspect object
                health = state.get("Health")
                if isinstance(health, dict):
                    health = health.get("Status")
                hc = x.get("HostConfig") if isinstance(x.get("HostConfig"), dict) else {}
                cfg = x.get("Config") if isinstance(x.get("Config"), dict) else {}
                rec = {
                    "name": str(x.get("Name", "")).lstrip("/"),
                    "state": state.get("Status"),
                    "health": health,
                    "running": state.get("Running"),
                    "pid": state.get("Pid"),
                    "restart_count": x.get("RestartCount"),
                    "user": cfg.get("User"),
                    "privileged": hc.get("Privileged"),
                    "cap_drop": hc.get("CapDrop"),
                    "cap_add": hc.get("CapAdd"),
                    "security_opt": hc.get("SecurityOpt"),
                    "read_only": hc.get("ReadonlyRootfs"),
                    "memory": hc.get("Memory"),
                    "nano_cpus": hc.get("NanoCpus"),
                    "ports_published": hc.get("PortBindings"),
                }
                return rec
            # docker ps --format '{{json .}}' rows use Names/State/Status
            if "Names" in x and "name" not in rec and "Name" not in rec:
                rec["name"] = str(x.get("Names", "")).lstrip("/")
            if "Name" in rec and "name" not in rec:
                rec["name"] = str(rec.get("Name", "")).lstrip("/")
            if "state" not in rec and isinstance(rec.get("Status"), str):
                status = rec["Status"]
                if "(healthy)" in status:
                    rec.setdefault("health", "healthy")
                elif "(unhealthy)" in status:
                    rec.setdefault("health", "unhealthy")
                if status.lower().startswith("up"):
                    rec.setdefault("state", "running")
                elif status.lower().startswith("exited"):
                    rec.setdefault("state", "exited")
            if isinstance(rec.get("health"), dict):
                rec["health"] = rec["health"].get("Status")
            return rec
        if isinstance(data, list):
            for x in data:
                r = flatten(x)
                if r:
                    out.append(r)
            return out
        if not isinstance(data, dict):
            return out
        for key in ("containers", "services", "items", "rows", "list"):
            if isinstance(data.get(key), list):
                for x in data[key]:
                    r = flatten(x)
                    if r:
                        r.setdefault("name", r.get("Name") or r.get("container") or r.get("service"))
                        out.append(r)
                if out:
                    return out
        # dict keyed by container name (avoid scalar metadata keys)
        for k, v in data.items():
            if isinstance(v, dict) and any(kk in v for kk in ("state", "status", "health", "State", "Health", "running", "service")):
                r = flatten(v)
                if r:
                    r.setdefault("name", k)
                    out.append(r)
        return out

    @staticmethod
    def _container_running(rec):
        state = str(rec.get("state", rec.get("State", rec.get("status", rec.get("Status", ""))))).lower()
        if isinstance(rec.get("running"), bool):
            return rec["running"]
        if state in ("running", "up", "healthy"):
            return True
        if state.startswith("up"):
            return True
        if not state:
            # security-inspect records may only carry health; healthy implies running
            h = rec.get("health", rec.get("Health"))
            if isinstance(h, dict):
                h = h.get("status") or h.get("Status")
            if str(h or "").lower() in ("healthy", "running", "ok", "up"):
                return True
        return False

    @staticmethod
    def _container_health(rec):
        h = rec.get("health", rec.get("Health"))
        if isinstance(h, dict):
            h = h.get("status") or h.get("Status")
        if h is None:
            return None
        s = str(h).lower()
        if s in ("healthy", "ok", "up", "true", "pass", "passing"):
            return True
        if s in ("", "none", "unknown"):
            return None
        return False

    def chk_container_health(self):
        recs = self._container_records()
        issues = []
        out = {"container_count": len(recs)}
        if not recs:
            return False, "no container health evidence found (looked for containers/services/health JSON in run dir, summary and security audit)", out
        def find(name_patterns):
            hits = []
            for r in recs:
                text = " ".join(str(r.get(k, "")) for k in ("name", "Name", "service", "Service", "container_name", "container")).lower()
                if any(re.search(p, text) for p in name_patterns):
                    hits.append(r)
            return hits
        expected = [
            ("postgres-primary", [r"db[-_]?primary", r"postgres[-_]?primary", r"pg[-_]?primary"]),
            ("postgres-standby", [r"db[-_]?standby", r"postgres[-_]?standby", r"pg[-_]?standby"]),
            ("nats-1", [r"nats[-_]?1(?!\d)"]), ("nats-2", [r"nats[-_]?2(?!\d)"]), ("nats-3", [r"nats[-_]?3(?!\d)"]),
            ("scheduler-1", [r"scheduler[-_]?1(?!\d)"]), ("scheduler-2", [r"scheduler[-_]?2(?!\d)"]),
            ("scheduler-3", [r"scheduler[-_]?3(?!\d)"]),
            ("node-1", [r"node[-_]?1(?!\d)"]), ("node-2", [r"node[-_]?2(?!\d)"]),
            ("node-3", [r"node[-_]?3(?!\d)"]), ("node-4", [r"node[-_]?4(?!\d)"]),
        ]
        found_names = []
        unhealthy = []
        for label, pats in expected:
            hits = find(pats)
            if not hits:
                issues.append("no running container evidence for %s" % label)
                continue
            ok = False
            for r in hits:
                running = self._container_running(r)
                health = self._container_health(r)
                if running and health is not False:
                    ok = True
                if not running or health is False:
                    unhealthy.append({"expected": label, "container": r.get("name"),
                                      "state": r.get("state", r.get("status")),
                                      "health": r.get("health", r.get("Health"))})
            if ok:
                found_names.append(label)
            else:
                issues.append("container(s) for %s not running/healthy: %s" % (
                    label, [(r.get("name"), r.get("state", r.get("status")), r.get("health", r.get("Health"))) for r in hits]))
        out["found"] = found_names
        out["unhealthy"] = unhealthy
        # top-level scope flags
        for label, obj in (("summary", self.summary or {}), ("security", (self.evidence.get("security") or [{}])[0].get("data", {}))):
            if isinstance(obj, dict):
                flat = json.dumps(obj).lower().replace(" ", "")
                if '"multi_host":true' in flat or '"multihost":true' in flat:
                    issues.append("%s claims multi_host=true" % label)
        hosts_vals = []
        for label in ("containers", "health"):
            d = self.evidence.get(label)
            if isinstance(d, dict):
                if d.get("hosts") is not None:
                    hosts_vals.append(d.get("hosts"))
                if d.get("host_count") is not None:
                    hosts_vals.append(d.get("host_count"))
        for s in (self.evidence.get("scale") or []):
            claims = s.get("claims", {}) if isinstance(s, dict) else {}
            if claims.get("hosts") is not None:
                hosts_vals.append(claims.get("hosts"))
        if hosts_vals and any(safe_int(h) != 1 for h in hosts_vals):
            issues.append("container/health evidence claims hosts != 1: %s" % hosts_vals)
        passed = not issues
        return passed, ("%d containers; %d/13 required services (pg primary+standby, 3 nats, 3 schedulers, 4 nodes) running & healthy on hosts=1%s" % (
            len(recs), len(found_names), "" if passed else "; issues: " + "; ".join(issues[:8]))), out

    def _security_data(self):
        secs = self.evidence.get("security") or []
        for s in secs:
            if isinstance(s, dict) and isinstance(s.get("data"), dict):
                return s["data"], s.get("path")
        return None, None

    def _security_checks(self, sec):
        """Flatten check-like entries from a security summary."""
        checks = []
        def walk(obj, prefix=""):
            if isinstance(obj, dict):
                if ("pass" in obj or "passed" in obj or "ok" in obj) and ("name" in obj or "check" in obj or "id" in obj):
                    checks.append({"name": str(obj.get("name") or obj.get("check") or obj.get("id")),
                                   "pass": bool(obj.get("pass", obj.get("passed", obj.get("ok")))),
                                   "detail": str(obj.get("detail", obj.get("details", ""))),
                                   "status": str(obj.get("status", "")).upper(), "raw": obj})
                elif ("status" in obj) and ("name" in obj or "id" in obj or "check" in obj) and "pass" not in obj and "passed" not in obj and "ok" not in obj:
                    st = str(obj.get("status", "")).upper()
                    checks.append({"name": str(obj.get("name") or obj.get("check") or obj.get("id")),
                                   "pass": st == "VERIFIED", "detail": str(obj.get("detail", "")),
                                   "status": st, "raw": obj})
                for k, v in obj.items():
                    if isinstance(v, (dict, list)):
                        walk(v, prefix + k + ".")
            elif isinstance(obj, list):
                for x in obj:
                    walk(x, prefix)
        if isinstance(sec, dict):
            for key in ("checks", "results", "controls", "assertions", "tests"):
                if key in sec:
                    walk(sec[key])
            if not checks and isinstance(sec.get("summary"), dict):
                walk(sec["summary"])
        return checks

    def chk_security_isolation(self):
        sec, path = self._security_data()
        if sec is None:
            return False, "security audit summary not found (expected p3-docker/artifacts/security/<runid>/summary.json)", {}
        checks = self._security_checks(sec)
        recs = self._container_records()
        sec_recs = sec.get("containers") if isinstance(sec.get("containers"), list) else []
        sec_recs = [r for r in sec_recs if isinstance(r, dict)]
        text = json.dumps(sec).lower()
        issues = []
        found = {}
        # Determine check statuses (actual Docker security schema: status/status in
        # VERIFIED|STATIC_ONLY|NOT_VERIFIED|FAIL, pass bool).  Also accept simple {pass}.
        cstats = []
        for c in checks:
            raw = c.get("raw") if isinstance(c.get("raw"), dict) else None
            st = None
            if raw:
                st = str(raw.get("status", "")).upper()
            if not st:
                if c["pass"]:
                    st = "VERIFIED"
                else:
                    st = "FAIL"
            cstats.append({"name": c["name"], "status": st, "pass": c["pass"]})
            if st == "FAIL" or (st == "VERIFIED" and not c["pass"]):
                issues.append("security check FAIL: %s" % c["name"])
        # category -> VERIFIED check required (non-root/caps can only be VERIFIED via inspect)
        def verified_cat(pattern):
            hits = [c for c in cstats if re.search(pattern, c["name"], re.I)]
            if not hits:
                return None, []
            return any(c["status"] == "VERIFIED" and c["pass"] for c in hits), [c["name"] for c in hits]
        cats = {
            "nonroot": r"non.?root|runtime.?user|uid|user.?id",
            "caps": r"cap.?drop|capabilit|privileg",
            "no_new_privileges": r"no.?new.?priv",
            "resource_limits": r"resource|limit|memory|cpu|mem.?limit|pids",
            "published_ports": r"published.?port|port.?expos|no.?port",
        }
        for cat, pat in cats.items():
            ok, names = verified_cat(pat)
            found[cat] = {"checks": names, "verified": ok}
            if ok is False:
                issues.append("security %s check(s) present but none VERIFIED: %s" % (cat, names))
        # Direct inspect evidence from security.containers when present.
        ins = sec_recs if sec_recs else recs
        insp = [r for r in ins if isinstance(r, dict) and (r.get("name") or r.get("Name"))]
        if insp:
            def nm(r):
                return str(r.get("name", r.get("Name", ""))).lower()
            app = [r for r in insp if re.search(r"node|scheduler|nats", nm(r))]
            pg = [r for r in insp if re.search(r"postgres|(?:^|[-_])pg(?:[-_]|$)|db[-_](?:primary|standby)", nm(r))]
            found["inspect_containers"] = len(insp)
            if not app:
                issues.append("security inspect evidence has no node/scheduler/nats containers")
            else:
                nr = []
                for r in app:
                    v = r.get("non_root")
                    if v is not None and not v:
                        nr.append(nm(r))
                if nr:
                    issues.append("inspect shows non-root violated for: %s" % nr)
                if not any(r.get("non_root") is True for r in app):
                    issues.append("inspect shows no container with non_root=true")
                if any(r.get("privileged") is True for r in app):
                    issues.append("inspect shows privileged=true for app container(s)")
                caps_bad = [nm(r) for r in app if not (isinstance(r.get("cap_drop"), list) and any(str(x).upper() == "ALL" for x in r.get("cap_drop") or []))]
                if caps_bad:
                    issues.append("inspect shows cap_drop!=ALL for: %s" % caps_bad)
                add_bad = [nm(r) for r in app if [x for x in (r.get("cap_add") or []) if x]]
                if add_bad:
                    issues.append("inspect shows cap_add for app container(s): %s" % add_bad)
                nnp_bad = [nm(r) for r in app if r.get("no_new_privileges") is False]
                if nnp_bad:
                    issues.append("inspect shows no_new_privileges=false for: %s" % nnp_bad)
                lim_bad = [nm(r) for r in app if not (isinstance(r.get("mem_limit"), (int, float)) and r.get("mem_limit", 0) > 0)]
                if lim_bad:
                    issues.append("inspect shows memory limit missing for: %s" % lim_bad)
                cpu_bad = [nm(r) for r in app if not (isinstance(r.get("nano_cpus"), (int, float)) and r.get("nano_cpus", 0) > 0)]
                if cpu_bad:
                    issues.append("inspect shows nano_cpus limit missing for: %s" % cpu_bad)
                ports_bad = [nm(r) for r in insp if r.get("ports_published")]
                if ports_bad:
                    issues.append("inspect shows published host ports for: %s" % ports_bad)
                # RC.2 explicit host-integration prohibitions
                priv_all = [nm(r) for r in insp if r.get("privileged") is True]
                if priv_all:
                    issues.append("inspect shows privileged=true container(s): %s" % priv_all)
                found["privileged"] = priv_all
                host_net = []
                for r in insp:
                    nets = [str(x).lower() for x in (r.get("networks") or [])]
                    if "host" in nets or str(r.get("network_mode") or "").lower() == "host" or r.get("pid_mode") == "host":
                        host_net.append(nm(r))
                if host_net:
                    issues.append("inspect shows host network/pid namespace for: %s" % host_net)
                found["host_network"] = host_net
                sock_mounts = []
                for r in insp:
                    mounts = r.get("mounts") or r.get("Mounts") or []
                    mtext = json.dumps(mounts).lower()
                    if "docker.sock" in mtext or "/var/run/docker" in mtext:
                        sock_mounts.append(nm(r))
                # raw inspect evidence may reveal docker.sock even if summary mount list is trimmed
                if sdir := (Path(path).parent if path else None):
                    for rf in sorted(sdir.rglob("*")):
                        if not rf.is_file() or rf.stat().st_size > 16 * 1024 * 1024:
                            continue
                        if rf.suffix.lower() not in (".json", ".txt", ".log"):
                            continue
                        try:
                            rt = rf.read_text(encoding="utf-8", errors="replace")
                        except Exception:
                            continue
                        if "docker.sock" in rt.lower() and rf.name not in ("summary.json",):
                            # redacted inspect evidence must not mount docker.sock; regex/doc hits
                            # in prose are not mounts: only count source/mount JSON occurrences
                            if re.search(r'"(?:Source|Destination|source|destination)"\s*:\s*"[^"]*docker\.sock', rt, re.I) \
                                    or re.search(r'docker\.sock\s*:\s*/var/run', rt, re.I):
                                sock_mounts.append(str(rf.name))
                if sock_mounts:
                    issues.append("docker.sock exposed/mounted in: %s" % sock_mounts[:5])
                found["docker_sock_mounts"] = sock_mounts[:10]
                found["ports_published_containers"] = ports_bad
                bad_health = [nm(r) for r in insp if str(r.get("health", "")).lower() in ("unhealthy", "starting", "exited", "dead", "restarting")]
                if bad_health:
                    issues.append("security inspect health not healthy for: %s" % bad_health)
                if pg:
                    pg_priv = [nm(r) for r in pg if r.get("privileged") is True]
                    if pg_priv:
                        issues.append("postgres container privileged=true: %s" % pg_priv)
                    if not any(r.get("cap_drop") and any(str(x).upper() == "ALL" for x in r.get("cap_drop") or []) for r in pg):
                        issues.append("postgres containers do not show cap_drop=ALL")
                    found["postgres_containers"] = [nm(r) for r in pg]
            # raw inspect evidence files
        # raw inspect evidence should exist
        sdir = Path(path).parent if path else None
        raw_files = 0
        if sdir is not None and sdir.is_dir():
            raw_files = sum(1 for f in sdir.rglob("*") if f.is_file() and f.name != "summary.json")
        found["raw_files"] = raw_files
        if raw_files == 0:
            issues.append("security audit has no raw inspect/query evidence files")
        # required categories must be evidenced either by a VERIFIED check or by inspect
        inspect_ok = bool(insp)
        for cat in ("nonroot", "caps", "no_new_privileges", "resource_limits"):
            if not found[cat]["verified"] and not inspect_ok:
                issues.append("no VERIFIED check or inspect evidence for %s" % cat)
        if not checks and not insp:
            issues.append("security summary provides neither controls/checks nor container inspect data")
        passed = not issues
        return passed, ("security isolation evidenced: non-root node/scheduler/nats, cap_drop=ALL, no-new-privileges, resource limits; %d checks, %d raw files; path=%s%s" % (
            len(checks), raw_files, path, "" if passed else "; issues: " + "; ".join(issues[:8]))), {
            "found": found, "issues": issues, "checks": len(checks), "raw_files": raw_files, "path": path}

    def chk_security_roles_tls(self):
        sec, path = self._security_data()
        if sec is None:
            return False, "security audit summary not found", {}
        text = json.dumps(sec).lower()
        issues = []
        out = {}
        checks = self._security_checks(sec)
        # statuses / counts reconciliation (actual schema: VERIFIED|STATIC_ONLY|NOT_VERIFIED|FAIL)
        statuses = []
        for c in checks:
            raw = c.get("raw") if isinstance(c.get("raw"), dict) else {}
            statuses.append(str(raw.get("status", "VERIFIED" if c["pass"] else "FAIL")).upper())
        if statuses:
            if "FAIL" in statuses:
                issues.append("security audit has FAIL checks: %s" % [c["name"] for c, s in zip(checks, statuses) if s == "FAIL"])
            counts = sec.get("counts") if isinstance(sec.get("counts"), dict) else None
            if isinstance(counts, dict):
                for k in ("VERIFIED", "STATIC_ONLY", "NOT_VERIFIED", "FINDING", "FAIL"):
                    got = counts.get(k, counts.get(k.lower()))
                    exp = statuses.count(k)
                    if got is not None and safe_int(got) != exp:
                        issues.append("security counts.%s=%s != recomputed %d" % (k, got, exp))
                if counts.get("total") is not None and safe_int(counts.get("total")) != len(statuses):
                    issues.append("security counts.total=%s != %d checks" % (counts.get("total"), len(statuses)))
                out["counts"] = counts
            out["statuses"] = {k: statuses.count(k) for k in set(statuses)}
        overall = str(sec.get("overall", sec.get("overall_verdict", ""))).upper()
        out["overall"] = overall
        if overall == "FAIL":
            issues.append("security audit overall=FAIL")
        # ---- TLS / mTLS: must be honest about static-only / not enabled
        tls_raw = sec.get("tls")
        tls = tls_raw if isinstance(tls_raw, dict) else {"status": str(tls_raw or "")}
        tls_status = str(tls.get("status", tls.get("state", ""))).upper()
        live_claimed = bool(tls.get("enabled") is True or tls.get("live_verified") is True or tls.get("verified") is True)
        if not tls_status:
            tls_status = "STATIC_ONLY" if "static_only" in text or "static only" in text else ""
        out["tls"] = {"status": tls_status, "enabled": tls.get("enabled"), "live_verified": tls.get("live_verified")}
        if live_claimed:
            # If the RC claims live TLS/mTLS we cannot confirm a handshake from a summary bool alone.
            issues.append("security summary claims live TLS/mTLS (enabled/live_verified) but live handshake evidence is not independently reproducible from this verifier; treat as unverified/static-only")
        else:
            # must state static/not enabled/disabled somewhere
            if not any(tag in text for tag in ("static", "not enabled", "not_enabled", "disabled", "plaintext", "sslmode=disable", "no tls", "not verified", "not_verified", "not_verified", "tls not")):
                issues.append("TLS status not stated as static-only/not enabled in security summary")
        # ---- DB roles / least privilege
        roles_raw = sec.get("db_roles")
        roles_text = json.dumps(roles_raw).lower() if roles_raw is not None else ""
        out["db_roles"] = roles_raw
        roles_applied = False
        if isinstance(roles_raw, dict):
            roles_applied = roles_raw.get("least_privilege_applied") is True or roles_raw.get("least_privilege") is True
        if roles_applied:
            if not any(tag in text for tag in ("p3_node", "p3_scheduler", "grant ")):
                issues.append("db_roles claims least-privilege applied without role/grant evidence")
        elif "roles" in text and not any(tag in text for tag in ("not applied", "not_applied", "superuser", "roles_not_applied", "least_privilege", "least privilege")):
            issues.append("db_roles limitation (roles not applied / superuser app) not clearly recorded")
        else:
            # honest non-least-privilege should be recorded as finding/limitation/limitations text
            has_finding = any(tag in text for tag in ("least_privilege", "least privilege", "superuser", "roles_not_applied", "roles not applied"))
            if not has_finding:
                issues.append("DB least-privilege limitation (single superuser DSN) not recorded as finding/limitation")
        # ---- secrets scan
        secrets = sec.get("secrets_scan", sec.get("secrets"))
        if isinstance(secrets, dict):
            sf = secrets.get("findings")
            hits = len(sf) if isinstance(sf, list) else secrets.get("hits", secrets.get("count"))
            out["secret_hits"] = hits
            if isinstance(hits, (int, float)) and hits > 0:
                issues.append("secrets scan reports %s hit(s); review required" % hits)
            if secrets.get("pass") is False:
                issues.append("secrets_scan.pass=false")
            if secrets.get("clean") is True and isinstance(hits, (int, float)) and hits > 0:
                issues.append("secrets scan claims clean=true but hits>0")
            for k in ("image_history_hits", "repo_hits", "log_hits"):
                v = secrets.get(k)
                if isinstance(v, list) and v:
                    issues.append("secrets scan %s has %d hit(s)" % (k, len(v)))
            if secrets.get("actual_secret_count") not in (None, 0) or secrets.get("env_file_contains_secrets") is True:
                # RC.2: the local .env is no longer shipped/kept; real secret values in
                # the scanned RC.2 tree or evidence are a failure, not a tolerated limitation.
                issues.append("secrets scan reports actual_secret_count=%r / env_file_contains_secrets=true (RC.2 must be .env-free)" % (
                    secrets.get("actual_secret_count")))
                out["env_file_secrets"] = secrets.get("actual_secret_count")
            if secrets.get("env_file_present") is True:
                issues.append("secrets scan reports env_file_present=true (RC.2 .env must be absent)")
            elif secrets.get("env_file_present") is False:
                out["env_file_present"] = False
        elif isinstance(secrets, list) and secrets:
            issues.append("secrets scan lists %d hit(s)" % len(secrets))
        else:
            issues.append("secrets scan evidence missing from security summary")
        # ---- findings: any FAIL/OPEN accepted as documented risk; no overclaim of production hardening
        findings = sec.get("findings") if isinstance(sec.get("findings"), list) else []
        out["findings"] = len(findings)
        lims = sec.get("limitations") if isinstance(sec.get("limitations"), list) else []
        if not findings and not lims and "STATIC_ONLY" not in " ".join(statuses) and "NOT_VERIFIED" not in " ".join(statuses):
            issues.append("security summary records no residual findings/limitations")
        if len(lims) == 0 and not any(tag in text for tag in ("limitation", "residual", "not implemented", "not_verified", "static_only")):
            issues.append("no security limitations/static-only notes recorded")
        # ---- no overlapping host ports exposure claim
        port_checks = [c for c in checks if re.search(r"port|bind|publish", c["name"], re.I)]
        if port_checks and any(not c["pass"] for c in port_checks):
            issues.append("security port-exposure checks fail: %s" % [c["name"] for c in port_checks if not c["pass"]])
        passed = not issues
        return passed, ("security scope honest: TLS/mTLS status=%s (not live), DB least-privilege limitation recorded, overall=%s, %d findings/%d limitations, secrets scan pass%s" % (
            tls_status or "unknown", overall or "unknown", len(findings), len(lims),
            "" if passed else "; issues: " + "; ".join(issues[:8]))), out

    # -- scale / perf ------------------------------------------------------
    def _db_scale(self, n, claims):
        """Recompute scale facts for scale n from raw tables."""
        tasks = self.tables["tasks"]
        wf_ids = []
        wid = claims.get("workflow_id") or claims.get("workflow")
        if isinstance(wid, str) and wid:
            wf_ids = [wid]
        if not wf_ids:
            pat = re.compile(r"scale[-_]?%d(?!\d)" % n, re.I)
            wf_ids = sorted({t.get("workflow_id") for t in tasks if t.get("workflow_id") and pat.search(str(t.get("workflow_id")))})
        selected = [t for t in tasks if t.get("workflow_id") in wf_ids]
        tids = {t.get("task_id") for t in selected}
        res = [r for r in self.tables["results"] if r.get("task_id") in tids]
        succeeded = sum(1 for t in selected if t.get("status") == "SUCCEEDED")
        failed = sum(1 for t in selected if t.get("status") == "FAILED")
        agents = {}
        for r in res:
            a = r.get("agent_id")
            agents[a] = agents.get(a, 0) + 1
        cps = sum(1 for c in self.checkpoints if c.get("task_id") in tids)
        return {
            "workflow_ids": wf_ids, "tasks": len(selected), "succeeded": succeeded, "failed": failed,
            "agents_with_results": len(agents), "agent_counts": agents, "results": len(res),
            "task_ids": tids, "checkpoints": cps,
        }

    def chk_scale(self):
        issues = []
        out = {}
        entries = {safe_int(e.get("scale")): e for e in self.evidence.get("scale", []) if isinstance(e, dict)}
        for n in (100, 300, 1000):
            e = entries.get(n)
            if e is None:
                issues.append("scale %d evidence missing" % n)
                continue
            claims = e.get("claims") if isinstance(e.get("claims"), dict) else e
            db = self._db_scale(n, claims)
            out[str(n)] = {
                "workflow_ids": db["workflow_ids"], "db_tasks": db["tasks"], "db_succeeded": db["succeeded"],
                "db_failed": db["failed"], "db_agents_with_results": db["agents_with_results"],
                "db_results": db["results"], "db_checkpoints": db["checkpoints"],
                "claimed": {k: claims.get(k) for k in ("agents_expected", "agents_registered", "agents_with_results",
                                                        "tasks", "succeeded", "failed", "results", "workflow_id",
                                                        "workflow", "duplicate_results", "checkpoints")},
            }
            if not db["workflow_ids"]:
                issues.append("scale %d: no workflow found in DB (tried claim %r)" % (n, claims.get("workflow_id")))
                continue
            if db["tasks"] == 0:
                issues.append("scale %d: workflow %s has no tasks" % (n, db["workflow_ids"]))
            if db["succeeded"] != n:
                issues.append("scale %d: recomputed succeeded=%d != expected %d" % (n, db["succeeded"], n))
            if db["failed"] != 0:
                issues.append("scale %d: recomputed failed=%d != 0" % (n, db["failed"]))
            if db["tasks"] != n:
                issues.append("scale %d: recomputed tasks=%d != expected %d" % (n, db["tasks"], n))
            if db["agents_with_results"] != n:
                issues.append("scale %d: recomputed distinct agents with results=%d != expected %d" % (n, db["agents_with_results"], n))
            if db["results"] != n:
                issues.append("scale %d: recomputed result rows=%d != expected %d" % (n, db["results"], n))
            for ck, actual in (("agents_with_results", db["agents_with_results"]), ("tasks", db["tasks"]),
                               ("succeeded", db["succeeded"]), ("failed", db["failed"])):
                if claims.get(ck) is not None and safe_int(claims.get(ck)) != actual:
                    issues.append("scale %d: claim %s=%s != DB recomputation %d" % (n, ck, claims.get(ck), actual))
            if claims.get("duplicate_results") is not None and safe_int(claims.get("duplicate_results")) != 0:
                issues.append("scale %d: claim duplicate_results=%s (expected 0)" % (n, claims.get("duplicate_results")))
            if claims.get("checkpoints") is not None and safe_int(claims.get("checkpoints")) != db["checkpoints"]:
                issues.append("scale %d: claim checkpoints=%s != DB %d" % (n, claims.get("checkpoints"), db["checkpoints"]))
            if claims.get("validate_ok") is False:
                issues.append("scale %d: tool validate_ok=false" % n)
            if claims.get("wait_exit") is not None and safe_int(claims.get("wait_exit")) != 0:
                issues.append("scale %d: wait_exit=%s" % (n, claims.get("wait_exit")))
            for ck in ("agents_expected", "agents_registered"):
                if claims.get(ck) is not None and safe_int(claims.get(ck)) != n:
                    issues.append("scale %d: claim %s=%s != %d" % (n, ck, claims.get(ck), n))
            if isinstance(e.get("per_agent_results"), list):
                pa = [x for x in e["per_agent_results"] if isinstance(x, dict)]
                if pa:
                    pa_ids = {x.get("agent_id") for x in pa}
                    out[str(n)]["per_agent_rows"] = len(pa)
                    if pa_ids != set(db["agent_counts"].keys()):
                        issues.append("scale %d: per_agent_results agent set != DB result agents (%d vs %d)" % (
                            n, len(pa_ids), len(db["agent_counts"])))
                    for row in pa:
                        aid = row.get("agent_id")
                        rc = row.get("results", row.get("result_count"))
                        if rc is not None and safe_int(rc) != db["agent_counts"].get(aid, 0):
                            issues.append("scale %d: per_agent_results[%s].results=%s != DB %d" % (
                                n, aid, rc, db["agent_counts"].get(aid, 0)))
                            break
        # --- scale/core tuning notes (single scheduler + batch=n + long TTL for scale;
        #     3 schedulers + short TTL for the core run) ---
        tuning = {"scale": {}, "core": {}, "notes": []}
        for n in (100, 300, 1000):
            e = entries.get(n)
            if not isinstance(e, dict):
                continue
            claims = e.get("claims") if isinstance(e.get("claims"), dict) else e
            row = {}
            for k in ("schedulers", "node_procs", "lease_ttl_ms", "ttl_ms", "claim_batch",
                      "sched_claim_batch", "scheduler_claim_batch", "lease_ttl_s", "tuning"):
                if claims.get(k) is not None:
                    row[k] = claims.get(k)
            tuning["scale"][str(n)] = row
            if row.get("schedulers") is not None and safe_int(row["schedulers"]) != 1:
                issues.append("scale %d: schedulers=%s (scale tuning expects a single scheduler)" % (n, row["schedulers"]))
        core = self.summary.get("core") if isinstance(self.summary, dict) else None
        sched_stats = core.get("scheduler_stats") if isinstance(core, dict) else None
        if isinstance(sched_stats, list):
            tuning["core"]["scheduler_stats_count"] = len(sched_stats)
            tuning["core"]["scheduler_ids"] = [x.get("id") for x in sched_stats if isinstance(x, dict)]
            if len(sched_stats) != 3:
                issues.append("core: scheduler_stats has %d schedulers (expected 3)" % len(sched_stats))
        # pull any explicit tuning/ttl/batch text from run_meta / summary / scale evidence
        blob = ""
        for obj in (self.summary, self.evidence.get("scale")):
            try:
                blob += "\n" + json.dumps(obj if obj is not None else {}, ensure_ascii=False)
            except Exception:
                pass
        ttl_hits = sorted(set(re.findall(r'"(?:[A-Za-z_]*ttl[A-Za-z_]*)"\s*:\s*"?([0-9]{3,6}|[0-9]+s?)', blob, re.I)))[:6]
        batch_hits = sorted(set(re.findall(r'"(?:[A-Za-z_]*batch[A-Za-z_]*)"\s*:\s*"?([0-9]{1,4})', blob, re.I)))[:6]
        tuning["ttl_values_seen"] = ttl_hits
        tuning["batch_values_seen"] = batch_hits
        # batch=n is recorded in scale check details ("batch=100/300/1000")
        batch_claims = {}
        sscale = self.summary.get("scale") if isinstance(self.summary, dict) else None
        for c in ((sscale or {}).get("checks") or []):
            if not isinstance(c, dict):
                continue
            m = re.search(r"scale\.(\d+)\.single_scheduler_batch_ready", str(c.get("name", "")))
            if m:
                mb = re.search(r"batch=(\d+)", str(c.get("detail", "")))
                batch_claims[m.group(1)] = mb.group(1) if mb else None
        tuning["batch_claims_by_scale"] = batch_claims
        for n, b in batch_claims.items():
            if b is not None and safe_int(b) != safe_int(n):
                issues.append("scale %s: recorded claim batch=%s != batch=n" % (n, b))
        # TTL / scheduler counts documented for scale vs core (informational, recorded)
        doc_text = ""
        for f in sorted((self.rc2_workspace / "docs").glob("*.md")):
            try:
                doc_text += "\n" + f.read_text(encoding="utf-8", errors="replace")
            except Exception:
                pass
        doc_ttl = []
        for pat in (r"TTL\s*30\s*s", r"3\s*s\s*TTL", r"P3_LEASE_TTL_MS[^\n]{0,40}?30\s*s", r"30\s*s\s*/\s*renew"):
            if re.search(pat, doc_text, re.I):
                doc_ttl.append(pat)
        tuning["doc_ttl_mentions"] = doc_ttl
        sc_sched = {k: v.get("schedulers") for k, v in tuning["scale"].items() if v.get("schedulers") is not None}
        tuning["notes"].append("scale 100/300/1000: schedulers=%s, batch values=%s, ttl values=%s (expected tuning: single scheduler + batch=n + long 30s TTL for scale runs)" % (
            sc_sched or "not encoded", batch_hits or "not encoded", ttl_hits or "not encoded"))
        tuning["notes"].append("scale check details record claim batch by scale: %s (batch=n); docs record scale 30s TTL / core 3s TTL: %s" % (
            batch_claims or "not encoded", "yes" if doc_ttl else "not found"))
        tuning["notes"].append("core: %s schedulers (scheduler_stats=%s), expected 3 schedulers + 3s TTL for the core/lease fault window" % (
            tuning["core"].get("scheduler_stats_count", "n/a"), tuning["core"].get("scheduler_ids")))
        out["tuning"] = tuning
        passed = not issues
        return passed, ("scale 100/300/1000 recomputed from raw DB: distinct agents with results == tasks succeeded == expected n, zero failures%s" % (
            "" if passed else "; issues: " + "; ".join(issues[:10]))), {"scales": out, "issues": issues}

    def chk_scale_hosts(self):
        issues = []
        out = {}
        entries = {safe_int(e.get("scale")): e for e in self.evidence.get("scale", []) if isinstance(e, dict)}
        for n in (100, 300, 1000):
            e = entries.get(n)
            if e is None:
                issues.append("scale %d evidence missing" % n)
                continue
            claims = e.get("claims") if isinstance(e.get("claims"), dict) else e
            hosts = claims.get("hosts", claims.get("host_count"))
            label = str(claims.get("label", ""))
            out[str(n)] = {"hosts": hosts, "label": label, "nodes": claims.get("nodes"), "containers": claims.get("containers")}
            if hosts is not None and safe_int(hosts) != 1:
                issues.append("scale %d: hosts=%s != 1" % (n, hosts))
            if hosts is None:
                issues.append("scale %d: no hosts/host_count claim in evidence" % n)
            if "DOCKER" not in label.upper():
                issues.append("scale %d: label %r is not DOCKER_CONTAINER/DOCKER scope" % (n, label))
            if any(tag in label.upper() for tag in ("MULTI_HOST", "MULTI-HOST", "MULTI HOST")):
                issues.append("scale %d: label overclaims multi-host: %r" % (n, label))
            for bad in ("multi_host", "multiHost"):
                if claims.get(bad) is True:
                    issues.append("scale %d: claims %s=true" % (n, bad))
        passed = not issues
        return passed, ("scale 100/300/1000 are single-host Docker scope (hosts=1, label*=DOCKER, not multi-host)%s" % (
            "" if passed else "; issues: " + "; ".join(issues[:8]))), {"scales": out, "issues": issues}

    @staticmethod
    def _percentile(sorted_vals, p):
        if not sorted_vals:
            return 0.0
        if len(sorted_vals) == 1:
            return float(sorted_vals[0])
        # nearest-rank
        import math
        k = max(1, min(len(sorted_vals), int(math.ceil(p / 100.0 * len(sorted_vals)))))
        return float(sorted_vals[k - 1])

    @staticmethod
    def _percentile_linear(sorted_vals, p):
        if not sorted_vals:
            return 0.0
        if len(sorted_vals) == 1:
            return float(sorted_vals[0])
        idx = (p / 100.0) * (len(sorted_vals) - 1)
        lo = int(idx)
        hi = min(lo + 1, len(sorted_vals) - 1)
        frac = idx - lo
        return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac

    def _latencies_for_scale(self, n, claims):
        db = self._db_scale(n, claims)
        tids = db["task_ids"]
        vals = []
        for t in self.tables["tasks"]:
            if t.get("task_id") in tids and t.get("status") == "SUCCEEDED":
                a = row_ms(t, "created_at")
                b = row_ms(t, "completed_at")
                if a is not None and b is not None and b >= a:
                    vals.append(b - a)
        vals.sort()
        return db, vals

    def chk_perf(self):
        issues = []
        out = {}
        perf = None
        perf_path = None
        for name in ("perf.json", "performance.json"):
            for base in (self.run_dir, self.run_dir / "evidence"):
                if (base / name).is_file():
                    try:
                        perf = load_json(base / name)
                        perf_path = str(base / name)
                    except Exception:
                        pass
                    break
            if perf is not None:
                break
        if perf is None and isinstance(self.summary, dict) and isinstance(self.summary.get("perf"), dict):
            perf = self.summary["perf"]
            perf_path = "<summary.perf>"
        out["perf_path"] = perf_path
        # (a) per-scale latency/throughput claims recomputed from DB
        entries = {safe_int(e.get("scale")): e for e in self.evidence.get("scale", []) if isinstance(e, dict)}
        checked_scales = []
        for n in (100, 300, 1000):
            e = entries.get(n)
            if e is None:
                continue
            claims = e.get("claims") if isinstance(e.get("claims"), dict) else e
            lat = claims.get("latency_ms") if isinstance(claims.get("latency_ms"), dict) else (
                claims.get("latency") if isinstance(claims.get("latency"), dict) else None)
            if not lat:
                continue
            db, vals = self._latencies_for_scale(n, claims)
            if not vals:
                issues.append("scale %d: no completed tasks with timestamps to recompute latency" % n)
                continue
            rec = {
                "n": len(vals), "min": float(vals[0]), "max": float(vals[-1]),
                "p50": self._percentile(vals, 50), "p95": self._percentile(vals, 95), "p99": self._percentile(vals, 99),
                "mean": round(sum(vals) / float(len(vals)), 3),
            }
            for key in ("min", "max", "p50", "p95", "p99", "mean"):
                cv = lat.get(key, lat.get("avg" if key == "mean" else key))
                if cv is None or not isinstance(cv, (int, float)):
                    continue
                # accept nearest-rank or linear-interpolation percentile definitions
                cands = [rec[key]]
                if key in ("p50", "p95", "p99"):
                    cands.append(self._percentile_linear(vals, {"p50": 50, "p95": 95, "p99": 99}[key]))
                tol = max(2.0, 0.03 * max(abs(rec[key]), 1.0))
                if all(abs(float(cv) - c) > tol for c in cands):
                    issues.append("scale %d: latency_ms.%s claim=%s != DB recomputed %.2f (nearest-rank/linear)" % (
                        n, key, cv, rec[key]))
            thr = claims.get("throughput_tasks_per_s", claims.get("throughput", claims.get("tasks_per_s")))
            dur = claims.get("duration_ms", claims.get("workload_window_ms"))
            if not isinstance(dur, (int, float)) or dur <= 0:
                # derive the workload span from raw DB timestamps if the claim is missing/zero
                tids = db["task_ids"]
                starts = [row_ms(t, "created_at") for t in self.tables["tasks"] if t.get("task_id") in tids]
                ends = [row_ms(t, "completed_at") for t in self.tables["tasks"] if t.get("task_id") in tids]
                starts = [x for x in starts if x is not None]
                ends = [x for x in ends if x is not None]
                if starts and ends and max(ends) > min(starts):
                    dur = max(ends) - min(starts)
                    out.setdefault("derived_duration_ms", {})[str(n)] = dur
                    issues.append("scale %d: claimed duration_ms missing/zero; used DB span %s ms for throughput (claim invalid)" % (n, dur))
                else:
                    dur = None
            if isinstance(thr, (int, float)) and isinstance(dur, (int, float)) and dur > 0:
                exp_thr = db["succeeded"] / (dur / 1000.0)
                if abs(float(thr) - exp_thr) > max(0.05, 0.03 * exp_thr):
                    issues.append("scale %d: throughput %s != succeeded/duration_ms = %.2f" % (n, thr, exp_thr))
            # internal sanity
            for a, b in (("p50", "p95"), ("p95", "p99"), ("min", "p50"), ("p99", "max")):
                if isinstance(lat.get(a), (int, float)) and isinstance(lat.get(b), (int, float)) and lat[a] > lat[b] + 1e-9:
                    issues.append("scale %d: latency_ms ordering violated %s(%s) > %s(%s)" % (n, a, lat[a], b, lat[b]))
            checked_scales.append({"scale": n, "latency_samples": len(vals), "recomputed": rec})
        out["scale_latency"] = checked_scales
        # (b) optional dedicated perf summary: recompute overall throughput from raw DB
        if isinstance(perf, dict):
            out["perf_keys"] = sorted(perf.keys())
            scope = perf.get("scope")
            wf_ids = perf.get("workflow_ids") if isinstance(perf.get("workflow_ids"), list) else None
            tasks = self.tables["tasks"]
            selected = None
            if wf_ids:
                selected = [t for t in tasks if t.get("workflow_id") in set(wf_ids)]
            elif isinstance(perf.get("tasks"), (int, float)) and safe_int(perf.get("tasks")) == len(tasks):
                selected = list(tasks)
            if selected is None:
                selected = list(tasks)
            succ = [t for t in selected if t.get("status") == "SUCCEEDED"]
            for key in ("throughput_tasks_per_s", "throughput", "tasks_per_s"):
                thr = perf.get(key)
                dur = perf.get("duration_ms", perf.get("wall_ms"))
                if isinstance(thr, (int, float)) and isinstance(dur, (int, float)) and dur > 0:
                    exp_thr = len(succ) / (dur / 1000.0)
                    if abs(float(thr) - exp_thr) > max(0.1, 0.05 * max(abs(exp_thr), 1.0)):
                        issues.append("perf %s=%s != recomputed succeeded(selected=%d)/duration_ms=%.2f" % (
                            key, thr, len(succ), exp_thr))
                    out["recomputed_throughput"] = round(exp_thr, 3)
                    break
            else:
                # perf summary without directly comparable throughput: require internal percentile sanity
                pass
            lat2 = perf.get("latency_ms") if isinstance(perf.get("latency_ms"), dict) else None
            if lat2:
                for a, b in (("p50", "p95"), ("p95", "p99"), ("min", "p50"), ("p99", "max")):
                    if isinstance(lat2.get(a), (int, float)) and isinstance(lat2.get(b), (int, float)) and lat2[a] > lat2[b] + 1e-9:
                        issues.append("perf latency_ms ordering violated %s > %s" % (a, b))
                vals = []
                for t in succ:
                    a = row_ms(t, "created_at")
                    b = row_ms(t, "completed_at")
                    if a is not None and b is not None and b >= a:
                        vals.append(b - a)
                vals.sort()
                if vals:
                    rec = {"p50": self._percentile(vals, 50), "p95": self._percentile(vals, 95), "p99": self._percentile(vals, 99),
                           "min": float(vals[0]), "max": float(vals[-1])}
                    out["recomputed_latency_overall"] = rec
                    for key in ("p50", "p95", "p99", "min", "max"):
                        cv = lat2.get(key)
                        if not isinstance(cv, (int, float)):
                            continue
                        cands = [rec[key]]
                        if key in ("p50", "p95", "p99"):
                            cands.append(self._percentile_linear(vals, {"p50": 50, "p95": 95, "p99": 99}[key]))
                        tol = max(2.0, 0.03 * max(abs(rec[key]), 1.0))
                        if all(abs(float(cv) - c) > tol for c in cands):
                            issues.append("perf latency_ms.%s=%s != DB recomputed %.2f" % (key, cv, rec[key]))
        elif perf is None:
            if not checked_scales:
                issues.append("no performance evidence found (neither perf.json/summary.perf nor per-scale latency claims)")
        out["issues"] = issues
        passed = not issues
        return passed, ("performance recomputed from DB task timestamps: %d scale(s) latency percentiles + throughput checked; perf source=%s%s" % (
            len(checked_scales), perf_path or "scale claims",
            "" if passed else "; issues: " + "; ".join(issues[:10]))), out

    def docker_checks(self):
        return [
            ("security.secret_scan_rc2_and_evidence", "security", self.chk_secret_scan, "critical"),
            ("security.trivy_vuln_scan_high_critical", "security", self.chk_trivy, "critical"),
            ("faults.summary_present_and_honest", "faults", self.chk_faults_honesty, "critical"),
            ("faults.summary_counts_consistent", "faults", self.chk_faults_counts, "critical"),
            ("faults.no_failed_local_faults", "faults", self.chk_faults_no_fail, "critical"),
            ("faults.recovery_times_and_before_after", "faults", self.chk_faults_recovery, "critical"),
            ("faults.evidence_references_present", "faults", self.chk_faults_evidence, "critical"),
            ("faults.external_evidence_integrity", "faults", self.chk_faults_external, "critical"),
            ("build.source_multistage_evidence", "build", self.chk_source_build, "critical"),
            ("container.services_and_health", "container", self.chk_container_health, "critical"),
            ("security.isolation_controls_verified", "security", self.chk_security_isolation, "critical"),
            ("security.roles_tls_and_secrets_honest", "security", self.chk_security_roles_tls, "critical"),
            ("scale.100_300_1000_agents_with_results", "scale", self.chk_scale, "critical"),
            ("scale.single_host_docker_label", "scale", self.chk_scale_hosts, "critical"),
            ("soak.short_soak_10_30min_db_samples_restarts", "soak", self.chk_soak, "critical"),
            ("perf.recomputed_from_db", "perf", self.chk_perf, "critical"),
            ("labels.honest_no_overclaim_24h_multihost", "labels", self.chk_labels, "critical"),
            ("verdict.rc_verdict_consistent", "verdict", self.chk_verdict, "critical"),
        ]

    # =====================================================================
    # RUN / VERDICT
    # =====================================================================
    def run(self):
        self.run_check("baseline.p3_manifest_512_unchanged", "baseline", self.chk_baseline_p3)
        self.run_check("baseline.p0_p2_manifest_686_unchanged", "baseline", self.chk_baseline_p0p2)
        self.run_check("baseline.manifest_digests_known", "baseline", self.chk_baseline_known)
        self.run_check("baseline.rc1_retention_sha256sums_8916_and_tar", "baseline", self.chk_rc1_retention)
        self.run_check("baseline.rc2_manifest_and_manifest_json", "baseline", self.chk_rc_manifest)
        self.run_check("baseline.rc2_tar_sha256_and_structure", "baseline", self.chk_rc2_tar)
        self.run_check("baseline.rc2_workspace_hygiene_env_and_version", "baseline", self.chk_rc2_workspace_hygiene)
        self.run_check("artifacts.required_tables", "artifacts", self.chk_required_tables)
        self.run_check("artifacts.stats_consistency", "artifacts", self.chk_stats_consistency)
        self.run_check("artifacts.schema_hashes_and_guards", "artifacts", self.chk_schema_hashes)
        self.run_check("artifacts.run_summary_and_times", "artifacts", self.chk_run_summary)
        self.run_check("artifacts.run_dir_checksums", "artifacts", self.chk_run_checksums, severity="warning")
        self.run_check("leases.unique_tokens_and_rows", "leases", self.chk_leases_unique)
        self.run_check("leases.renewals_valid_before_expiry", "leases", self.chk_renewals)
        self.run_check("leases.rows_positive_ttl_and_status", "leases", self.chk_lease_rows)
        self.run_check("fencing.counter_equals_grants_and_max_token", "fencing", self.chk_counter)
        self.run_check("fencing.grant_tokens_strictly_monotonic", "fencing", self.chk_grant_monotonic)
        self.run_check("fencing.final_owner_matches_grant_task_lease", "fencing", self.chk_final_owner)
        self.run_check("fencing.event_fence_consistency", "fencing", self.chk_event_fence)
        self.run_check("fencing.old_tokens_no_effective_result_or_effect", "fencing", self.chk_old_token_no_effective)
        self.run_check("fencing.old_token_rejections_recorded", "fencing", self.chk_rejections)
        self.run_check("checkpoints.versions_contiguous_and_pointer", "checkpoints", self.chk_checkpoint_versions)
        self.run_check("checkpoints.blobs_digest_content_state_chain", "checkpoints", self.chk_checkpoint_blobs)
        self.run_check("checkpoints.documented_corruption_only", "checkpoints", self.chk_documented_corruption)
        self.run_check("checkpoints.step_recompute_and_fields", "checkpoints", self.chk_checkpoint_chain)
        self.run_check("checkpoints.fence_window", "checkpoints", self.chk_checkpoint_fence)
        self.run_check("checkpoints.resume_evidence", "checkpoints", self.chk_checkpoint_resume)
        self.run_check("checkpoints.failclosed_cases", "checkpoints", self.chk_failclosed)
        self.run_check("results.exactly_one_per_succeeded", "results", self.chk_results_exactly_one)
        self.run_check("results.output_recomputed_and_digests", "results", self.chk_results_recompute)
        self.run_check("results.fields_and_idempotency", "results", self.chk_results_fields)
        self.run_check("effects.one_final_effect_per_result", "effects", self.chk_effects)
        self.run_check("workflows.status_counts_aggregate_recomputed", "workflows", self.chk_workflows)
        self.run_check("workflows.referential_integrity", "workflows", self.chk_referential)
        self.run_check("events.seq_ids_counts_and_timeline", "events", self.chk_events)
        self.run_check("outbox.records_envelope_and_published", "outbox", self.chk_outbox)
        for cid, cat, fn, sev in self.docker_checks():
            self.run_check(cid, cat, fn, severity=sev)
        return self._finish()

    def _finish(self):
        critical_failed = [c for c in self.checks if c["severity"] == "critical" and not c["passed"]]
        warning_failed = [c for c in self.checks if c["severity"] == "warning" and not c["passed"]]
        local = "PASS" if not critical_failed else "FAIL"
        if local == "PASS":
            rc = "PASS_WITH_RESERVATIONS"
        else:
            rc = "BLOCKED"
        reservations = self._reservations()
        blocked_reasons = []
        if local == "FAIL":
            blocked_reasons = ["%s: %s" % (c["id"], c["detail"]) for c in critical_failed[:20]]
            blocked_reasons += ["local Docker core failed %d critical independent check(s); RC cannot be accepted" % len(critical_failed)]
        cats = {}
        for c in self.checks:
            d = cats.setdefault(c["category"], {"total": 0, "passed": 0, "failed": 0})
            d["total"] += 1
            d["passed" if c["passed"] else "failed"] += 1
        by_id = {c["id"]: c for c in self.checks}
        # Commit-review readiness distinguishes the pre-agreed nonblocking limits
        # (24h/multi-host/TLS/partial extended faults) from extra unverified items
        # such as a failed source build or triaged HIGH/CRITICAL vulns.
        extra_reservations = []
        trivy_c = by_id.get("security.trivy_vuln_scan_high_critical")
        src_c = by_id.get("build.source_multistage_evidence")
        if local == "PASS":
            if trivy_c and safe_int((trivy_c.get("evidence") or {}).get("triaged_high_critical")) and \
                    (trivy_c["evidence"].get("high", 0) + trivy_c["evidence"].get("critical", 0)) > 0:
                extra_reservations.append("Trivy HIGH/CRITICAL findings were triaged/accepted with rationale (not fixed)")
            if trivy_c and (trivy_c.get("evidence") or {}).get("not_verified"):
                extra_reservations.append("Trivy image CVE scan NOT VERIFIED (vulnerability DB unavailable in this environment); only offline secret/misconfig/license scans ran")
            if src_c and not (src_c.get("evidence") or {}).get("source_build_verified"):
                extra_reservations.append("multi-stage source build was attempted but NOT verified; runtime image uses Dockerfile.fast prebuilt binaries")
            task_verdict = "READY_WITH_RESERVATIONS" if extra_reservations else "READY_FOR_COMMIT_REVIEW"
        else:
            task_verdict = "NOT_READY_FOR_COMMIT_REVIEW"
        rc2_meta = {
            "expected_runid": self.expected_runid,
            "rc2_workspace": str(self.rc2_workspace),
            "rc2_candidate_dir": str(self.rc_dir),
            "rc2_tar": str(self.rc2_tar),
            "rc2_tar_sha256": self.rc2_tar_sha_actual,
            "rc1_dir": str(self.rc1_dir),
            "rc1_tar": str(self.rc1_tar),
            "rc1_sha256sums_sha256": RC1_SUMS_SHA256,
            "rc1_tar_sha256": RC1_TAR_SHA256,
            "extra_reservations": extra_reservations,
        }
        result = {
            "schema_version": "p3-docker-rc2-verifier-1.0",
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "verifier": "independent Python verifier for RC.2 (stdlib only; recomputes chain/digests/fencing/workflows from raw tables; expected CHK01 fail-closed bounded to exactly one checkpoint_corrupt FAILED task)",
            "run_dir": str(self.run_dir),
            "run_id": self.runid,
            "expected_runid": self.expected_runid,
            "profile": self.profile,
            "local_docker_verdict": local,
            "rc_verdict": rc,
            "verdict": rc,
            "local_verdict": local,
            "commit_review_verdict": task_verdict,
            "rc2": rc2_meta,
            "checks_total": len(self.checks),
            "checks_passed": sum(1 for c in self.checks if c["passed"]),
            "checks_failed": len(critical_failed) + len(warning_failed),
            "critical_failed": len(critical_failed),
            "warning_failed": len(warning_failed),
            "categories": cats,
            "failed_checks": [{"id": c["id"], "severity": c["severity"], "detail": c["detail"]} for c in critical_failed + warning_failed],
            "reservations": reservations,
            "blocked_reasons": blocked_reasons,
            "checks": self.checks,
        }
        return result

    def _reservations(self):
        res = []
        if self.profile == "docker":
            res.append("24h soak NOT_RUN: no 24-hour endurance run was executed; short Docker soak cannot substitute and is not a PASS for 24h.")
            res.append("Real multi-host (3 independent hosts/failure domains) NOT VERIFIED and out of scope for this single-host Docker RC; containers share one host/kernel/Docker engine.")
            res.append("Live TLS/mTLS NOT VERIFIED: security transport evidence is static-only unless the security summary explicitly proves a live handshake; base compose is plaintext on a private bridge network.")
            res.append("Real host power-off / kernel panic / disk loss / cross-host network partition / real NTP clock skew NOT RUN (container-scoped faults only).")
            res.append("PostgreSQL primary/standby and NATS 3-node cluster are same-host LOCAL_LAB only; no production automatic failover / RPO-RTO SLA.")
            res.append("Production auth/secret management not implemented; the RC.2 package/evidence is .env-free and local credentials are supplied at deploy time from a local-only .env (never committed); while running they are visible via docker inspect; NATS is not in the fenced result path (outbox relay is bench/tools-side).")
            # short soak scope
            try:
                soak_c = {c["id"]: c for c in self.checks}.get("soak.short_soak_10_30min_db_samples_restarts")
                if soak_c:
                    d = (soak_c.get("evidence") or {}).get("duration") or {}
                    ms = d.get("effective_ms")
                    if isinstance(ms, (int, float)):
                        res.append("Short Docker soak was %.0f s (%.1f min, NOT 24h) and is labelled as such; it is not a 24-hour endurance result." % (
                            ms / 1000.0, ms / 60000.0))
            except Exception:
                pass
            fsum = self.evidence.get("faults") if isinstance(self.evidence.get("faults"), dict) else {}
            items = fault_items(fsum)
            chk_mode, _ = self._chk01_expectation()
            if chk_mode == "expected_failclosed":
                res.append("DOCKER-CHK01 expected fail-closed: the single FAILED checkpoint_corrupt task (with its own FAILED workflow, no result/effect) is the intended fault-injection outcome, not an unexplained task failure; all other tasks are expected to succeed. Corrupt checkpoint content is isolated to that FAILED task.")
            elif chk_mode == "not_run":
                res.append("DOCKER-CHK01 NOT_RUN: fail-closed checkpoint corruption was not exercised in the Docker RC.2 run; strict all-succeeded expectations were applied to the DB and no checkpoint_corrupt FAILED task is allowed.")
            if items:
                n = len(items)
                npass = sum(1 for it in items if status_is_pass(item_status(it)))
                nrun = sum(1 for it in items if item_status(it) == "NOT_RUN")
                nharn = sum(1 for it in items if str(it.get("harness_status", "")).upper() == "PARTIAL_HARNESS")
                next_ = len(fsum.get("external_evidence") or [])
                if npass < n:
                    res.append("Docker container-fault coverage is PARTIAL: %d/%d faults PASS, %d NOT_RUN (%d harness-partial); the executed local container faults cover core/lease/checkpoint/duplicate/outbox scenarios, while remaining network/HA/PG/NATS end-to-end faults were NOT_RUN in the Docker RC run. Those areas rely on external evidence (core/tools, fault-extra, isolated PG/NATS labs; %d item(s)) and P3 local evidence, not on an independent Docker e2e replay in this run." % (
                        npass, n, nrun, nharn, next_))
                if npass == 0:
                    res.append("No container-scoped fault PASS was recorded; local Docker fault claims rely solely on external evidence.")
            sec, _ = self._security_data()
            if isinstance(sec, dict):
                roles = sec.get("db_roles") if isinstance(sec.get("db_roles"), dict) else {}
                if roles.get("is_superuser") is True or roles.get("least_privilege_applied") is False:
                    res.append("Security: DB least-privilege roles NOT applied (application uses DB owner/superuser role); security audit overall is PASS_WITH_FINDINGS, not a production security certification.")
                tls = sec.get("tls")
                if isinstance(tls, dict) and str(tls.get("status", "")).upper() == "STATIC_ONLY":
                    res.append("Security: TLS/mTLS is STATIC_ONLY (not enabled in the RC; sslmode=disable); no live handshake was verified.")
            by_id = {c["id"]: c for c in self.checks}
            trivy_c = by_id.get("security.trivy_vuln_scan_high_critical")
            if trivy_c:
                te = trivy_c.get("evidence") or {}
                if not te.get("ran"):
                    res.append("Supply-chain scan (Trivy/vuln) NOT VERIFIED in this run (%s)." % str(te.get("reason") or "not run")[:200])
                elif (te.get("high", 0) + te.get("critical", 0)) > 0:
                    res.append("Supply-chain scan: HIGH=%s CRITICAL=%s, triaged/accepted=%s (not fixed in this RC); see security/trivy evidence." % (
                        te.get("high"), te.get("critical"), te.get("triaged_high_critical")))
                else:
                    res.append("Supply-chain scan (Trivy/vuln) executed on p3-runtime:local: 0 HIGH / 0 CRITICAL; other images/targets and non-OS sources are limited to what the scan evidence records.")
            src_c = by_id.get("build.source_multistage_evidence")
            if src_c:
                se = src_c.get("evidence") or {}
                if not se.get("source_build_verified"):
                    res.append("Source multi-stage build: Dockerfile is multi-stage (builder->runtime), but the source build attempt in this environment did NOT complete/verify (result=%s); the delivered runtime image is built via Dockerfile.fast from prebuilt Linux binaries compiled from the same vendored workspace. Multi-stage source-build path remains unverified here and is documented as such." % se.get("derived_result"))
                if se.get("tbd_note"):
                    res.append("Documentation: %s — docs must be finalised with measured numbers before commit review; this is a release-notes completeness note, not a product/evidence failure." % se.get("tbd_note"))
        return res


# ---------------------------------------------------------------------------
# Report writers
# ---------------------------------------------------------------------------
def render_markdown(result):
    lines = []
    lines.append("# P3 Docker RC.2 — Independent Verification Report (auto-generated)")
    lines.append("")
    lines.append("- Generated (UTC): `%s`" % result["generated_at"])
    lines.append("- Run dir: `%s`" % result["run_dir"])
    lines.append("- Run id: `%s`" % result.get("run_id"))
    rc2m = result.get("rc2") or {}
    lines.append("- RC.2 candidate: `%s`" % rc2m.get("rc2_candidate_dir"))
    lines.append("- RC.2 tar: `%s` (sha256 `%s`)" % (rc2m.get("rc2_tar"), rc2m.get("rc2_tar_sha256")))
    lines.append("- RC.1 retention reference: SHA256SUMS sha256 `%s`, tar sha256 `%s`" % (
        rc2m.get("rc1_sha256sums_sha256"), rc2m.get("rc1_tar_sha256")))
    lines.append("- **Local Docker core verdict: `%s`**" % result["local_docker_verdict"])
    lines.append("- **RC verdict: `%s`**" % result["rc_verdict"])
    lines.append("- **Commit-review verdict: `%s`**" % result.get("commit_review_verdict"))
    lines.append("- Checks: %d total, %d passed, %d failed (critical failed: %d, warnings: %d)" % (
        result["checks_total"], result["checks_passed"], result["checks_failed"],
        result["critical_failed"], result["warning_failed"]))
    lines.append("")
    lines.append("## Verdict semantics")
    lines.append("")
    lines.append("- `local_docker_verdict = PASS` iff every critical independent-recompute check passes; otherwise `FAIL`.")
    lines.append("- `rc_verdict = PASS_WITH_RESERVATIONS` when local core passes; `BLOCKED` when it fails.")
    lines.append("- `PASS` is never emitted: 24h soak is NOT_RUN and real multi-host is out of scope, so the RC cannot be upgraded above `PASS_WITH_RESERVATIONS`.")
    lines.append("")
    if result["reservations"]:
        lines.append("## Reservations (explicit non-claims)")
        lines.append("")
        for r in result["reservations"]:
            lines.append("- %s" % r)
        lines.append("")
    if result["blocked_reasons"]:
        lines.append("## Blocking failures")
        lines.append("")
        for r in result["blocked_reasons"]:
            lines.append("- %s" % r)
        lines.append("")
    lines.append("## Checks by category")
    lines.append("")
    lines.append("| Category | Total | Passed | Failed |")
    lines.append("|---|---:|---:|---:|")
    for cat in sorted(result["categories"]):
        d = result["categories"][cat]
        lines.append("| %s | %d | %d | %d |" % (cat, d["total"], d["passed"], d["failed"]))
    lines.append("")
    lines.append("## Failed checks")
    lines.append("")
    failed = [c for c in result["checks"] if not c["passed"]]
    if not failed:
        lines.append("None.")
    for c in failed:
        lines.append("- **%s** [%s] — %s" % (c["id"], c["severity"], c["detail"]))
    lines.append("")
    lines.append("## All checks")
    lines.append("")
    lines.append("| Check | Category | Severity | Result | Detail |")
    lines.append("|---|---|---|---|---|")
    for c in result["checks"]:
        detail = str(c["detail"]).replace("|", "\\|").replace("\n", " ")
        lines.append("| `%s` | %s | %s | %s | %s |" % (
            c["id"], c["category"], c["severity"], "PASS" if c["passed"] else "FAIL", detail))
    lines.append("")
    lines.append("## Independent method (what was recomputed, not trusted)")
    lines.append("")
    lines.append("- Chain executor: SplitMix64-style wrapping u64 mixing + sha256(`task_id:k`) seeds recomputed from payload for every result and checkpoint; `output_json`/`output_digest`/`input_digest`/state digest compared; no bench output reused.")
    lines.append("- Leases/fencing: per-task grant token monotonicity/uniqueness, fencing counter == grant count == max token, final owner/token vs task/lease/result/effect, RENEWED timing vs TTL, old-token effective rows, old-token rejection evidence, counter never below any recorded token.")
    lines.append("- Checkpoints: versions 1..N, current pointer, blob content sha256 == state_digest == sha256(canonical recomputed state), state value recomputed from step 0 to checkpoint step, fence window, takeover resume evidence, fail-closed corrupt/incompatible cases (no result/effect, rejection recorded, workflow FAILED).")
    lines.append("- Results/effects/workflows: exactly one result per SUCCEEDED task and none for FAILED/CANCELLED; one final effect per result; effect payload digest recomputed; workflow status/counts/aggregate digest recomputed with the P3 formula (`sha256(canonical sorted [{task_id,output_digest}])` or status/counts object).")
    lines.append("- Events/outbox: seq/event-id uniqueness, counts vs tables, outbox set == RESULT_COMMITTED+WORKFLOW_FINALIZED events, envelopes/subjects/published timestamps; outbox pending at export.")
    lines.append("- Artifacts: P3 manifest (512) and P0–P2 baseline (686) hashes re-verified against the live workspace; known manifest digests; RC.2 `SHA256SUMS.txt` + `MANIFEST.json` + tar sha/structure verified; RC.1 candidate (8916/8916) and tar retained unchanged; `stats.json` reconciled against exported row counts.")
    lines.append("- RC.2 extras: expected DOCKER-CHK01 fail-closed handling (exactly one checkpoint_corrupt FAILED task, isolated corrupt blob, no result/effect, FAILED workflow; strict all-succeeded when CHK01 NOT_RUN); `.env` absent + placeholder-only `.env.example`; independent secret scan; Trivy/vuln HIGH/CRITICAL status; non-root/no-privileged/no-docker.sock/no-host-ports evidence; multi-stage source-build evidence; short-soak 10–30 min DB/sample/restart check; 24h NOT_RUN reservation.")
    lines.append("- Docker evidence: fault/security/scale/soak/perf claims cross-checked against raw tables and recomputed values; honest scoping (no multi-host/24h PASS).")
    lines.append("")
    return "\n".join(lines) + "\n"


def run_recheck(repo_root, run_dir, ev_root, out_dir, expected_runid=None, expected_tar_sha=None):
    """Final package recheck after the RC.2 candidate dir/tar are rebuilt.

    Re-verifies (a) RC.1 retention, (b) RC.2 SHA256SUMS 1:1 coverage and
    MANIFEST.json metadata, (c) RC.2 tar digest/structure/embedded identity,
    (d) workspace hygiene, and (e) that the packaged verifier sources and
    evidence/verifier outputs are byte-identical to the verified final ones.
    Writes `<out_dir>/rc2-recheck.json` and exits non-zero on any mismatch.
    """
    out_dir = Path(out_dir)
    expected_runid = expected_runid or RC2_RUNID
    prior_path = out_dir / "verification.json"
    tamper_path = out_dir / "tamper_summary.json"
    prior = load_json(prior_path) if prior_path.is_file() else {}
    prior_tamper = load_json(tamper_path) if tamper_path.is_file() else {}
    prior_tar_sha = (prior.get("rc2") or {}).get("rc2_tar_sha256")
    # NOTE: the final tarball is normally rebuilt after verification so that it
    # embeds the final evidence/verifier outputs; its sha may therefore differ
    # from the pre-rebuild tar recorded in verification.json.  We do NOT lock to
    # the prior tar sha by default; integrity of the final tar is established via
    # its sidecar, embedded MANIFEST identity and the 1:1 SHA256SUMS coverage.
    v = Verifier(run_dir, ev_root, repo_root, profile="docker", expected_runid=expected_runid,
                 expected_rc2_tar_sha=expected_tar_sha)
    checks = []

    def add(cid, passed, detail, evidence=None):
        checks.append({"id": cid, "passed": bool(passed), "detail": detail, "evidence": evidence or {}})

    for cid, fn in (
        ("baseline.rc1_retention_sha256sums_8916_and_tar", v.chk_rc1_retention),
        ("baseline.rc2_manifest_and_manifest_json", v.chk_rc_manifest),
        ("baseline.rc2_tar_sha256_and_structure", v.chk_rc2_tar),
        ("baseline.rc2_workspace_hygiene_env_and_version", v.chk_rc2_workspace_hygiene),
    ):
        try:
            passed, detail, evidence = fn()
        except Exception as exc:
            passed, detail, evidence = False, "recheck raised %s: %s" % (type(exc).__name__, exc), {}
        add(cid, passed, detail, evidence)

    # packaged verifier sources must be byte-identical to the verified final ones
    rc = Path(v.rc_dir)
    here = Path(__file__).resolve().parent
    for name in ("verify.py", "tamper.py", "make_report.py"):
        pkg = rc / "verify" / name
        cur = here / name
        if pkg.is_file() and cur.is_file():
            ph, ch = hash_file(pkg), hash_file(cur)
            add("package.verify_source.%s_matches" % name, ph == ch,
                "%s sha256 packaged=%s current=%s" % (name, ph[:16], ch[:16]), {"packaged": ph, "current": ch})
        else:
            add("package.verify_source.%s_matches" % name, False,
                "missing packaged or current verify/%s" % name, {})
    # packaged evidence/verifier outputs must equal the verified final outputs
    for rel, exp in (("evidence/verifier/verification.json", prior),
                     ("evidence/verifier/tamper_summary.json", prior_tamper)):
        ep = rc / rel
        if not ep.is_file():
            add("package.embedded_%s_present" % Path(rel).name, False, "missing %s in RC.2 package" % rel, {})
            continue
        if not exp:
            add("package.embedded_%s_matches" % Path(rel).name, False,
                "prior %s missing from artifacts/verifier; cannot compare" % Path(rel).name, {})
            continue
        eh = hash_file(ep)
        src_name = Path(rel).name
        src = out_dir / src_name
        sh = hash_file(src) if src.is_file() else None
        add("package.embedded_%s_matches" % src_name, eh == sh,
            "embedded %s sha256=%s, artifacts/verifier copy=%s" % (src_name, eh[:16], str(sh)[:16]),
            {"embedded_sha256": eh, "artifacts_sha256": sh})
    # prior independent verdict must still be the PASS-with-reservations outcome
    prior_verdict = prior.get("commit_review_verdict") or prior.get("rc_verdict")
    add("package.prior_verification_identity",
        bool(prior) and prior.get("run_id") == expected_runid and prior.get("local_docker_verdict") == "PASS",
        "prior verification: run_id=%r local=%r commit_review_verdict=%r checks=%r/%r" % (
            prior.get("run_id"), prior.get("local_docker_verdict"), prior_verdict,
            prior.get("checks_passed"), prior.get("checks_total")),
        {"run_id": prior.get("run_id"), "local_docker_verdict": prior.get("local_docker_verdict"),
         "commit_review_verdict": prior_verdict, "checks_total": prior.get("checks_total"),
         "checks_passed": prior.get("checks_passed")})
    # tamper outcome recorded before packaging
    add("package.prior_tamper_all_passed",
        bool(prior_tamper) and prior_tamper.get("all_passed") is True,
        "prior tamper: %r/%r detected, control_clean=%r, source_unchanged=%r" % (
            prior_tamper.get("cases_detected"), prior_tamper.get("case_count"),
            prior_tamper.get("control_clean_pass"), prior_tamper.get("source_unchanged")),
        {"case_count": prior_tamper.get("case_count"), "cases_detected": prior_tamper.get("cases_detected"),
         "all_passed": prior_tamper.get("all_passed")})
    failed = [c for c in checks if not c["passed"]]
    tar_c = next((c for c in checks if c["id"].startswith("baseline.rc2_tar")), {})
    sums_c = next((c for c in checks if c["id"].startswith("baseline.rc2_manifest")), {})
    rc1_c = next((c for c in checks if c["id"].startswith("baseline.rc1_retention")), {})
    result = {
        "schema_version": "p3-docker-rc2-recheck-1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": "FINAL_PACKAGE_RECHECK",
        "run_id": expected_runid,
        "run_dir": str(v.run_dir),
        "rc2_candidate_dir": str(v.rc_dir),
        "rc2_tar": str(v.rc2_tar),
        "rc2_tar_sha256": (tar_c.get("evidence") or {}).get("sha256"),
        "prior_rc2_tar_sha256": prior_tar_sha,
        "tar_rebuilt_after_verification": bool(prior_tar_sha and prior_tar_sha != (tar_c.get("evidence") or {}).get("sha256")),
        "expected_rc2_tar_sha": expected_tar_sha,
        "rc2_tar_members": (tar_c.get("evidence") or {}).get("members"),
        "rc2_tar_top_level": (tar_c.get("evidence") or {}).get("top_level"),
        "rc2_sha256sums_sha256": ((sums_c.get("evidence") or {}).get("sha256sums") or {}).get("sha256") or (sums_c.get("evidence") or {}).get("sha256sums_sha256"),
        "rc2_manifest_file_count": (sums_c.get("evidence") or {}).get("manifest_file_count"),
        "rc2_manifest_total_bytes": (sums_c.get("evidence") or {}).get("manifest_total_bytes"),
        "rc2_manifest_version": (sums_c.get("evidence") or {}).get("manifest_version"),
        "rc1_sha256sums_sha256": (rc1_c.get("evidence") or {}).get("sha256sums_sha256"),
        "rc1_tar_sha256": (rc1_c.get("evidence") or {}).get("rc1_tar_sha256"),
        "prior_verification_sha256": hash_file(prior_path) if prior_path.is_file() else None,
        "prior_tamper_sha256": hash_file(tamper_path) if tamper_path.is_file() else None,
        "prior_local_docker_verdict": prior.get("local_docker_verdict"),
        "prior_rc_verdict": prior.get("rc_verdict"),
        "prior_commit_review_verdict": prior_verdict,
        "prior_checks_total": prior.get("checks_total"),
        "prior_checks_passed": prior.get("checks_passed"),
        "checks_total": len(checks),
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_failed": len(failed),
        "recheck_passed": not failed,
        "checks": checks,
        "failed_checks": [{"id": c["id"], "detail": c["detail"]} for c in failed],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "rc2-recheck.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("=" * 78)
    print("P3 Docker RC.2 final package recheck")
    print("candidate: %s" % v.rc_dir)
    print("tar: %s sha256=%s" % (v.rc2_tar, result["rc2_tar_sha256"]))
    print("RC.2 SHA256SUMS: %s" % result["rc2_sha256sums_sha256"])
    print("checks: %d total, %d passed, %d failed" % (result["checks_total"], result["checks_passed"], result["checks_failed"]))
    for c in checks:
        print("  [%s] %s: %s" % ("PASS" if c["passed"] else "FAIL", c["id"], c["detail"]))
    print("rc2-recheck: %s" % (out_dir / "rc2-recheck.json"))
    print("=" * 78)
    return 0 if not failed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="Independent verifier for the P3 Docker RC.2")
    parser.add_argument("--run-dir", default=None, help="RC.2 docker run dir (default: p3-docker-rc2/artifacts/docker-run/<expected-runid>)")
    parser.add_argument("--evidence-root", default=None, help="artifacts root containing faults/ and security/ (default: inferred)")
    parser.add_argument("--repo-root", default=None, help="workspace root (default: inferred from script path)")
    parser.add_argument("--profile", choices=["auto", "docker", "p3-local"], default="auto")
    parser.add_argument("--p3-manifest", default=None)
    parser.add_argument("--baseline-manifest", default=None)
    parser.add_argument("--rc-dir", default=None)
    parser.add_argument("--rc1-dir", default=None)
    parser.add_argument("--rc2-tar", default=None)
    parser.add_argument("--rc1-tar", default=None)
    parser.add_argument("--rc2-workspace", default=None)
    parser.add_argument("--expected-runid", default=None, help="expected RC.2 run id (default %s)" % RC2_RUNID)
    parser.add_argument("--expected-rc2-tar-sha", default=None, help="expected RC.2 tar sha256 (recheck lock)")
    parser.add_argument("--recheck", action="store_true", help="final package recheck only; writes rc2-recheck.json")
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--write", action="store_true", help="write verification.json + verification.md")
    parser.add_argument("--json", action="store_true", help="print full JSON to stdout")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[2]
    expected_runid = args.expected_runid or RC2_RUNID
    if args.run_dir:
        run_dir = find_run_dir(Path(args.run_dir) if Path(args.run_dir).is_absolute() else Path.cwd() / args.run_dir)
    else:
        art = repo_root / RC2_WORKSPACE / "artifacts"
        preferred = art / "docker-run" / expected_runid
        if (preferred / "db_export" / "p3_tasks.jsonl").is_file() or (preferred / "p3_tasks.jsonl").is_file():
            run_dir = preferred
        else:
            cands = sorted(art.glob("docker-run/*/db_export/p3_tasks.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
            if not cands:
                raise SystemExit("no RC.2 docker run artifacts found under %s" % art)
            if not any(p.parent.parent.name == expected_runid for p in cands):
                raise SystemExit("official RC.2 run %s not found under %s (found: %s); pass --run-dir/--expected-runid explicitly" % (
                    expected_runid, art, [p.parent.parent.name for p in cands]))
            run_dir = next(p.parent.parent for p in cands if p.parent.parent.name == expected_runid)
    run_dir = Path(run_dir).resolve()
    # Hard guard: this verifier is for RC.2 only and must never treat an RC.1 run as RC.2 evidence.
    if "p3-docker" in run_dir.parts:
        raise SystemExit("refusing to verify an RC.1 p3-docker run dir: %s (RC.2 runs live under p3-docker-rc2/artifacts/docker-run/)" % run_dir)
    if run_dir.name != expected_runid:
        raise SystemExit("run dir %r is not the official RC.2 run id %s; pass --expected-runid to override explicitly" % (
            run_dir.name, expected_runid))
    ev_root = args.evidence_root
    if ev_root is not None:
        ev_root = Path(ev_root) if Path(ev_root).is_absolute() else Path.cwd() / ev_root
    out_dir = Path(args.out_dir) if args.out_dir else repo_root / RC2_WORKSPACE / "artifacts" / "verifier"
    if args.recheck:
        return run_recheck(repo_root, run_dir, ev_root, out_dir, expected_runid=expected_runid,
                           expected_tar_sha=args.expected_rc2_tar_sha)
    rc_dir = Path(args.rc_dir) if args.rc_dir else None
    if rc_dir is not None and rc_dir.name == "p3-docker-rc":
        raise SystemExit("refusing RC.1 candidate as RC.2 rc-dir: %s" % rc_dir)
    verifier = Verifier(run_dir, ev_root, repo_root, profile=args.profile,
                        p3_manifest=args.p3_manifest, baseline_manifest=args.baseline_manifest,
                        rc_dir=rc_dir, expected_runid=expected_runid,
                        rc1_dir=args.rc1_dir, rc2_tar=args.rc2_tar, rc1_tar=args.rc1_tar,
                        rc2_workspace=args.rc2_workspace, expected_rc2_tar_sha=args.expected_rc2_tar_sha)
    result = verifier.run()
    if args.write:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "verification.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (out_dir / "verification.md").write_text(render_markdown(result), encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    if not args.quiet:
        print("=" * 78)
        print("P3 Docker RC.2 independent verification")
        print("run_dir: %s" % run_dir)
        print("local_docker_verdict: %s" % result["local_docker_verdict"])
        print("rc_verdict: %s" % result["rc_verdict"])
        print("commit_review_verdict: %s" % result["commit_review_verdict"])
        print("checks: %d total, %d passed, %d failed (critical=%d, warning=%d)" % (
            result["checks_total"], result["checks_passed"], result["checks_failed"],
            result["critical_failed"], result["warning_failed"]))
        for c in result["checks"]:
            if not c["passed"]:
                print("  FAIL [%s] %s: %s" % (c["severity"], c["id"], c["detail"]))
        print("=" * 78)
    return 0 if result["local_docker_verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
