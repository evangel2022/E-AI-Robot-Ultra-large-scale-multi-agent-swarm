//! Small dependency-free helpers: hashing, file walking, tolerant JSON access
//! and timestamp parsing (RFC3339 / epoch millis / epoch seconds).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// Recursively list regular files under `dir`, as forward-slash relative paths.
pub fn walk_files(dir: &Path) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    fn rec(base: &Path, cur: &Path, out: &mut Vec<String>) -> Result<(), String> {
        let rd = std::fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
            let p = ent.path();
            let ft = ent.file_type().map_err(|e| format!("file_type: {e}"))?;
            if ft.is_dir() {
                rec(base, &p, out)?;
            } else if ft.is_file() {
                let rel = p.strip_prefix(base).map_err(|e| format!("strip_prefix: {e}"))?;
                let s = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(s);
            }
        }
        Ok(())
    }
    rec(dir, dir, &mut out)?;
    out.sort();
    Ok(out)
}

/// Ascend from `start` (a file or directory) looking for the repository root
/// that contains `p3/audit/p0-p2-baseline-sha256.txt`.
pub fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur: PathBuf = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    if cur.is_relative() {
        cur = std::env::current_dir().ok()?.join(cur);
    }
    for _ in 0..16 {
        if cur.join("p3/audit/p0-p2-baseline-sha256.txt").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

// ------------------------------------------------------------------ JSON access

/// Case-insensitive key lookup (exact match first).
pub fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let obj = v.as_object()?;
    if let Some(x) = obj.get(key) {
        return Some(x);
    }
    let lk = key.to_ascii_lowercase();
    for (k, x) in obj {
        if k.to_ascii_lowercase() == lk {
            return Some(x);
        }
    }
    None
}

/// Auto-parse JSONB values that were exported as JSON strings.
pub fn as_json(v: &Value) -> Value {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.starts_with('{') || t.starts_with('[') {
                serde_json::from_str::<Value>(t).unwrap_or_else(|_| v.clone())
            } else {
                v.clone()
            }
        }
        other => other.clone(),
    }
}

/// JSON value for key `key`, auto-parsing JSONB string columns.
pub fn gjson(v: &Value, key: &str) -> Option<Value> {
    get(v, key).map(as_json)
}

pub fn gs(v: &Value, key: &str) -> Option<String> {
    match get(v, key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

pub fn gi(v: &Value, key: &str) -> Option<i64> {
    match get(v, key)? {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.round() as i64))
            .or_else(|| n.as_u64().map(|u| u as i64)),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().map(|f| f.round() as i64)),
        Value::Bool(b) => Some(*b as i64),
        _ => None,
    }
}

pub fn gb(v: &Value, key: &str) -> Option<bool> {
    match get(v, key)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" => Some(true),
            "false" | "f" | "0" | "no" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_i64().map(|x| x != 0),
        _ => None,
    }
}

pub fn ga<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match get(v, key) {
        Some(Value::Array(a)) => a.as_slice(),
        _ => &[],
    }
}

pub fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().map(|x| x != 0).unwrap_or(false),
        Value::String(s) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "pass" | "passed" | "ok"
        ),
        _ => false,
    }
}

// ------------------------------------------------------------------ timestamps

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse RFC3339 / PostgreSQL-ish timestamp text to epoch milliseconds UTC.
pub fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        return Some(if n.abs() > 100_000_000_000 { n } else { n * 1000 });
    }
    let bytes = s.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let sep = bytes.get(10).copied()?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let h: i64 = s.get(11..13)?.parse().ok()?;
    let mi: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    let mut rest = &s[19..];
    let mut millis: i64 = 0;
    if rest.starts_with('.') {
        let frac: String = rest[1..].chars().take_while(|c| c.is_ascii_digit()).collect();
        rest = &rest[1 + frac.len()..];
        let mut f = frac.clone();
        while f.len() < 3 {
            f.push('0');
        }
        millis = f.get(0..3)?.parse().ok()?;
    }
    let mut offset_secs: i64 = 0;
    let rest = rest.trim();
    if rest == "Z" || rest == "z" {
        offset_secs = 0;
    } else if rest.starts_with('+') || rest.starts_with('-') {
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        let t = &rest[1..];
        let (oh, om) = if let Some((a, b)) = t.split_once(':') {
            (a.parse::<i64>().ok()?, b.parse::<i64>().ok()?)
        } else if t.len() == 4 {
            (t[0..2].parse::<i64>().ok()?, t[2..4].parse::<i64>().ok()?)
        } else if t.len() == 2 {
            (t.parse::<i64>().ok()?, 0)
        } else {
            return None;
        };
        offset_secs = sign * (oh * 3600 + om * 60);
    } else if !rest.is_empty() {
        // Trailing unknown text (e.g. " UTC") — ignore if it starts with a space.
        if !rest.starts_with("UTC") && !rest.starts_with("GMT") {
            return None;
        }
    }
    let days = days_from_civil(y, mo, d);
    let secs = days * 86_400 + h * 3600 + mi * 60 + sec - offset_secs;
    Some(secs * 1000 + millis)
}

/// Parse a value that may be epoch millis, epoch seconds, ISO/RFC3339 text.
pub fn parse_ts_ms(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            let f = n.as_f64()?;
            Some(if f.abs() > 100_000_000_000.0 {
                f.round() as i64
            } else {
                (f * 1000.0).round() as i64
            })
        }
        Value::String(s) => parse_rfc3339_ms(s),
        _ => None,
    }
}

/// Timestamp for key `key` in an exported row. Tries `<key>`, `<key>_ms`,
/// `<key>_at_ms`, and (if key ends with `_at`) `<key>_ms`.
pub fn gts(v: &Value, key: &str) -> Option<i64> {
    let mut keys: Vec<String> = vec![key.to_string(), format!("{key}_ms")];
    if let Some(base) = key.strip_suffix("_at") {
        keys.push(format!("{base}_at_ms"));
        keys.push(format!("{base}_ms"));
    }
    if key.ends_with("_ms") {
        if let Some(base) = key.strip_suffix("_ms") {
            keys.push(base.to_string());
        }
    }
    keys.push(format!("{key}_at"));
    for k in keys {
        if let Some(val) = get(v, &k) {
            if let Some(t) = parse_ts_ms(val) {
                return Some(t);
            }
        }
    }
    None
}

/// Human-readable UTC timestamp for reports.
pub fn fmt_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // civil_from_days (Howard Hinnant)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
        millis
    )
}

pub fn ensure_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))
}

pub fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| format!("serialize: {e}"))?;
    std::fs::write(path, format!("{text}\n")).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Recursively copy a directory.
pub fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    ensure_dir(dst)?;
    for ent in std::fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))? {
        let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
        let ty = ent.file_type().map_err(|e| format!("file_type: {e}"))?;
        let to = dst.join(ent.file_name());
        if ty.is_dir() {
            copy_dir_all(&ent.path(), &to)?;
        } else if ty.is_file() {
            std::fs::copy(ent.path(), &to).map_err(|e| format!("copy to {}: {e}", to.display()))?;
        }
    }
    Ok(())
}

/// Counts items by a string key extracted via closure.
pub fn count_by<F: Fn(&Value) -> String>(rows: &[Value], f: F) -> std::collections::BTreeMap<String, usize> {
    let mut m = std::collections::BTreeMap::new();
    for r in rows {
        *m.entry(f(r)).or_insert(0) += 1;
    }
    m
}
