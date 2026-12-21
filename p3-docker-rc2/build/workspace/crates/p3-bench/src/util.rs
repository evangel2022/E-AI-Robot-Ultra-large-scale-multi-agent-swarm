//! Small dependency-free helpers for p3-bench (time, hashing, files, percentiles).

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub type R<T> = Result<T, String>;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// UTC ISO-8601 with milliseconds, e.g. `2026-12-20T10:11:12.345Z`.
pub fn iso(ms: i64) -> String {
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let (h, rem) = (rem / 3_600_000, rem % 3_600_000);
    let (m, s) = (rem / 60_000, (rem % 60_000) / 1000);
    let millis = rem % 1000;
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{year:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{millis:03}Z")
}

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

pub fn sha256_file(path: &Path) -> R<String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

pub fn ensure_dir(path: &Path) -> R<()> {
    std::fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))
}

pub fn write_text(path: &Path, text: &str) -> R<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    std::fs::write(path, text).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn write_json(path: &Path, value: &Value) -> R<()> {
    let text = serde_json::to_string_pretty(value).map_err(|e| format!("json: {e}"))?;
    write_text(path, &(text + "\n"))
}

pub fn write_jsonl<T: serde::Serialize>(path: &Path, rows: &[T]) -> R<()> {
    let mut out = String::new();
    for row in rows {
        out.push_str(&serde_json::to_string(row).map_err(|e| format!("jsonl: {e}"))?);
        out.push('\n');
    }
    write_text(path, &out)
}

pub fn read_json(path: &Path) -> R<Value> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn read_text(path: &Path) -> R<String> {
    std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

/// Linear-interpolated percentile over an ascending slice (p in 0..=100).
pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = (p / 100.0).clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo as f64)
    }
}

pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

static BOOT_COUNTER: AtomicU64 = AtomicU64::new(0);
pub fn next_boot_seq() -> u64 {
    BOOT_COUNTER.fetch_add(1, Ordering::SeqCst) + 1
}

/// Recursively list regular files under `dir` as forward-slash relative paths, sorted.
pub fn walk_files(dir: &Path) -> R<Vec<String>> {
    let mut out = Vec::new();
    fn rec(base: &Path, cur: &Path, out: &mut Vec<String>) -> R<()> {
        let rd = std::fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
        for ent in rd {
            let ent = ent.map_err(|e| format!("dir entry: {e}"))?;
            let p = ent.path();
            let ft = ent.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                rec(base, &p, out)?;
            } else if ft.is_file() {
                let rel = p.strip_prefix(base).map_err(|e| e.to_string())?;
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

/// Find repository root (contains p3/audit/p0-p2-baseline-sha256.txt), starting from `start`.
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

pub fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Poll an async predicate until it returns true or the timeout elapses.
/// Transient errors are retried (logged) until the timeout.
pub async fn wait_until<F, Fut>(label: &str, timeout_ms: u64, interval_ms: u64, mut f: F) -> R<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = R<bool>>,
{
    let start = now_ms();
    let mut last_err = String::new();
    loop {
        match f().await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => last_err = e,
        }
        if now_ms() - start > timeout_ms as i64 {
            return Err(format!(
                "timeout waiting for {label} after {timeout_ms}ms{}",
                if last_err.is_empty() {
                    String::new()
                } else {
                    format!(" (last error: {last_err})")
                }
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
    }
}

/// Read the exit code of a child process in hex (for abort evidence).
pub fn hex_code(code: i32) -> String {
    format!("0x{:08X}", code as u32)
}
