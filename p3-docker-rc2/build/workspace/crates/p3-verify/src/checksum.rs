//! `checksums.sha256` parsing/verification and the manifest helpers used by
//! the tamper self-test (which rewrites a mutated file's checksum so that the
//! *domain* check — not just checksum drift — must detect the tamper).

use crate::report::Issues;
use crate::util::{sha256_file, walk_files};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct ChecksumEntry {
    pub path: String,
    pub hash: String,
}

#[derive(Debug, Default)]
pub struct ChecksumOutcome {
    pub entries: Vec<ChecksumEntry>,
    pub issues: Issues,
    pub verified_ok: usize,
    pub mismatches: usize,
    pub missing: usize,
    pub uncovered: usize,
    pub manifest_present: bool,
}

/// Files allowed to exist inside the run dir without being covered.
pub fn checksum_exempt(rel: &str) -> bool {
    rel == "checksums.sha256"
        || rel == "independent_verification.json"
        || rel == "independent_verification.txt"
        || rel == "verification.json"
        || rel == "full-verify.txt"
}

pub fn parse_manifest(text: &str) -> (Vec<ChecksumEntry>, Issues) {
    let mut entries = Vec::new();
    let mut issues = Issues::new(100);
    let mut seen = BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() < 66 {
            issues.push(format!("line {}: too short for a sha256sum entry", index + 1));
            continue;
        }
        let hash = &line[..64];
        if !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            issues.push(format!("line {}: digest is not 64 hex chars", index + 1));
            continue;
        }
        let rest = &line[64..];
        let path_part = if let Some(s) = rest.strip_prefix("  ") {
            s
        } else if let Some(s) = rest.strip_prefix(" *") {
            s
        } else if let Some(s) = rest.strip_prefix(' ') {
            s.trim_start()
        } else {
            issues.push(format!("line {}: expected whitespace after digest", index + 1));
            continue;
        };
        let path = path_part.trim().replace('\\', "/");
        let path = path.trim_start_matches("./").to_string();
        if path.is_empty() {
            issues.push(format!("line {}: empty path", index + 1));
            continue;
        }
        if path.starts_with('/') || path.starts_with("..") || path.contains("/../") || path.contains(':') {
            issues.push(format!(
                "line {}: path escapes the run directory: {path}",
                index + 1
            ));
            continue;
        }
        if path == "checksums.sha256" {
            issues.push(format!(
                "line {}: checksums.sha256 must not cover itself",
                index + 1
            ));
            continue;
        }
        if !seen.insert(path.clone()) {
            issues.push(format!("line {}: duplicate manifest entry for {path}", index + 1));
            continue;
        }
        entries.push(ChecksumEntry {
            path,
            hash: hash.to_ascii_lowercase(),
        });
    }
    if entries.is_empty() {
        issues.push("checksum manifest contains no entries");
    }
    (entries, issues)
}

pub fn verify(run_dir: &Path) -> ChecksumOutcome {
    let mut outcome = ChecksumOutcome::default();
    let manifest = run_dir.join("checksums.sha256");
    let text = match std::fs::read_to_string(&manifest) {
        Ok(t) => {
            outcome.manifest_present = true;
            t
        }
        Err(e) => {
            outcome
                .issues
                .push(format!("checksums.sha256 missing or unreadable: {e}"));
            return outcome;
        }
    };
    let (entries, parse_issues) = parse_manifest(&text);
    for item in &parse_issues.items {
        outcome.issues.push(item.clone());
    }
    outcome.entries = entries.clone();

    let mut manifest_map: BTreeMap<String, String> = BTreeMap::new();
    for entry in &entries {
        manifest_map.insert(entry.path.clone(), entry.hash.clone());
    }

    let files = match walk_files(run_dir) {
        Ok(f) => f,
        Err(e) => {
            outcome.issues.push(format!("cannot walk run directory: {e}"));
            return outcome;
        }
    };
    let file_set: BTreeSet<String> = files.iter().cloned().collect();

    for entry in &entries {
        if !file_set.contains(&entry.path) {
            outcome.missing += 1;
            outcome
                .issues
                .push(format!("listed file missing on disk: {}", entry.path));
            continue;
        }
        let full = run_dir.join(&entry.path);
        match sha256_file(&full) {
            Ok(actual) => {
                if actual == entry.hash {
                    outcome.verified_ok += 1;
                } else {
                    outcome.mismatches += 1;
                    outcome.issues.push(format!(
                        "hash mismatch: {} (manifest {}, actual {})",
                        entry.path, entry.hash, actual
                    ));
                }
            }
            Err(e) => outcome.issues.push(e),
        }
    }

    for rel in &files {
        if checksum_exempt(rel) {
            continue;
        }
        if !manifest_map.contains_key(rel) {
            outcome.uncovered += 1;
            outcome.issues.push(format!(
                "file exists but is not covered by checksums.sha256: {rel}"
            ));
        }
    }
    let _ = manifest_map;
    outcome
}

/// Rewrite every manifest line with the file's current hash; drop lines whose
/// file no longer exists; append any new non-exempt files. Used only by the
/// tamper self-test on scratch copies so that domain checks must catch the
/// tamper rather than the checksum check.
pub fn refresh_manifest(run_dir: &Path) -> Result<usize, String> {
    let manifest = run_dir.join("checksums.sha256");
    let mut paths: Vec<String> = Vec::new();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    if let Ok(text) = std::fs::read_to_string(&manifest) {
        let (entries, _) = parse_manifest(&text);
        for e in entries {
            listed.insert(e.path.clone());
            paths.push(e.path);
        }
    }
    let files = walk_files(run_dir)?;
    for f in &files {
        if checksum_exempt(f) {
            continue;
        }
        if !listed.contains(f) {
            paths.push(f.clone());
        }
    }
    paths.sort();
    paths.dedup();
    let mut out = String::new();
    let mut n = 0usize;
    for p in &paths {
        let full = run_dir.join(p);
        if !full.is_file() {
            continue;
        }
        let h = sha256_file(&full)?;
        out.push_str(&format!("{h}  {p}\n"));
        n += 1;
    }
    std::fs::write(&manifest, out).map_err(|e| format!("write manifest: {e}"))?;
    Ok(n)
}
