//! Deterministic log/evidence redaction (no external regex dependency).
//!
//! Redacts: URL userinfo passwords (`postgres://user:pass@host`), key/value
//! secrets (`password=`, `P3_NODE_TOKEN=`, quoted JSON `"password": "..."`),
//! `Authorization`/`Bearer` values, PEM private-key blocks, and any literal
//! extra secret supplied by the caller (e.g. an env-injected credential).
//!
//! Non-secret identifiers such as `idempotency_key`, `token_count`,
//! `password_required` and `monkey` are preserved (see unit tests). Redaction
//! is idempotent: applying it twice yields the same output.

use serde_json::Value;

const REDACTED: &str = "[REDACTED]";

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'
}

/// Whether a key name should be treated as carrying a secret value.
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "pgpassword"
            | "token"
            | "secret"
            | "api_key"
            | "apikey"
            | "private_key"
            | "authorization"
            | "credential"
            | "credentials"
            | "dsn"
            | "database_url"
            | "pgdsn"
            | "p3_dsn"
    ) {
        return true;
    }
    lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_passwd")
        || lower.ends_with("_private_key")
        || lower.ends_with("_credential")
        || lower.ends_with("_credentials")
        || lower.ends_with("_api_key")
        || lower.ends_with("_tls_key")
}

/// Keys whose unquoted value should be redacted to end-of-line (headers/DSNs
/// can contain spaces, e.g. `Authorization: Bearer x` or `P3_DSN=host=… password=…`).
fn is_rest_of_line_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "dsn" | "database_url" | "pgdsn" | "p3_dsn"
    )
}

fn redact_pem(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(begin) = rest.find("-----BEGIN ") else {
            out.push_str(rest);
            break;
        };
        let line_end = rest[begin..].find('\n').map(|i| begin + i).unwrap_or(rest.len());
        let header = &rest[begin..line_end];
        if !header.contains("PRIVATE KEY-----") {
            out.push_str(&rest[..begin + 8]);
            rest = &rest[begin + 8..];
            continue;
        }
        out.push_str(&rest[..begin]);
        if let Some(end_rel) = rest[line_end..].find("-----END ") {
            let end_start = line_end + end_rel;
            let end_line_end = rest[end_start..]
                .find('\n')
                .map(|i| end_start + i)
                .unwrap_or(rest.len());
            let end_line = &rest[end_start..end_line_end];
            if end_line.contains("PRIVATE KEY-----") {
                out.push_str("[REDACTED_PRIVATE_KEY]");
                rest = &rest[end_line_end..];
                continue;
            }
        }
        // Unterminated private key block: redact the remainder entirely.
        out.push_str("[REDACTED_PRIVATE_KEY]");
        break;
    }
    out
}

fn redact_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    loop {
        let Some(scheme) = rest.find("://") else {
            out.push_str(rest);
            break;
        };
        let auth_start = scheme + 3;
        let bytes = rest.as_bytes();
        let mut i = auth_start;
        let mut at: Option<usize> = None;
        while i < bytes.len() {
            let c = bytes[i] as char;
            if c == '@' {
                at = Some(i);
                break;
            }
            if c.is_whitespace()
                || matches!(
                    c,
                    '/' | '"' | '\'' | ')' | '`' | '#' | ',' | ';' | '&' | '}' | ']'
                )
            {
                break;
            }
            i += 1;
        }
        if let Some(atpos) = at {
            if let Some(colon_rel) = rest[auth_start..atpos].find(':') {
                let colon = auth_start + colon_rel;
                out.push_str(&rest[..=colon]);
                out.push_str(REDACTED);
                rest = &rest[atpos..];
                continue;
            }
        }
        out.push_str(&rest[..auth_start]);
        rest = &rest[auth_start..];
    }
    out
}

fn redact_bearer(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("bearer ") {
        let start = search + rel;
        let val_start = start + "bearer ".len();
        // Only treat as a token when the value looks like a credential (> 3 chars, no space).
        let mut end = val_start;
        let bytes = line.as_bytes();
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(bytes[end], b'"' | b'\'' | b',' | b';' | b']' | b'}')
        {
            end += 1;
        }
        if end > val_start + 3 {
            out.push_str(&line[cursor..val_start]);
            out.push_str(REDACTED);
            cursor = end;
            search = end;
        } else {
            search = val_start;
        }
    }
    out.push_str(&line[cursor..]);
    out
}

fn redact_kv(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < bytes.len() && is_ident_char(bytes[j]) {
            j += 1;
        }
        let key = &line[i..j];
        let boundary_ok = i == 0 || !is_ident_char(bytes[i - 1]);
        if !boundary_ok || !is_sensitive_key(key) {
            i = j;
            continue;
        }
        let mut k = j;
        while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        // Optional closing quote of a JSON-style key: `"password":`
        let mut quoted_key = false;
        if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
            quoted_key = true;
            k += 1;
            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                k += 1;
            }
        }
        if k >= bytes.len() || !(bytes[k] == b'=' || bytes[k] == b':') {
            i = j;
            continue;
        }
        k += 1;
        while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        let quote = if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
            let q = bytes[k];
            k += 1;
            Some(q)
        } else {
            None
        };
        let value_start = k;
        if let Some(q) = quote {
            while k < bytes.len() {
                if bytes[k] == b'\\' && k + 1 < bytes.len() {
                    k += 2;
                    continue;
                }
                if bytes[k] == q {
                    k += 1;
                    break;
                }
                k += 1;
            }
            let value_end = k;
            out.push_str(&line[cursor..value_start]);
            out.push_str(REDACTED);
            // Preserve the closing quote (if present) so JSON stays parseable.
            if value_end > value_start && bytes[value_end - 1] == q {
                out.push_str(&line[value_end - 1..value_end]);
            }
            cursor = value_end;
            i = value_end;
        } else {
            let end = if is_rest_of_line_key(key) && !quoted_key {
                // Header/DSN values may contain spaces: `Authorization: Bearer x`,
                // `P3_DSN=host=… password=…`. Redact the rest of the line.
                bytes.len()
            } else if line[k..].starts_with(REDACTED) {
                // Keep redaction idempotent: the placeholder itself ends with `]`.
                k + REDACTED.len()
            } else {
                let mut e = k;
                while e < bytes.len()
                    && !matches!(bytes[e], b' ' | b'\t' | b',' | b';' | b'&' | b'}' | b')' | b']')
                {
                    e += 1;
                }
                e
            };
            out.push_str(&line[cursor..value_start]);
            out.push_str(REDACTED);
            cursor = end;
            i = end.max(i + 1);
        }
    }
    out.push_str(&line[cursor..]);
    out
}

/// Redact a single line with all supported rules.
pub fn redact_line(line: &str) -> String {
    let s = redact_urls(line);
    let s = redact_kv(&s);
    redact_bearer(&s)
}

/// Redact an arbitrary text (logs, JSONL, env dumps). Literal `extra_secrets`
/// of length >= 4 are replaced first, then structured rules are applied.
pub fn redact_text(input: &str, extra_secrets: &[String]) -> String {
    let mut s = input.to_string();
    for sec in extra_secrets {
        if sec.len() >= 4 {
            s = s.replace(sec, REDACTED);
        }
    }
    let s = redact_pem(&s);
    let mut out = String::with_capacity(s.len());
    for piece in s.split_inclusive('\n') {
        match piece.strip_suffix('\n') {
            Some(body) => {
                out.push_str(&redact_line(body));
                out.push('\n');
            }
            None => out.push_str(&redact_line(piece)),
        }
    }
    out
}

/// Recursively redact a JSON value: sensitive keys become `"[REDACTED]"`,
/// strings are passed through [`redact_text`], arrays/objects recurse.
pub fn redact_json(value: &Value, extra_secrets: &[String]) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_sensitive_key(k) && !v.is_null() {
                    out.insert(k.clone(), Value::String(REDACTED.to_string()));
                } else {
                    out.insert(k.clone(), redact_json(v, extra_secrets));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| redact_json(v, extra_secrets)).collect()),
        Value::String(s) => Value::String(redact_text(s, extra_secrets)),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn extra() -> Vec<String> {
        // "abc" is only 3 chars and must be ignored; the long literal is redacted.
        vec!["env-injected-secret-9f3a".to_string(), "abc".to_string()]
    }

    #[test]
    fn url_password_is_redacted() {
        let s = "connect postgres://p1:s3cr3tP@127.0.0.1:55432/p3test failed";
        let out = redact_text(s, &[]);
        assert!(
            out.contains("postgres://p1:[REDACTED]@127.0.0.1:55432/p3test"),
            "{out}"
        );
        assert!(!out.contains("s3cr3tP"));
        // URL without a password is untouched.
        assert_eq!(
            redact_text("postgres://p1@127.0.0.1:55432/p3test", &[]),
            "postgres://p1@127.0.0.1:55432/p3test"
        );
    }

    #[test]
    fn kv_secrets_are_redacted() {
        let s = "host=127.0.0.1 port=55432 password=topsecret user=p1";
        let out = redact_text(s, &[]);
        assert!(out.contains("password=[REDACTED]"), "{out}");
        assert!(out.contains("host=127.0.0.1"), "{out}");
        assert!(!out.contains("topsecret"));
    }

    #[test]
    fn env_style_secrets_are_redacted() {
        let s = "P3_NODE_TOKEN=abc123\nP3_DSN_PASSWORD=xy9z\nP3_TLS_KEY=deadbeef\nPGPASSWORD=pw\nok=1";
        let out = redact_text(s, &[]);
        assert!(!out.contains("abc123"), "{out}");
        assert!(!out.contains("xy9z"), "{out}");
        assert!(!out.contains("deadbeef"), "{out}");
        assert!(!out.contains("pw\n"), "{out}");
        assert!(out.contains("P3_NODE_TOKEN=[REDACTED]"), "{out}");
        assert!(out.contains("ok=1"), "{out}");
    }

    #[test]
    fn quoted_json_secrets_are_redacted_and_json_stays_valid() {
        let v = json!({"password": "hunter2", "token": "tok-abc", "task_id": "nl-1", "count": 3});
        let out = redact_text(&serde_json::to_string(&v).unwrap(), &[]);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!out.contains("tok-abc"), "{out}");
        let parsed: Value = serde_json::from_str(&out).expect("redacted JSON remains valid");
        assert_eq!(parsed["password"], "[REDACTED]");
        assert_eq!(parsed["task_id"], "nl-1");
        assert_eq!(parsed["count"], 3);
    }

    #[test]
    fn authorization_and_bearer_are_redacted() {
        let out = redact_text("Authorization: Bearer eyJhbGciOi.payload.sig\nnext=1", &[]);
        assert!(!out.contains("eyJhbGciOi"), "{out}");
        assert!(out.contains("next=1"), "{out}");
        let out2 = redact_text("curl -H 'Authorization: Bearer abcdef123456'", &[]);
        assert!(!out2.contains("abcdef123456"), "{out2}");
        let out3 = redact_text("header Bearer standalone-token-xyz", &[]);
        assert!(!out3.contains("standalone-token-xyz"), "{out3}");
    }

    #[test]
    fn pem_private_key_block_is_redacted() {
        let pem = "line1\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtopsecretkeymaterial\n-----END RSA PRIVATE KEY-----\nline2";
        let out = redact_text(pem, &[]);
        assert!(!out.contains("topsecretkeymaterial"), "{out}");
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"), "{out}");
        assert!(out.contains("line1") && out.contains("line2"), "{out}");
    }

    #[test]
    fn env_literal_extra_secret_is_redacted_but_short_ignored() {
        let s = "value=env-injected-secret-9f3a note=abc";
        let out = redact_text(s, &extra());
        assert!(!out.contains("env-injected-secret-9f3a"), "{out}");
        assert!(
            out.contains("note=abc"),
            "short literal must not cause collateral replacement: {out}"
        );
    }

    #[test]
    fn non_secret_identifiers_are_preserved() {
        let s = "idempotency_key=nl-1:idem token_count=5 password_required=false monkey=1 P3_TLS_KEY_FILE=/run/key.pem";
        let out = redact_text(s, &[]);
        assert_eq!(out, s);
    }

    #[test]
    fn dsn_rest_of_line_is_redacted() {
        let out = redact_text("P3_DSN=host=127.0.0.1 port=55432 password=hunter2 user=p1", &[]);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("P3_DSN=[REDACTED]"), "{out}");
    }

    #[test]
    fn redaction_is_idempotent() {
        let s = "postgres://p1:s3cr3t@h/db P3_NODE_TOKEN=abc {\"password\":\"hunter2\"} -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY----- Authorization: Bearer tok123";
        let once = redact_text(s, &[]);
        let twice = redact_text(&once, &[]);
        assert_eq!(once, twice);
        assert!(!once.contains("s3cr3t"));
        assert!(!once.contains("abc"));
        assert!(!once.contains("hunter2"));
        assert!(!once.contains("AAAA"));
        assert!(!once.contains("tok123"));
    }

    #[test]
    fn redact_json_recurses_and_redacts_strings() {
        let v = json!({"event":"conn", "dsn":"postgres://p1:pw123@h/db", "nested":[{"token":"t0k"}], "password":"x"});
        let out = redact_json(&v, &[]);
        assert_eq!(out["password"], "[REDACTED]");
        assert_eq!(out["nested"][0]["token"], "[REDACTED]");
        assert!(!out["dsn"].as_str().unwrap().contains("pw123"));
        assert_eq!(out["event"], "conn");
    }
}
