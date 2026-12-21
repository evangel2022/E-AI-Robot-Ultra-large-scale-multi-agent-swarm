//! Minimal structured JSON-lines logging to stderr for `p3-node`.
//!
//! One JSON object per line with `ts_ms`, `level`, `event`, `pid`, `node_id`,
//! `boot_id` and any event-specific fields. Bench captures stderr to
//! `artifacts/runs/<run>/logs/node-*.log`. Secrets (DSN) are never logged.

use std::sync::OnceLock;

use serde_json::{Map, Value};

static NODE_ID: OnceLock<String> = OnceLock::new();
static BOOT_ID: OnceLock<String> = OnceLock::new();

/// Registers process identity so every log line carries `node_id` and `boot_id`.
pub fn init(node_id: &str, boot_id: &str) {
    let _ = NODE_ID.set(node_id.to_owned());
    let _ = BOOT_ID.set(boot_id.to_owned());
}

/// Current wall-clock time in Unix milliseconds (client clock; logging only).
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Truncates a string for safe inclusion in logs (character based).
pub fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(max_chars).collect();
    out.push_str("...");
    out
}

/// Writes one JSON log line to stderr. Never panics.
pub fn log_event(level: &str, event: &str, fields: Map<String, Value>) {
    let mut map = Map::new();
    map.insert("ts_ms".to_owned(), Value::from(now_ms()));
    map.insert("level".to_owned(), Value::from(level));
    map.insert("event".to_owned(), Value::from(event));
    map.insert("pid".to_owned(), Value::from(std::process::id()));
    if let Some(node_id) = NODE_ID.get() {
        map.insert("node_id".to_owned(), Value::from(node_id.as_str()));
    }
    if let Some(boot_id) = BOOT_ID.get() {
        map.insert("boot_id".to_owned(), Value::from(boot_id.as_str()));
    }
    for (key, value) in fields {
        map.entry(key).or_insert(value);
    }
    eprintln!("{}", Value::Object(map));
}

/// `nlog!("info", "event_name", "key" => value, ...)` convenience macro.
#[macro_export]
macro_rules! nlog {
    ($level:expr, $event:expr $(, $key:literal => $val:expr)* $(,)?) => {{
        #[allow(unused_mut)]
        let mut fields = ::serde_json::Map::new();
        $(
            fields.insert(($key).to_owned(), ::serde_json::json!($val));
        )*
        $crate::log::log_event($level, $event, fields);
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_character_bound() {
        assert_eq!(truncate("hello", 10), "hello");
        assert_eq!(truncate("hello", 5), "hello");
        assert_eq!(truncate("hello world", 5), "hello...");
        assert_eq!(truncate("", 0), "");
    }

    #[test]
    fn now_ms_is_positive_epoch_millis() {
        assert!(now_ms() > 1_600_000_000_000);
    }
}
