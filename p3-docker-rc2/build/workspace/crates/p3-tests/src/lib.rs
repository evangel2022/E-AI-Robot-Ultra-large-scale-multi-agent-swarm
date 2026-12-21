//! Shared safety helpers for the P3 integration / adversarial test suite.
//!
//! # Database safety
//!
//! The suite runs against real PostgreSQL but **only** against databases whose
//! name starts with `p3test` (the canonical test database `p3test`, or an
//! isolated clone such as `p3test_tests`).  Protected databases (`p1swarm`,
//! `p2swarm`, `p2control`, `p3swarm`, `p3ha`, ...) are refused by
//! [`check_dsn_guard`] *before* a connection is opened, and the connected
//! database name is re-asserted after connecting.
//!
//! The default DSN targets the isolated clone `p3test_tests` so this crate's
//! tests never collide with other P3 crates' unit tests on `p3test`.
//! Override with the `P3_TEST_DSN` environment variable (still guarded).

/// Default DSN: isolated `p3test_tests` clone on the shared WSL PostgreSQL.
pub const DEFAULT_P3_TEST_DSN: &str = "postgres://p1@127.0.0.1:55432/p3test_tests?sslmode=disable";

/// Only database names starting with this prefix are accepted by this crate.
pub const P3TEST_DB_PREFIX: &str = "p3test";

/// Databases that must never be touched by this test suite.
pub const PROTECTED_DATABASES: &[&str] = &[
    "p1swarm",
    "p2swarm",
    "p2control",
    "p3swarm",
    "p3ha",
    "postgres",
    "template0",
    "template1",
];

/// Extract the database name from a `postgres://...` URL or a libpq
/// `key=value` DSN. Returns `None` when it cannot be determined.
pub fn database_name_from_dsn(dsn: &str) -> Option<String> {
    let trimmed = dsn.trim();
    if let Some(rest) = trimmed
        .strip_prefix("postgres://")
        .or_else(|| trimmed.strip_prefix("postgresql://"))
    {
        let slash = rest.find('/')?;
        let after_host = &rest[slash + 1..];
        let db = after_host.split(['?', '#']).next().unwrap_or("");
        let db = db.trim();
        if db.is_empty() {
            None
        } else {
            Some(db.to_owned())
        }
    } else {
        let mut db = None;
        for token in trimmed.split_whitespace() {
            if let Some(v) = token.strip_prefix("dbname=") {
                db = Some(v.trim_matches('\'').to_owned());
            }
        }
        db
    }
}

/// Hard DSN safety gate: the target database name must start with `p3test`
/// and must not be one of the protected databases. Returns the database name.
pub fn check_dsn_guard(dsn: &str) -> Result<String, String> {
    let db = database_name_from_dsn(dsn)
        .ok_or_else(|| format!("cannot determine database name from DSN: {dsn:?}"))?;
    if PROTECTED_DATABASES.contains(&db.as_str()) {
        return Err(format!(
            "REFUSING protected database {db:?}: P3 tests may only use p3test* databases"
        ));
    }
    if !db.starts_with(P3TEST_DB_PREFIX) {
        return Err(format!(
            "REFUSING database {db:?}: P3 tests may only use p3test* databases"
        ));
    }
    Ok(db)
}

/// Resolve the DSN for this test run (`P3_TEST_DSN` override, else default)
/// and validate it with [`check_dsn_guard`].
pub fn test_dsn() -> String {
    let dsn = match std::env::var("P3_TEST_DSN") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => DEFAULT_P3_TEST_DSN.to_owned(),
    };
    check_dsn_guard(&dsn).expect("P3 test DSN failed safety guard");
    dsn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsn_guard_allows_only_p3test_star() {
        assert_eq!(check_dsn_guard(DEFAULT_P3_TEST_DSN).unwrap(), "p3test_tests");
        assert_eq!(
            check_dsn_guard("postgres://p1@127.0.0.1:55432/p3test?sslmode=disable").unwrap(),
            "p3test"
        );
        assert_eq!(
            check_dsn_guard("host=127.0.0.1 port=55432 user=p1 dbname=p3test_clone").unwrap(),
            "p3test_clone"
        );
        for bad in [
            "postgres://p1@127.0.0.1:55432/p1swarm",
            "postgres://p1@127.0.0.1:55432/p2swarm",
            "postgres://p1@127.0.0.1:55432/p2control",
            "postgres://p1@127.0.0.1:55432/p3swarm",
            "postgres://p1@127.0.0.1:55432/p3ha",
            "postgres://p1@127.0.0.1:55432/postgres",
            "postgres://p1@127.0.0.1:55432/",
        ] {
            assert!(check_dsn_guard(bad).is_err(), "must refuse {bad}");
        }
    }
}
