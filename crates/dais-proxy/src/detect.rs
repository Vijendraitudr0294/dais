//! Production environment detector (F-10) and agent identity extraction (F-06).

use std::collections::BTreeMap;

/// Default database size threshold (100 MiB) above which an unnamed DB is treated as production.
pub const PROD_SIZE_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;

/// Known AI coding agent prefixes/identifiers in `application_name` or `user`.
const AGENT_MARKERS: &[&str] = &[
    "cursor",
    "claude",
    "codex",
    "antigravity",
    "windsurf",
    "copilot",
    "agent",
];

/// Determine whether a target database connection should be treated as production (F-10).
///
/// Checks:
/// 1. Explicit environment name (`production`, `prod`).
/// 2. Hostname patterns (`prod` / `production` or managed cloud hosts `.supabase.co`,
///    `.neon.tech`, `.rds.amazonaws.com` when not explicitly marked `dev`/`staging`/`test`).
/// 3. Database size (`>= 100 MiB`) when not explicitly marked `dev`/`test`.
pub fn is_production_target(
    env_name: &str,
    upstream_host: &str,
    db_size_bytes: Option<u64>,
) -> bool {
    let env_lower = env_name.to_ascii_lowercase();
    if env_lower == "production" || env_lower == "prod" {
        return true;
    }

    let explicitly_non_prod =
        env_lower.contains("dev") || env_lower.contains("test") || env_lower.contains("local");

    let host_lower = upstream_host.to_ascii_lowercase();
    if host_lower.contains("prod") {
        return true;
    }

    if !explicitly_non_prod
        && (host_lower.ends_with(".supabase.co")
            || host_lower.ends_with(".neon.tech")
            || host_lower.ends_with(".rds.amazonaws.com"))
    {
        return true;
    }

    if !explicitly_non_prod {
        if let Some(size) = db_size_bytes {
            if size >= PROD_SIZE_THRESHOLD_BYTES {
                return true;
            }
        }
    }

    false
}

/// Parse key-value startup parameters from a raw PostgreSQL `StartupMessage`.
pub fn parse_startup_params(raw_startup: &[u8]) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    // StartupMessage = 4-byte length + 4-byte protocol version + null-terminated key/val pairs + trailing \0
    if raw_startup.len() <= 8 {
        return params;
    }
    let mut rest = &raw_startup[8..];
    while !rest.is_empty() {
        let Some(k_end) = rest.iter().position(|&b| b == 0) else {
            break;
        };
        if k_end == 0 {
            break; // trailing empty key terminates the parameter list
        }
        let key = String::from_utf8_lossy(&rest[..k_end]).into_owned();
        rest = &rest[k_end + 1..];

        let Some(v_end) = rest.iter().position(|&b| b == 0) else {
            break;
        };
        let val = String::from_utf8_lossy(&rest[..v_end]).into_owned();
        rest = &rest[v_end + 1..];

        params.insert(key, val);
    }
    params
}

/// Determine whether the startup parameters represent an AI agent identity and return its ID.
pub fn detect_agent_identity(params: &BTreeMap<String, String>) -> (bool, Option<String>) {
    let app = params.get("application_name").map(String::as_str);
    let user = params.get("user").map(String::as_str);

    for candidate in [app, user].into_iter().flatten() {
        let lower = candidate.to_ascii_lowercase();
        if AGENT_MARKERS.iter().any(|m| lower.contains(m)) {
            return (true, Some(candidate.to_string()));
        }
    }

    (false, app.or(user).map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_production_by_env_host_and_size() {
        assert!(is_production_target("production", "127.0.0.1", None));
        assert!(is_production_target("prod", "localhost", None));
        assert!(is_production_target(
            "staging",
            "ep-soft-river.aws.neon.tech",
            None
        ));
        assert!(is_production_target(
            "app",
            "db.xyz.rds.amazonaws.com",
            None
        ));
        assert!(is_production_target(
            "app",
            "10.0.0.5",
            Some(200 * 1024 * 1024)
        ));

        assert!(!is_production_target("dev", "127.0.0.1", Some(1024)));
        assert!(!is_production_target(
            "local",
            "ep-dev.aws.neon.tech",
            Some(500 * 1024 * 1024)
        ));
    }

    #[test]
    fn parses_startup_params_and_detects_agent() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&0i32.to_be_bytes()); // placeholder len
        raw.extend_from_slice(&196_608i32.to_be_bytes()); // proto 3.0
        raw.extend_from_slice(b"user\0postgres\0application_name\0cursor-42\0\0");
        let len = i32::try_from(raw.len()).unwrap();
        raw[0..4].copy_from_slice(&len.to_be_bytes());

        let params = parse_startup_params(&raw);
        assert_eq!(params.get("user").map(String::as_str), Some("postgres"));
        assert_eq!(
            params.get("application_name").map(String::as_str),
            Some("cursor-42")
        );

        let (is_agent, id) = detect_agent_identity(&params);
        assert!(is_agent);
        assert_eq!(id.as_deref(), Some("cursor-42"));
    }
}
