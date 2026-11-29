// Database env readers. Each accessor re-reads the process env on every call, so
// env-mutating tests stay correct with no global cache to invalidate.

use std::env;

use tracing::warn;

/// Resolve the Postgres connection string. An explicit `DATABASE_URL` always
/// wins; otherwise it is assembled from the `POSTGRES_*` parts, so credentials
/// are written once in `.env.secrets` rather than duplicated into a URL.
pub fn database_url() -> String {
    if let Ok(url) = env::var("DATABASE_URL") {
        let url = url.trim();
        if !url.is_empty() {
            return url.to_string();
        }
    }

    let part = |key: &str, default: &str| -> String {
        env::var(key)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| default.to_string())
    };

    let user = part("POSTGRES_USER", "wayve_user");
    let password = part("POSTGRES_PASSWORD", "");
    let host = part("POSTGRES_HOST", "localhost");
    let port = part("POSTGRES_PORT", "5432");
    let db = part("POSTGRES_DB", "wayve_dev");
    format!("postgres://{user}:{password}@{host}:{port}/{db}")
}

/// The connection string for the boot-time schema checks, when they run on
/// their own login (`DATABASE_MIGRATE_URL`; prod: `wayve_migrator`, whose
/// sessions act as the schema owner). `None` when unset or blank: the checks
/// then run on the main pool, as in dev and CI.
pub fn database_migrate_url() -> Option<String> {
    env::var("DATABASE_MIGRATE_URL")
        .ok()
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
}

/// The privileged pool's connection string (`DATABASE_PRIV_URL`): a BYPASSRLS
/// login for authorized cross-tenant work (`db::begin_privileged`). `None` when
/// unset or blank: that work runs on the main pool.
pub fn database_priv_url() -> Option<String> {
    env::var("DATABASE_PRIV_URL")
        .ok()
        .map(|url| url.trim().to_string())
        .filter(|url| !url.is_empty())
}

/// Resolve the max-connections pool size. The caller supplies `default` so the
/// per-role policy stays in wayve-server, where `RuntimeRole` lives.
/// `DATABASE_MAX_CONNECTIONS` wins whenever it parses.
pub fn database_max_connections(default: u32) -> u32 {
    if let Ok(value) = env::var("DATABASE_MAX_CONNECTIONS") {
        if let Ok(parsed) = value.parse::<u32>() {
            return parsed;
        }
        warn!(
            value,
            "Invalid DATABASE_MAX_CONNECTIONS value; using caller default"
        );
    }
    default
}
