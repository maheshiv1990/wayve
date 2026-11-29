//! Saves the Postgres server's security log lines in the `db_server_logs` table.
//!
//! Production Postgres writes its log as JSON lines (`log_destination =
//! jsonlog`, see `infra/postgres/migrations/2026-11-postgres-logging.sql`) into
//! a volume that is mounted read-only into the email-sync worker at
//! `DB_SERVER_LOG_DIR`. Every [`POLL_INTERVAL`] this worker reads what is new in
//! each file and keeps only:
//!
//! - `connect`: "connection authorized" (user, database, app, client);
//! - `disconnect`: "disconnection" (with the session length);
//! - `auth_failed`: a FATAL login failure (SQLSTATE 28P01 / 28000);
//! - `audit`: pgaudit's `AUDIT:` lines (DDL and role changes).
//!
//! Everything else is skipped, and so are two kinds of routine noise: the
//! health check's own connections (`pg_isready`, every 5 s), and the schema
//! checks the app's own login runs on every boot (~600 per restart, no-ops).
//! Only those exact shapes are skipped (see [`is_boot_schema_check`]):
//! `CREATE TABLE IF NOT EXISTS`, `CREATE [UNIQUE] INDEX IF NOT EXISTS`, and a
//! single-column `ALTER TABLE <t> ADD COLUMN IF NOT EXISTS`, with no comment,
//! semicolon or second clause. The login whose checks are skipped is
//! `DB_SERVER_LOG_SCHEMA_USER` (prod: `wayve_migrator`), else the worker's own
//! login, so the same statement from any other login (a person in psql) is
//! kept, and so is every other DDL from the app (extensions, schemas, drops,
//! constraint changes, GRANTs). Only the `message` is copied: a line's
//! `detail`, `statement` and `hint` can carry row values, so they never reach
//! the table (CASA 6.5.1), and pgaudit logs no bind parameters. A role
//! change's `PASSWORD` literal is redacted from the message, and a data read
//! or write (pgaudit READ / WRITE / FUNCTION, logged for people's sessions)
//! keeps its class, command and object but not its statement text.
//!
//! How far each file has been read is kept in `db_server_log_cursor`, and a line
//! is identified by Postgres' own `(session_id, line_num)`, so a restart or a
//! re-read never duplicates a row. Files are reused weekly
//! (`postgresql-Mon.json` ...); one that got shorter than its offset was emptied
//! for the new week and is read from the start. Rows older than
//! `DB_SERVER_LOG_RETENTION_DAYS` (default 90) are deleted once a day.
//!
//! Off when `DB_SERVER_LOG_DIR` is unset (dev, CI).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tracing::{info, warn};

const POLL_INTERVAL: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// At most this much of one file per poll, so a backlog is worked off in
/// steps instead of one huge read.
const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;
/// Rows per INSERT.
const BATCH_ROWS: usize = 1_000;
/// pgaudit puts the whole DDL statement in the message; a huge one is cut.
const MAX_MESSAGE_CHARS: usize = 4_000;

type IngestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One log line worth saving.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServerLogLine {
    pub logged_at: DateTime<Utc>,
    pub kind: &'static str,
    pub severity: Option<String>,
    pub db_user: Option<String>,
    pub db_name: Option<String>,
    pub application: Option<String>,
    pub client: Option<String>,
    pub pid: Option<i32>,
    pub message: String,
    pub session_id: String,
    pub line_num: i64,
}

/// Start the ingester when `DB_SERVER_LOG_DIR` is set; otherwise do nothing.
pub fn spawn(pool: PgPool) {
    let Some(dir) = crate::config::db_server_log_dir() else {
        return;
    };
    let retention_days = crate::config::db_server_log_retention_days();
    tokio::spawn(async move {
        // The login that runs the boot-time IF NOT EXISTS checks, which are
        // skipped: the configured migrate login, else this pool's own login.
        // Unknown (query failed) = nothing is skipped.
        let app_user: Option<String> = match crate::config::db_server_log_schema_user() {
            Some(user) => Some(user),
            None => sqlx::query_scalar("SELECT session_user::text")
                .fetch_one(&pool)
                .await
                .ok(),
        };
        info!(target: "worker", dir = %dir.display(), retention_days, app_user = ?app_user, "db server log ingester started");
        let mut last_prune: Option<Instant> = None;
        loop {
            if let Err(error) = ingest_once(&pool, &dir, app_user.as_deref()).await {
                warn!(target: "worker", %error, "db server log ingest failed");
            }
            if last_prune.is_none_or(|at| at.elapsed() >= PRUNE_INTERVAL) {
                if let Err(error) = prune(&pool, retention_days).await {
                    warn!(target: "worker", error = ?error, "db server log prune failed");
                }
                last_prune = Some(Instant::now());
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    });
}

/// Classify one JSON log line. `None` for a line that isn't kept, or that isn't
/// valid JSON with the fields every server line has. `app_user` is the app's
/// own login, whose boot-time `IF NOT EXISTS` checks are skipped.
pub(crate) fn parse_line(line: &str, app_user: Option<&str>) -> Option<ServerLogLine> {
    let value: Value = serde_json::from_str(line).ok()?;
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let message = text("message")?;
    let severity = text("error_severity");

    let kind = if message.starts_with("AUDIT: ") {
        "audit"
    } else if message.starts_with("connection authorized:") {
        "connect"
    } else if message.starts_with("disconnection:") {
        "disconnect"
    } else if severity == Some("FATAL") && matches!(text("state_code"), Some("28P01" | "28000")) {
        "auth_failed"
    } else {
        return None;
    };

    // On "connection authorized" the app name is only in the message; the
    // session's `application_name` field is set later.
    let application = text("application_name")
        .map(str::to_owned)
        .or_else(|| application_from_message(message));
    if matches!(kind, "connect" | "disconnect") && application.as_deref() == Some("pg_isready") {
        return None;
    }
    let db_user = text("user");
    if kind == "audit" && app_user.is_some() && db_user == app_user && is_boot_schema_check(message)
    {
        return None;
    }

    Some(ServerLogLine {
        logged_at: parse_timestamp(text("timestamp")?)?,
        kind,
        severity: severity.map(str::to_owned),
        db_user: db_user.map(str::to_owned),
        db_name: text("dbname").map(str::to_owned),
        application,
        client: text("remote_host").map(str::to_owned),
        pid: value
            .get("pid")
            .and_then(Value::as_i64)
            .and_then(|pid| i32::try_from(pid).ok()),
        message: drop_data_statement(redact_passwords(message))
            .chars()
            .take(MAX_MESSAGE_CHARS)
            .collect(),
        session_id: text("session_id")?.to_owned(),
        line_num: value.get("line_num").and_then(Value::as_i64)?,
    })
}

/// A pgaudit line for one of the app's boot-time schema checks, in exactly the
/// shapes `startup.rs` and init.sql use, so nothing else can hide behind it:
///
/// - `CREATE TABLE IF NOT EXISTS ...` (not `... AS SELECT`);
/// - `CREATE [UNIQUE] INDEX IF NOT EXISTS ...`;
/// - `ALTER TABLE <t> ADD COLUMN IF NOT EXISTS ...` with no comma (one clause).
///
/// pgaudit's command tag must agree, and a statement with a comment (`/*`,
/// `--`) or a `;` (more than one statement) is never a match. Anything that
/// doesn't parse as `AUDIT: SESSION,<id>,<sub>,DDL,<command>,<type>,<name>,
/// <statement>,<not logged>` is kept.
fn is_boot_schema_check(message: &str) -> bool {
    let Some(rest) = message.strip_prefix("AUDIT: SESSION,") else {
        return false;
    };
    let fields: Vec<&str> = rest.splitn(7, ',').collect();
    let [_, _, class, command, _, _, tail] = fields.as_slice() else {
        return false;
    };
    if *class != "DDL" {
        return false;
    }
    let Some(raw) = tail.strip_suffix(",<not logged>") else {
        return false;
    };
    // pgaudit quotes a statement that holds a comma, quote or newline.
    let statement = match raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(inner) => inner.replace("\"\"", "\""),
        None => raw.to_owned(),
    };
    if statement.contains("/*") || statement.contains("--") || statement.contains(';') {
        return false;
    }
    let words: Vec<String> = statement
        .split_whitespace()
        .map(str::to_ascii_uppercase)
        .collect();
    let starts_with = |prefix: &[&str]| {
        words.len() > prefix.len() && words.iter().zip(prefix).all(|(w, p)| w == p)
    };
    match *command {
        "CREATE TABLE" => {
            starts_with(&["CREATE", "TABLE", "IF", "NOT", "EXISTS"])
                && !words.iter().any(|w| w == "SELECT")
        }
        "CREATE INDEX" => {
            starts_with(&["CREATE", "INDEX", "IF", "NOT", "EXISTS"])
                || starts_with(&["CREATE", "UNIQUE", "INDEX", "IF", "NOT", "EXISTS"])
        }
        "ALTER TABLE" => {
            !statement.contains(',')
                && words.len() > 8
                && words[0] == "ALTER"
                && words[1] == "TABLE"
                && words[3..8] == ["ADD", "COLUMN", "IF", "NOT", "EXISTS"]
        }
        _ => false,
    }
}

/// The message with every `PASSWORD '...'` literal replaced by
/// `PASSWORD '<redacted>'`. pgaudit logs a role change's statement text, so a
/// `CREATE / ALTER ROLE ... PASSWORD 'plain'` would otherwise keep a password
/// (or a SCRAM verifier) in the table for its whole retention (CASA 6.5.1).
/// Matches the keyword in any case, with any whitespace before the literal,
/// and every literal form Postgres takes there: `'...'` (with `''`),
/// `E'...'` (with backslash escapes) and `$tag$...$tag$`. An unterminated
/// literal is cut at the end of the message.
pub(crate) fn redact_passwords(message: &str) -> String {
    const KEYWORD: &str = "PASSWORD";
    const REDACTED: &str = "'<redacted>'";
    let upper = message.to_ascii_uppercase();
    let bytes = message.as_bytes();
    let mut out = String::with_capacity(message.len());
    let mut copied = 0;
    let mut search = 0;
    while let Some(found) = upper[search..].find(KEYWORD) {
        let start = search + found;
        let after = start + KEYWORD.len();
        search = after;
        // A whole word: not part of `password_encryption` or `xpassword`.
        // Inside a quoted string or identifier (`'PASSWORD'`) it isn't the keyword.
        let word_before = start > 0
            && (is_word_byte(bytes[start - 1]) || matches!(bytes[start - 1], b'\'' | b'"'));
        let word_after = after < bytes.len() && is_word_byte(bytes[after]);
        if word_before || word_after {
            continue;
        }
        let mut quote = after;
        while quote < bytes.len() && bytes[quote].is_ascii_whitespace() {
            quote += 1;
        }
        let Some(end) = literal_end(bytes, quote) else {
            continue;
        };
        out.push_str(&message[copied..quote]);
        out.push_str(REDACTED);
        copied = end;
        search = end;
        if search >= bytes.len() {
            break;
        }
    }
    out.push_str(&message[copied..]);
    out
}

/// Where the string literal starting at `at` ends (one past its last byte), or
/// `None` when no literal starts there. An unterminated one runs to the end.
fn literal_end(bytes: &[u8], at: usize) -> Option<usize> {
    let first = *bytes.get(at)?;
    // E'...': backslash escapes as well as ''.
    if matches!(first, b'E' | b'e') && bytes.get(at + 1) == Some(&b'\'') {
        let mut i = at + 2;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
                b'\'' => return Some(i + 1),
                _ => i += 1,
            }
        }
        return Some(bytes.len());
    }
    if first == b'\'' {
        let mut i = at + 1;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                return Some(i + 1);
            }
            i += 1;
        }
        return Some(bytes.len());
    }
    // $tag$...$tag$ (the tag may be empty).
    if first == b'$' {
        let tag_len = bytes[at + 1..].iter().position(|&b| b == b'$')?;
        if !bytes[at + 1..at + 1 + tag_len]
            .iter()
            .all(|&b| is_word_byte(b))
        {
            return None;
        }
        let tag = &bytes[at..at + tag_len + 2];
        let body = at + tag.len();
        return Some(
            bytes[body..]
                .windows(tag.len())
                .position(|w| w == tag)
                .map_or(bytes.len(), |offset| body + offset + tag.len()),
        );
    }
    None
}

/// pgaudit audit classes whose statement text can carry row values (literals in
/// a `WHERE`, `INSERT` or function call). People's sessions log every
/// statement, so for these only the class, command and object are kept; the
/// full line stays in the server's own log file on the box.
const DATA_CLASSES: [&str; 3] = ["READ", "WRITE", "FUNCTION"];

/// An `AUDIT:` line for a data read or write, without its statement text:
/// `AUDIT: SESSION,<id>,<sub>,<class>,<command>,<type>,<object>,<statement not kept>`.
/// Any other line is returned unchanged.
pub(crate) fn drop_data_statement(message: String) -> String {
    let Some(rest) = message.strip_prefix("AUDIT: SESSION,") else {
        return message;
    };
    let fields: Vec<&str> = rest.splitn(7, ',').collect();
    let [id, sub, class, command, object_type, object, _] = fields.as_slice() else {
        return message;
    };
    if !DATA_CLASSES.contains(class) {
        return message;
    }
    // A quoted object name may hold a comma, so the split can't be trusted
    // past it; leave the name out rather than keep part of the statement.
    let object = if object.starts_with('"') { "" } else { object };
    format!(
        "AUDIT: SESSION,{id},{sub},{class},{command},{object_type},{object},<statement not kept>"
    )
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// `application_name=psql` at the end of a "connection authorized" message.
fn application_from_message(message: &str) -> Option<String> {
    let (_, rest) = message.split_once("application_name=")?;
    let name = rest.split_whitespace().next()?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// The jsonlog timestamp, `2026-11-28 07:35:41.097 UTC` (`log_timezone` is UTC
/// in the image). Any other zone is refused rather than guessed.
fn parse_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let naive = raw.strip_suffix(" UTC")?;
    NaiveDateTime::parse_from_str(naive, "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|t| t.and_utc())
}

/// Read what is new in every log file in `dir` and save the kept lines.
/// Returns how many lines were kept.
pub(crate) async fn ingest_once(
    pool: &PgPool,
    dir: &Path,
    app_user: Option<&str>,
) -> IngestResult<usize> {
    let mut kept = 0;
    for path in log_files(dir).await? {
        kept += ingest_file(pool, &path, app_user).await?;
    }
    Ok(kept)
}

/// The server's JSON log files: regular files named `postgresql-*.json`, so a
/// stray file or a symlink in the volume is never read.
async fn log_files(dir: &Path) -> IngestResult<Vec<PathBuf>> {
    let mut files = Vec::new();
    // casa-allow: filesystem-path -- `dir` is DB_SERVER_LOG_DIR, set by the operator in compose; no request or user input reaches it
    let mut entries = tokio::fs::read_dir(dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(name.starts_with("postgresql-") && name.ends_with(".json")) {
            continue;
        }
        if entry.file_type().await?.is_file() {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

async fn ingest_file(pool: &PgPool, path: &Path, app_user: Option<&str>) -> IngestResult<usize> {
    let key = path.to_string_lossy().into_owned();
    let stored: Option<i64> =
        sqlx::query_scalar("SELECT byte_offset FROM db_server_log_cursor WHERE file_name = $1")
            .bind(&key)
            .fetch_optional(pool)
            .await?;

    // casa-allow: filesystem-path -- `path` comes only from `log_files`: a regular file named postgresql-*.json listed in the operator-set log directory, never user input
    let mut file = tokio::fs::File::open(path).await?;
    let len = file.metadata().await?.len();
    let mut offset = stored.and_then(|o| u64::try_from(o).ok()).unwrap_or(0);
    if len < offset {
        // Emptied for a new week: start over.
        offset = 0;
    }
    if len == offset {
        return Ok(0);
    }

    let to_read = (len - offset).min(MAX_READ_BYTES);
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut buf = Vec::new();
    (&mut file).take(to_read).read_to_end(&mut buf).await?;

    // Only whole lines; a half-written last line is read next time. A single
    // line longer than the read limit is skipped so it can't stall the file.
    let consumed = match buf.iter().rposition(|&b| b == b'\n') {
        Some(last) => last + 1,
        None if to_read == MAX_READ_BYTES => buf.len(),
        None => return Ok(0),
    };
    let rows: Vec<ServerLogLine> = String::from_utf8_lossy(&buf[..consumed])
        .lines()
        .filter_map(|line| parse_line(line, app_user))
        .collect();

    let new_offset = i64::try_from(offset + consumed as u64)?;
    let mut tx = pool.begin().await?;
    for batch in rows.chunks(BATCH_ROWS) {
        insert_batch(&mut tx, batch).await?;
    }
    sqlx::query(
        "INSERT INTO db_server_log_cursor (file_name, byte_offset, updated_at)
         VALUES ($1, $2, NOW())
         ON CONFLICT (file_name)
         DO UPDATE SET byte_offset = EXCLUDED.byte_offset, updated_at = NOW()",
    )
    .bind(&key)
    .bind(new_offset)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.len())
}

async fn insert_batch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    rows: &[ServerLogLine],
) -> Result<(), sqlx::Error> {
    let column = |f: fn(&ServerLogLine) -> Option<String>| rows.iter().map(f).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO db_server_logs
             (logged_at, kind, severity, db_user, db_name, application, client,
              pid, message, session_id, line_num)
         SELECT * FROM UNNEST($1::timestamptz[], $2::text[], $3::text[], $4::text[],
                              $5::text[], $6::text[], $7::text[], $8::int[],
                              $9::text[], $10::text[], $11::bigint[])
         ON CONFLICT (session_id, line_num) DO NOTHING",
    )
    .bind(rows.iter().map(|r| r.logged_at).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.kind.to_owned()).collect::<Vec<_>>())
    .bind(column(|r| r.severity.clone()))
    .bind(column(|r| r.db_user.clone()))
    .bind(column(|r| r.db_name.clone()))
    .bind(column(|r| r.application.clone()))
    .bind(column(|r| r.client.clone()))
    .bind(rows.iter().map(|r| r.pid).collect::<Vec<_>>())
    .bind(rows.iter().map(|r| r.message.clone()).collect::<Vec<_>>())
    .bind(
        rows.iter()
            .map(|r| r.session_id.clone())
            .collect::<Vec<_>>(),
    )
    .bind(rows.iter().map(|r| r.line_num).collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn prune(pool: &PgPool, retention_days: i32) -> Result<(), sqlx::Error> {
    // Through the owner-run `app_prune_log` (append-only grants; keeps >= 30 days).
    sqlx::query("SELECT app_prune_log('db_server_logs', $1)")
        .bind(retention_days)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_pool;

    /// Parse with no known app login (nothing app-specific skipped).
    fn parse(line: &str) -> Option<ServerLogLine> {
        parse_line(line, None)
    }

    /// Real `jsonlog` lines from postgres 15.20 + pgaudit 1.7.2, with the
    /// session id replaced so each test run is isolated.
    fn sample(session: &str, line_num: i64, body: &str) -> String {
        format!(
            r#"{{"timestamp":"2026-11-28 07:35:43.262 UTC","pid":52,"session_id":"{session}","line_num":{line_num},{body},"backend_type":"client backend","query_id":0}}"#
        )
    }

    fn connect(session: &str, line: i64, app: &str) -> String {
        sample(
            session,
            line,
            &format!(
                r#""user":"rwayve","dbname":"rwayve_prod","remote_host":"172.18.0.5","error_severity":"LOG","message":"connection authorized: user=rwayve database=rwayve_prod application_name={app}""#
            ),
        )
    }

    fn audit(session: &str, line: i64) -> String {
        sample(
            session,
            line,
            r#""user":"rwayve","dbname":"rwayve_prod","remote_host":"[local]","error_severity":"LOG","message":"AUDIT: SESSION,1,1,DDL,CREATE TABLE,TABLE,public.t,CREATE TABLE t (id int),<not logged>","application_name":"psql""#,
        )
    }

    #[test]
    fn keeps_connections_audit_lines_and_failed_logins() {
        let line = parse(&connect("s1", 2, "psql")).unwrap_or_else(|| panic!("connect kept"));
        assert_eq!(line.kind, "connect");
        assert_eq!(line.application.as_deref(), Some("psql"));
        assert_eq!(line.client.as_deref(), Some("172.18.0.5"));
        assert_eq!(line.db_user.as_deref(), Some("rwayve"));
        assert_eq!(line.pid, Some(52));
        assert_eq!(line.logged_at.to_rfc3339(), "2026-11-28T07:35:43.262+00:00");

        let line = parse(&audit("s1", 3)).unwrap_or_else(|| panic!("audit kept"));
        assert_eq!(line.kind, "audit");
        assert!(line.message.contains("CREATE TABLE t"));

        let disconnect = sample(
            "s1",
            4,
            r#""user":"rwayve","error_severity":"LOG","message":"disconnection: session time: 0:00:01.000 user=rwayve database=rwayve_prod host=[local]","application_name":"psql""#,
        );
        assert_eq!(parse(&disconnect).map(|l| l.kind), Some("disconnect"));

        let failed = sample(
            "s2",
            1,
            r#""user":"probe","remote_host":"172.17.0.2","error_severity":"FATAL","state_code":"28P01","message":"password authentication failed for user \"probe\"","detail":"Connection matched pg_hba.conf line 100""#,
        );
        let line = parse(&failed).unwrap_or_else(|| panic!("auth failure kept"));
        assert_eq!(line.kind, "auth_failed");
        assert_eq!(line.severity.as_deref(), Some("FATAL"));
    }

    #[test]
    fn never_copies_detail_or_statement() {
        let failed = sample(
            "s3",
            1,
            r#""error_severity":"FATAL","state_code":"28P01","message":"password authentication failed for user \"x\"","detail":"Key (email)=(someone@example.com)","statement":"INSERT INTO users VALUES ('secret')""#,
        );
        let line = parse(&failed).unwrap_or_else(|| panic!("auth failure kept"));
        let saved = format!("{line:?}");
        assert!(!saved.contains("someone@example.com"), "{saved}");
        assert!(!saved.contains("secret"), "{saved}");
    }

    #[test]
    fn skips_health_checks_and_everything_else() {
        assert_eq!(parse(&connect("s4", 2, "pg_isready")), None);
        let health_disconnect = sample(
            "s4",
            3,
            r#""error_severity":"LOG","message":"disconnection: session time: 0:00:00.003","application_name":"pg_isready""#,
        );
        assert_eq!(parse(&health_disconnect), None);
        // An ordinary error can carry row values in its detail: not kept.
        let error = sample(
            "s5",
            1,
            r#""error_severity":"ERROR","state_code":"23505","message":"duplicate key value violates unique constraint \"users_email_key\"","detail":"Key (email)=(a@b.c) already exists.""#,
        );
        assert_eq!(parse(&error), None);
        assert_eq!(
            parse(&sample(
                "s5",
                2,
                r#""error_severity":"LOG","message":"checkpoint starting: time""#
            )),
            None
        );
        assert_eq!(parse("not json"), None);
        assert_eq!(parse(""), None);
        // A timestamp in another zone is refused, not guessed.
        let other_zone = connect("s6", 1, "psql").replace(" UTC\"", " EST\"");
        assert_eq!(parse(&other_zone), None);
    }

    /// A pgaudit DDL line as Postgres writes it: command tag from the
    /// statement, statement CSV-quoted when it holds a comma, quote or newline.
    fn ddl_by(session: &str, line: i64, user: &str, statement: &str) -> String {
        let words: Vec<String> = statement
            .split_whitespace()
            .take(2)
            .map(str::to_ascii_uppercase)
            .collect();
        let command = match words.as_slice() {
            [create, unique] if create == "CREATE" && unique == "UNIQUE" => "CREATE INDEX".into(),
            [a, b] => format!("{a} {b}"),
            _ => String::new(),
        };
        let field = if statement.contains([',', '"', '\n']) {
            format!("\"{}\"", statement.replace('"', "\"\""))
        } else {
            statement.to_owned()
        };
        serde_json::json!({
            "timestamp": "2026-11-28 07:35:43.262 UTC",
            "pid": 52,
            "session_id": session,
            "line_num": line,
            "user": user,
            "dbname": "rwayve_prod",
            "remote_host": "172.19.0.6",
            "error_severity": "LOG",
            "message": format!("AUDIT: SESSION,1,1,DDL,{command},,,{field},<not logged>"),
        })
        .to_string()
    }

    #[test]
    fn skips_only_the_app_logins_if_not_exists_checks() {
        let app = Some("wayve_backend");
        let boot = "CREATE INDEX IF NOT EXISTS idx_x ON emails (id)";
        // The app's own boot-time check: skipped.
        assert_eq!(
            parse_line(&ddl_by("s7", 1, "wayve_backend", boot), app),
            None
        );
        let lower = "alter table notes add column if not exists body text";
        assert_eq!(
            parse_line(&ddl_by("s7", 2, "wayve_backend", lower), app),
            None
        );
        // The same statement from anyone else: kept.
        let by_person = parse_line(&ddl_by("s7", 3, "rwayve", boot), app);
        assert_eq!(by_person.map(|l| l.kind), Some("audit"));
        // Any other DDL from the app, including IF EXISTS drops: kept.
        for (n, statement) in [
            "DROP INDEX IF EXISTS idx_emails_pending_body",
            "ALTER TABLE notes DROP COLUMN IF EXISTS title_iv",
            "GRANT SELECT ON email_snoozes TO wayve_app",
            "DROP TABLE emails",
        ]
        .into_iter()
        .enumerate()
        {
            let kept = parse_line(
                &ddl_by("s7", 10 + n as i64, "wayve_backend", statement),
                app,
            );
            assert_eq!(kept.map(|l| l.kind), Some("audit"), "{statement}");
        }
        // App login unknown: nothing is skipped.
        let unknown = parse_line(&ddl_by("s7", 20, "wayve_backend", boot), None);
        assert_eq!(unknown.map(|l| l.kind), Some("audit"));
        // A statement split across lines is still recognised.
        let multiline = "ALTER TABLE notes ADD COLUMN IF NOT EXISTS\n    body text";
        assert_eq!(
            parse_line(&ddl_by("s7", 22, "wayve_backend", multiline), app),
            None
        );
        // The real boot shapes, as pgaudit logs them (quoted when they hold
        // commas or newlines): skipped.
        for (n, boot) in [
            "CREATE TABLE IF NOT EXISTS email_snoozes (id SERIAL PRIMARY KEY, email_id INT)",
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_x ON emails (account_id, gmail_id)",
            "CREATE INDEX IF NOT EXISTS idx_y\n    ON emails (id)",
        ]
        .into_iter()
        .enumerate()
        {
            let line = ddl_by("s8", 1 + n as i64, "wayve_backend", boot);
            assert_eq!(parse_line(&line, app), None, "{boot}");
        }
        // Real changes from the app login that merely contain IF NOT EXISTS: kept.
        for (n, statement) in [
            "CREATE EXTENSION IF NOT EXISTS dblink",
            "CREATE SCHEMA IF NOT EXISTS stash",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS a int, DROP COLUMN password",
            "CREATE TABLE IF NOT EXISTS copy AS SELECT * FROM users",
            "CREATE INDEX IF NOT EXISTS i ON t (id); DROP TABLE users",
            "DROP TABLE users /* CREATE TABLE IF NOT EXISTS x (id int) */",
            "CREATE TABLE IF NOT EXISTS x (id int) -- note",
            "ALTER TABLE users DROP COLUMN password",
        ]
        .into_iter()
        .enumerate()
        {
            let line = ddl_by("s9", 1 + n as i64, "wayve_backend", statement);
            let kept = parse_line(&line, app);
            assert_eq!(kept.map(|l| l.kind), Some("audit"), "{statement}");
        }
        // A name that merely contains the phrase is not a skip.
        let name = "CREATE TABLE if_not_exists_log (id int)";
        let kept = parse_line(&ddl_by("s7", 21, "wayve_backend", name), app);
        assert_eq!(kept.map(|l| l.kind), Some("audit"));
    }

    async fn saved(pool: &PgPool, session: &str) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM db_server_logs WHERE session_id LIKE $1 || '%'")
            .bind(session)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("count rows: {e}"))
    }

    #[actix_web::test]
    async fn ingest_reads_only_new_whole_lines_and_restarts_an_emptied_file() {
        let pool = test_pool().await;
        let run = uuid::Uuid::new_v4().simple().to_string();
        let dir = std::env::temp_dir().join(format!("db-server-log-{run}"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let file = dir.join("postgresql-Sat.json");
        let s = |n: u32| format!("{run}.{n}");

        // Two kept lines, one skipped, and a half-written last line.
        let first = format!(
            "{}\n{}\n{}\n{}",
            connect(&s(1), 1, "psql"),
            connect(&s(1), 2, "pg_isready"),
            audit(&s(1), 3),
            &connect(&s(1), 4, "psql")[..40],
        );
        std::fs::write(&file, &first).unwrap_or_else(|e| panic!("write: {e}"));
        ingest_once(&pool, &dir, None)
            .await
            .unwrap_or_else(|e| panic!("ingest: {e}"));
        assert_eq!(saved(&pool, &run).await, 2);

        // Nothing new: nothing changes. The rest of the half line arrives.
        ingest_once(&pool, &dir, None)
            .await
            .unwrap_or_else(|e| panic!("ingest: {e}"));
        assert_eq!(saved(&pool, &run).await, 2);
        let complete = format!(
            "{}\n{}\n{}\n",
            connect(&s(1), 1, "psql"),
            connect(&s(1), 2, "pg_isready"),
            audit(&s(1), 3),
        ) + &connect(&s(1), 4, "psql")
            + "\n";
        std::fs::write(&file, &complete).unwrap_or_else(|e| panic!("write: {e}"));
        ingest_once(&pool, &dir, None)
            .await
            .unwrap_or_else(|e| panic!("ingest: {e}"));
        assert_eq!(saved(&pool, &run).await, 3);

        // A new week empties the file: it is read from the start again, and a
        // line already saved is not duplicated.
        let new_week = format!("{}\n{}\n", audit(&s(1), 3), audit(&s(2), 1));
        std::fs::write(&file, &new_week).unwrap_or_else(|e| panic!("write: {e}"));
        ingest_once(&pool, &dir, None)
            .await
            .unwrap_or_else(|e| panic!("ingest: {e}"));
        assert_eq!(saved(&pool, &run).await, 4);

        // Other files in the volume are never read.
        std::fs::write(
            dir.join("postgresql-Sat.log"),
            connect(&s(3), 1, "psql") + "\n",
        )
        .unwrap_or_else(|e| panic!("write: {e}"));
        ingest_once(&pool, &dir, None)
            .await
            .unwrap_or_else(|e| panic!("ingest: {e}"));
        assert_eq!(saved(&pool, &run).await, 4);

        let _ = sqlx::query("DELETE FROM db_server_logs WHERE session_id LIKE $1 || '%'")
            .bind(&run)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM db_server_log_cursor WHERE file_name = $1")
            .bind(file.to_string_lossy().as_ref())
            .execute(&pool)
            .await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redacts_password_literals_in_role_changes() {
        assert_eq!(
            redact_passwords("ALTER ROLE x PASSWORD 'hunter2'"),
            "ALTER ROLE x PASSWORD '<redacted>'"
        );
        assert_eq!(
            redact_passwords(
                "create role y login encrypted password\n  'a''b,c' valid until 'infinity'"
            ),
            "create role y login encrypted password\n  '<redacted>' valid until 'infinity'"
        );
        assert_eq!(
            redact_passwords(
                "ALTER ROLE a PASSWORD 'SCRAM-SHA-256$4096:abc'; ALTER ROLE b PASSWORD 'p'"
            ),
            "ALTER ROLE a PASSWORD '<redacted>'; ALTER ROLE b PASSWORD '<redacted>'"
        );
        // Unterminated: everything after the quote goes.
        assert_eq!(
            redact_passwords("ALTER ROLE a PASSWORD 'cut off"),
            "ALTER ROLE a PASSWORD '<redacted>'"
        );
        // Not a password literal: left as it is.
        for kept in [
            "ALTER ROLE a PASSWORD NULL",
            "ALTER SYSTEM SET password_encryption = 'scram-sha-256'",
            "SELECT 'PASSWORD' AS label",
            "ALTER TABLE t ADD COLUMN xpassword 'x'",
        ] {
            assert_eq!(redact_passwords(kept), kept);
        }
    }

    #[test]
    fn audit_line_with_a_password_is_saved_redacted() {
        let line = sample(
            "s-pw",
            1,
            r#""user":"rwayve","dbname":"rwayve_prod","remote_host":"[local]","error_severity":"LOG","message":"AUDIT: SESSION,1,1,ROLE,ALTER ROLE,,,ALTER ROLE wayve_worker PASSWORD 'SCRAM-SHA-256$4096:c2FsdA==$a:b',<not logged>","application_name":"psql""#,
        );
        let parsed = parse(&line).unwrap_or_else(|| panic!("audit kept"));
        assert!(
            !parsed.message.contains("SCRAM-SHA-256"),
            "{}",
            parsed.message
        );
        assert!(parsed.message.contains("PASSWORD '<redacted>'"));
    }

    #[test]
    fn redacts_every_literal_form_after_password() {
        assert_eq!(
            redact_passwords(r"ALTER ROLE a PASSWORD E'x\'y''z' VALID UNTIL 'infinity'"),
            "ALTER ROLE a PASSWORD '<redacted>' VALID UNTIL 'infinity'"
        );
        assert_eq!(
            redact_passwords("ALTER ROLE a PASSWORD $$se'cret$$ LOGIN"),
            "ALTER ROLE a PASSWORD '<redacted>' LOGIN"
        );
        assert_eq!(
            redact_passwords("ALTER ROLE a PASSWORD $pw$s$ecret$pw$"),
            "ALTER ROLE a PASSWORD '<redacted>'"
        );
        // Unterminated dollar quote: the rest goes.
        assert_eq!(
            redact_passwords("ALTER ROLE a PASSWORD $q$open"),
            "ALTER ROLE a PASSWORD '<redacted>'"
        );
    }

    #[test]
    fn data_reads_and_writes_keep_no_statement_text() {
        let read = "AUDIT: SESSION,3,1,READ,SELECT,TABLE,public.users,\"SELECT * FROM users WHERE email = 'a@b.c'\",<not logged>";
        assert_eq!(
            drop_data_statement(read.to_owned()),
            "AUDIT: SESSION,3,1,READ,SELECT,TABLE,public.users,<statement not kept>"
        );
        let write = "AUDIT: SESSION,4,1,WRITE,UPDATE,TABLE,public.notes,UPDATE notes SET title = 'x',<not logged>";
        assert!(
            drop_data_statement(write.to_owned()).ends_with("public.notes,<statement not kept>")
        );
        let quoted = "AUDIT: SESSION,5,1,WRITE,INSERT,TABLE,\"public.a,b\",INSERT INTO \"a,b\" VALUES ('v'),<not logged>";
        assert_eq!(
            drop_data_statement(quoted.to_owned()),
            "AUDIT: SESSION,5,1,WRITE,INSERT,TABLE,,<statement not kept>"
        );
        // DDL and role changes keep their statement.
        let ddl = "AUDIT: SESSION,1,1,DDL,CREATE TABLE,TABLE,public.t,CREATE TABLE t (id int),<not logged>";
        assert_eq!(drop_data_statement(ddl.to_owned()), ddl);
        assert_eq!(
            drop_data_statement("connection authorized".to_owned()),
            "connection authorized"
        );
    }
}
