//! Ending session JWTs before they expire (CASA 2.2.1, 2.2.2, 2.2.3).
//!
//! A session JWT is valid until its `exp` unless it is revoked here:
//!
//! - **One session** (logout, the old token of a session-mode switch): its `jti`
//!   goes into `revoked_sessions` until the token would have expired anyway.
//! - **Every session of a user** (sign out everywhere, password change or reset,
//!   an admin resetting a member's password, SCIM deprovisioning):
//!   `users.tokens_valid_after` moves to now, so every token issued before it
//!   (`iat`) stops working. `session_keep_jti` spares the one session that asked
//!   for it, so changing your password doesn't sign out the device you did it on.
//!
//! `middleware::session_revocation` checks every request's token against both
//! and marks a revoked one, which `get_user_id_from_request` then treats as
//! signed out. Open chat and call sockets of a user whose sessions were all
//! revoked are closed through [`close_sockets`].

use crate::cache::Cache;
use crate::prelude::*;
use chrono::{DateTime, Utc};
use tracing::info;
use wayve_security::jwt::Claims;

/// Redis pattern the chat pub/sub subscriber listens on, so a revoke-all closes
/// the user's sockets on every backend instance.
pub const REVOKE_PATTERN: &str = "ws:revoke:*";

pub fn revoke_channel(user_id: i32) -> String {
    format!("ws:revoke:{user_id}")
}

/// A user's `tokens_valid_after`, `session_keep_jti`, whether the token's `jti`
/// is in `revoked_sessions`, and `password_change_required`.
type SessionRow = (Option<DateTime<Utc>>, Option<String>, bool, bool);

/// What the server knows about a verified session token, read in one query on
/// every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionState {
    /// The token no longer signs anyone in.
    pub revoked: bool,
    /// The user signed in with a temporary password and must replace it before
    /// doing anything else (`crate::temp_password`, CASA 1.1.2).
    pub password_change_required: bool,
}

/// The state of a verified token. A missing user counts as revoked. A database
/// error is returned for the caller to fail closed on.
pub async fn session_state(pool: &PgPool, claims: &Claims) -> Result<SessionState, sqlx::Error> {
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT u.tokens_valid_after,
                u.session_keep_jti,
                EXISTS (SELECT 1 FROM revoked_sessions r WHERE r.jti = $2),
                u.password_change_required
           FROM users u
          WHERE u.id = $1",
    )
    .bind(claims.sub)
    .bind(claims.jti.as_deref().unwrap_or(""))
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        None => SessionState {
            revoked: true,
            password_change_required: false,
        },
        Some((valid_after, keep_jti, jti_revoked, password_change_required)) => SessionState {
            revoked: is_revoked_by(claims, valid_after, keep_jti.as_deref(), jti_revoked),
            password_change_required,
        },
    })
}

/// The revocation decision behind [`session_state`], given the user's revocation state.
///
/// `valid_after` is stored truncated to the second and `iat` is in seconds, so a
/// token issued in the same second as a revoke-all survives it. That keeps a
/// sign-in made right after a password reset working; the cost is a one-second
/// window for a token minted just before the revoke.
pub fn is_revoked_by(
    claims: &Claims,
    valid_after: Option<DateTime<Utc>>,
    keep_jti: Option<&str>,
    jti_revoked: bool,
) -> bool {
    if jti_revoked {
        return true;
    }
    let Some(cutoff) = valid_after else {
        return false;
    };
    if (claims.iat as i64) >= cutoff.timestamp() {
        return false;
    }
    // The session that asked for the revoke-all keeps working.
    !matches!((keep_jti, claims.jti.as_deref()), (Some(keep), Some(jti)) if keep == jti)
}

/// Revoke one session. Tokens minted before revocation existed carry no `jti`
/// and can't be revoked one at a time; they expire within 24 hours.
pub async fn revoke_session(pool: &PgPool, claims: &Claims) -> Result<(), sqlx::Error> {
    let Some(jti) = claims.jti.as_deref() else {
        return Ok(());
    };
    let expires_at = DateTime::<Utc>::from_timestamp(claims.exp as i64, 0)
        .unwrap_or_else(|| Utc::now() + chrono::Duration::hours(24));
    sqlx::query(
        "INSERT INTO revoked_sessions (jti, user_id, expires_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (jti) DO NOTHING",
    )
    .bind(jti)
    .bind(claims.sub)
    .bind(expires_at)
    .execute(pool)
    .await?;
    // A row is only needed while its token could still verify.
    sqlx::query("DELETE FROM revoked_sessions WHERE expires_at < NOW()")
        .execute(pool)
        .await?;
    info!(target: "auth", user_id = claims.sub, "session revoked");
    Ok(())
}

/// Revoke every session of `user_id` issued up to now, except `keep_jti` (the
/// caller's own session, when it should stay signed in). Takes an executor so
/// it can join the transaction that changes the credential.
pub async fn revoke_all_sessions<'e, E>(
    exec: E,
    user_id: i32,
    keep_jti: Option<&str>,
) -> Result<(), sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE users
            SET tokens_valid_after = date_trunc('second', NOW()),
                session_keep_jti = $2
          WHERE id = $1",
    )
    .bind(user_id)
    .bind(keep_jti)
    .execute(exec)
    .await?;
    info!(target: "auth", user_id, kept_current = keep_jti.is_some(), "all sessions revoked");
    Ok(())
}

/// Close every chat and call socket `user_id` holds, on every instance. Call it
/// after [`revoke_all_sessions`] has committed: a socket authenticates once,
/// when it opens, so without this it would outlive the revoked token. Clients
/// that still hold a valid token reconnect.
pub async fn close_sockets(req: &HttpRequest, user_id: i32) {
    close_sockets_for(req, user_id, None).await;
}

/// Close the sockets opened with one session's token, after
/// [`revoke_session`]. A token without a `jti` has none to match.
pub async fn close_session_sockets(req: &HttpRequest, claims: &Claims) {
    if let Some(jti) = claims.jti.as_deref() {
        close_sockets_for(req, claims.sub, Some(jti)).await;
    }
}

/// The pub/sub payload is the `jti` to close, or empty for every session.
async fn close_sockets_for(req: &HttpRequest, user_id: i32, jti: Option<&str>) {
    let cache: Option<Cache> = req
        .app_data::<web::Data<Option<Cache>>>()
        .and_then(|data| data.get_ref().clone());
    let published = match &cache {
        Some(cache) => {
            cache
                .publish(&revoke_channel(user_id), jti.unwrap_or(""))
                .await
        }
        None => false,
    };
    if !published {
        close_local_sockets(user_id, jti);
    }
}

/// Close the user's sockets on this instance only: all of them, or only those
/// opened with `jti`. The pub/sub subscriber calls this for `ws:revoke:{id}`.
pub fn close_local_sockets(user_id: i32, jti: Option<&str>) {
    crate::chat::websocket::close_user_local(user_id, jti);
    crate::call::handler::close_user_local(user_id, jti);
}

/// Whether a close for `target` (`None` = every session) applies to a socket
/// opened with `socket_jti`.
pub fn close_applies(socket_jti: Option<&str>, target: Option<&str>) -> bool {
    match target {
        None => true,
        Some(target) => socket_jti == Some(target),
    }
}
