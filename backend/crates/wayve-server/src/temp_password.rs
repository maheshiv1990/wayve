//! Temporary passwords (CASA 1.1.2).
//!
//! A password an admin sets for someone else (creating the account, or
//! resetting a member's password) is temporary: the admin knows it. Two columns
//! on `users` record that:
//!
//! - `password_change_required`: the account can sign in, but the session may
//!   only change the password, read `/api/me` and sign out
//!   ([`allowed_while_change_required`], enforced for every request by
//!   `middleware::session_revocation`).
//! - `temp_password_expires_at`: after this the temporary password no longer
//!   signs in, and can no longer be exchanged for a new one. The admin issues
//!   another, or the user takes the emailed forgot-password route.
//!
//! [`mark`] sets both when an admin sets the password; [`clear`] removes both
//! when the user chooses their own (change, emailed reset, recovery phrase).

use crate::prelude::*;
use chrono::{DateTime, Utc};

/// How long an admin-set password stays usable.
pub const TEMP_PASSWORD_TTL_HOURS: i64 = 72;

/// `error` value of the 403 a restricted session gets on any other endpoint,
/// and of the flag in the login and `/api/me` bodies.
pub const CHANGE_REQUIRED: &str = "password_change_required";

/// `error` value of the 403 once the temporary password has expired.
pub const EXPIRED: &str = "temporary_password_expired";

pub const EXPIRED_MESSAGE: &str = "This temporary password has expired. Ask your administrator for a new one, or use \"Forgot password\".";

pub fn expiry_from_now() -> DateTime<Utc> {
    Utc::now() + chrono::Duration::hours(TEMP_PASSWORD_TTL_HOURS)
}

/// Whether a temporary password that must still be changed has run out.
pub fn is_expired(change_required: bool, expires_at: Option<DateTime<Utc>>) -> bool {
    change_required && expires_at.is_some_and(|at| Utc::now() > at)
}

/// Record that `user_id`'s password was just set by someone else. Returns when
/// it expires. Takes an executor so it joins the transaction that sets it.
pub async fn mark<'e, E>(exec: E, user_id: i32) -> Result<DateTime<Utc>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let expires_at = expiry_from_now();
    sqlx::query(
        "UPDATE users
            SET password_change_required = TRUE,
                temp_password_expires_at = $2
          WHERE id = $1",
    )
    .bind(user_id)
    .bind(expires_at)
    .execute(exec)
    .await?;
    Ok(expires_at)
}

/// Record that `user_id` chose their own password. Takes an executor so it
/// joins the transaction that stores the new credential.
pub async fn clear<'e, E>(exec: E, user_id: i32) -> Result<(), sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query(
        "UPDATE users
            SET password_change_required = FALSE,
                temp_password_expires_at = NULL
          WHERE id = $1",
    )
    .bind(user_id)
    .execute(exec)
    .await?;
    Ok(())
}

/// The only requests a session may make while its user must change a temporary
/// password. Everything else is refused, so the list is the whole reach of a
/// password the admin still knows.
///
/// Matched on the exact raw path: a spelling the router would also accept
/// (`/api//me`, percent-encoding) is simply refused.
///
/// Besides the change itself, sign-out and `/api/me`, it holds the public
/// endpoints a browser calls with the restricted cookie still attached:
/// signing in again, the emailed reset, and the app's boot calls.
pub fn allowed_while_change_required(method: &str, path: &str) -> bool {
    matches!(
        (method, path),
        ("POST", "/api/profile/password")
            | ("POST", "/api/logout")
            | ("GET", "/api/me")
            | ("POST", "/api/login")
            | ("POST", "/api/auth/prelogin")
            | ("POST", "/api/forgot-password")
            | ("POST", "/api/reset-password")
            | ("GET", "/api/config")
            | ("GET", "/api/health")
            | ("GET", "/api/ready")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_change_and_sign_in_endpoints_are_allowed() {
        assert!(allowed_while_change_required(
            "POST",
            "/api/profile/password"
        ));
        assert!(allowed_while_change_required("POST", "/api/logout"));
        assert!(allowed_while_change_required("GET", "/api/me"));
        for (method, path) in [
            ("GET", "/api/profile"),
            ("PUT", "/api/me/theme"),
            ("GET", "/api/me/wrapped-key"),
            ("GET", "/api/emails"),
            ("POST", "/api/session/mode"),
            ("POST", "/api/logout-all"),
            ("GET", "/ws/chat"),
            ("GET", "/api//me"),
            ("GET", "/api/me/"),
            ("GET", "/api/%6de"),
            ("DELETE", "/api/me"),
            ("GET", "/api/profile/password"),
        ] {
            assert!(
                !allowed_while_change_required(method, path),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn expiry_needs_the_flag_and_a_past_time() {
        let past = Utc::now() - chrono::Duration::minutes(1);
        let future = Utc::now() + chrono::Duration::minutes(1);
        assert!(is_expired(true, Some(past)));
        assert!(!is_expired(true, Some(future)));
        assert!(!is_expired(true, None));
        assert!(!is_expired(false, Some(past)));
    }
}
