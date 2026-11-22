//! Revokes a Google mailbox's OAuth grant on Google's side when the mailbox is
//! removed, so a deleted row doesn't leave a live token behind at Google.
//!
//! Google revokes the person's whole grant to our OAuth client, not only the
//! one token. Personal accounts may connect an address another Hadal account
//! also has (see `email_owned_by_other_user`), so revoking while another Google
//! copy of that address is still connected would break that copy's sync. The
//! revoke therefore only runs when the removed row was the last Google copy.
//!
//! Best effort: a failure is logged and never undoes or blocks the removal.
//! IMAP rows keep an app password in the refresh-token pair and Outlook has no
//! per-token revoke, so only `provider = 'google'` rows are revoked.

use crate::email::account::{open_access_token, open_refresh_token};
use crate::prelude::*;
use std::time::Duration;
use tracing::{info, warn};

/// How long the revoke call may take before it is abandoned.
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// The columns the deleting query must `RETURNING` for
/// [`revoke_after_mailbox_delete`].
pub const GRANT_COLUMNS: &str = "email, provider, refresh_token_iv, refresh_token_encrypted, \
     access_token_iv, access_token_encrypted";

/// What became of a revoke attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// Google accepted the revoke.
    Revoked,
    /// Google no longer recognises the token (already expired or revoked).
    AlreadyInvalid,
    /// Another Google copy of the address is still connected; grant kept.
    SkippedStillConnected,
    /// Not a Google mailbox, or it held no token.
    NotApplicable,
    /// The request failed (network, timeout, 5xx) or the copy check errored.
    Failed,
}

/// Posts `token` to Google's revocation endpoint. Revoking a refresh token also
/// revokes every access token minted from it.
pub async fn revoke_google_token(token: &str) -> RevokeOutcome {
    let client = match Client::builder().timeout(REVOKE_TIMEOUT).build() {
        Ok(client) => client,
        Err(err) => {
            warn!(target: "auth", error = %err, "google revoke: http client build failed");
            return RevokeOutcome::Failed;
        }
    };
    match client
        .post(crate::external::google_revoke_url())
        .form(&[("token", token)])
        .send()
        .await
    {
        Ok(res) if res.status().is_success() => RevokeOutcome::Revoked,
        // 400 `invalid_token`: nothing left to revoke.
        Ok(res) if res.status() == reqwest::StatusCode::BAD_REQUEST => {
            RevokeOutcome::AlreadyInvalid
        }
        Ok(res) => {
            warn!(target: "auth", status = %res.status(), "google revoke rejected");
            RevokeOutcome::Failed
        }
        Err(err) => {
            warn!(target: "auth", error = %err, "google revoke request failed");
            RevokeOutcome::Failed
        }
    }
}

/// Runs after an `email_accounts` row is deleted. `deleted` is the row the
/// DELETE returned with [`GRANT_COLUMNS`]. Revokes its Google grant unless
/// another Google row for the same address (under any user) remains.
pub async fn revoke_after_mailbox_delete(
    pool: &PgPool,
    deleted: &sqlx::postgres::PgRow,
) -> RevokeOutcome {
    let provider: String = deleted.try_get("provider").unwrap_or_default();
    if !provider.eq_ignore_ascii_case("google") {
        return RevokeOutcome::NotApplicable;
    }
    let email: String = deleted.try_get("email").unwrap_or_default();

    let still_connected = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM email_accounts \
         WHERE provider = 'google' AND LOWER(email) = LOWER($1))",
    )
    .bind(&email)
    .fetch_one(pool)
    .await;
    let outcome = match still_connected {
        Ok(true) => RevokeOutcome::SkippedStillConnected,
        Ok(false) => match open_refresh_token(deleted).or_else(|| open_access_token(deleted)) {
            Some(token) => revoke_google_token(&token).await,
            None => RevokeOutcome::NotApplicable,
        },
        Err(err) => {
            // Unsure whether a remaining copy depends on the grant: keep it.
            warn!(target: "auth", error = %err, "google revoke: copy check failed; grant kept");
            RevokeOutcome::Failed
        }
    };
    info!(target: "auth", ?outcome, "google grant revoke after mailbox delete");
    outcome
}
