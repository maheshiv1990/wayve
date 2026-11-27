//! Mailbox grants parked until the Wayve user who started the connect confirms
//! them.
//!
//! Why: the OAuth `state` proves which user STARTED a connect, never who
//! approved it. Attached straight from the callback, an attacker could start a
//! connect on their own account, send the provider's consent link to a victim,
//! and receive the victim's mailbox (with a refresh token) when the victim
//! clicked Allow. So the callback only parks the tokens here and hands a
//! one-time id to the browser (or iPhone app) that finished the consent. The
//! mailbox is attached by `POST /api/email-providers/pending/{id}/confirm`, and
//! only when the caller's own session is the user the grant was started for:
//! the victim isn't signed in as the attacker, and the attacker never sees the
//! id. A mismatched look-up burns the grant.
//!
//! Every policy check (mailbox already owned by another user, managed-account
//! address match) runs at confirm time, failing closed.

use crate::email::account::{
    account_may_attach_mailbox, email_owned_by_other_user, open_token, seal_token,
};
use crate::email::provider::MailProvider;
use crate::prelude::*;
use actix_web::{HttpRequest, HttpResponse, web};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};
use wayve_security::jwt::get_user_id_from_request;

/// How long the browser has to come back and confirm.
const GRANT_TTL_MINUTES: i32 = 10;

/// Tokens from a finished provider consent, before they are attached.
pub struct ParkedGrant<'a> {
    pub user_id: i32,
    pub provider: MailProvider,
    pub email: &'a str,
    pub access_token: &'a str,
    pub refresh_token: Option<&'a str>,
    pub expires_in: i64,
}

/// A grant taken back out of the table, tokens decrypted.
pub struct TakenGrant {
    pub user_id: i32,
    pub provider: MailProvider,
    pub email: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: i64,
}

fn hash_id(raw: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
}

fn new_id() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Parks the tokens and returns the one-time id for the confirming browser.
pub async fn park(pool: &PgPool, grant: ParkedGrant<'_>) -> Result<String> {
    // Opportunistic sweep: abandoned grants hold live tokens, so don't keep them.
    let _ = sqlx::query("DELETE FROM pending_mailbox_grants WHERE expires_at < NOW()")
        .execute(pool)
        .await;

    let (access_iv, access_ct) = seal_token(grant.access_token)?;
    let (Some(access_iv), Some(access_ct)) = (access_iv, access_ct) else {
        return Err(anyhow::anyhow!("provider returned no access token"));
    };
    let (refresh_iv, refresh_ct) = seal_token(grant.refresh_token.unwrap_or(""))?;
    let id = new_id();
    sqlx::query(
        "INSERT INTO pending_mailbox_grants \
            (id_hash, user_id, provider, email, access_token_iv, access_token_encrypted, \
             refresh_token_iv, refresh_token_encrypted, expires_in, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW() + make_interval(mins => $10))",
    )
    .bind(hash_id(&id))
    .bind(grant.user_id)
    .bind(grant.provider.as_db())
    .bind(grant.email)
    .bind(access_iv)
    .bind(access_ct)
    .bind(refresh_iv)
    .bind(refresh_ct)
    .bind(grant.expires_in)
    .bind(GRANT_TTL_MINUTES)
    .execute(pool)
    .await?;
    Ok(id)
}

/// What a look-up found.
enum Lookup {
    /// Unknown, expired or already used.
    Gone,
    /// Started by a different user than the caller; the grant has been burned.
    OtherAccount,
    Mine {
        provider: MailProvider,
        email: String,
    },
}

/// Reads a grant for `caller`. A grant belonging to someone else is deleted, so
/// a consent link sent to the wrong person can never be used afterwards.
async fn look_up(pool: &PgPool, raw_id: &str, caller: i32) -> sqlx::Result<Lookup> {
    let row = sqlx::query(
        "SELECT user_id, provider, email FROM pending_mailbox_grants \
          WHERE id_hash = $1 AND expires_at > NOW()",
    )
    .bind(hash_id(raw_id))
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(Lookup::Gone);
    };
    let owner: i32 = row.get("user_id");
    if owner != caller {
        burn(pool, raw_id).await?;
        return Ok(Lookup::OtherAccount);
    }
    let provider: String = row.get("provider");
    Ok(Lookup::Mine {
        provider: MailProvider::from_db(&provider),
        email: row.get("email"),
    })
}

async fn burn(pool: &PgPool, raw_id: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM pending_mailbox_grants WHERE id_hash = $1")
        .bind(hash_id(raw_id))
        .execute(pool)
        .await
        .map(|_| ())
}

/// Removes the grant and returns it, but only to the user it was started for.
async fn take(pool: &PgPool, raw_id: &str, caller: i32) -> sqlx::Result<Option<TakenGrant>> {
    // Single use: DELETE ... RETURNING, whoever asks.
    let row = sqlx::query(
        "DELETE FROM pending_mailbox_grants \
          WHERE id_hash = $1 AND expires_at > NOW() \
         RETURNING user_id, provider, email, access_token_iv, access_token_encrypted, \
                   refresh_token_iv, refresh_token_encrypted, expires_in",
    )
    .bind(hash_id(raw_id))
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.get::<i32, _>("user_id") != caller {
        return Ok(None);
    }
    let provider: String = row.get("provider");
    let Some(access_token) = open_token(
        row.get("access_token_iv"),
        row.get("access_token_encrypted"),
    ) else {
        return Ok(None);
    };
    Ok(Some(TakenGrant {
        user_id: caller,
        provider: MailProvider::from_db(&provider),
        email: row.get("email"),
        access_token,
        refresh_token: open_token(
            row.get("refresh_token_iv"),
            row.get("refresh_token_encrypted"),
        ),
        expires_in: row.get("expires_in"),
    }))
}

/// A refusal with a machine `code` (the iPhone app maps it) and a readable
/// `message` (the web client shows it as is).
fn refusal(status: actix_web::http::StatusCode, code: &str) -> HttpResponse {
    let message = match code {
        "grant_expired" => {
            "This mailbox connection has expired or was already used. Start it again from Emails."
        }
        "grant_other_account" => {
            "This mailbox connection was started from a different Hadal account, so it wasn't connected. If you didn't start it, you can ignore it."
        }
        "email_in_use" => "This mailbox is already connected to another Hadal account.",
        "mailbox_must_match_login" => {
            "You can only connect the mailbox for the address you sign in to Hadal with."
        }
        "mailbox_check_failed" => {
            "Couldn't check the mailbox against your account just now. Please try again."
        }
        _ => "Couldn't connect the mailbox. Please try again.",
    };
    HttpResponse::build(status).json(serde_json::json!({ "code": code, "message": message }))
}

// The error is the ready-made HttpResponse to return (128+ bytes since actix-web 4.20).
#[allow(clippy::result_large_err)]
fn caller(req: &HttpRequest) -> std::result::Result<i32, HttpResponse> {
    get_user_id_from_request(req).ok_or_else(|| {
        HttpResponse::Unauthorized().json(serde_json::json!({ "message": "Missing token" }))
    })
}

/// `GET /api/email-providers/pending/{id}`: which mailbox is waiting, so the
/// app can ask "Connect x@gmail.com?" before confirming.
pub async fn get_pending(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<String>,
) -> AppResult {
    let caller = match caller(&req) {
        Ok(id) => id,
        Err(resp) => return Ok(resp),
    };
    use actix_web::http::StatusCode;
    Ok(match look_up(pool.get_ref(), &path, caller).await? {
        Lookup::Gone => refusal(StatusCode::NOT_FOUND, "grant_expired"),
        Lookup::OtherAccount => {
            warn!(target: "gmail", caller, "pending mailbox grant opened by another account; burned");
            refusal(StatusCode::FORBIDDEN, "grant_other_account")
        }
        Lookup::Mine { provider, email } => HttpResponse::Ok().json(serde_json::json!({
            "email": email,
            "provider": provider.as_db(),
        })),
    })
}

/// `DELETE /api/email-providers/pending/{id}`: the user declined.
pub async fn cancel_pending(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<String>,
) -> AppResult {
    let caller = match caller(&req) {
        Ok(id) => id,
        Err(resp) => return Ok(resp),
    };
    // Mismatch burns it too, so either way the grant is gone.
    let _ = look_up(pool.get_ref(), &path, caller).await?;
    burn(pool.get_ref(), &path).await?;
    Ok(HttpResponse::NoContent().finish())
}

/// `POST /api/email-providers/pending/{id}/confirm`: attach the mailbox.
pub async fn confirm_pending(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<String>,
) -> AppResult {
    use actix_web::http::StatusCode;
    let caller = match caller(&req) {
        Ok(id) => id,
        Err(resp) => return Ok(resp),
    };
    let pool = pool.get_ref();

    // Distinguish "not yours" (and burn it) from "gone" before taking it.
    match look_up(pool, &path, caller).await? {
        Lookup::Gone => return Ok(refusal(StatusCode::NOT_FOUND, "grant_expired")),
        Lookup::OtherAccount => {
            warn!(target: "gmail", caller, "pending mailbox grant confirmed by another account; burned");
            return Ok(refusal(StatusCode::FORBIDDEN, "grant_other_account"));
        }
        Lookup::Mine { .. } => {}
    }
    let Some(grant) = take(pool, &path, caller).await? else {
        return Ok(refusal(StatusCode::NOT_FOUND, "grant_expired"));
    };

    match email_owned_by_other_user(pool, &grant.email, caller).await {
        Ok(None) => {}
        Ok(Some(other)) => {
            warn!(target: "gmail", caller, existing_user = other, "mailbox confirm rejected: already connected to another user");
            return Ok(refusal(StatusCode::CONFLICT, "email_in_use"));
        }
        Err(e) => {
            error!(target: "gmail", caller, error = %e, "mailbox ownership check failed; rejecting");
            return Ok(refusal(
                StatusCode::INTERNAL_SERVER_ERROR,
                "mailbox_check_failed",
            ));
        }
    }
    match account_may_attach_mailbox(pool, caller, &grant.email).await {
        Ok(true) => {}
        Ok(false) => {
            warn!(target: "gmail", caller, "managed account mailbox confirm rejected: address does not match login");
            return Ok(refusal(StatusCode::FORBIDDEN, "mailbox_must_match_login"));
        }
        Err(e) => {
            error!(target: "gmail", caller, error = %e, "mailbox-match policy check failed; rejecting");
            return Ok(refusal(
                StatusCode::INTERNAL_SERVER_ERROR,
                "mailbox_check_failed",
            ));
        }
    }

    let attached = match grant.provider {
        MailProvider::Google => crate::email::oauth_flow::attach_google_mailbox(pool, &grant).await,
        MailProvider::Microsoft => {
            crate::email::outlook_oauth::attach_outlook_mailbox(pool, &grant).await
        }
        MailProvider::Imap => Err(anyhow::anyhow!("IMAP mailboxes are not OAuth grants")),
    };
    match attached {
        Ok(account_id) => {
            info!(target: "gmail", user_id = grant.user_id, account_id, provider = grant.provider.as_db(), "mailbox connected after confirm");
            Ok(HttpResponse::Ok().json(serde_json::json!({
                "account_id": account_id,
                "email": grant.email,
            })))
        }
        Err(e) => {
            error!(target: "gmail", caller, error = ?e, "attaching confirmed mailbox failed");
            Ok(refusal(StatusCode::INTERNAL_SERVER_ERROR, "attach_failed"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test};

    const HEX64_TEST_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    async fn park_for(pool: &PgPool, user_id: i32, email: &str) -> String {
        park(
            pool,
            ParkedGrant {
                user_id,
                provider: MailProvider::Google,
                email,
                access_token: "ya29.test-access",
                refresh_token: Some("1//test-refresh"),
                expires_in: 3600,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("park: {e}"))
    }

    async fn grant_exists(pool: &PgPool, raw: &str) -> bool {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pending_mailbox_grants WHERE id_hash = $1)")
            .bind(hash_id(raw))
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("exists: {e}"))
    }

    async fn mailbox_owner(pool: &PgPool, email: &str) -> Option<i32> {
        sqlx::query_scalar("SELECT user_id FROM email_accounts WHERE email = $1")
            .bind(email)
            .fetch_optional(pool)
            .await
            .unwrap_or_else(|e| panic!("owner: {e}"))
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn only_the_starting_user_can_confirm_and_a_mismatch_burns_the_grant() {
        // SAFETY: env mutation is serialized by #[serial]; CI runs --test-threads=1.
        unsafe { std::env::set_var("AES_KEY", HEX64_TEST_KEY) };
        let pool = test_pool().await;
        let attacker_email = random_email();
        let attacker = insert_local_user(&pool, &attacker_email, "password123").await;
        let victim_email = random_email();
        let victim = insert_local_user(&pool, &victim_email, "password123").await;
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .route("/p/{id}", web::get().to(get_pending))
                .route("/p/{id}", web::delete().to(cancel_pending))
                .route("/p/{id}/confirm", web::post().to(confirm_pending)),
        )
        .await;
        let as_user = |uid: i32, email: &str| format!("Bearer {}", jwt_for(uid, email));

        // The attacker started the connect; the victim's browser finished it with
        // the victim's mailbox. Opened while signed in as the victim, it is refused
        // and destroyed, so nobody can confirm it afterwards.
        let mailbox = random_email();
        let id = park_for(&pool, attacker, &mailbox).await;
        let req = actix_test::TestRequest::get()
            .uri(&format!("/p/{id}"))
            .insert_header(("Authorization", as_user(victim, &victim_email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );
        assert!(!grant_exists(&pool, &id).await);
        let req = actix_test::TestRequest::post()
            .uri(&format!("/p/{id}/confirm"))
            .insert_header(("Authorization", as_user(attacker, &attacker_email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(mailbox_owner(&pool, &mailbox).await, None);

        // Confirming someone else's grant directly is refused the same way.
        let id = park_for(&pool, attacker, &mailbox).await;
        let req = actix_test::TestRequest::post()
            .uri(&format!("/p/{id}/confirm"))
            .insert_header(("Authorization", as_user(victim, &victim_email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );
        assert!(!grant_exists(&pool, &id).await);
        assert_eq!(mailbox_owner(&pool, &mailbox).await, None);

        // Unauthenticated: refused, grant untouched.
        let own = random_email();
        let id = park_for(&pool, victim, &own).await;
        let req = actix_test::TestRequest::post()
            .uri(&format!("/p/{id}/confirm"))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(grant_exists(&pool, &id).await);

        // The user who started it sees which mailbox, then confirms it once.
        let req = actix_test::TestRequest::get()
            .uri(&format!("/p/{id}"))
            .insert_header(("Authorization", as_user(victim, &victim_email)))
            .to_request();
        let body: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(body["email"], own.as_str());
        assert_eq!(body["provider"], "google");
        let req = actix_test::TestRequest::post()
            .uri(&format!("/p/{id}/confirm"))
            .insert_header(("Authorization", as_user(victim, &victim_email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::OK
        );
        assert_eq!(mailbox_owner(&pool, &own).await, Some(victim));
        let req = actix_test::TestRequest::post()
            .uri(&format!("/p/{id}/confirm"))
            .insert_header(("Authorization", as_user(victim, &victim_email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::NOT_FOUND,
            "a grant is single-use"
        );

        // Declining removes it.
        let id = park_for(&pool, attacker, &random_email()).await;
        let req = actix_test::TestRequest::delete()
            .uri(&format!("/p/{id}"))
            .insert_header(("Authorization", as_user(attacker, &attacker_email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::NO_CONTENT
        );
        assert!(!grant_exists(&pool, &id).await);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn an_expired_grant_cannot_be_confirmed() {
        // SAFETY: env mutation is serialized by #[serial]; CI runs --test-threads=1.
        unsafe { std::env::set_var("AES_KEY", HEX64_TEST_KEY) };
        let pool = test_pool().await;
        let email = random_email();
        let user = insert_local_user(&pool, &email, "password123").await;
        let id = park_for(&pool, user, &random_email()).await;
        sqlx::query(
            "UPDATE pending_mailbox_grants SET expires_at = NOW() - INTERVAL '1 second' \
              WHERE id_hash = $1",
        )
        .bind(hash_id(&id))
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("expire: {e}"));
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .route("/p/{id}/confirm", web::post().to(confirm_pending)),
        )
        .await;
        let req = actix_test::TestRequest::post()
            .uri(&format!("/p/{id}/confirm"))
            .insert_header(("Authorization", format!("Bearer {}", jwt_for(user, &email))))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::NOT_FOUND
        );
    }
}
