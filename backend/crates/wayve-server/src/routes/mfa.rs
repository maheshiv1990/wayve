//! TOTP second factor (CASA 3.3.1: admin interfaces require a second factor).
//!
//! Every sign-in starts in normal mode, where an owner is downscoped to member.
//! Admin mode is entered only through `POST /api/session/mode` with a TOTP code
//! (or a one-time recovery code) checked by [`check_second_factor`], so that is
//! the only way to reach the platform and organization admin surfaces.
//!
//! Enrolment: `POST /api/mfa/totp/setup` returns a new secret (QR + text) and
//! `POST /api/mfa/totp/activate` confirms it with a first code and returns the
//! recovery codes, once. Setup needs a sign-in from the last
//! [`SETUP_FRESHNESS_MINUTES`], so a session token stolen later can't enrol its
//! own authenticator. Disabling needs a valid code.
//!
//! Neither codes nor secrets are ever logged (CASA 6.5.1).

use crate::prelude::*;

use actix_web::HttpMessage;
use tracing::{info, instrument, warn};
use wayve_security::jwt::{
    Claims, SessionMode, auth_cookie, create_jwt_with_mode, decode_jwt, token_from_request,
};
use wayve_security::{encryption, rbac, totp};

/// Wrong codes allowed before the factor locks.
pub(crate) const MAX_FAILED_ATTEMPTS: i32 = 5;
/// How long the first lock lasts. Each further lock before a good code doubles
/// it, up to `LOCK_MINUTES << MAX_LOCK_DOUBLINGS` (16 hours), so guessing stays
/// hopeless over months, not just minutes.
pub(crate) const LOCK_MINUTES: i64 = 15;
const MAX_LOCK_DOUBLINGS: i32 = 6;
/// How recent the sign-in must be to start enrolment.
pub(crate) const SETUP_FRESHNESS_MINUTES: i64 = 15;
const ISSUER: &str = "Hadal";

/// The outcome of checking a presented second-factor code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecondFactor {
    Valid { recovery_code: bool },
    Invalid,
    Locked,
    NotEnrolled,
}

impl SecondFactor {
    /// The refusal for anything but `Valid`, in the shape the frontend reads.
    pub(crate) fn refusal(self) -> Option<HttpResponse> {
        match self {
            SecondFactor::Valid { .. } => None,
            SecondFactor::Invalid => Some(HttpResponse::Forbidden().json(serde_json::json!({
                "error": "mfa_invalid",
                "message": "That code isn't valid. Try the current code from your authenticator app."
            }))),
            SecondFactor::Locked => Some(HttpResponse::TooManyRequests().json(serde_json::json!({
                "error": "mfa_locked",
                "message": "Too many wrong codes. Try again later."
            }))),
            SecondFactor::NotEnrolled => Some(HttpResponse::Forbidden().json(serde_json::json!({
                "error": "mfa_enrollment_required",
                "message": "Set up two-factor authentication to use admin mode."
            }))),
        }
    }
}

/// The verified claims of an interactive (cookie or Bearer JWT) session. API-key
/// and embed principals get `None`: they never manage or use a second factor.
pub(crate) fn interactive_claims(req: &HttpRequest) -> Option<Claims> {
    let extensions = req.extensions();
    if extensions
        .get::<wayve_security::api_key::ApiKeyPrincipal>()
        .is_some()
        || extensions
            .get::<wayve_security::embed::middleware::EmbedPrincipal>()
            .is_some()
    {
        return None;
    }
    drop(extensions);
    decode_jwt(&token_from_request(req)?)
}

fn unauthorized() -> HttpResponse {
    HttpResponse::Unauthorized().json(serde_json::json!({ "message": "Authentication required" }))
}

#[derive(sqlx::FromRow)]
struct TotpRow {
    secret_iv: String,
    secret_encrypted: String,
    enabled_at: Option<chrono::DateTime<chrono::Utc>>,
    last_used_step: i64,
    locked_until: Option<chrono::DateTime<chrono::Utc>>,
}

async fn load_totp(pool: &PgPool, user_id: i32) -> std::result::Result<Option<TotpRow>, AppError> {
    Ok(sqlx::query_as::<_, TotpRow>(
        "SELECT secret_iv, secret_encrypted, enabled_at, last_used_step, locked_until \
         FROM user_totp WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?)
}

fn open_secret(row: &TotpRow) -> std::result::Result<Vec<u8>, AppError> {
    let base32 = encryption::decrypt(&row.secret_iv, &row.secret_encrypted)
        .map_err(|e| AppError::Internal(format!("totp secret decrypt: {e}")))?;
    totp::base32_decode(&base32)
        .ok_or_else(|| AppError::Internal("totp secret is not base32".to_string()))
}

/// Count a wrong code. The attempt that reaches the limit locks the factor for
/// `LOCK_MINUTES * 2^lockouts` and starts the count again for after the lock.
async fn record_failure(pool: &PgPool, user_id: i32) -> std::result::Result<(), AppError> {
    sqlx::query(
        "UPDATE user_totp SET \
             locked_until = CASE WHEN failed_attempts + 1 >= $2 \
                 THEN NOW() + make_interval(mins => $3 * (1 << LEAST(lockouts, $4))) \
                 ELSE locked_until END, \
             lockouts = CASE WHEN failed_attempts + 1 >= $2 THEN lockouts + 1 ELSE lockouts END, \
             failed_attempts = CASE WHEN failed_attempts + 1 >= $2 \
                 THEN 0 ELSE failed_attempts + 1 END \
         WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(MAX_FAILED_ATTEMPTS)
    .bind(LOCK_MINUTES as i32)
    .bind(MAX_LOCK_DOUBLINGS)
    .execute(pool)
    .await?;
    Ok(())
}

fn is_locked(row: &TotpRow) -> bool {
    row.locked_until
        .is_some_and(|until| until > chrono::Utc::now())
}

/// Consume `code` as a TOTP step newer than the last one used. The conditional
/// UPDATE makes this atomic, so two requests racing with the same code can't
/// both pass.
async fn consume_totp(
    pool: &PgPool,
    user_id: i32,
    row: &TotpRow,
    code: &str,
) -> std::result::Result<bool, AppError> {
    let secret = open_secret(row)?;
    let Some(step) = totp::verify(
        &secret,
        code,
        chrono::Utc::now().timestamp(),
        row.last_used_step,
    ) else {
        return Ok(false);
    };
    let updated = sqlx::query(
        "UPDATE user_totp SET last_used_step = $2, failed_attempts = 0, lockouts = 0, \
             locked_until = NULL \
         WHERE user_id = $1 AND last_used_step < $2",
    )
    .bind(user_id)
    .bind(step)
    .execute(pool)
    .await?;
    Ok(updated.rows_affected() == 1)
}

/// Check `code` against the user's enabled factor: a 6-digit TOTP code, or one
/// of their unused recovery codes (which is then spent). Wrong codes count
/// toward the lock; a locked factor refuses even a right code.
pub(crate) async fn check_second_factor(
    pool: &PgPool,
    user_id: i32,
    code: &str,
) -> std::result::Result<SecondFactor, AppError> {
    let Some(row) = load_totp(pool, user_id).await? else {
        return Ok(SecondFactor::NotEnrolled);
    };
    if row.enabled_at.is_none() {
        return Ok(SecondFactor::NotEnrolled);
    }
    if is_locked(&row) {
        return Ok(SecondFactor::Locked);
    }

    if totp::looks_like_recovery_code(code) {
        let spent: Option<i32> = sqlx::query_scalar(
            "UPDATE user_totp_recovery_codes SET used_at = NOW() \
             WHERE id = (SELECT id FROM user_totp_recovery_codes \
                         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL \
                         LIMIT 1 FOR UPDATE) \
             RETURNING id",
        )
        .bind(user_id)
        .bind(totp::hash_recovery_code(code))
        .fetch_optional(pool)
        .await?;
        if spent.is_some() {
            sqlx::query(
                "UPDATE user_totp SET failed_attempts = 0, lockouts = 0, locked_until = NULL \
                 WHERE user_id = $1",
            )
            .bind(user_id)
            .execute(pool)
            .await?;
            return Ok(SecondFactor::Valid {
                recovery_code: true,
            });
        }
    } else if consume_totp(pool, user_id, &row, code).await? {
        return Ok(SecondFactor::Valid {
            recovery_code: false,
        });
    }

    record_failure(pool, user_id).await?;
    Ok(SecondFactor::Invalid)
}

async fn audit(pool: &PgPool, req: &HttpRequest, user_id: i32, action: &str, metadata: Value) {
    crate::audit::record_action(
        pool,
        req,
        crate::audit::AuditEvent {
            actor_user_id: user_id,
            action,
            resource_type: "mfa",
            resource_id: None,
            metadata: Some(metadata),
        },
    )
    .await;
}

/// Audit a failed check. Shared with `switch_session_mode`.
pub(crate) async fn audit_failure(
    pool: &PgPool,
    req: &HttpRequest,
    user_id: i32,
    purpose: &str,
    outcome: SecondFactor,
) {
    let reason = match outcome {
        SecondFactor::Valid { .. } => return,
        SecondFactor::Invalid => "invalid_code",
        SecondFactor::Locked => "locked",
        SecondFactor::NotEnrolled => "not_enrolled",
    };
    warn!(target: "auth", user_id, purpose, reason, "second factor refused");
    audit(
        pool,
        req,
        user_id,
        "mfa_failed",
        serde_json::json!({ "purpose": purpose, "reason": reason }),
    )
    .await;
}

/// A new session token in `mode` for the claims' user, with the account's hard
/// expiry kept, and the mode-dependent caches cleared.
async fn session_token(
    pool: &PgPool,
    claims: &Claims,
    mode: SessionMode,
) -> std::result::Result<String, AppError> {
    let password_valid_until: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT password_valid_until FROM users WHERE id = $1")
            .bind(claims.sub)
            .fetch_optional(pool)
            .await?
            .flatten();
    let token = create_jwt_with_mode(
        claims.sub,
        claims.email.clone(),
        claims.account_type.clone(),
        password_valid_until,
        mode,
    );
    crate::email::profile::invalidate_me_cache(claims.sub).await;
    crate::routes::user::invalidate_profile_cache(claims.sub).await;
    Ok(token)
}

#[derive(Serialize)]
struct MfaStatus {
    enabled: bool,
    recovery_codes_remaining: i64,
    /// Whether this account can enter admin mode, and so needs the factor.
    admin_eligible: bool,
}

#[get("/mfa/status")]
#[instrument(target = "auth", skip(req, pool))]
pub async fn mfa_status(req: HttpRequest, pool: web::Data<PgPool>) -> AppResult {
    let Some(claims) = interactive_claims(&req) else {
        return Ok(unauthorized());
    };
    let enabled = load_totp(pool.get_ref(), claims.sub)
        .await?
        .is_some_and(|row| row.enabled_at.is_some());
    let recovery_codes_remaining: i64 = if enabled {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_totp_recovery_codes WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(claims.sub)
        .fetch_one(pool.get_ref())
        .await?
    } else {
        0
    };
    let admin_eligible = rbac::resolve_role_context(pool.get_ref(), claims.sub)
        .await
        .map(|ctx| rbac::can_enter_admin(&ctx))
        .unwrap_or(false);
    Ok(HttpResponse::Ok().json(MfaStatus {
        enabled,
        recovery_codes_remaining,
        admin_eligible,
    }))
}

fn qr_svg(uri: &str) -> std::result::Result<String, AppError> {
    let code = qrcode::QrCode::new(uri.as_bytes())
        .map_err(|e| AppError::Internal(format!("qr encode: {e}")))?;
    Ok(code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(200, 200)
        .quiet_zone(true)
        .build())
}

/// Start (or restart) enrolment with a new secret. Refused once a factor is
/// enabled: disable it first, which needs a code.
#[post("/mfa/totp/setup")]
#[instrument(target = "auth", skip(req, pool))]
pub async fn totp_setup(req: HttpRequest, pool: web::Data<PgPool>) -> AppResult {
    let Some(claims) = interactive_claims(&req) else {
        return Ok(unauthorized());
    };
    let user_id = claims.sub;
    let fresh_after = chrono::Utc::now() - chrono::Duration::minutes(SETUP_FRESHNESS_MINUTES);
    if (claims.iat as i64) < fresh_after.timestamp() {
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "error": "reauth_required",
            "message": "For your security, sign in again to set up two-factor authentication."
        })));
    }

    if let Some(row) = load_totp(pool.get_ref(), user_id).await?
        && row.enabled_at.is_some()
    {
        return Ok(HttpResponse::Conflict().json(serde_json::json!({
            "error": "mfa_already_enabled",
            "message": "Two-factor authentication is already on."
        })));
    }

    let secret_base32 = totp::base32_encode(&totp::generate_secret());
    let (iv, sealed) = encryption::encrypt(&secret_base32)
        .map_err(|e| AppError::Internal(format!("totp secret encrypt: {e}")))?;
    // `enabled_at IS NULL` in the WHERE keeps a concurrent activate from being
    // overwritten by a late setup.
    let stored = sqlx::query(
        "INSERT INTO user_totp (user_id, secret_iv, secret_encrypted) VALUES ($1, $2, $3) \
         ON CONFLICT (user_id) DO UPDATE SET secret_iv = EXCLUDED.secret_iv, \
             secret_encrypted = EXCLUDED.secret_encrypted, last_used_step = 0, \
             failed_attempts = 0, locked_until = NULL, created_at = NOW() \
         WHERE user_totp.enabled_at IS NULL",
    )
    .bind(user_id)
    .bind(&iv)
    .bind(&sealed)
    .execute(pool.get_ref())
    .await?;
    if stored.rows_affected() != 1 {
        return Ok(HttpResponse::Conflict().json(serde_json::json!({
            "error": "mfa_already_enabled",
            "message": "Two-factor authentication is already on."
        })));
    }

    let uri = totp::otpauth_uri(ISSUER, &claims.email, &secret_base32);
    info!(target: "auth", user_id, "totp enrolment started");
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "secret": secret_base32,
        "otpauth_uri": uri,
        "qr_svg": qr_svg(&uri)?,
    })))
}

#[derive(Deserialize)]
pub struct CodeInput {
    pub code: String,
}

#[derive(Deserialize)]
pub struct ActivateInput {
    pub code: String,
    /// Also enter admin mode, when the account is eligible: the code just
    /// proved the factor, so the owner needn't wait for the next one.
    #[serde(default)]
    pub enter_admin: bool,
}

/// Confirm enrolment with a first code from the app; returns the recovery codes,
/// the only time they are shown.
#[post("/mfa/totp/activate")]
#[instrument(target = "auth", skip(req, pool, data))]
pub async fn totp_activate(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    data: web::Json<ActivateInput>,
) -> AppResult {
    let Some(claims) = interactive_claims(&req) else {
        return Ok(unauthorized());
    };
    let user_id = claims.sub;
    let row = match load_totp(pool.get_ref(), user_id).await? {
        Some(row) if row.enabled_at.is_none() => row,
        Some(_) => {
            return Ok(HttpResponse::Conflict().json(serde_json::json!({
                "error": "mfa_already_enabled",
                "message": "Two-factor authentication is already on."
            })));
        }
        None => {
            return Ok(HttpResponse::BadRequest().json(serde_json::json!({
                "error": "mfa_setup_required",
                "message": "Start two-factor setup first."
            })));
        }
    };
    if is_locked(&row) {
        return Ok(SecondFactor::Locked.refusal().unwrap_or_else(unauthorized));
    }
    if !consume_totp(pool.get_ref(), user_id, &row, &data.code).await? {
        record_failure(pool.get_ref(), user_id).await?;
        audit_failure(
            pool.get_ref(),
            &req,
            user_id,
            "activate",
            SecondFactor::Invalid,
        )
        .await;
        return Ok(SecondFactor::Invalid.refusal().unwrap_or_else(unauthorized));
    }

    let codes = totp::generate_recovery_codes();
    let mut tx = pool.begin().await?;
    let enabled = sqlx::query(
        "UPDATE user_totp SET enabled_at = NOW() WHERE user_id = $1 AND enabled_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if enabled.rows_affected() != 1 {
        tx.rollback().await?;
        return Ok(HttpResponse::Conflict().json(serde_json::json!({
            "error": "mfa_already_enabled",
            "message": "Two-factor authentication is already on."
        })));
    }
    sqlx::query("DELETE FROM user_totp_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    for code in &codes {
        sqlx::query("INSERT INTO user_totp_recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user_id)
            .bind(totp::hash_recovery_code(code))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    info!(target: "auth", user_id, "totp enabled");
    audit(
        pool.get_ref(),
        &req,
        user_id,
        "mfa_enabled",
        serde_json::json!({ "method": "totp" }),
    )
    .await;

    let eligible = data.enter_admin
        && rbac::resolve_role_context(pool.get_ref(), user_id)
            .await
            .is_ok_and(|ctx| rbac::can_enter_admin(&ctx));
    if !eligible {
        return Ok(HttpResponse::Ok().json(serde_json::json!({ "recovery_codes": codes })));
    }
    let token = session_token(pool.get_ref(), &claims, SessionMode::Admin).await?;
    audit(
        pool.get_ref(),
        &req,
        user_id,
        "session_mode_switch",
        serde_json::json!({ "mode": SessionMode::Admin.as_str(), "via": "mfa_enrolment" }),
    )
    .await;
    Ok(HttpResponse::Ok()
        .cookie(auth_cookie(token.clone()))
        .json(serde_json::json!({
            "recovery_codes": codes,
            "token": token,
            "mode": SessionMode::Admin.as_str(),
        })))
}

/// Turn the factor off. Needs a valid code, and drops the session to normal
/// mode, since admin mode needs the factor.
#[post("/mfa/totp/disable")]
#[instrument(target = "auth", skip(req, pool, data))]
pub async fn totp_disable(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    data: web::Json<CodeInput>,
) -> AppResult {
    let Some(claims) = interactive_claims(&req) else {
        return Ok(unauthorized());
    };
    let user_id = claims.sub;
    let outcome = check_second_factor(pool.get_ref(), user_id, &data.code).await?;
    if let Some(refusal) = outcome.refusal() {
        audit_failure(pool.get_ref(), &req, user_id, "disable", outcome).await;
        return Ok(refusal);
    }

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM user_totp_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM user_totp WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let token = session_token(pool.get_ref(), &claims, SessionMode::Normal).await?;

    info!(target: "auth", user_id, "totp disabled");
    audit(
        pool.get_ref(),
        &req,
        user_id,
        "mfa_disabled",
        serde_json::json!({ "method": "totp" }),
    )
    .await;
    Ok(HttpResponse::Ok()
        .cookie(auth_cookie(token.clone()))
        .json(serde_json::json!({ "token": token, "mode": SessionMode::Normal.as_str() })))
}

pub fn routes(cfg: &mut actix_web::web::ServiceConfig) {
    cfg.service(mfa_status)
        .service(totp_setup)
        .service(totp_activate)
        .service(totp_disable);
}
