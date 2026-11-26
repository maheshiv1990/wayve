use chrono::{DateTime, Duration as ChronoDuration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use tracing::warn;

fn default_account_type() -> String {
    "personal".to_string()
}

/// Interactive session privilege mode carried in the JWT. An owner logs in as
/// `Normal` and must explicitly switch to `Admin` to reach the admin console.
/// The mode can only reduce privilege relative to the DB role (see
/// `rbac::downscope_for_mode`), never grant it, which is why carrying it in the
/// token is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SessionMode {
    #[default]
    Normal,
    Admin,
}

impl SessionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionMode::Normal => "normal",
            SessionMode::Admin => "admin",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> SessionMode {
        match value {
            "admin" => SessionMode::Admin,
            _ => SessionMode::Normal,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: i32,
    pub email: String,
    #[serde(default = "default_account_type")]
    pub account_type: String,
    // Absent on tokens minted before this feature, which decode as `Normal`.
    #[serde(default)]
    pub mode: SessionMode,
    pub exp: usize,
    /// Issued-at (seconds). A token issued before the user's
    /// `users.tokens_valid_after` is revoked. Absent (0) on tokens minted before
    /// revocation existed, so a revoke-all also ends those.
    #[serde(default)]
    pub iat: usize,
    /// Per-token id, so one session can be revoked on logout
    /// (`revoked_sessions`). Absent on tokens minted before revocation existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

/// Set on a request by the server's session-revocation middleware when its
/// Bearer/cookie token has been revoked (logout, sign-out-everywhere, password
/// change or reset, deprovisioning) or can't be checked. The request is then
/// treated as signed out: `get_user_id_from_request` returns `None`.
#[derive(Debug, Clone, Copy)]
pub struct RevokedToken;

/// Like [`RevokedToken`], for the `?token=` query value the WebSocket endpoints
/// accept. Read through [`user_id_from_query_token`].
#[derive(Debug, Clone, Copy)]
pub struct RevokedQueryToken;

/// A random 128-bit token id, hex encoded.
fn new_jti() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn create_jwt(user_id: i32, email: String) -> String {
    create_jwt_for_account(user_id, email, "personal".to_string())
}

pub fn create_jwt_for_account(user_id: i32, email: String, account_type: String) -> String {
    create_jwt_for_account_with_max_exp(user_id, email, account_type, None)
}

/// Clamps the JWT's `exp` against an optional ceiling, so a short-lived guest
/// whose `password_valid_until` is sooner than the default 24h TTL cannot extend
/// their window by logging in late.
pub fn create_jwt_for_account_with_max_exp(
    user_id: i32,
    email: String,
    account_type: String,
    max_exp: Option<DateTime<Utc>>,
) -> String {
    // Always `Normal`. Sign-in paths and the session-mode switch choose a mode
    // and call `create_jwt_with_mode` instead (see `rbac::login_session_mode`).
    create_jwt_with_mode(user_id, email, account_type, max_exp, SessionMode::Normal)
}

/// Mint a JWT with an explicit session mode. Used by the sign-in paths and the
/// admin-mode switch endpoint; other callers use the `Normal`-defaulting wrappers.
pub fn create_jwt_with_mode(
    user_id: i32,
    email: String,
    account_type: String,
    max_exp: Option<DateTime<Utc>>,
    mode: SessionMode,
) -> String {
    let secret = crate::config::jwt_secret();

    let default_expiration = Utc::now()
        .checked_add_signed(ChronoDuration::hours(24))
        .expect("valid timestamp");

    // A ceiling in the past still produces a token: callers above this layer own
    // the "is this login still valid" decision and must reject it first.
    let expiration = match max_exp {
        Some(cap) if cap < default_expiration => cap,
        _ => default_expiration,
    };

    let claims = Claims {
        sub: user_id,
        email,
        account_type,
        mode,
        exp: expiration.timestamp() as usize,
        iat: Utc::now().timestamp() as usize,
        jti: Some(new_jti()),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap_or_else(|e| panic!("JWT encode failed: {e}"))
}

pub fn decode_jwt(token: &str) -> Option<Claims> {
    match verify_jwt(token) {
        Ok(claims) => Some(claims),
        Err(e) => {
            warn!(target: "auth", error = %e, "jwt decode failed");
            None
        }
    }
}

/// [`decode_jwt`] without the warning, for the revocation middleware, which
/// looks at every request's token and would otherwise log one line per request
/// carrying a stale or foreign cookie. Same signature and expiry checks.
pub fn verify_jwt(token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let secret = crate::config::jwt_secret();
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::new(Algorithm::HS256),
    )
    .map(|data| data.claims)
}

use actix_web::cookie::{Cookie, SameSite};
use actix_web::{HttpMessage, HttpRequest};

pub const AUTH_COOKIE_NAME: &str = "rwayve_auth";

pub fn auth_cookie(token: String) -> Cookie<'static> {
    let secure = crate::config::auth_cookie_secure();

    Cookie::build(AUTH_COOKIE_NAME, token)
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(actix_web::cookie::time::Duration::hours(24))
        .finish()
}

pub fn expired_auth_cookie() -> Cookie<'static> {
    // The Secure flag must mirror `auth_cookie`: browsers refuse to let a
    // non-Secure cookie overwrite a Secure one of the same name, so a mismatch
    // makes logout silently fail to clear the cookie.
    //
    // `expires` in the past is set alongside `max_age(0)` because WebKit ignores
    // Max-Age=0 alone on repeat cookie-clears within a session.
    let secure = crate::config::auth_cookie_secure();
    Cookie::build(AUTH_COOKIE_NAME, "")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .path("/")
        .max_age(actix_web::cookie::time::Duration::seconds(0))
        .expires(actix_web::cookie::time::OffsetDateTime::UNIX_EPOCH)
        .finish()
}

pub fn token_from_request(req: &HttpRequest) -> Option<String> {
    if let Some(token) = req
        .headers()
        .get("Authorization")
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "))
    {
        return Some(token.to_string());
    }

    req.cookie(AUTH_COOKIE_NAME)
        .map(|cookie| cookie.value().to_string())
        .filter(|token| !token.trim().is_empty())
}

pub fn get_user_id_from_request(req: &HttpRequest) -> Option<i32> {
    // An ApiKeyPrincipal is injected by ApiKeyMiddleware and authenticates the
    // acting user without a JWT.
    if let Some(principal) = req.extensions().get::<crate::api_key::ApiKeyPrincipal>() {
        return Some(principal.user_id);
    }

    // EmbedMiddleware has already verified the signature, origin, and method
    // before stamping this principal.
    if let Some(principal) = req
        .extensions()
        .get::<crate::embed::middleware::EmbedPrincipal>()
    {
        return Some(principal.user_id);
    }

    // A revoked session is signed out, whatever its signature and expiry say.
    if token_revoked(req) {
        return None;
    }

    let token = token_from_request(req)?;
    let claims = decode_jwt(&token)?;
    Some(claims.sub)
}

/// Whether the revocation middleware found the request's Bearer/cookie token
/// revoked.
pub fn token_revoked(req: &HttpRequest) -> bool {
    req.extensions().get::<RevokedToken>().is_some()
}

/// The claims of the request's own session token (Bearer header or auth
/// cookie): `None` when there is none, it doesn't verify, or it was revoked.
/// API-key and embed principals have no session token.
pub fn session_claims(req: &HttpRequest) -> Option<Claims> {
    if token_revoked(req) {
        return None;
    }
    token_from_request(req).and_then(|token| decode_jwt(&token))
}

/// The `jti` of the session token that authenticated `user_id` on this request:
/// the Bearer/cookie token, else the WebSocket `?token=` value. `None` for an
/// API-key or embed principal, or a token minted before revocation existed.
/// WebSockets keep it so logging out that one session closes its sockets.
pub fn session_jti(req: &HttpRequest, user_id: i32, query_token: Option<&str>) -> Option<String> {
    session_claims(req)
        .or_else(|| query_token.and_then(|token| verify_jwt(token).ok()))
        .filter(|claims| claims.sub == user_id)
        .and_then(|claims| claims.jti)
}

/// The user of a WebSocket `?token=` value: verified, and `None` when the
/// revocation middleware found it revoked. Never trust the raw query value.
pub fn user_id_from_query_token(req: &HttpRequest, token: &str) -> Option<i32> {
    if req.extensions().get::<RevokedQueryToken>().is_some() {
        return None;
    }
    decode_jwt(token).map(|claims| claims.sub)
}

/// Resolve the session mode for a request. API-key and embed principals carry no
/// mode and are forced to `Normal`, so a programmatic key can never act as admin.
pub fn mode_from_request(req: &HttpRequest) -> SessionMode {
    if req
        .extensions()
        .get::<crate::api_key::ApiKeyPrincipal>()
        .is_some()
        || req
            .extensions()
            .get::<crate::embed::middleware::EmbedPrincipal>()
            .is_some()
    {
        return SessionMode::Normal;
    }

    session_claims(req)
        .map(|claims| claims.mode)
        .unwrap_or(SessionMode::Normal)
}
