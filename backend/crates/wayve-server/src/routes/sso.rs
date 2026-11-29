//! SSO admin endpoints (gated by `sso:manage` plus organization access) and the
//! public, unauthenticated OIDC start/callback redirect flow.
//!
//! The org chooses the IdP, so the IdP's claims are only as trustworthy as the
//! org's claim to the email domain. That claim must be proven: a config can be
//! saved, and a login can complete, only while the org holds a DNS-verified
//! `organization_domains` row for `allowed_domain` (public email providers can
//! never be verified). Without this, any self-serve business could point SSO at
//! its own IdP for `gmail.com` and mint a session for any Gmail user.
//!
//! Just-in-time provisioning rules are implemented in
//! [`resolve_or_provision_user`]: an existing `(sso_org_id, sso_sub)` identity
//! signs in; otherwise an existing user with the IdP-returned email is linked,
//! but only if they are already a member of this org and hold no platform role;
//! otherwise a new `member` is created. The last two require `email_verified` on
//! the id_token. Platform accounts never sign in through an org's SSO.

use crate::organization::domains::{is_domain_verified_for_org, is_public_provider_domain};
use crate::prelude::*;
use actix_web::{HttpRequest, HttpResponse, delete, get, post, put, web};
use chrono::{DateTime, Utc};
use tracing::{info, instrument, warn};
use wayve_security::encryption::{decrypt, encrypt};
use wayve_security::jwt::{auth_cookie, create_jwt_with_mode};
use wayve_security::rbac::{self, Permission};
use wayve_security::sso::{
    IdTokenClaims, build_authorize_url, discovery, exchange_code, pkce_challenge_s256,
    random_token, verify_id_token,
};

#[derive(Debug, Deserialize)]
pub struct SsoConfigInput {
    pub issuer_url: String,
    pub client_id: String,
    /// Optional on update — omit to keep the existing secret.
    pub client_secret: Option<String>,
    pub allowed_domain: String,
    #[serde(default)]
    pub enforce_sso: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Serialize, FromRow)]
pub struct SsoConfigView {
    pub id: i32,
    pub organization_id: i32,
    pub issuer_url: String,
    pub client_id: String,
    pub allowed_domain: String,
    pub enforce_sso: bool,
    pub enabled: bool,
    /// The redirect_uri the org should register at their IdP. Derived
    /// server-side so the UI can copy-paste it instead of guessing.
    pub redirect_uri: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct SsoConfigRow {
    id: i32,
    organization_id: i32,
    issuer_url: String,
    client_id: String,
    client_secret_iv: String,
    client_secret_encrypted: String,
    allowed_domain: String,
    enforce_sso: bool,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl SsoConfigRow {
    fn into_view(self) -> SsoConfigView {
        SsoConfigView {
            id: self.id,
            organization_id: self.organization_id,
            issuer_url: self.issuer_url,
            client_id: self.client_id,
            allowed_domain: self.allowed_domain,
            enforce_sso: self.enforce_sso,
            enabled: self.enabled,
            redirect_uri: callback_redirect_uri(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// The single redirect URI Wayve uses for every IdP. Customers register this
/// exact string at their IdP console.
fn callback_redirect_uri() -> String {
    format!("{}/api/auth/sso/callback", crate::config::frontend_url())
}

fn normalize_domain(input: &str) -> String {
    input.trim().trim_start_matches('@').to_ascii_lowercase()
}

fn extract_domain(email: &str) -> Option<String> {
    let (_, domain) = email.split_once('@')?;
    let domain = domain.trim().to_ascii_lowercase();
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

// The error is the ready-made HttpResponse to return (128+ bytes since actix-web 4.20).
#[allow(clippy::result_large_err)]
fn validate_input(input: &SsoConfigInput, secret_required: bool) -> Result<(), HttpResponse> {
    let issuer = input.issuer_url.trim();
    // The server fetches the discovery document, keys and token from this
    // address (`wayve_security::outbound`, CASA 5.1.5).
    if wayve_security::outbound::parse_public_url(issuer).is_err() {
        return Err(HttpResponse::BadRequest().json(serde_json::json!({
            "message": "issuer_url must be an https:// URL on a public host"
        })));
    }
    if input.client_id.trim().is_empty() {
        return Err(HttpResponse::BadRequest()
            .json(serde_json::json!({ "message": "client_id is required" })));
    }
    if secret_required
        && input
            .client_secret
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
    {
        return Err(HttpResponse::BadRequest()
            .json(serde_json::json!({ "message": "client_secret is required" })));
    }
    let domain = normalize_domain(&input.allowed_domain);
    if domain.is_empty() || !domain.contains('.') {
        return Err(HttpResponse::BadRequest()
            .json(serde_json::json!({ "message": "allowed_domain must look like 'acme.com'" })));
    }
    if is_public_provider_domain(&domain) {
        return Err(HttpResponse::BadRequest().json(serde_json::json!({
            "message": format!("{domain} is a public email provider and can't be used for SSO")
        })));
    }
    Ok(())
}

/// True only while `org_id` holds a DNS-verified claim on `domain`. Checked when
/// the config is saved and again on every login, so revoking the domain claim
/// switches SSO off.
async fn domain_verified(pool: &PgPool, org_id: i32, domain: &str) -> bool {
    !is_public_provider_domain(domain) && is_domain_verified_for_org(pool, org_id, domain).await
}

async fn load_config_by_org(
    pool: &PgPool,
    organization_id: i32,
) -> sqlx::Result<Option<SsoConfigRow>> {
    sqlx::query_as::<_, SsoConfigRow>(
        "SELECT id, organization_id, issuer_url, client_id, client_secret_iv, client_secret_encrypted,
                allowed_domain, enforce_sso, enabled, created_at, updated_at
           FROM org_sso_configs
          WHERE organization_id = $1",
    )
    .bind(organization_id)
    .fetch_optional(pool)
    .await
}

async fn load_config_by_domain(pool: &PgPool, domain: &str) -> sqlx::Result<Option<SsoConfigRow>> {
    sqlx::query_as::<_, SsoConfigRow>(
        "SELECT id, organization_id, issuer_url, client_id, client_secret_iv, client_secret_encrypted,
                allowed_domain, enforce_sso, enabled, created_at, updated_at
           FROM org_sso_configs
          WHERE allowed_domain = $1 AND enabled = TRUE",
    )
    .bind(domain)
    .fetch_optional(pool)
    .await
}

async fn load_config_by_id(pool: &PgPool, id: i32) -> sqlx::Result<Option<SsoConfigRow>> {
    sqlx::query_as::<_, SsoConfigRow>(
        "SELECT id, organization_id, issuer_url, client_id, client_secret_iv, client_secret_encrypted,
                allowed_domain, enforce_sso, enabled, created_at, updated_at
           FROM org_sso_configs
          WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

// The error is the ready-made HttpResponse to return (128+ bytes since actix-web 4.20).
#[allow(clippy::result_large_err)]
fn decrypt_secret(row: &SsoConfigRow) -> Result<String, HttpResponse> {
    decrypt(&row.client_secret_iv, &row.client_secret_encrypted).map_err(|e| {
        warn!(target: "auth", error = %e, "SSO client_secret decrypt failed");
        HttpResponse::InternalServerError()
            .json(serde_json::json!({ "message": "Failed to read SSO secret" }))
    })
}

#[get("/organizations/{org_id}/sso/config")]
#[instrument(target = "auth", skip(req, pool, path))]
pub async fn get_sso_config(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<i32>,
) -> AppResult {
    let org_id = path.into_inner();
    if let Err(resp) =
        rbac::require_org_access(&req, pool.get_ref(), org_id, Permission::SsoManage).await
    {
        return Ok(resp);
    }
    let row = match load_config_by_org(pool.get_ref(), org_id).await? {
        Some(row) => row,
        None => {
            return Ok(HttpResponse::NotFound().json(serde_json::json!({
                "message": "No SSO config for this organization"
            })));
        }
    };
    Ok(HttpResponse::Ok().json(row.into_view()))
}

#[put("/organizations/{org_id}/sso/config")]
#[instrument(target = "auth", skip(req, pool, path, body))]
pub async fn upsert_sso_config(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<i32>,
    body: web::Json<SsoConfigInput>,
) -> AppResult {
    let org_id = path.into_inner();
    if let Err(resp) =
        rbac::require_org_access(&req, pool.get_ref(), org_id, Permission::SsoManage).await
    {
        return Ok(resp);
    }

    let existing = load_config_by_org(pool.get_ref(), org_id).await?;
    let secret_required = existing.is_none();
    if let Err(resp) = validate_input(&body, secret_required) {
        return Ok(resp);
    }

    let issuer = body.issuer_url.trim().trim_end_matches('/').to_string();
    let client_id = body.client_id.trim().to_string();
    let domain = normalize_domain(&body.allowed_domain);

    if !domain_verified(pool.get_ref(), org_id, &domain).await {
        warn!(
            target: "auth",
            organization_id = org_id,
            domain = %domain,
            "SSO config rejected: domain not verified for org"
        );
        return Ok(HttpResponse::Forbidden().json(serde_json::json!({
            "message": format!(
                "{domain} isn't a verified domain for this organization. Verify ownership of it (DNS TXT record) before configuring SSO."
            ),
            "code": "sso_domain_unverified"
        })));
    }

    // Omitting the secret keeps the existing ciphertext, so PUT acts as a
    // partial update for the secret alone.
    let (iv, ciphertext) = match (&body.client_secret, existing.as_ref()) {
        (Some(raw), _) if !raw.trim().is_empty() => encrypt(raw.trim()).map_err(|e| {
            warn!(target: "auth", error = %e, "encrypt failed");
            AppError::Internal("Failed to store secret".into())
        })?,
        (_, Some(prev)) => (
            prev.client_secret_iv.clone(),
            prev.client_secret_encrypted.clone(),
        ),
        (_, None) => unreachable!("secret_required forces this branch above"),
    };

    let row = sqlx::query_as::<_, SsoConfigRow>(
        r#"
        INSERT INTO org_sso_configs (
            organization_id, issuer_url, client_id,
            client_secret_iv, client_secret_encrypted,
            allowed_domain, enforce_sso, enabled, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
        ON CONFLICT (organization_id) DO UPDATE SET
            issuer_url = EXCLUDED.issuer_url,
            client_id = EXCLUDED.client_id,
            client_secret_iv = EXCLUDED.client_secret_iv,
            client_secret_encrypted = EXCLUDED.client_secret_encrypted,
            allowed_domain = EXCLUDED.allowed_domain,
            enforce_sso = EXCLUDED.enforce_sso,
            enabled = EXCLUDED.enabled,
            updated_at = NOW()
        RETURNING id, organization_id, issuer_url, client_id, client_secret_iv,
                  client_secret_encrypted, allowed_domain, enforce_sso, enabled,
                  created_at, updated_at
        "#,
    )
    .bind(org_id)
    .bind(&issuer)
    .bind(&client_id)
    .bind(&iv)
    .bind(&ciphertext)
    .bind(&domain)
    .bind(body.enforce_sso)
    .bind(body.enabled)
    .fetch_one(pool.get_ref())
    .await?;

    info!(
        target: "auth",
        organization_id = org_id,
        issuer = %issuer,
        domain = %domain,
        "SSO config upserted"
    );
    Ok(HttpResponse::Ok().json(row.into_view()))
}

#[delete("/organizations/{org_id}/sso/config")]
#[instrument(target = "auth", skip(req, pool, path))]
pub async fn delete_sso_config(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<i32>,
) -> AppResult {
    let org_id = path.into_inner();
    if let Err(resp) =
        rbac::require_org_access(&req, pool.get_ref(), org_id, Permission::SsoManage).await
    {
        return Ok(resp);
    }
    let deleted = sqlx::query("DELETE FROM org_sso_configs WHERE organization_id = $1")
        .bind(org_id)
        .execute(pool.get_ref())
        .await?
        .rows_affected();
    if deleted == 0 {
        return Ok(HttpResponse::NotFound()
            .json(serde_json::json!({ "message": "No SSO config to delete" })));
    }
    Ok(HttpResponse::NoContent().finish())
}

#[derive(Serialize)]
struct SsoTestResult {
    pub ok: bool,
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub redirect_uri: String,
}

#[post("/organizations/{org_id}/sso/test")]
#[instrument(target = "auth", skip(req, pool, path))]
pub async fn test_sso_config(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<i32>,
) -> AppResult {
    let org_id = path.into_inner();
    if let Err(resp) =
        rbac::require_org_access(&req, pool.get_ref(), org_id, Permission::SsoManage).await
    {
        return Ok(resp);
    }
    let row = match load_config_by_org(pool.get_ref(), org_id).await? {
        Some(row) => row,
        None => {
            return Ok(HttpResponse::NotFound()
                .json(serde_json::json!({ "message": "No SSO config to test" })));
        }
    };
    let doc = match discovery(&row.issuer_url).await {
        Ok(doc) => doc,
        Err(e) => {
            warn!(target: "auth", error = %e, issuer = %row.issuer_url, "SSO discovery test failed");
            return Ok(HttpResponse::BadGateway().json(serde_json::json!({
                "ok": false,
                "message": format!("Discovery failed: {e}"),
            })));
        }
    };
    Ok(HttpResponse::Ok().json(SsoTestResult {
        ok: true,
        issuer: doc.issuer.clone(),
        authorization_endpoint: doc.authorization_endpoint.clone(),
        token_endpoint: doc.token_endpoint.clone(),
        jwks_uri: doc.jwks_uri.clone(),
        redirect_uri: callback_redirect_uri(),
    }))
}

#[derive(Deserialize)]
pub struct SsoStartQuery {
    pub email: String,
    /// Optional path inside the SPA to land on after sign-in.
    pub return_to: Option<String>,
}

#[get("/auth/sso/start")]
#[instrument(target = "auth", skip(pool, q))]
pub async fn auth_sso_start(pool: web::Data<PgPool>, q: web::Query<SsoStartQuery>) -> AppResult {
    let domain = match extract_domain(&q.email) {
        Some(d) => d,
        None => {
            return Ok(
                HttpResponse::BadRequest().json(serde_json::json!({ "message": "Invalid email" }))
            );
        }
    };
    let verified_row = match load_config_by_domain(pool.get_ref(), &domain).await? {
        Some(row) if domain_verified(pool.get_ref(), row.organization_id, &domain).await => {
            Some(row)
        }
        _ => None,
    };
    let row = match verified_row {
        Some(row) => row,
        None => {
            return Ok(HttpResponse::NotFound().json(serde_json::json!({
                "message": "No SSO is configured for this email domain",
                "code": "sso_not_configured"
            })));
        }
    };

    let doc = match discovery(&row.issuer_url).await {
        Ok(doc) => doc,
        Err(e) => {
            warn!(target: "auth", error = %e, "SSO discovery failed during start");
            return Ok(HttpResponse::BadGateway().json(serde_json::json!({
                "message": "Identity provider is unreachable"
            })));
        }
    };

    let state = random_token();
    let nonce = random_token();
    let verifier = random_token();
    let challenge = pkce_challenge_s256(&verifier);

    sqlx::query(
        "INSERT INTO sso_states (state, sso_config_id, pkce_verifier, nonce, return_to)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&state)
    .bind(row.id)
    .bind(&verifier)
    .bind(&nonce)
    .bind(q.return_to.as_deref())
    .execute(pool.get_ref())
    .await?;

    let url = match build_authorize_url(
        &doc,
        &row.client_id,
        &callback_redirect_uri(),
        &state,
        &nonce,
        &challenge,
        Some(&q.email),
    ) {
        Ok(url) => url,
        Err(e) => {
            warn!(target: "auth", error = %e, "SSO authorize URL build failed");
            return Ok(HttpResponse::InternalServerError().json(serde_json::json!({
                "message": "Failed to build authorize URL"
            })));
        }
    };

    Ok(HttpResponse::Found()
        .append_header(("Location", url))
        .finish())
}

#[derive(Deserialize)]
pub struct SsoCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[get("/auth/sso/callback")]
#[instrument(target = "auth", skip(req, pool, q))]
pub async fn auth_sso_callback(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    q: web::Query<SsoCallbackQuery>,
) -> AppResult {
    if let Some(err) = &q.error {
        let desc = q.error_description.as_deref().unwrap_or("");
        warn!(target: "auth", err = %err, desc = %desc, "IdP returned error");
        return Ok(redirect_with_error(&format!("sso_error={}", err)));
    }
    let (Some(code), Some(state)) = (q.code.as_deref(), q.state.as_deref()) else {
        return Ok(redirect_with_error("sso_error=missing_code"));
    };

    // DELETE ... RETURNING makes the state row single-use. It is the only thing
    // standing between this endpoint and CSRF or replay, so a state that is gone,
    // expired, or never existed must abort.
    let row = sqlx::query_as::<_, sso_state_row::Row>(
        "DELETE FROM sso_states
          WHERE state = $1 AND expires_at > NOW()
         RETURNING sso_config_id, pkce_verifier, nonce, return_to",
    )
    .bind(state)
    .fetch_optional(pool.get_ref())
    .await?;
    let state_row = match row {
        Some(row) => row,
        None => return Ok(redirect_with_error("sso_error=invalid_state")),
    };

    let cfg = match load_config_by_id(pool.get_ref(), state_row.sso_config_id).await? {
        Some(cfg) => cfg,
        None => return Ok(redirect_with_error("sso_error=config_missing")),
    };
    if !cfg.enabled
        || !domain_verified(pool.get_ref(), cfg.organization_id, &cfg.allowed_domain).await
    {
        warn!(
            target: "auth",
            organization_id = cfg.organization_id,
            domain = %cfg.allowed_domain,
            "SSO callback refused: config disabled or domain no longer verified"
        );
        return Ok(redirect_with_error("sso_error=config_missing"));
    }
    let client_secret = match decrypt_secret(&cfg) {
        Ok(s) => s,
        Err(resp) => return Ok(resp),
    };

    let doc = match discovery(&cfg.issuer_url).await {
        Ok(doc) => doc,
        Err(e) => {
            warn!(target: "auth", error = %e, "SSO discovery failed during callback");
            return Ok(redirect_with_error("sso_error=discovery_failed"));
        }
    };

    let id_token = match exchange_code(
        &doc,
        &cfg.client_id,
        &client_secret,
        &callback_redirect_uri(),
        code,
        &state_row.pkce_verifier,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            warn!(target: "auth", error = %e, "SSO token exchange failed");
            return Ok(redirect_with_error("sso_error=token_exchange_failed"));
        }
    };

    let claims = match verify_id_token(&id_token, &doc, &cfg.client_id, &state_row.nonce).await {
        Ok(c) => c,
        Err(e) => {
            warn!(target: "auth", error = %e, "id_token verification failed");
            return Ok(redirect_with_error("sso_error=id_token_invalid"));
        }
    };

    let (user_id, email, account_type, is_new) =
        match resolve_or_provision_user(pool.get_ref(), &cfg, &claims).await {
            Ok(t) => t,
            Err(msg) => {
                warn!(target: "auth", "JIT provisioning failed: {msg}");
                return Ok(redirect_with_error(&format!(
                    "sso_error=provisioning_failed&detail={}",
                    urlencode(&msg)
                )));
            }
        };

    let token = create_jwt_with_mode(
        user_id,
        email.clone(),
        account_type.clone(),
        None,
        rbac::login_session_mode(pool.get_ref(), user_id).await,
    );
    let cookie = auth_cookie(token.clone());

    // The token rides in the URL fragment, which never reaches a server and so is
    // never logged; the AuthContext bootstrap reads `#token=...&sso=true` to hydrate
    // the session. `return_to` is restricted to absolute in-app paths, which blocks
    // open-redirect abuse.
    let return_to = state_row
        .return_to
        .as_deref()
        .filter(|rt| rt.starts_with('/') && !rt.starts_with("//"))
        .map(|rt| rt.to_string())
        .unwrap_or_else(|| {
            if matches!(
                account_type.as_str(),
                "organization" | "organization_admin" | "platform_admin"
            ) {
                "/organization-home".to_string()
            } else {
                "/home".to_string()
            }
        });
    let location = format!(
        "{}{}#sso=true&new={}&token={}",
        crate::config::frontend_url(),
        return_to,
        is_new,
        urlencode(&token),
    );

    info!(
        target: "auth",
        user_id,
        is_new,
        organization_id = cfg.organization_id,
        "SSO login complete"
    );
    crate::audit::record_action(
        pool.get_ref(),
        &req,
        crate::audit::AuditEvent {
            actor_user_id: user_id,
            action: "login",
            resource_type: "session",
            resource_id: None,
            metadata: Some(serde_json::json!({ "method": "sso", "new_user": is_new })),
        },
    )
    .await;

    Ok(HttpResponse::Found()
        .append_header(("Location", location))
        .cookie(cookie)
        .finish())
}

/// Minimal percent-encoder for the values that land in the SSO callback's URL
/// fragment. The input is always our own JWT or a short error code.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.as_bytes() {
        match *byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn redirect_with_error(fragment: &str) -> HttpResponse {
    let location = format!("{}/login#{fragment}", crate::config::frontend_url());
    HttpResponse::Found()
        .append_header(("Location", location))
        .finish()
}

/// Just-in-time provisioning. Returns `(user_id, email, account_type, is_new)`.
async fn resolve_or_provision_user(
    pool: &PgPool,
    cfg: &SsoConfigRow,
    claims: &IdTokenClaims,
) -> std::result::Result<(i32, String, String, bool), String> {
    let email = claims
        .email
        .as_deref()
        .ok_or("id_token missing email claim")?
        .trim()
        .to_ascii_lowercase();
    if email.is_empty() {
        return Err("id_token email is empty".into());
    }

    // Without this domain guard, an IdP that allows guest accounts outside its
    // primary domain (Google Workspace can) would let alice@evil.com into Acme
    // through Acme's own IdP.
    let domain = extract_domain(&email).ok_or("invalid email format")?;
    if domain != cfg.allowed_domain {
        return Err(format!(
            "Email domain {domain} does not match the org's SSO domain {}",
            cfg.allowed_domain
        ));
    }

    if let Some(row) = sqlx::query_as::<_, IdRow>(
        "SELECT id, account_type FROM users WHERE sso_org_id = $1 AND sso_sub = $2",
    )
    .bind(cfg.organization_id)
    .bind(&claims.sub)
    .fetch_optional(pool)
    .await
    .map_err(|e| format!("db error: {e}"))?
    {
        // Re-checked on every login: a member removed from the org, or promoted
        // to a platform role, stops signing in through this org's IdP.
        ensure_linkable(pool, cfg.organization_id, &row).await?;
        return Ok((row.id, email, row.account_type, false));
    }

    if let Some(row) =
        sqlx::query_as::<_, IdRow>("SELECT id, account_type FROM users WHERE lower(email) = $1")
            .bind(&email)
            .fetch_optional(pool)
            .await
            .map_err(|e| format!("db error: {e}"))?
    {
        // Without email_verified, an attacker could provision an IdP account
        // claiming any email and silently take over an existing Wayve user.
        if !claims.email_verified.unwrap_or(false) {
            return Err("IdP did not assert email_verified=true; refusing link".into());
        }
        // The IdP is chosen by the org, so its say-so can only attach accounts
        // the org already holds. Never moves a user between orgs, and never
        // touches a platform account.
        ensure_linkable(pool, cfg.organization_id, &row).await?;
        sqlx::query("UPDATE users SET sso_sub = $1, sso_org_id = $2 WHERE id = $3")
            .bind(&claims.sub)
            .bind(cfg.organization_id)
            .bind(row.id)
            .execute(pool)
            .await
            .map_err(|e| format!("db error: {e}"))?;
        return Ok((row.id, email, row.account_type, false));
    }

    // Provisioning a new user, again only against a verified email.
    if !claims.email_verified.unwrap_or(false) {
        return Err("IdP did not assert email_verified=true; refusing to create user".into());
    }
    let display_name = claims
        .name
        .clone()
        .or_else(
            || match (claims.given_name.as_deref(), claims.family_name.as_deref()) {
                (Some(g), Some(f)) => Some(format!("{g} {f}")),
                (Some(g), None) => Some(g.to_string()),
                (None, Some(f)) => Some(f.to_string()),
                _ => None,
            },
        )
        .unwrap_or_else(|| email.clone());

    let new_id: i32 = sqlx::query_scalar(
        r#"
        INSERT INTO users
            (email, username, first_name, password, auth_provider, account_type,
             organization_id, sso_org_id, sso_sub)
        VALUES ($1, $2, $3, NULL, 'sso', 'organization', $4, $4, $5)
        RETURNING id
        "#,
    )
    .bind(&email)
    .bind(&email) // username defaults to email, as in the OAuth flow
    .bind(&display_name)
    .bind(cfg.organization_id)
    .bind(&claims.sub)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("db error inserting user: {e}"))?;

    ensure_org_member(pool, cfg.organization_id, new_id).await?;
    Ok((new_id, email, "organization".to_string(), true))
}

/// Refuse an existing account unless it is already a member of `organization_id`
/// and holds no platform-scope role. The message is deliberately the same for
/// every reason so the callback doesn't reveal which accounts exist.
async fn ensure_linkable(
    pool: &PgPool,
    organization_id: i32,
    user: &IdRow,
) -> std::result::Result<(), String> {
    const REFUSED: &str = "This account can't sign in with this organization's SSO";
    if user.account_type == "platform_admin" {
        return Err(REFUSED.into());
    }
    let (is_platform, is_member): (bool, bool) = sqlx::query_as(
        "SELECT \
            EXISTS(SELECT 1 FROM platform_members WHERE user_id = $1), \
            EXISTS(SELECT 1 FROM organization_members WHERE organization_id = $2 AND user_id = $1)",
    )
    .bind(user.id)
    .bind(organization_id)
    .fetch_one(pool)
    .await
    .map_err(|e| format!("db error: {e}"))?;
    if is_platform || !is_member {
        return Err(REFUSED.into());
    }
    Ok(())
}

async fn ensure_org_member(
    pool: &PgPool,
    organization_id: i32,
    user_id: i32,
) -> std::result::Result<(), String> {
    sqlx::query(
        "INSERT INTO organization_members (organization_id, user_id, role)
         VALUES ($1, $2, 'member')
         ON CONFLICT (organization_id, user_id) DO NOTHING",
    )
    .bind(organization_id)
    .bind(user_id)
    .execute(pool)
    .await
    .map(|_| ())
    .map_err(|e| format!("db error inserting org member: {e}"))
}

#[derive(FromRow)]
struct IdRow {
    id: i32,
    account_type: String,
}

mod sso_state_row {
    use super::*;
    #[derive(FromRow)]
    pub struct Row {
        pub sso_config_id: i32,
        pub pkce_verifier: String,
        pub nonce: String,
        pub return_to: Option<String>,
    }
}

pub fn routes(cfg: &mut actix_web::web::ServiceConfig) {
    cfg.service(get_sso_config)
        .service(upsert_sso_config)
        .service(delete_sso_config)
        .service(test_sso_config)
        .service(auth_sso_start)
        .service(auth_sso_callback);
}

// Pins the account-takeover fix: an org's SSO is trusted only for a domain the
// org has DNS-verified, and an org's IdP can only sign in accounts that are
// already members of that org and hold no platform role.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test};

    const HEX64_TEST_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn unique_domain() -> String {
        format!("sso-{}.example", uuid::Uuid::new_v4().simple())
    }

    async fn make_org(pool: &PgPool) -> i32 {
        let tag = uuid::Uuid::new_v4().simple().to_string();
        sqlx::query_scalar("INSERT INTO organizations (name, slug) VALUES ($1, $2) RETURNING id")
            .bind(format!("SSO Org {tag}"))
            .bind(format!("sso-org-{tag}"))
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("create org: {e}"))
    }

    async fn add_to_org(pool: &PgPool, org_id: i32, user_id: i32, role: &str) {
        sqlx::query(
            "UPDATE users SET organization_id = $1, account_type = 'organization_admin' WHERE id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("attach org: {e}"));
        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role) VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(role)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("membership: {e}"));
    }

    async fn verify_domain_for(pool: &PgPool, org_id: i32, domain: &str) {
        sqlx::query(
            "INSERT INTO organization_domains (organization_id, domain, verify_token, verified, verified_at)
             VALUES ($1, $2, 'test-token', TRUE, NOW())",
        )
        .bind(org_id)
        .bind(domain)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("verify domain: {e}"));
    }

    fn cfg_for(org_id: i32, domain: &str) -> SsoConfigRow {
        SsoConfigRow {
            id: 0,
            organization_id: org_id,
            issuer_url: "https://idp.example".into(),
            client_id: "client".into(),
            client_secret_iv: String::new(),
            client_secret_encrypted: String::new(),
            allowed_domain: domain.into(),
            enforce_sso: false,
            enabled: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn claims(email: &str, verified: bool) -> IdTokenClaims {
        IdTokenClaims {
            iss: "https://idp.example".into(),
            sub: format!("sub-{}", uuid::Uuid::new_v4()),
            aud: serde_json::json!("client"),
            exp: 0,
            iat: 0,
            nonce: None,
            email: Some(email.into()),
            email_verified: Some(verified),
            name: None,
            given_name: None,
            family_name: None,
        }
    }

    async fn user_org(pool: &PgPool, user_id: i32) -> Option<i32> {
        sqlx::query_scalar("SELECT organization_id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("read user: {e}"))
    }

    #[test]
    fn validate_rejects_public_provider_domain() {
        let input = SsoConfigInput {
            issuer_url: "https://idp.example".into(),
            client_id: "client".into(),
            client_secret: Some("secret".into()),
            allowed_domain: "@Gmail.com".into(),
            enforce_sso: false,
            enabled: true,
        };
        assert!(validate_input(&input, true).is_err());
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn config_requires_a_domain_verified_by_this_org() {
        // SAFETY: env mutation is serialized by #[serial]; CI runs --test-threads=1.
        unsafe { std::env::set_var("AES_KEY", HEX64_TEST_KEY) };
        let pool = test_pool().await;
        let email = random_email();
        let owner = insert_local_user(&pool, &email, "password123").await;
        let org_id = make_org(&pool).await;
        add_to_org(&pool, org_id, owner, "owner").await;
        let bearer = format!("Bearer {}", jwt_for(owner, &email));
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(upsert_sso_config),
        )
        .await;

        let put = |domain: &str| {
            actix_test::TestRequest::put()
                .uri(&format!("/organizations/{org_id}/sso/config"))
                .insert_header(("Authorization", bearer.clone()))
                .set_json(serde_json::json!({
                    "issuer_url": "https://idp.example",
                    "client_id": "client",
                    "client_secret": "secret",
                    "allowed_domain": domain,
                }))
                .to_request()
        };

        // A public provider is refused outright.
        let resp = actix_test::call_service(&app, put("gmail.com")).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // An unverified domain is refused.
        let domain = unique_domain();
        let resp = actix_test::call_service(&app, put(&domain)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // A domain verified by a *different* org is refused.
        let other_org = make_org(&pool).await;
        let others = unique_domain();
        verify_domain_for(&pool, other_org, &others).await;
        let resp = actix_test::call_service(&app, put(&others)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // This org's own verified domain is accepted.
        verify_domain_for(&pool, org_id, &domain).await;
        let resp = actix_test::call_service(&app, put(&domain)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[actix_web::test]
    async fn sso_never_links_non_members_or_platform_accounts() {
        let pool = test_pool().await;
        let domain = unique_domain();
        let org_id = make_org(&pool).await;
        let cfg = cfg_for(org_id, &domain);

        // A user of another org is not pulled into this one.
        let home_org = make_org(&pool).await;
        let outsider_email = format!("outsider-{}@{domain}", uuid::Uuid::new_v4().simple());
        let outsider = insert_local_user(&pool, &outsider_email, "password123").await;
        add_to_org(&pool, home_org, outsider, "member").await;
        let res = resolve_or_provision_user(&pool, &cfg, &claims(&outsider_email, true)).await;
        assert!(res.is_err(), "non-member must not be linked");
        assert_eq!(user_org(&pool, outsider).await, Some(home_org));

        // A platform admin is never linked, even as a member of the org.
        let admin_email = format!("admin-{}@{domain}", uuid::Uuid::new_v4().simple());
        let admin = insert_local_user(&pool, &admin_email, "password123").await;
        add_to_org(&pool, org_id, admin, "member").await;
        sqlx::query("UPDATE users SET account_type = 'platform_admin' WHERE id = $1")
            .bind(admin)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("promote: {e}"));
        let res = resolve_or_provision_user(&pool, &cfg, &claims(&admin_email, true)).await;
        assert!(res.is_err(), "platform admin must not be linked");

        // An existing member links, but only with email_verified.
        let member_email = format!("member-{}@{domain}", uuid::Uuid::new_v4().simple());
        let member = insert_local_user(&pool, &member_email, "password123").await;
        add_to_org(&pool, org_id, member, "member").await;
        let res = resolve_or_provision_user(&pool, &cfg, &claims(&member_email, false)).await;
        assert!(res.is_err(), "unverified email must not link");
        let c = claims(&member_email, true);
        let (uid, _, _, is_new) = resolve_or_provision_user(&pool, &cfg, &c)
            .await
            .unwrap_or_else(|e| panic!("member link: {e}"));
        assert_eq!((uid, is_new), (member, false));
        // The same IdP subject signs straight back in.
        let (uid, _, _, _) = resolve_or_provision_user(&pool, &cfg, &c)
            .await
            .unwrap_or_else(|e| panic!("member relogin: {e}"));
        assert_eq!(uid, member);

        // Removed from the org, the linked identity stops working.
        sqlx::query("DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(member)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("remove member: {e}"));
        assert!(resolve_or_provision_user(&pool, &cfg, &c).await.is_err());

        // A brand-new address on the verified domain is provisioned as a member.
        let fresh = format!("fresh-{}@{domain}", uuid::Uuid::new_v4().simple());
        let (_, _, account_type, is_new) =
            resolve_or_provision_user(&pool, &cfg, &claims(&fresh, true))
                .await
                .unwrap_or_else(|e| panic!("provision: {e}"));
        assert!(is_new);
        assert_eq!(account_type, "organization");

        // A different domain is refused before any lookup.
        let res = resolve_or_provision_user(&pool, &cfg, &claims(&random_email(), true)).await;
        assert!(res.is_err());
    }
}
