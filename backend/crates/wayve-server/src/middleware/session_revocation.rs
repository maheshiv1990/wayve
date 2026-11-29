//! Marks requests whose session JWT has been revoked, and holds a session that
//! signed in with a temporary password to changing that password.
//!
//! A JWT verifies on its signature and expiry alone, so without this a logged
//! out, password-changed or deprovisioned session keeps working until `exp`.
//! For every request carrying a session token (Bearer header or auth cookie,
//! plus a `?token=` value, which the WebSocket endpoints accept), this looks the
//! token up in
//! `crate::session_revocation`. A revoked one gets a `RevokedToken` /
//! `RevokedQueryToken` marker, and `get_user_id_from_request` /
//! `user_id_from_query_token` then return `None`: the request is signed out.
//!
//! Revocation only marks, never rejects, so public routes (login, register)
//! still work for a browser holding a revoked cookie. It runs on API-key
//! requests too: an
//! `X-API-KEY` value `ApiKeyMiddleware` can't read is treated as absent there,
//! so skipping on the header alone would let a revoked token through. A valid
//! key's principal still wins in `get_user_id_from_request`.
//!
//! The same lookup says whether the token's user must still replace a
//! temporary password (`crate::temp_password`, CASA 1.1.2). Such a session is
//! refused here with a 403 on every request outside
//! `temp_password::allowed_while_change_required`, whichever handler it was
//! going to: the rule can't be missed by a new endpoint.
//!
//! Fails closed: if the check can't run (no pool, database error) the token is
//! treated as revoked.

use crate::session_revocation::{self, SessionState};
use crate::temp_password;
use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    web,
};
use futures::future::{LocalBoxFuture, Ready, ok};
use serde::Deserialize;
use sqlx::PgPool;
use std::{
    rc::Rc,
    task::{Context, Poll},
};
use tracing::{error, info};
use wayve_security::jwt::{RevokedQueryToken, RevokedToken, token_from_request, verify_jwt};

pub struct SessionRevocationMiddleware;

impl<S, B> Transform<S, ServiceRequest> for SessionRevocationMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = SessionRevocationService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(SessionRevocationService {
            service: Rc::new(service),
        })
    }
}

pub struct SessionRevocationService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for SessionRevocationService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&self, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let srv = self.service.clone();
        Box::pin(async move {
            let change_required = mark_revoked_tokens(&mut req).await;
            if change_required
                && !temp_password::allowed_while_change_required(req.method().as_str(), req.path())
            {
                info!(
                    target: "auth",
                    method = %req.method(),
                    // Path tokens (secure-message links) are redacted, CASA 6.5.1.
                    path = %crate::observability::root_span::redact_path(
                        req.path(),
                        req.match_pattern().as_deref(),
                    ),
                    "request refused: temporary password must be changed first"
                );
                let response = HttpResponse::Forbidden().json(serde_json::json!({
                    "error": temp_password::CHANGE_REQUIRED,
                    "message": "Change your temporary password before doing anything else.",
                }));
                return Ok(req.into_response(response.map_into_right_body()));
            }
            srv.call(req).await.map(ServiceResponse::map_into_left_body)
        })
    }
}

/// The `?token=` the WebSocket endpoints accept, read with the same typed
/// extractor the handlers use, so both see the same value.
#[derive(Deserialize)]
struct WsTokenQuery {
    token: Option<String>,
}

/// Marks revoked tokens on the request. Returns whether a live (not revoked)
/// token on it belongs to a user who must still change a temporary password.
async fn mark_revoked_tokens(req: &mut ServiceRequest) -> bool {
    let primary = token_from_request(req.request());
    // Checked on every path, not only `/ws/`: the router matches the decoded
    // path, so `/%77s/chat` reaches the chat socket while `req.path()` doesn't
    // start with `/ws/`. A value that isn't a session JWT fails verification
    // without a database lookup.
    let query = req
        .extract::<web::Query<WsTokenQuery>>()
        .await
        .ok()
        .and_then(|query| query.into_inner().token)
        .filter(|token| !token.trim().is_empty());
    if primary.is_none() && query.is_none() {
        return false;
    }

    let pool = req
        .app_data::<web::Data<PgPool>>()
        .map(|data| data.get_ref().clone());

    let mut change_required = false;
    if let Some(token) = primary {
        let state = session_state(pool.as_ref(), &token).await;
        if state.revoked {
            req.extensions_mut().insert(RevokedToken);
        } else {
            change_required |= state.password_change_required;
        }
    }
    if let Some(token) = query {
        let state = session_state(pool.as_ref(), &token).await;
        if state.revoked {
            req.extensions_mut().insert(RevokedQueryToken);
        } else {
            change_required |= state.password_change_required;
        }
    }
    change_required
}

/// A token that authenticates nobody: not a session, or not to be restricted.
const NO_SESSION: SessionState = SessionState {
    revoked: false,
    password_change_required: false,
};

/// Fail closed: the token is treated as revoked.
const REVOKED: SessionState = SessionState {
    revoked: true,
    password_change_required: false,
};

async fn session_state(pool: Option<&PgPool>, token: &str) -> SessionState {
    // A token that doesn't verify is not a session at all; the handler rejects
    // it on its own.
    let Ok(claims) = verify_jwt(token) else {
        return NO_SESSION;
    };
    let Some(pool) = pool else {
        error!(target: "auth", "session revocation: no database pool; treating token as revoked");
        return REVOKED;
    };
    match session_revocation::session_state(pool, &claims).await {
        Ok(state) => {
            if state.revoked {
                info!(target: "auth", user_id = claims.sub, "revoked session token presented");
            }
            state
        }
        Err(e) => {
            error!(
                target: "auth",
                user_id = claims.sub,
                error = %e,
                "session revocation check failed; treating token as revoked"
            );
            REVOKED
        }
    }
}
