//! Marks requests whose session JWT has been revoked.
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
//! It only marks, never rejects, so public routes (login, register) still work
//! for a browser holding a revoked cookie. It runs on API-key requests too: an
//! `X-API-KEY` value `ApiKeyMiddleware` can't read is treated as absent there,
//! so skipping on the header alone would let a revoked token through. A valid
//! key's principal still wins in `get_user_id_from_request`.
//!
//! Fails closed: if the check can't run (no pool, database error) the token is
//! treated as revoked.

use crate::session_revocation;
use actix_web::{
    Error, HttpMessage,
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
    type Response = ServiceResponse<B>;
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
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&self, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let srv = self.service.clone();
        Box::pin(async move {
            mark_revoked_tokens(&mut req).await;
            srv.call(req).await
        })
    }
}

/// The `?token=` the WebSocket endpoints accept, read with the same typed
/// extractor the handlers use, so both see the same value.
#[derive(Deserialize)]
struct WsTokenQuery {
    token: Option<String>,
}

async fn mark_revoked_tokens(req: &mut ServiceRequest) {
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
        return;
    }

    let pool = req
        .app_data::<web::Data<PgPool>>()
        .map(|data| data.get_ref().clone());

    if let Some(token) = primary
        && revoked(pool.as_ref(), &token).await
    {
        req.extensions_mut().insert(RevokedToken);
    }
    if let Some(token) = query
        && revoked(pool.as_ref(), &token).await
    {
        req.extensions_mut().insert(RevokedQueryToken);
    }
}

async fn revoked(pool: Option<&PgPool>, token: &str) -> bool {
    // A token that doesn't verify is not a session at all; the handler rejects
    // it on its own.
    let Ok(claims) = verify_jwt(token) else {
        return false;
    };
    let Some(pool) = pool else {
        error!(target: "auth", "session revocation: no database pool; treating token as revoked");
        return true;
    };
    match session_revocation::is_revoked(pool, &claims).await {
        Ok(true) => {
            info!(target: "auth", user_id = claims.sub, "revoked session token presented");
            true
        }
        Ok(false) => false,
        Err(e) => {
            error!(
                target: "auth",
                user_id = claims.sub,
                error = %e,
                "session revocation check failed; treating token as revoked"
            );
            true
        }
    }
}
