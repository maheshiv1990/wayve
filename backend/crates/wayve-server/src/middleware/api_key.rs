//! API key authentication middleware.
//!
//! This is a no-op unless the request carries an `X-API-KEY` header: JWT and
//! cookie requests pass straight through. For an API-key request it validates
//! the key, enforces the route's `required_scope(method, path)` and the key's
//! rate limit, records the outcome in the audit log, and injects an
//! `ApiKeyPrincipal` into the request extensions. `get_user_id_from_request`
//! returns that principal, so a key authenticates as its designated `user_id`
//! and every handler works unchanged.

use crate::cache::Cache;
use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    web,
};
use futures::future::{LocalBoxFuture, Ready, ok};
use sqlx::PgPool;
use std::{
    rc::Rc,
    task::{Context, Poll},
};
use tracing::{error, warn};
use wayve_security::api_key::{
    ApiKeyPrincipal, AuditEntry, AuditOutcome, AuthFailure, key_scope_satisfied, required_scope,
    resolve_api_key, write_audit,
};

const API_KEY_HEADER: &str = "X-API-KEY";

pub struct ApiKeyMiddleware;

fn deny(status: u16, message: &str) -> HttpResponse {
    let body = serde_json::json!({ "message": message });
    match status {
        401 => HttpResponse::Unauthorized().json(body),
        403 => HttpResponse::Forbidden().json(body),
        429 => HttpResponse::TooManyRequests().json(body),
        _ => HttpResponse::InternalServerError().json(body),
    }
}

/// Record one API-key request outcome without blocking the response.
fn audit(pool: &PgPool, entry: AuditEntry) {
    let pool = pool.clone();
    tokio::spawn(async move {
        write_audit(&pool, &entry).await;
    });
}

impl<S, B> Transform<S, ServiceRequest> for ApiKeyMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = ApiKeyService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(ApiKeyService {
            service: Rc::new(service),
        })
    }
}

pub struct ApiKeyService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for ApiKeyService<S>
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

    fn call(&self, req: ServiceRequest) -> Self::Future {
        // No API key header: behave as if this middleware were absent.
        let raw_key = req
            .headers()
            .get(API_KEY_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string());

        let srv = self.service.clone();

        let Some(raw_key) = raw_key else {
            return Box::pin(async move {
                srv.call(req).await.map(ServiceResponse::map_into_left_body)
            });
        };

        Box::pin(async move {
            let Some(pool) = req.app_data::<web::Data<PgPool>>().cloned() else {
                error!(target: "api_key", "api key middleware missing pool app_data");
                return Ok(req.into_response(
                    HttpResponse::InternalServerError()
                        .finish()
                        .map_into_right_body(),
                ));
            };
            let pool = pool.get_ref().clone();

            let method = req.method().as_str().to_string();
            // The path the router matches (percent-decoded), not the raw one:
            // judged raw, `/api/me/%62asic-key` got `/api/me`'s profile:read
            // scope yet reached the basic-key handler (CASA 3.1.1, 3.1.2).
            // Same reason as `routed_path` in the rate limiter.
            let path = req.match_info().as_str().to_string();
            let ip = crate::client_ip::client_ip(req.request());

            let make_entry = |api_key_id: Option<i32>,
                              user_id: Option<i32>,
                              status_code: i32,
                              outcome: AuditOutcome| AuditEntry {
                api_key_id,
                user_id,
                method: method.clone(),
                path: path.clone(),
                status_code,
                outcome,
                ip: ip.clone(),
            };

            let resolved = match resolve_api_key(&pool, &raw_key).await {
                Ok(key) => key,
                Err(failure) => {
                    let outcome = match failure {
                        AuthFailure::Invalid => AuditOutcome::Invalid,
                        AuthFailure::Revoked => AuditOutcome::DeniedRevoked,
                        AuthFailure::Expired => AuditOutcome::DeniedExpired,
                    };
                    audit(&pool, make_entry(None, None, 401, outcome));
                    return Ok(req.into_response(
                        deny(401, "Invalid, revoked, or expired API key").map_into_right_body(),
                    ));
                }
            };

            // The route's required scope must be satisfied by this key.
            let in_scope = required_scope(&method, &path)
                .map(|scope| key_scope_satisfied(&resolved.key_type, &resolved.scopes, scope))
                .unwrap_or(false);
            if !in_scope {
                audit(
                    &pool,
                    make_entry(
                        Some(resolved.id),
                        Some(resolved.user_id),
                        403,
                        AuditOutcome::DeniedScope,
                    ),
                );
                return Ok(req.into_response(
                    deny(403, "API key is not permitted for this endpoint").map_into_right_body(),
                ));
            }

            // Rate limit and monthly quota both fail open when Redis is down.
            // The effective rate limit is the minimum of the key's own cap and
            // the plan-tier cap, so an over-generous key cannot exceed the plan.
            // The monthly quota aggregates across all of the user's keys, so
            // spreading load over several keys does not bypass the budget.
            if let Some(cache_data) = req.app_data::<web::Data<Option<Cache>>>()
                && let Some(cache) = cache_data.get_ref().clone()
            {
                let tier =
                    crate::billing::quotas::effective_for_user(&pool, resolved.user_id).await;
                let effective_rl = i32::min(resolved.rate_limit_per_min, tier.rate_limit_per_min);

                let rl_key = format!("apikey_rl:{}", resolved.id);
                match cache.increment_with_ttl(&rl_key, 60).await {
                    Ok(count) if count > i64::from(effective_rl) => {
                        audit(
                            &pool,
                            make_entry(
                                Some(resolved.id),
                                Some(resolved.user_id),
                                429,
                                AuditOutcome::RateLimited,
                            ),
                        );
                        return Ok(req.into_response(
                            deny(429, "API key rate limit exceeded").map_into_right_body(),
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!(target: "api_key", error = ?e, "rate limit check failed; allowing");
                    }
                }

                // A negative quota means unlimited (enterprise).
                if tier.monthly_quota >= 0 {
                    let q_key = crate::billing::quotas::monthly_quota_key(resolved.user_id);
                    let ttl = crate::billing::quotas::monthly_quota_ttl_secs();
                    match cache.increment_with_ttl(&q_key, ttl).await {
                        Ok(count) if count > i64::from(tier.monthly_quota) => {
                            audit(
                                &pool,
                                make_entry(
                                    Some(resolved.id),
                                    Some(resolved.user_id),
                                    429,
                                    AuditOutcome::RateLimited,
                                ),
                            );
                            return Ok(req.into_response(
                                deny(
                                    429,
                                    "Monthly request quota exceeded for this plan. Upgrade or wait for the next cycle.",
                                )
                                .map_into_right_body(),
                            ));
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(target: "api_key", error = ?e, "quota check failed; allowing");
                        }
                    }
                }
            }

            // Inject the acting principal so handlers authenticate as the
            // key's user.
            let key_id = resolved.id;
            let user_id = resolved.user_id;
            req.extensions_mut().insert(ApiKeyPrincipal {
                user_id,
                key_id,
                key_type: resolved.key_type,
                scopes: resolved.scopes,
            });

            let res = srv.call(req).await?;
            let status = i32::from(res.status().as_u16());
            audit(
                &pool,
                make_entry(Some(key_id), Some(user_id), status, AuditOutcome::Allowed),
            );
            Ok(res.map_into_left_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::ApiKeyMiddleware;
    use crate::cache::Cache;
    use crate::test_support::{insert_local_user, random_email, test_pool};
    use actix_web::{App, HttpResponse, http::StatusCode, test as actix_test, web};
    use wayve_security::api_key::hash_api_key;

    async fn ok() -> HttpResponse {
        HttpResponse::Ok().finish()
    }

    /// The scope is judged on the path the router matches. Actix routes on the
    /// percent-decoded path, so `/api/me/%62asic-key` reaches the basic-key
    /// handler; judging the raw path gave it `/api/me`'s `profile:read` scope
    /// and let a profile-read key fetch the user's decrypted private key.
    #[actix_web::test]
    #[serial_test::serial]
    async fn encoded_key_material_path_is_denied_like_the_plain_one() {
        let pool = test_pool().await;
        let user_id = insert_local_user(&pool, &random_email(), "password123").await;
        let raw = format!("wv_sk_scope_decode_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO api_keys
                 (user_id, name, key_hash, key_preview, key_type, scopes,
                  expires_at, rate_limit_per_min)
             VALUES ($1, 'scope decode test', $2, 'wv_sk_..._test', 'external',
                     ARRAY['profile:read'], NOW() + INTERVAL '1 hour', 120)",
        )
        .bind(user_id)
        .bind(hash_api_key(&raw))
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert test key: {e}"));

        let app = actix_test::init_service(
            App::new()
                .wrap(ApiKeyMiddleware)
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(None::<Cache>))
                .route("/api/me", web::get().to(ok))
                .route("/api/me/basic-key", web::get().to(ok))
                .route("/api/me/wrapped-key", web::get().to(ok)),
        )
        .await;

        let status = |uri: &'static str| {
            let raw = raw.clone();
            let app = &app;
            async move {
                actix_test::call_service(
                    app,
                    actix_test::TestRequest::get()
                        .uri(uri)
                        .insert_header(("X-API-KEY", raw))
                        .to_request(),
                )
                .await
                .status()
            }
        };

        assert_eq!(status("/api/me").await, StatusCode::OK, "in-scope route");
        for uri in [
            "/api/me/basic-key",
            "/api/me/%62asic-key",
            "/api/me/basic%2Dkey",
            "/api/%6De/basic-key",
            "/api/me/%77rapped-key",
        ] {
            assert_eq!(
                status(uri).await,
                StatusCode::FORBIDDEN,
                "{uri} must be out of scope for a profile:read key"
            );
        }
    }
}
