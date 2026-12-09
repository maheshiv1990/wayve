use super::local_rate_limit::FALLBACK;
use crate::cache::Cache;
use actix_web::body::EitherBody;
use actix_web::{
    Error, HttpResponse,
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    web,
};
use futures::future::{LocalBoxFuture, Ready, ok};
use std::{
    rc::Rc,
    sync::Once,
    task::{Context, Poll},
};
use tracing::warn;

pub struct RateLimitMiddleware;

/// Said once per process, not once per request: without Redis every limited
/// request takes the in-memory path, and a line each would bury the log.
static NO_REDIS_NOTICE: Once = Once::new();

#[derive(Clone, Copy)]
struct LimitRule {
    max_requests: i64,
    window_secs: u64,
}

fn auth_limit_rule(method: &str, path: &str) -> Option<LimitRule> {
    // Endpoints that check the CURRENT password of a signed-in user. Without a
    // limit, a stolen session could guess the password here instead of at
    // /api/login (CASA 1.1.1). A real user gets it right in a try or two.
    if matches!(
        (method, path),
        ("PUT" | "DELETE", "/api/me/wrapped-key") | ("POST", "/api/profile/password")
    ) {
        return Some(LimitRule {
            max_requests: 10,
            window_secs: 900,
        });
    }

    if method != "POST" {
        return None;
    }

    match path {
        "/api/login" => Some(LimitRule {
            max_requests: 10,
            window_secs: 60,
        }),
        // Called once per login attempt, before /api/login; looser than login
        // so a typo-and-retry doesn't trip it first.
        "/api/auth/prelogin" => Some(LimitRule {
            max_requests: 30,
            window_secs: 60,
        }),
        "/api/register" => Some(LimitRule {
            max_requests: 5,
            window_secs: 300,
        }),
        "/api/forgot-password" => Some(LimitRule {
            max_requests: 5,
            window_secs: 900,
        }),
        // Opening an emailed link. The token is 256 bits, so this is defence in
        // depth; a real reset takes one or two tries (typo in the confirm box).
        "/api/reset-password" => Some(LimitRule {
            max_requests: 10,
            window_secs: 900,
        }),
        // Both send an email per call through the shared SMTP account, and
        // register-business also creates a user and an organization.
        "/api/register-business" | "/api/resend-verification" => Some(LimitRule {
            max_requests: 5,
            window_secs: 600,
        }),
        // Each call runs a 600,000-iteration PBKDF2 (see recover_with_mnemonic);
        // a real recovery is one or two tries.
        "/api/auth/recover-with-mnemonic" => Some(LimitRule {
            max_requests: 5,
            window_secs: 900,
        }),
        // Each call tries a password against a mail server the caller names,
        // from our address (CASA 1.1.1). Setting up a mailbox takes a few tries.
        "/api/email-providers/imap/test-login" | "/api/email-providers/imap/connect" => {
            Some(LimitRule {
                max_requests: 10,
                window_secs: 300,
            })
        }
        // Anonymous visit beacon: generous, but bounded to deter abuse.
        "/api/visits" => Some(LimitRule {
            max_requests: 120,
            window_secs: 60,
        }),
        _ => None,
    }
}

/// Bucketed per client IP. The IP must not be client-choosable, or rotating a
/// forged `X-Forwarded-For` gets a fresh bucket per request (see `client_ip`).
fn client_key(req: &ServiceRequest) -> String {
    let ip = crate::client_ip::client_ip(req.request()).unwrap_or_else(|| "unknown".to_string());

    format!("rl:{}:{}:{}", req.method(), routed_path(req), ip)
}

/// The path the router will match, not the raw request path. Actix routes on the
/// percent-decoded ("requoted") path, so `/api/%6Cogin` reaches the login
/// handler; matching the raw `req.path()` let any encoded spelling skip the
/// limit entirely (CASA 1.1.1).
fn routed_path(req: &ServiceRequest) -> &str {
    req.match_info().as_str()
}

impl<S, B> Transform<S, ServiceRequest> for RateLimitMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = RateLimitService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(RateLimitService {
            service: Rc::new(service),
        })
    }
}

pub struct RateLimitService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for RateLimitService<S>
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
        let Some(rule) = auth_limit_rule(req.method().as_str(), routed_path(&req)) else {
            let srv = self.service.clone();
            return Box::pin(async move {
                srv.call(req).await.map(ServiceResponse::map_into_left_body)
            });
        };

        // No Redis handle (it was down at startup, or none was registered) is
        // not a reason to refuse: the in-memory limiter below takes over.
        let cache = req
            .app_data::<web::Data<Option<Cache>>>()
            .and_then(|data| data.get_ref().clone());

        let key = client_key(&req);
        let srv = self.service.clone();

        Box::pin(async move {
            // Redis counts when it can, so every instance shares one limit. When
            // it can't (no connection, or this call failed) the same window is
            // counted in this process instead. Refusing here would make Redis a
            // hard dependency for signing in; letting the request through
            // uncounted would switch the limit off exactly when something is
            // already wrong.
            let count = match &cache {
                Some(cache) => match cache.increment_with_ttl(&key, rule.window_secs).await {
                    Ok(count) => count,
                    Err(e) => {
                        warn!(
                            target: "rate_limit",
                            key,
                            error = ?e,
                            "redis rate limit check failed; counting in memory"
                        );
                        FALLBACK.hit(&key, rule.window_secs).await
                    }
                },
                None => {
                    NO_REDIS_NOTICE.call_once(|| {
                        warn!(
                            target: "rate_limit",
                            "redis unavailable; rate limits are counted in memory, per instance"
                        );
                    });
                    FALLBACK.hit(&key, rule.window_secs).await
                }
            };

            if count > rule.max_requests {
                return Ok(req.into_response(
                    HttpResponse::TooManyRequests()
                        .body("Rate limit exceeded")
                        .map_into_right_body(),
                ));
            }

            srv.call(req).await.map(ServiceResponse::map_into_left_body)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, HttpResponse, http::StatusCode, test as actix_test, web};

    fn key_for(peer: &str, forwarded_for: Option<&str>) -> String {
        let mut req = actix_test::TestRequest::post().uri("/api/login").peer_addr(
            format!("{peer}:40000")
                .parse()
                .unwrap_or_else(|e| panic!("peer: {e}")),
        );
        if let Some(value) = forwarded_for {
            req = req.insert_header(("X-Forwarded-For", value));
        }
        client_key(&req.to_srv_request())
    }

    #[test]
    fn forged_forwarded_for_from_the_internet_does_not_change_the_bucket() {
        let plain = key_for("203.0.113.9", None);
        assert_eq!(key_for("203.0.113.9", Some("1.1.1.1")), plain);
        assert_eq!(key_for("203.0.113.9", Some("2.2.2.2, 3.3.3.3")), plain);
        assert!(plain.ends_with(":203.0.113.9"));
    }

    #[test]
    fn behind_nginx_the_bucket_is_the_real_client() {
        // nginx on the Docker bridge network, overwriting XFF with $remote_addr.
        assert!(key_for("172.18.0.5", Some("198.51.100.7")).ends_with(":198.51.100.7"));
        // Even if a hop were appended to a forged value, the forged part is ignored.
        assert!(key_for("172.18.0.5", Some("6.6.6.6, 198.51.100.7")).ends_with(":198.51.100.7"));
    }

    /// End to end against Redis: rotating forged `X-Forwarded-For` values from
    /// one client used to get a fresh bucket per request. Skips without Redis.
    #[actix_web::test]
    async fn rotating_forwarded_for_still_hits_the_limit() {
        let Ok(cache) = Cache::connect().await else {
            eprintln!("Redis unavailable — skipping rate limit spoofing test");
            return;
        };
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(Some(cache)))
                .wrap(RateLimitMiddleware)
                .route("/api/register", web::post().to(HttpResponse::Ok)),
        )
        .await;

        // A fresh documentation-range client per run, so reruns inside the
        // 5-minute window don't share a bucket.
        let n = uuid::Uuid::new_v4().as_u128();
        let peer = format!("[2001:db8::{:x}:{:x}]:40000", (n >> 16) as u16, n as u16);
        let mut statuses = Vec::new();
        for i in 0..6 {
            let req = actix_test::TestRequest::post()
                .uri("/api/register")
                .peer_addr(peer.parse().unwrap_or_else(|e| panic!("peer: {e}")))
                .insert_header(("X-Forwarded-For", format!("10.9.8.{i}")))
                .to_request();
            statuses.push(actix_test::call_service(&app, req).await.status());
        }
        assert!(
            statuses[..5].iter().all(|s| *s == StatusCode::OK),
            "{statuses:?}"
        );
        assert_eq!(statuses[5], StatusCode::TOO_MANY_REQUESTS, "{statuses:?}");
    }

    #[test]
    fn only_limits_auth_mutation_routes() {
        assert!(auth_limit_rule("POST", "/api/login").is_some());
        assert!(auth_limit_rule("POST", "/api/register").is_some());
        assert!(auth_limit_rule("POST", "/api/forgot-password").is_some());
        assert!(auth_limit_rule("POST", "/api/reset-password").is_some());
        assert!(auth_limit_rule("POST", "/api/register-business").is_some());
        assert!(auth_limit_rule("POST", "/api/resend-verification").is_some());
        assert!(auth_limit_rule("POST", "/api/email-providers/imap/test-login").is_some());
        assert!(auth_limit_rule("POST", "/api/email-providers/imap/connect").is_some());
        assert!(auth_limit_rule("GET", "/api/login").is_none());
        let recover = auth_limit_rule("POST", "/api/auth/recover-with-mnemonic")
            .unwrap_or_else(|| panic!("recover-with-mnemonic must be limited"));
        assert_eq!((recover.max_requests, recover.window_secs), (5, 900));
        assert!(auth_limit_rule("POST", "/api/files/upload").is_none());
        // Re-authentication endpoints check the current password, so they are
        // limited like login; reading the envelope is not.
        for (method, path) in [
            ("PUT", "/api/me/wrapped-key"),
            ("DELETE", "/api/me/wrapped-key"),
            ("POST", "/api/profile/password"),
        ] {
            let rule = auth_limit_rule(method, path)
                .unwrap_or_else(|| panic!("{method} {path} must be limited"));
            assert_eq!((rule.max_requests, rule.window_secs), (10, 900));
        }
        assert!(auth_limit_rule("GET", "/api/me/wrapped-key").is_none());
    }

    /// A documentation-range client that no other test or run shares a bucket
    /// with: the in-memory limiter is process-wide.
    fn fresh_peer() -> std::net::SocketAddr {
        let n = uuid::Uuid::new_v4().as_u128();
        format!("[2001:db8:f::{:x}:{:x}]:40000", (n >> 16) as u16, n as u16)
            .parse()
            .unwrap_or_else(|e| panic!("peer: {e}"))
    }

    /// POSTs `uri` `requests` times as one fresh client; the statuses in order.
    macro_rules! statuses {
        ($app:expr, $uri:expr, $requests:expr) => {{
            let peer = fresh_peer();
            let mut out = Vec::new();
            for _ in 0..$requests {
                let req = actix_test::TestRequest::post()
                    .uri($uri)
                    .peer_addr(peer)
                    .to_request();
                out.push(actix_test::call_service(&$app, req).await.status());
            }
            out
        }};
    }

    /// Redis down at startup leaves the app with `None`. Signing in still works,
    /// and is still limited.
    #[actix_web::test]
    async fn without_redis_requests_are_served_and_limited_in_memory() {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(None::<Cache>))
                .wrap(RateLimitMiddleware)
                .route("/api/login", web::post().to(HttpResponse::Ok))
                .route("/api/register", web::post().to(HttpResponse::Ok)),
        )
        .await;

        // /api/login allows 10 a minute.
        let login = statuses!(app, "/api/login", 12);
        assert!(
            login[..10].iter().all(|s| *s == StatusCode::OK),
            "{login:?}"
        );
        assert_eq!(login[10], StatusCode::TOO_MANY_REQUESTS, "{login:?}");
        assert_eq!(login[11], StatusCode::TOO_MANY_REQUESTS, "{login:?}");

        // Each rule keeps its own limit: /api/register allows 5.
        let register = statuses!(app, "/api/register", 6);
        assert!(
            register[..5].iter().all(|s| *s == StatusCode::OK),
            "{register:?}"
        );
        assert_eq!(register[5], StatusCode::TOO_MANY_REQUESTS, "{register:?}");
    }

    /// Percent-encoding a letter of the path still reaches the login handler
    /// (actix routes on the decoded path), so it must not dodge the limit, and
    /// every spelling must share the one bucket (CASA 1.1.1).
    #[actix_web::test]
    async fn an_encoded_path_is_still_limited_in_the_same_bucket() {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(None::<Cache>))
                .wrap(RateLimitMiddleware)
                .route("/api/login", web::post().to(HttpResponse::Ok)),
        )
        .await;

        let peer = fresh_peer();
        let mut got = Vec::new();
        for i in 0..12 {
            // Alternate spellings so a per-spelling bucket would never fill.
            let uri = match i % 3 {
                0 => "/api/%6Cogin",
                1 => "/api/l%6Fgin",
                _ => "/%61pi/login",
            };
            let req = actix_test::TestRequest::post()
                .uri(uri)
                .peer_addr(peer)
                .to_request();
            got.push(actix_test::call_service(&app, req).await.status());
        }
        // The encoded spellings do route to the handler (that is the bypass)...
        assert!(got[..10].iter().all(|s| *s == StatusCode::OK), "{got:?}");
        // ...and are limited together like plain /api/login.
        assert_eq!(got[10], StatusCode::TOO_MANY_REQUESTS, "{got:?}");
        assert_eq!(got[11], StatusCode::TOO_MANY_REQUESTS, "{got:?}");
    }

    /// The two email-sending signup routes allow 5 per 10 minutes, each in its
    /// own bucket.
    #[actix_web::test]
    async fn email_sending_signup_routes_allow_five() {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(None::<Cache>))
                .wrap(RateLimitMiddleware)
                .route("/api/register-business", web::post().to(HttpResponse::Ok))
                .route("/api/resend-verification", web::post().to(HttpResponse::Ok)),
        )
        .await;
        for uri in ["/api/register-business", "/api/resend-verification"] {
            let got = statuses!(app, uri, 6);
            assert!(
                got[..5].iter().all(|s| *s == StatusCode::OK),
                "{uri}: {got:?}"
            );
            assert_eq!(got[5], StatusCode::TOO_MANY_REQUESTS, "{uri}: {got:?}");
        }
        let rule = auth_limit_rule("POST", "/api/resend-verification")
            .unwrap_or_else(|| panic!("no rule"));
        assert_eq!(rule.window_secs, 600);
    }

    /// One client being over the limit doesn't touch another.
    #[actix_web::test]
    async fn the_in_memory_limit_is_per_client() {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(None::<Cache>))
                .wrap(RateLimitMiddleware)
                .route("/api/register", web::post().to(HttpResponse::Ok)),
        )
        .await;
        let first = statuses!(app, "/api/register", 6);
        assert_eq!(first[5], StatusCode::TOO_MANY_REQUESTS, "{first:?}");
        let second = statuses!(app, "/api/register", 1);
        assert_eq!(second[0], StatusCode::OK, "{second:?}");
    }

    /// No cache registered at all used to answer 503. It is the same situation
    /// as no Redis, and gets the same treatment.
    #[actix_web::test]
    async fn a_missing_cache_registration_is_limited_not_refused() {
        let app = actix_test::init_service(
            App::new()
                .wrap(RateLimitMiddleware)
                .route("/api/forgot-password", web::post().to(HttpResponse::Ok)),
        )
        .await;
        // /api/forgot-password allows 5 per 15 minutes.
        let got = statuses!(app, "/api/forgot-password", 6);
        assert!(got[..5].iter().all(|s| *s == StatusCode::OK), "{got:?}");
        assert_eq!(got[5], StatusCode::TOO_MANY_REQUESTS, "{got:?}");
    }

    /// Routes without a rule are never counted, with or without Redis.
    #[actix_web::test]
    async fn unlimited_routes_stay_unlimited_without_redis() {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(None::<Cache>))
                .wrap(RateLimitMiddleware)
                .route("/api/notes", web::post().to(HttpResponse::Ok)),
        )
        .await;
        let got = statuses!(app, "/api/notes", 40);
        assert!(got.iter().all(|s| *s == StatusCode::OK), "{got:?}");
    }
}
