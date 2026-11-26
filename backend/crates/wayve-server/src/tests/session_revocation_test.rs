// Session revocation (CASA 2.2.1, 2.2.2, 2.2.3): a session JWT stops working
// before its `exp` once it is revoked, for one session (logout, the old token of
// a mode switch) or for all of a user's sessions (sign out everywhere, password
// reset, deprovisioning). The middleware marks the revoked token and
// `get_user_id_from_request` then treats the request as signed out.
#[cfg(test)]
mod tests {
    use crate::middleware::session_revocation::SessionRevocationMiddleware;
    use crate::routes::auth::{logout, logout_all, switch_session_mode};
    use crate::session_revocation::{is_revoked_by, revoke_all_sessions};
    use crate::test_support::{insert_local_user, jwt_for_mode, random_email, test_pool};
    use actix_web::{App, HttpRequest, HttpResponse, http::StatusCode, test as actix_test, web};
    use chrono::{TimeZone, Utc};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde::Deserialize;
    use sqlx::PgPool;
    use wayve_security::jwt::{
        Claims, SessionMode, decode_jwt, get_user_id_from_request, user_id_from_query_token,
    };

    /// A session token issued `age_secs` ago, with the given `jti` (`None` for a
    /// token minted before revocation existed, which also has no `iat`). The
    /// `jti` is suffixed with the user id ([`jti`]): `revoked_sessions` outlives
    /// a test run, so a fixed id would already be revoked on the next run.
    fn token_issued(user_id: i32, email: &str, age_secs: i64, jti: Option<&str>) -> String {
        // Sets JWT_SECRET when the environment has none.
        let _ = jwt_for_mode(user_id, email, SessionMode::Normal);
        let now = Utc::now().timestamp();
        let claims = Claims {
            sub: user_id,
            email: email.to_string(),
            account_type: "personal".to_string(),
            mode: SessionMode::Normal,
            exp: (now + 3600) as usize,
            iat: if jti.is_some() {
                (now - age_secs) as usize
            } else {
                0
            },
            jti: jti.map(|name| self::jti(name, user_id)),
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(wayve_security::config::jwt_secret().as_bytes()),
        )
        .unwrap_or_else(|e| panic!("encode test token: {e}"))
    }

    fn jti(name: &str, user_id: i32) -> String {
        format!("{name}-{user_id}")
    }

    async fn whoami(req: HttpRequest) -> HttpResponse {
        match get_user_id_from_request(&req) {
            Some(id) => HttpResponse::Ok().body(id.to_string()),
            None => HttpResponse::Unauthorized().finish(),
        }
    }

    #[derive(Deserialize)]
    struct TokenQuery {
        token: String,
    }

    async fn ws_probe(req: HttpRequest, query: web::Query<TokenQuery>) -> HttpResponse {
        match user_id_from_query_token(&req, &query.token) {
            Some(id) => HttpResponse::Ok().body(id.to_string()),
            None => HttpResponse::Unauthorized().finish(),
        }
    }

    macro_rules! app {
        ($pool:expr) => {
            actix_test::init_service(
                App::new()
                    .wrap(SessionRevocationMiddleware)
                    .app_data(web::Data::new($pool.clone()))
                    .route("/whoami", web::get().to(whoami))
                    .route("/ws/probe", web::get().to(ws_probe))
                    .service(logout)
                    .service(logout_all)
                    .service(switch_session_mode),
            )
            .await
        };
    }

    macro_rules! status_of {
        ($app:expr, $token:expr) => {
            actix_test::call_service(
                &$app,
                actix_test::TestRequest::get()
                    .uri("/whoami")
                    .insert_header(("Authorization", format!("Bearer {}", $token)))
                    .to_request(),
            )
            .await
            .status()
        };
    }

    async fn new_user(pool: &PgPool) -> (i32, String) {
        let email = random_email();
        let id = insert_local_user(pool, &email, "password123").await;
        (id, email)
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn revoke_all_signs_out_every_earlier_session() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;

        let phone = token_issued(user_id, &email, 60, Some("phone"));
        let laptop = token_issued(user_id, &email, 30, Some("laptop"));
        let legacy = token_issued(user_id, &email, 0, None);
        assert_eq!(status_of!(app, phone), StatusCode::OK);
        assert_eq!(status_of!(app, legacy), StatusCode::OK);

        revoke_all_sessions(&pool, user_id, None)
            .await
            .unwrap_or_else(|e| panic!("revoke all: {e}"));

        assert_eq!(status_of!(app, phone), StatusCode::UNAUTHORIZED);
        assert_eq!(status_of!(app, laptop), StatusCode::UNAUTHORIZED);
        assert_eq!(
            status_of!(app, legacy),
            StatusCode::UNAUTHORIZED,
            "a token from before revocation existed ends too"
        );

        // Signing in again afterwards works.
        let fresh = jwt_for_mode(user_id, &email, SessionMode::Normal);
        assert_eq!(status_of!(app, fresh), StatusCode::OK);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn the_session_that_changed_the_password_stays_signed_in() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;

        let this_device = token_issued(user_id, &email, 60, Some("this-device"));
        let other_device = token_issued(user_id, &email, 60, Some("other-device"));

        revoke_all_sessions(&pool, user_id, Some(&jti("this-device", user_id)))
            .await
            .unwrap_or_else(|e| panic!("revoke all: {e}"));

        assert_eq!(status_of!(app, this_device), StatusCode::OK);
        assert_eq!(status_of!(app, other_device), StatusCode::UNAUTHORIZED);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn logout_ends_only_that_session() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;

        let tab = jwt_for_mode(user_id, &email, SessionMode::Normal);
        let phone = jwt_for_mode(user_id, &email, SessionMode::Normal);

        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/logout")
                .insert_header(("Authorization", format!("Bearer {tab}")))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        assert_eq!(
            status_of!(app, tab),
            StatusCode::UNAUTHORIZED,
            "a logged-out token is dead even if a copy is still held"
        );
        assert_eq!(
            status_of!(app, phone),
            StatusCode::OK,
            "other sessions stay"
        );
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn sign_out_everywhere_ends_every_session_including_this_one() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;

        let tab = token_issued(user_id, &email, 30, Some("tab"));
        let phone = token_issued(user_id, &email, 30, Some("phone"));

        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/logout-all")
                .insert_header(("Authorization", format!("Bearer {tab}")))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        assert_eq!(status_of!(app, tab), StatusCode::UNAUTHORIZED);
        assert_eq!(status_of!(app, phone), StatusCode::UNAUTHORIZED);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn sign_out_everywhere_needs_a_session() {
        let pool = test_pool().await;
        let app = app!(pool);

        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/logout-all")
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_deleted_users_token_is_signed_out() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;
        let token = jwt_for_mode(user_id, &email, SessionMode::Normal);

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("delete user: {e}"));

        assert_eq!(status_of!(app, token), StatusCode::UNAUTHORIZED);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_mode_switch_keeps_the_expiry_and_ends_the_old_token() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;

        let old = token_issued(user_id, &email, 30, Some("before-switch"));
        let old_exp = decode_jwt(&old)
            .unwrap_or_else(|| panic!("decode old token"))
            .exp;

        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/session/mode")
                .insert_header(("Authorization", format!("Bearer {old}")))
                .set_json(serde_json::json!({ "mode": "normal" }))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = actix_test::read_body_json(resp).await;
        let new = body["token"]
            .as_str()
            .unwrap_or_else(|| panic!("no token in {body}"))
            .to_string();

        let new_claims = decode_jwt(&new).unwrap_or_else(|| panic!("decode new token"));
        assert_eq!(
            new_claims.exp, old_exp,
            "a switch must not extend the session past the original expiry"
        );
        assert_eq!(status_of!(app, old), StatusCode::UNAUTHORIZED);
        assert_eq!(status_of!(app, new), StatusCode::OK);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_revoked_websocket_query_token_is_refused() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;
        let token = token_issued(user_id, &email, 30, Some("ws"));

        let probe = |token: String| {
            actix_test::TestRequest::get()
                .uri(&format!("/ws/probe?token={token}"))
                .to_request()
        };
        let resp = actix_test::call_service(&app, probe(token.clone())).await;
        assert_eq!(resp.status(), StatusCode::OK);

        revoke_all_sessions(&pool, user_id, None)
            .await
            .unwrap_or_else(|e| panic!("revoke all: {e}"));

        let resp = actix_test::call_service(&app, probe(token.clone())).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // An encoded spelling of the path routes to the same handler and must
        // be checked the same way.
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri(&format!("/%77s/probe?token={token}"))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // ApiKeyMiddleware treats an X-API-KEY value it can't read as absent, so
    // the revocation check must not skip a request just for having the header.
    #[actix_web::test]
    #[serial_test::serial]
    async fn an_unreadable_api_key_header_does_not_skip_the_check() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (user_id, email) = new_user(&pool).await;
        let token = token_issued(user_id, &email, 30, Some("stolen"));

        revoke_all_sessions(&pool, user_id, None)
            .await
            .unwrap_or_else(|e| panic!("revoke all: {e}"));

        let junk = actix_web::http::header::HeaderValue::from_bytes(b"\xff\xfe")
            .unwrap_or_else(|e| panic!("header value: {e}"));
        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/whoami")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .insert_header(("X-API-KEY", junk))
                .to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn a_session_close_reaches_only_that_sessions_sockets() {
        use crate::session_revocation::close_applies;
        // Sign out everywhere closes every socket, old tokens' included.
        assert!(close_applies(Some("a"), None));
        assert!(close_applies(None, None));
        // Logging out one session closes only the sockets opened with it.
        assert!(close_applies(Some("a"), Some("a")));
        assert!(!close_applies(Some("b"), Some("a")));
        assert!(!close_applies(None, Some("a")));
    }

    fn claims(iat: i64, jti: Option<&str>) -> Claims {
        Claims {
            sub: 1,
            email: "a@example.com".to_string(),
            account_type: "personal".to_string(),
            mode: SessionMode::Normal,
            exp: (iat + 3600) as usize,
            iat: iat as usize,
            jti: jti.map(str::to_string),
        }
    }

    #[test]
    fn revocation_rules() {
        let cutoff = Utc
            .timestamp_opt(1_000_000, 0)
            .single()
            .unwrap_or_else(|| panic!("timestamp"));

        // Nothing revoked.
        assert!(!is_revoked_by(&claims(10, Some("a")), None, None, false));
        // Logged out.
        assert!(is_revoked_by(&claims(10, Some("a")), None, None, true));
        // Issued before a revoke-all.
        assert!(is_revoked_by(
            &claims(999_999, Some("a")),
            Some(cutoff),
            None,
            false
        ));
        // Issued in the same second as the revoke-all, or after: kept.
        assert!(!is_revoked_by(
            &claims(1_000_000, Some("a")),
            Some(cutoff),
            None,
            false
        ));
        assert!(!is_revoked_by(
            &claims(1_000_001, Some("a")),
            Some(cutoff),
            None,
            false
        ));
        // The session that asked for the revoke-all is spared, and only it.
        assert!(!is_revoked_by(
            &claims(10, Some("keep")),
            Some(cutoff),
            Some("keep"),
            false
        ));
        assert!(is_revoked_by(
            &claims(10, Some("other")),
            Some(cutoff),
            Some("keep"),
            false
        ));
        assert!(is_revoked_by(
            &claims(0, None),
            Some(cutoff),
            Some("keep"),
            false
        ));
        // ...unless it logged out on its own.
        assert!(is_revoked_by(
            &claims(10, Some("keep")),
            Some(cutoff),
            Some("keep"),
            true
        ));
    }
}
