// TOTP second factor for admin mode (CASA 3.3.1): an owner can't enter admin
// mode without enrolling and presenting a code, codes are single-use, recovery
// codes work once, wrong codes lock the factor, and enrolment needs a recent
// sign-in.
#[cfg(test)]
mod tests {
    use crate::routes::auth::switch_session_mode;
    use crate::routes::mfa::{
        MAX_FAILED_ATTEMPTS, mfa_status, totp_activate, totp_disable, totp_setup,
    };
    use crate::test_support::{insert_local_user, jwt_for_mode, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use wayve_security::jwt::{Claims, SessionMode, decode_jwt};
    use wayve_security::totp;

    const HEX64_TEST_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn ensure_aes_key() {
        unsafe {
            if std::env::var("AES_KEY").is_err() {
                std::env::set_var("AES_KEY", HEX64_TEST_KEY);
            }
        }
    }

    async fn make_platform_owner(pool: &PgPool, email: &str) -> i32 {
        let id = insert_local_user(pool, email, "password123").await;
        sqlx::query("UPDATE users SET account_type = 'platform_admin' WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("set platform_admin: {e}"));
        sqlx::query(
            "INSERT INTO platform_members (user_id, role) VALUES ($1, 'owner') \
             ON CONFLICT (user_id) DO UPDATE SET role = EXCLUDED.role, updated_at = NOW()",
        )
        .bind(id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("set platform owner: {e}"));
        id
    }

    // `init_service`'s request type (actix_http::Request) isn't nameable from
    // here, so the app and the helpers that call it are macros.
    macro_rules! app {
        ($pool:expr) => {
            actix_test::init_service(
                App::new()
                    .app_data(web::Data::new($pool.clone()))
                    .service(switch_session_mode)
                    .service(mfa_status)
                    .service(totp_setup)
                    .service(totp_activate)
                    .service(totp_disable),
            )
            .await
        };
    }

    macro_rules! post {
        ($app:expr, $token:expr, $uri:expr, $body:expr $(,)?) => {{
            let resp = actix_test::call_service(
                $app,
                actix_test::TestRequest::post()
                    .uri($uri)
                    .insert_header(("Authorization", format!("Bearer {}", $token)))
                    .set_json($body)
                    .to_request(),
            )
            .await;
            let status = resp.status();
            let bytes = actix_test::read_body(resp).await;
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, body)
        }};
    }

    fn current_code(secret_base32: &str, offset_steps: i64) -> String {
        let secret = totp::base32_decode(secret_base32)
            .unwrap_or_else(|| panic!("setup returned a non-base32 secret"));
        let step = totp::step_at(chrono::Utc::now().timestamp()) + offset_steps;
        totp::code_at_step(&secret, step).unwrap_or_else(|| panic!("code_at_step failed"))
    }

    /// A code for the current step that the given one isn't.
    fn wrong_code(right: &str) -> String {
        if right == "000000" {
            "111111"
        } else {
            "000000"
        }
        .to_string()
    }

    /// Enrol the token's user and return (secret, recovery codes).
    macro_rules! enrol {
        ($app:expr, $token:expr) => {{
        let app = $app;
        let token = $token;
        let (status, setup) = post!(app, token, "/mfa/totp/setup", json!({}));
        assert_eq!(status, StatusCode::OK, "setup: {setup}");
        let secret = setup["secret"].as_str().unwrap_or_default().to_string();
        assert!(setup["otpauth_uri"]
            .as_str()
            .unwrap_or_default()
            .starts_with("otpauth://totp/Hadal:"));
        assert!(setup["qr_svg"].as_str().unwrap_or_default().contains("<svg"));

        // Activate with the previous step's code, so the current step is still
        // free for the admin-mode check that follows.
        let (status, activated) = post!(
            app,
            token,
            "/mfa/totp/activate",
            json!({ "code": current_code(&secret, -1) }),
        );
        assert_eq!(status, StatusCode::OK, "activate: {activated}");
        let codes: Vec<String> = activated["recovery_codes"]
            .as_array()
            .unwrap_or_else(|| panic!("no recovery codes: {activated}"))
            .iter()
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        assert_eq!(codes.len(), totp::RECOVERY_CODE_COUNT);
        (secret, codes)
        }};
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn owner_needs_enrolment_then_a_code_to_enter_admin_mode() {
        ensure_aes_key();
        let pool = test_pool().await;
        let email = random_email();
        let owner_id = make_platform_owner(&pool, &email).await;
        let app = app!(pool);
        let token = jwt_for_mode(owner_id, &email, SessionMode::Normal);

        // Not enrolled: admin mode is refused, with a pointer to enrol.
        let (status, body) = post!(&app, &token, "/session/mode", json!({ "mode": "admin" }));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "mfa_enrollment_required");

        let (secret, _codes) = enrol!(&app, &token);

        // Enrolled but no code: asked for one.
        let (status, body) = post!(&app, &token, "/session/mode", json!({ "mode": "admin" }));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "mfa_required");

        // Wrong code.
        let right = current_code(&secret, 0);
        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": wrong_code(&right) }),
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "mfa_invalid");

        // Right code: an admin-mode token.
        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": right }),
        );
        assert_eq!(status, StatusCode::OK, "{body}");
        let claims = decode_jwt(body["token"].as_str().unwrap_or_default())
            .unwrap_or_else(|| panic!("invalid token"));
        assert_eq!(claims.mode, SessionMode::Admin);

        // The same code again is a replay.
        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": right }),
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "mfa_invalid");

        // Leaving admin mode needs nothing.
        let (status, _) = post!(&app, &token, "/session/mode", json!({ "mode": "normal" }));
        assert_eq!(status, StatusCode::OK);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn activation_can_open_admin_mode_for_an_owner_only() {
        ensure_aes_key();
        let pool = test_pool().await;
        let app = app!(pool);
        for owner in [true, false] {
            let email = random_email();
            let user_id = if owner {
                make_platform_owner(&pool, &email).await
            } else {
                insert_local_user(&pool, &email, "password123").await
            };
            let token = jwt_for_mode(user_id, &email, SessionMode::Normal);
            let (_, setup) = post!(&app, &token, "/mfa/totp/setup", json!({}));
            let secret = setup["secret"].as_str().unwrap_or_default().to_string();
            let (status, body) = post!(
                &app,
                &token,
                "/mfa/totp/activate",
                json!({ "code": current_code(&secret, 0), "enter_admin": true }),
            );
            assert_eq!(status, StatusCode::OK, "{body}");
            if owner {
                let claims = decode_jwt(body["token"].as_str().unwrap_or_default())
                    .unwrap_or_else(|| panic!("owner got no admin token: {body}"));
                assert_eq!(claims.mode, SessionMode::Admin);
            } else {
                assert!(body.get("token").is_none(), "non-owner got a token: {body}");
            }
        }
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn recovery_codes_work_once() {
        ensure_aes_key();
        let pool = test_pool().await;
        let email = random_email();
        let owner_id = make_platform_owner(&pool, &email).await;
        let app = app!(pool);
        let token = jwt_for_mode(owner_id, &email, SessionMode::Normal);
        let (_secret, codes) = enrol!(&app, &token);

        let typed = codes[0].to_uppercase().replace('-', " ");
        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": typed }),
        );
        assert_eq!(status, StatusCode::OK, "{body}");

        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": codes[0] }),
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "mfa_invalid");

        let resp = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/mfa/status")
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_request(),
        )
        .await;
        let status: Value = actix_test::read_body_json(resp).await;
        assert_eq!(status["enabled"], true);
        assert_eq!(status["admin_eligible"], true);
        assert_eq!(
            status["recovery_codes_remaining"],
            (totp::RECOVERY_CODE_COUNT - 1) as i64
        );
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn wrong_codes_lock_the_factor_even_for_a_right_code() {
        ensure_aes_key();
        let pool = test_pool().await;
        let email = random_email();
        let owner_id = make_platform_owner(&pool, &email).await;
        let app = app!(pool);
        let token = jwt_for_mode(owner_id, &email, SessionMode::Normal);
        let (secret, _codes) = enrol!(&app, &token);

        let right = current_code(&secret, 0);
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let (status, _) = post!(
                &app,
                &token,
                "/session/mode",
                json!({ "mode": "admin", "code": wrong_code(&right) }),
            );
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": right }),
        );
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body["error"], "mfa_locked");

        // Once the first lock ends, the next one lasts twice as long.
        sqlx::query(
            "UPDATE user_totp SET locked_until = NOW() - INTERVAL '1 second' WHERE user_id = $1",
        )
        .bind(owner_id)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("expire lock: {e}"));
        for _ in 0..MAX_FAILED_ATTEMPTS {
            let _ = post!(
                &app,
                &token,
                "/session/mode",
                json!({ "mode": "admin", "code": wrong_code(&right) }),
            );
        }
        let minutes_left: f64 = sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM locked_until - NOW())::float8 / 60 FROM user_totp WHERE user_id = $1",
        )
        .bind(owner_id)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("read lock: {e}"));
        assert!(
            minutes_left > 29.0 && minutes_left <= 30.0,
            "second lock {minutes_left} min"
        );
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn non_owners_cannot_enter_admin_even_with_a_code() {
        ensure_aes_key();
        let pool = test_pool().await;
        let email = random_email();
        let user_id = insert_local_user(&pool, &email, "password123").await;
        let app = app!(pool);
        let token = jwt_for_mode(user_id, &email, SessionMode::Normal);
        let (secret, _codes) = enrol!(&app, &token);

        let (status, body) = post!(
            &app,
            &token,
            "/session/mode",
            json!({ "mode": "admin", "code": current_code(&secret, 0) }),
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["message"], "Not eligible for admin mode");
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn setup_needs_a_recent_sign_in() {
        ensure_aes_key();
        let pool = test_pool().await;
        let email = random_email();
        let owner_id = make_platform_owner(&pool, &email).await;
        let app = app!(pool);

        // A token issued an hour ago (minted directly, as jwt_for_mode is fresh).
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = Claims {
            sub: owner_id,
            email: email.clone(),
            account_type: "platform_admin".to_string(),
            mode: SessionMode::Normal,
            exp: now + 3600,
            iat: now - 3600,
        };
        let _ = jwt_for_mode(owner_id, &email, SessionMode::Normal); // sets JWT_SECRET
        let stale = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(
                wayve_security::config::jwt_secret().as_bytes(),
            ),
        )
        .unwrap_or_else(|e| panic!("encode: {e}"));

        let (status, body) = post!(&app, &stale, "/mfa/totp/setup", json!({}));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "reauth_required");
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn disable_needs_a_code_and_drops_to_normal_mode() {
        ensure_aes_key();
        let pool = test_pool().await;
        let email = random_email();
        let owner_id = make_platform_owner(&pool, &email).await;
        let app = app!(pool);
        let token = jwt_for_mode(owner_id, &email, SessionMode::Normal);
        let (secret, _codes) = enrol!(&app, &token);

        let right = current_code(&secret, 0);
        let (status, _) = post!(
            &app,
            &token,
            "/mfa/totp/disable",
            json!({ "code": wrong_code(&right) }),
        );
        assert_eq!(status, StatusCode::FORBIDDEN);

        let (status, body) = post!(&app, &token, "/mfa/totp/disable", json!({ "code": right }));
        assert_eq!(status, StatusCode::OK, "{body}");
        let claims = decode_jwt(body["token"].as_str().unwrap_or_default())
            .unwrap_or_else(|| panic!("invalid token"));
        assert_eq!(claims.mode, SessionMode::Normal);

        let (status, body) = post!(&app, &token, "/session/mode", json!({ "mode": "admin" }));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "mfa_enrollment_required");
    }
}
