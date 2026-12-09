// Emailed password reset: the link is stored only as a hash, lives 10 minutes,
// works once, voids the user's other links, and removes the password-wrapped key
// (sealed under the old password) while keeping the recovery-phrase copy.
#[cfg(test)]
mod tests {
    use crate::routes::auth::{forgot_password, hash_reset_token, reset_password};
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::PgPool;

    macro_rules! app {
        ($pool:expr) => {
            actix_test::init_service(
                App::new().app_data(web::Data::new($pool.clone())).service(
                    web::scope("/api")
                        .service(forgot_password)
                        .service(reset_password),
                ),
            )
            .await
        };
    }

    macro_rules! post {
        ($app:expr, $uri:expr, $body:expr) => {{
            let req = actix_test::TestRequest::post()
                .uri($uri)
                .set_json($body)
                .to_request();
            actix_test::call_service(&$app, req).await.status()
        }};
    }

    async fn insert_token(pool: &PgPool, user_id: i32, raw: &str, ttl: &str) {
        sqlx::query(&format!(
            "INSERT INTO password_reset_tokens (user_id, token, expires_at) \
             VALUES ($1, $2, NOW() + INTERVAL '{ttl}')"
        ))
        .bind(user_id)
        .bind(hash_reset_token(raw))
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("insert token: {e}"));
    }

    fn new_password() -> serde_json::Value {
        serde_json::json!("a-new-long-password-123")
    }

    async fn cleanup(pool: &PgPool, id: i32) {
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }

    #[test]
    fn stored_hash_is_not_the_token() {
        let h = hash_reset_token("abc");
        assert_eq!(h.len(), 64);
        assert_ne!(h, "abc");
        assert_eq!(h, hash_reset_token("abc"));
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn link_works_once() {
        let pool = test_pool().await;
        let _ = jwt_for(0, "env@example.com");
        let app = app!(pool);
        let id = insert_local_user(&pool, &random_email(), "old-pass").await;
        let raw = format!("tok-{}", random_email());
        insert_token(&pool, id, &raw, "10 minutes").await;

        let body = serde_json::json!({ "token": raw, "new_password": new_password() });
        assert_eq!(post!(app, "/api/reset-password", &body), StatusCode::OK);
        assert_eq!(
            post!(app, "/api/reset-password", &body),
            StatusCode::BAD_REQUEST
        );

        cleanup(&pool, id).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn expired_link_is_refused() {
        let pool = test_pool().await;
        let _ = jwt_for(0, "env@example.com");
        let app = app!(pool);
        let id = insert_local_user(&pool, &random_email(), "old-pass").await;
        let raw = format!("tok-{}", random_email());
        insert_token(&pool, id, &raw, "-1 minute").await;

        let body = serde_json::json!({ "token": raw, "new_password": new_password() });
        assert_eq!(
            post!(app, "/api/reset-password", &body),
            StatusCode::BAD_REQUEST
        );

        cleanup(&pool, id).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn the_stored_value_is_not_a_working_link() {
        let pool = test_pool().await;
        let _ = jwt_for(0, "env@example.com");
        let app = app!(pool);
        let id = insert_local_user(&pool, &random_email(), "old-pass").await;
        let raw = format!("tok-{}", random_email());
        insert_token(&pool, id, &raw, "10 minutes").await;

        // Someone who can read the table gets only the hash, which is refused.
        let body =
            serde_json::json!({ "token": hash_reset_token(&raw), "new_password": new_password() });
        assert_eq!(
            post!(app, "/api/reset-password", &body),
            StatusCode::BAD_REQUEST
        );

        cleanup(&pool, id).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_reset_voids_the_other_links() {
        let pool = test_pool().await;
        let _ = jwt_for(0, "env@example.com");
        let app = app!(pool);
        let id = insert_local_user(&pool, &random_email(), "old-pass").await;
        let first = format!("tok-a-{}", random_email());
        let second = format!("tok-b-{}", random_email());
        insert_token(&pool, id, &first, "10 minutes").await;
        insert_token(&pool, id, &second, "10 minutes").await;

        let use_first = serde_json::json!({ "token": first, "new_password": new_password() });
        assert_eq!(
            post!(app, "/api/reset-password", &use_first),
            StatusCode::OK
        );
        let use_second = serde_json::json!({ "token": second, "new_password": new_password() });
        assert_eq!(
            post!(app, "/api/reset-password", &use_second),
            StatusCode::BAD_REQUEST
        );

        cleanup(&pool, id).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn reset_drops_the_password_wrap_and_keeps_the_phrase_copy() {
        let pool = test_pool().await;
        let _ = jwt_for(0, "env@example.com");
        let app = app!(pool);
        let id = insert_local_user(&pool, &random_email(), "old-pass").await;
        sqlx::query(
            "INSERT INTO member_login_wrapped_keys (user_id, iv, ct, salt, iterations) \
             VALUES ($1, 'iv', 'ct', 'salt', 600000)",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert login wrap: {e}"));
        sqlx::query(
            "INSERT INTO user_wrapped_keys (user_id, v, iv, pub_key, ct) \
             VALUES ($1, 1, 'iv', 'pub', 'ct')",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert envelope: {e}"));
        let raw = format!("tok-{}", random_email());
        insert_token(&pool, id, &raw, "10 minutes").await;

        let body = serde_json::json!({ "token": raw, "new_password": new_password() });
        assert_eq!(post!(app, "/api/reset-password", &body), StatusCode::OK);

        let count = |sql: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>(sql)
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap_or_else(|e| panic!("count: {e}"))
            }
        };
        assert_eq!(
            count("SELECT COUNT(*) FROM member_login_wrapped_keys WHERE user_id = $1").await,
            0
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM user_wrapped_keys WHERE user_id = $1").await,
            1
        );

        cleanup(&pool, id).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn forgot_stores_a_ten_minute_hash() {
        let pool = test_pool().await;
        let _ = jwt_for(0, "env@example.com");
        let app = app!(pool);
        let email = random_email();
        let id = insert_local_user(&pool, &email, "old-pass").await;

        // 200 whether or not SMTP is configured in the test environment.
        let body = serde_json::json!({ "email": email });
        assert_eq!(post!(app, "/api/forgot-password", &body), StatusCode::OK);

        let (token, secs_left): (String, f64) = sqlx::query_as(
            "SELECT token, EXTRACT(EPOCH FROM (expires_at - NOW()))::float8 \
             FROM password_reset_tokens WHERE user_id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("read token: {e}"));
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            secs_left > 0.0 && secs_left <= 600.0,
            "ttl was {secs_left}s"
        );

        cleanup(&pool, id).await;
    }
}
