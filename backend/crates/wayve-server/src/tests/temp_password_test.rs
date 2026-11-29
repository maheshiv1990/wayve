// Temporary passwords (CASA 1.1.2): a password an admin set expires, and until
// the user replaces it their session can do nothing but change it.
#[cfg(test)]
mod tests {
    use crate::email::handler::get_me;
    use crate::middleware::session_revocation::SessionRevocationMiddleware;
    use crate::routes::auth::{login, logout};
    use crate::routes::user::{change_password, get_profile};
    use crate::temp_password;
    use crate::test_support::{delete_user, insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use serde_json::{Value, json};
    use sqlx::PgPool;

    const TEMP: &str = "temp-pass-12345";
    const CHOSEN: &str = "my-own-pass-67890";

    macro_rules! app {
        ($pool:expr) => {
            actix_test::init_service(
                App::new()
                    .app_data(web::Data::new($pool.clone()))
                    .wrap(SessionRevocationMiddleware)
                    .service(
                        web::scope("/api")
                            .service(login)
                            .service(logout)
                            .service(get_me)
                            .service(get_profile)
                            .service(change_password),
                    ),
            )
            .await
        };
    }

    fn bearer(id: i32, email: &str) -> (&'static str, String) {
        ("Authorization", format!("Bearer {}", jwt_for(id, email)))
    }

    /// A local user whose password was just set by an admin.
    async fn user_with_temp_password(pool: &PgPool) -> (i32, String) {
        let email = random_email();
        let id = insert_local_user(pool, &email, TEMP).await;
        temp_password::mark(pool, id)
            .await
            .unwrap_or_else(|e| panic!("mark temp password: {e}"));
        (id, email)
    }

    async fn expire(pool: &PgPool, id: i32) {
        sqlx::query(
            "UPDATE users SET temp_password_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
        )
        .bind(id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("expire temp password: {e}"));
    }

    async fn flags(pool: &PgPool, id: i32) -> (bool, bool) {
        sqlx::query_as(
            "SELECT password_change_required, temp_password_expires_at IS NOT NULL
               FROM users WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("read flags: {e}"))
    }

    #[actix_web::test]
    async fn restricted_session_can_only_change_the_password() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (id, email) = user_with_temp_password(&pool).await;

        // Signing in works and says what must happen next.
        let req = actix_test::TestRequest::post()
            .uri("/api/login")
            .set_json(json!({ "email": email, "password": TEMP }))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = actix_test::read_body_json(resp).await;
        assert_eq!(body["password_change_required"], true);

        // Any other endpoint is refused, whatever handler it would reach.
        for uri in ["/api/profile", "/api/does-not-exist", "/api//me"] {
            let req = actix_test::TestRequest::get()
                .uri(uri)
                .insert_header(bearer(id, &email))
                .to_request();
            let resp = actix_test::call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
            let body: Value = actix_test::read_body_json(resp).await;
            assert_eq!(body["error"], "password_change_required", "{uri}");
        }

        // The restriction also holds for a token passed as `?token=`.
        let req = actix_test::TestRequest::get()
            .uri(&format!("/api/profile?token={}", jwt_for(id, &email)))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );

        // /api/me still answers, so the client can show the change screen.
        let req = actix_test::TestRequest::get()
            .uri("/api/me")
            .insert_header(bearer(id, &email))
            .to_request();
        let body: Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(body["password_change_required"], true);

        // Changing the password needs the temporary one, and lifts the hold.
        let req = actix_test::TestRequest::post()
            .uri("/api/profile/password")
            .insert_header(bearer(id, &email))
            .set_json(json!({ "current_password": "wrong-password-0", "new_password": CHOSEN }))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(flags(&pool, id).await, (true, true));

        let req = actix_test::TestRequest::post()
            .uri("/api/profile/password")
            .insert_header(bearer(id, &email))
            .set_json(json!({ "current_password": TEMP, "new_password": CHOSEN }))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::OK
        );
        assert_eq!(flags(&pool, id).await, (false, false));

        // A new sign-in with the chosen password is an ordinary session.
        let req = actix_test::TestRequest::post()
            .uri("/api/login")
            .set_json(json!({ "email": email, "password": CHOSEN }))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = actix_test::read_body_json(resp).await;
        assert!(body.get("password_change_required").is_none());
        let token = body["token"].as_str().unwrap_or_default().to_string();

        let req = actix_test::TestRequest::get()
            .uri("/api/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::OK
        );
        let req = actix_test::TestRequest::get()
            .uri("/api/me")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let body: Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(body["password_change_required"], false);

        delete_user(&pool, id).await;
    }

    #[actix_web::test]
    async fn expired_temporary_password_no_longer_works() {
        let pool = test_pool().await;
        let app = app!(pool);
        let (id, email) = user_with_temp_password(&pool).await;
        expire(&pool, id).await;

        // It doesn't sign in.
        let req = actix_test::TestRequest::post()
            .uri("/api/login")
            .set_json(json!({ "email": email, "password": TEMP }))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value = actix_test::read_body_json(resp).await;
        assert_eq!(body["error"], "temporary_password_expired");
        assert!(body.get("token").is_none());

        // A wrong password learns nothing about the expiry.
        let req = actix_test::TestRequest::post()
            .uri("/api/login")
            .set_json(json!({ "email": email, "password": "wrong-password-0" }))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::UNAUTHORIZED
        );

        // A session opened before the expiry can't trade it for a real one.
        let req = actix_test::TestRequest::post()
            .uri("/api/profile/password")
            .insert_header(bearer(id, &email))
            .set_json(json!({ "current_password": TEMP, "new_password": CHOSEN }))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value = actix_test::read_body_json(resp).await;
        assert_eq!(body["error"], "temporary_password_expired");
        assert_eq!(flags(&pool, id).await, (true, true));

        delete_user(&pool, id).await;
    }

    #[actix_web::test]
    async fn ordinary_accounts_are_untouched() {
        let pool = test_pool().await;
        let app = app!(pool);
        let email = random_email();
        let id = insert_local_user(&pool, &email, CHOSEN).await;
        assert_eq!(flags(&pool, id).await, (false, false));

        let req = actix_test::TestRequest::get()
            .uri("/api/profile")
            .insert_header(bearer(id, &email))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::OK
        );

        delete_user(&pool, id).await;
    }
}
