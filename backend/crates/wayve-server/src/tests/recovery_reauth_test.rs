// CASA 2.4.1: whoever controls the recovery envelope can reset the password
// through the unauthenticated POST /auth/recover-with-mnemonic. So a session
// alone may create the FIRST envelope (signup), but replacing or deleting one
// already on file needs the current password. Without this, a stolen session
// was a permanent account takeover that also destroyed the owner's phrase.
#[cfg(test)]
mod tests {
    use crate::routes::recovery::{delete_wrapped_key, put_wrapped_key};
    use crate::test_support::{
        insert_google_user, insert_local_user, jwt_for, random_email, test_pool,
    };
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::PgPool;

    const PASSWORD: &str = "password123";

    fn envelope(ct: &str) -> serde_json::Value {
        serde_json::json!({ "v": 1, "iv": "aXYxMjM0NTY3ODkw", "pub": "pub", "ct": ct })
    }

    async fn stored_ct(pool: &PgPool, user_id: i32) -> Option<String> {
        sqlx::query_scalar("SELECT ct FROM user_wrapped_keys WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(pool)
            .await
            .unwrap_or_else(|e| panic!("read envelope: {e}"))
    }

    async fn call(
        pool: &PgPool,
        method: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(put_wrapped_key)
                .service(delete_wrapped_key),
        )
        .await;
        let req = match method {
            "PUT" => actix_test::TestRequest::put(),
            _ => actix_test::TestRequest::delete(),
        }
        .uri("/me/wrapped-key")
        .insert_header(("Authorization", format!("Bearer {token}")));
        let req = match body {
            Some(b) => req.set_json(b),
            None => req,
        }
        .to_request();
        let resp = actix_test::call_service(&app, req).await;
        let status = resp.status();
        let bytes = actix_test::read_body(resp).await;
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    fn with_proof(mut env: serde_json::Value, password: &str) -> serde_json::Value {
        env["current_password"] = serde_json::Value::String(password.into());
        env
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn first_envelope_needs_only_the_session() {
        let pool = test_pool().await;
        let email = random_email();
        let id = insert_local_user(&pool, &email, PASSWORD).await;
        let token = jwt_for(id, &email);

        let (status, _) = call(&pool, "PUT", &token, Some(envelope("first"))).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_ct(&pool, id).await.as_deref(), Some("first"));
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn replacing_an_envelope_requires_the_current_password() {
        let pool = test_pool().await;
        let email = random_email();
        let id = insert_local_user(&pool, &email, PASSWORD).await;
        let token = jwt_for(id, &email);
        call(&pool, "PUT", &token, Some(envelope("owner"))).await;

        // A stolen session alone cannot swap in the attacker's envelope.
        let (status, body) = call(&pool, "PUT", &token, Some(envelope("attacker"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["code"], "reauth_required");
        let (status, _) = call(
            &pool,
            "PUT",
            &token,
            Some(with_proof(envelope("attacker"), "wrong-password")),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(stored_ct(&pool, id).await.as_deref(), Some("owner"));

        // The owner, who knows the password, can rotate it.
        let (status, _) = call(
            &pool,
            "PUT",
            &token,
            Some(with_proof(envelope("rotated"), PASSWORD)),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_ct(&pool, id).await.as_deref(), Some("rotated"));
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn deleting_an_envelope_requires_the_current_password() {
        let pool = test_pool().await;
        let email = random_email();
        let id = insert_local_user(&pool, &email, PASSWORD).await;
        let token = jwt_for(id, &email);
        call(&pool, "PUT", &token, Some(envelope("owner"))).await;

        let (status, _) = call(&pool, "DELETE", &token, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(stored_ct(&pool, id).await.as_deref(), Some("owner"));

        let (status, _) = call(
            &pool,
            "DELETE",
            &token,
            Some(serde_json::json!({ "current_password": PASSWORD })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(stored_ct(&pool, id).await, None);
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn an_account_without_a_password_cannot_replace_its_envelope() {
        let pool = test_pool().await;
        let email = random_email();
        let id = insert_google_user(&pool, &email).await;
        let token = jwt_for(id, &email);
        call(&pool, "PUT", &token, Some(envelope("owner"))).await;

        let (status, body) = call(
            &pool,
            "PUT",
            &token,
            Some(with_proof(envelope("attacker"), "anything")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "reauth_unavailable");
        assert_eq!(stored_ct(&pool, id).await.as_deref(), Some("owner"));
    }
}
