//! Addresses a user supplies and the server then fetches (CASA 5.1.5): each
//! feature refuses an internal or non-https address when it is saved, and the
//! senders refuse one that is already stored. The rules themselves are tested
//! in `wayve_security::outbound`.

#[cfg(test)]
mod tests {
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use crate::{integrations, webhooks};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::Row;

    const HEX64_TEST_KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"; // gitleaks:allow

    /// Addresses the old prefix checks let through, plus the plain cases.
    const REFUSED: [&str; 8] = [
        "http://localhost:6379/",
        "http://localhost.attacker.tld/hook",
        "http://127.0.0.1:8080/hook",
        "http://host.docker.internal/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://user:pw@example.com/hook",
    ];

    /// The guard is on unless a test switched it off and failed to restore it.
    fn guard_on() {
        // SAFETY: env mutation is serialized by #[serial]; CI runs --test-threads=1.
        unsafe {
            std::env::remove_var("OUTBOUND_ALLOW_PRIVATE_HOSTS");
            std::env::remove_var("MCP_ALLOW_PRIVATE_HOSTS");
        }
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_webhook_cannot_be_saved_with_an_internal_address() {
        guard_on();
        let pool = test_pool().await;
        let email = random_email();
        let user_id = insert_local_user(&pool, &email, "password123").await;
        let bearer = format!("Bearer {}", jwt_for(user_id, &email));
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .configure(webhooks::handler::routes),
        )
        .await;

        for url in REFUSED {
            let req = actix_test::TestRequest::post()
                .uri("/webhooks")
                .insert_header(("Authorization", bearer.clone()))
                .set_json(serde_json::json!({ "url": url, "events": ["*"] }))
                .to_request();
            let resp = actix_test::call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{url}");
        }
        let saved: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM webhook_endpoints WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|e| panic!("count endpoints: {e}"));
        assert_eq!(saved, 0);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_stored_internal_webhook_address_is_never_called() {
        guard_on();
        let pool = test_pool().await;
        let user_id = insert_local_user(&pool, &random_email(), "pw").await;
        // As a row saved before the guard existed would look.
        let url = "http://127.0.0.1:9/hook";
        let endpoint_id: i32 = sqlx::query(
            "INSERT INTO webhook_endpoints
               (user_id, url, secret, secret_preview, events, enabled)
             VALUES ($1, $2, 'whsec_test', 'whsec_t…test', $3, TRUE)
             RETURNING id",
        )
        .bind(user_id)
        .bind(url)
        .bind(vec!["*".to_string()])
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert endpoint: {e}"))
        .get("id");
        let delivery_id: i64 = sqlx::query(
            "INSERT INTO webhook_deliveries
               (endpoint_id, event_id, event_type, payload, next_attempt_at)
             VALUES ($1, 'evt_test', 'wayve.ping', '{}'::jsonb, NOW())
             RETURNING id",
        )
        .bind(endpoint_id)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert delivery: {e}"))
        .get("id");

        webhooks::dispatcher::deliver_for_test(&pool, delivery_id, endpoint_id, url).await;

        let row =
            sqlx::query("SELECT status, response_excerpt FROM webhook_deliveries WHERE id = $1")
                .bind(delivery_id)
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|e| panic!("read delivery: {e}"));
        let status: String = row.get("status");
        let excerpt: Option<String> = row.get("response_excerpt");
        assert_eq!(status, "abandoned");
        assert!(
            excerpt
                .as_deref()
                .unwrap_or_default()
                .starts_with("address refused"),
            "{excerpt:?}"
        );
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn jira_and_gitlab_refuse_an_internal_or_http_base_url() {
        guard_on();
        // SAFETY: env mutation is serialized by #[serial]; CI runs --test-threads=1.
        unsafe { std::env::set_var("AES_KEY", HEX64_TEST_KEY) };
        let pool = test_pool().await;
        let email = random_email();
        let user_id = insert_local_user(&pool, &email, "password123").await;
        let bearer = format!("Bearer {}", jwt_for(user_id, &email));
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(integrations::jira::handler::connect)
                .service(integrations::gitlab::handler::connect),
        )
        .await;

        for url in REFUSED.into_iter().chain(["http://example.com"]) {
            let jira = actix_test::TestRequest::put()
                .uri("/integrations/jira/connection")
                .insert_header(("Authorization", bearer.clone()))
                .set_json(serde_json::json!({
                    "base_url": url, "email": "dev@example.com", "api_token": "t"
                }))
                .to_request();
            let resp = actix_test::call_service(&app, jira).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "jira {url}");

            let gitlab = actix_test::TestRequest::put()
                .uri("/integrations/gitlab/connection")
                .insert_header(("Authorization", bearer.clone()))
                .set_json(serde_json::json!({ "base_url": url, "access_token": "t" }))
                .to_request();
            let resp = actix_test::call_service(&app, gitlab).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "gitlab {url}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn imap_refuses_an_internal_host_before_connecting() {
        guard_on();
        for host in ["127.0.0.1", "localhost", "169.254.169.254", "10.0.0.5"] {
            let err = crate::email::imap::verify_credentials(host, 993, "a@example.com", "pw")
                .await
                .err()
                .unwrap_or_else(|| panic!("{host} was accepted"));
            assert!(
                err.to_string().contains("imap host refused"),
                "{host}: {err}"
            );
        }
    }
}
