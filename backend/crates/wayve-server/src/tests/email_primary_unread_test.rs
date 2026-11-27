// The mailbox unread badge counts Gmail's Primary tab only: sync lists the
// unread Primary-tab conversations (`threads.list`, following pages) and
// stores how many there are. When Gmail doesn't answer, the stored count is
// kept rather than reset.
#[cfg(test)]
mod tests {
    use crate::email::sync::refresh_provider_unread_count;
    use crate::test_support::{insert_local_user, random_email, test_pool};
    use serde_json::json;
    use sqlx::PgPool;
    use wiremock::matchers::{method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const QUERY: &str = "in:inbox is:unread category:primary";

    async fn mailbox(pool: &PgPool, stored: Option<i32>) -> (i32, i32) {
        let user = insert_local_user(pool, &random_email(), "password123").await;
        let account = sqlx::query_scalar(
            "INSERT INTO email_accounts (email, user_id, provider, provider_unread_count) \
             VALUES ($1, $2, 'google', $3) RETURNING id",
        )
        .bind(random_email())
        .bind(user)
        .bind(stored)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("mailbox: {e}"));
        (user, account)
    }

    async fn stored(pool: &PgPool, account: i32) -> Option<i32> {
        sqlx::query_scalar("SELECT provider_unread_count FROM email_accounts WHERE id = $1")
            .bind(account)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("stored: {e}"))
    }

    fn threads(ids: &[&str]) -> Vec<serde_json::Value> {
        ids.iter().map(|id| json!({ "id": id })).collect()
    }

    async fn refresh(mock: &MockServer, pool: &PgPool, account: i32) {
        // SAFETY: serialized via #[serial].
        unsafe { std::env::set_var("GMAIL_API_BASE", mock.uri()) };
        let out = refresh_provider_unread_count(pool, account, "token").await;
        unsafe { std::env::remove_var("GMAIL_API_BASE") };
        out.unwrap_or_else(|e| panic!("refresh: {e}"));
    }

    async fn cleanup(pool: &PgPool, user: i32) {
        sqlx::query("DELETE FROM email_accounts WHERE user_id = $1")
            .bind(user)
            .execute(pool)
            .await
            .ok();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(pool)
            .await
            .ok();
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn counts_unread_primary_conversations_across_pages() {
        let pool = test_pool().await;
        let (user, account) = mailbox(&pool, None).await;
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gmail/v1/users/me/threads"))
            .and(query_param("q", QUERY))
            .and(query_param_is_missing("pageToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({ "threads": threads(&["a", "b", "c"]), "nextPageToken": "p2" }),
            ))
            .expect(1)
            .mount(&mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/gmail/v1/users/me/threads"))
            .and(query_param("q", QUERY))
            .and(query_param("pageToken", "p2"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "threads": threads(&["d"]) })),
            )
            .expect(1)
            .mount(&mock)
            .await;

        refresh(&mock, &pool, account).await;
        assert_eq!(stored(&pool, account).await, Some(4));

        cleanup(&pool, user).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn no_unread_primary_mail_stores_zero() {
        let pool = test_pool().await;
        let (user, account) = mailbox(&pool, Some(9)).await;
        let mock = MockServer::start().await;
        // Gmail leaves `threads` out of an empty result.
        Mock::given(method("GET"))
            .and(path("/gmail/v1/users/me/threads"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&mock)
            .await;

        refresh(&mock, &pool, account).await;
        assert_eq!(stored(&pool, account).await, Some(0));

        cleanup(&pool, user).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_gmail_error_keeps_the_stored_count() {
        let pool = test_pool().await;
        let (user, account) = mailbox(&pool, Some(9)).await;
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gmail/v1/users/me/threads"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&mock)
            .await;

        refresh(&mock, &pool, account).await;
        assert_eq!(stored(&pool, account).await, Some(9));

        cleanup(&pool, user).await;
    }
}
