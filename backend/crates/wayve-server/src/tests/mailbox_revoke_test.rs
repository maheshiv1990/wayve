//! Removing a mailbox (`DELETE /accounts/{id}`) revokes its Google grant at
//! Google's revocation endpoint, mocked here with wiremock via
//! `GOOGLE_REVOKE_URL`. The revoke only happens when the removed row was the
//! last Google copy of that address, so another Hadal account sharing the
//! mailbox keeps syncing, and a revoke failure never fails the removal.

#[cfg(test)]
mod tests {
    use crate::email::account::{ConnectedEmailAccount, upsert_connected_email_account};
    use crate::email::provider::MailProvider;
    use crate::routes::account::delete_account;
    use crate::test_support::{delete_user, insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::PgPool;
    use wiremock::matchers::{body_string_contains, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const HEX64_TEST_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    /// Points the revoke URL at `mock` and sets a test encryption key.
    fn set_env(mock: &MockServer) {
        // SAFETY: env mutation is serialized by #[serial]; CI runs --test-threads=1.
        unsafe {
            std::env::set_var("AES_KEY", HEX64_TEST_KEY);
            std::env::set_var("GOOGLE_REVOKE_URL", format!("{}/revoke", mock.uri()));
        }
    }

    fn clear_env() {
        // SAFETY: as in `set_env`.
        unsafe { std::env::remove_var("GOOGLE_REVOKE_URL") };
    }

    async fn connect(
        pool: &PgPool,
        user_id: i32,
        mailbox: &str,
        provider: MailProvider,
        refresh: &str,
    ) -> i32 {
        upsert_connected_email_account(
            pool,
            ConnectedEmailAccount {
                email: mailbox,
                user_id,
                provider,
                access_token: "access-token",
                refresh_token: Some(refresh),
                expires_in: 3600,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("connect mailbox: {e}"))
    }

    async fn remove(pool: &PgPool, user_id: i32, email: &str, account_id: i32) -> StatusCode {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(delete_account),
        )
        .await;
        let req = actix_test::TestRequest::delete()
            .uri(&format!("/accounts/{account_id}"))
            .insert_header((
                "Authorization",
                format!("Bearer {}", jwt_for(user_id, email)),
            ))
            .to_request();
        actix_test::call_service(&app, req).await.status()
    }

    async fn exists(pool: &PgPool, account_id: i32) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM email_accounts WHERE id = $1)")
            .bind(account_id)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("exists: {e}"))
    }

    /// A revoke mock that must be called `times` times, with `token` if any.
    async fn revoke_mock(mock: &MockServer, status: u16, times: u64, token: Option<&str>) {
        let mut m = Mock::given(method("POST")).and(path("/revoke"));
        if let Some(token) = token {
            m = m.and(body_string_contains(format!("token={token}")));
        }
        m.respond_with(ResponseTemplate::new(status))
            .expect(times)
            .mount(mock)
            .await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn removing_the_only_copy_revokes_the_refresh_token_at_google() {
        let mock = MockServer::start().await;
        set_env(&mock);
        revoke_mock(&mock, 200, 1, Some("refresh-only-copy")).await;

        let pool = test_pool().await;
        let email = random_email();
        let user = insert_local_user(&pool, &email, "pw").await;
        let account = connect(
            &pool,
            user,
            &random_email(),
            MailProvider::Google,
            "refresh-only-copy",
        )
        .await;

        assert_eq!(remove(&pool, user, &email, account).await, StatusCode::OK);
        assert!(!exists(&pool, account).await);

        mock.verify().await;
        clear_env();
        delete_user(&pool, user).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn another_accounts_copy_of_the_address_keeps_the_grant() {
        let mock = MockServer::start().await;
        set_env(&mock);
        revoke_mock(&mock, 200, 0, None).await;

        let pool = test_pool().await;
        let (a_email, b_email) = (random_email(), random_email());
        let a = insert_local_user(&pool, &a_email, "pw").await;
        let b = insert_local_user(&pool, &b_email, "pw").await;
        let mailbox = random_email();
        let a_copy = connect(&pool, a, &mailbox, MailProvider::Google, "refresh-a").await;
        // Same address, different case: still the same Google mailbox.
        let b_copy = connect(
            &pool,
            b,
            &mailbox.to_uppercase(),
            MailProvider::Google,
            "refresh-b",
        )
        .await;

        assert_eq!(remove(&pool, a, &a_email, a_copy).await, StatusCode::OK);
        assert!(!exists(&pool, a_copy).await);
        assert!(exists(&pool, b_copy).await, "B's copy must be untouched");

        mock.verify().await;
        clear_env();
        delete_user(&pool, a).await;
        delete_user(&pool, b).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_google_rejection_or_outage_still_removes_the_mailbox() {
        let pool = test_pool().await;
        for status in [400_u16, 500] {
            let mock = MockServer::start().await;
            set_env(&mock);
            revoke_mock(&mock, status, 1, None).await;

            let email = random_email();
            let user = insert_local_user(&pool, &email, "pw").await;
            let account = connect(
                &pool,
                user,
                &random_email(),
                MailProvider::Google,
                "refresh-x",
            )
            .await;

            assert_eq!(
                remove(&pool, user, &email, account).await,
                StatusCode::OK,
                "status {status}"
            );
            assert!(!exists(&pool, account).await, "status {status}");

            mock.verify().await;
            delete_user(&pool, user).await;
        }
        clear_env();
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn outlook_and_imap_mailboxes_are_never_sent_to_google() {
        let mock = MockServer::start().await;
        set_env(&mock);
        revoke_mock(&mock, 200, 0, None).await;

        let pool = test_pool().await;
        let email = random_email();
        let user = insert_local_user(&pool, &email, "pw").await;
        for provider in [MailProvider::Microsoft, MailProvider::Imap] {
            let account = connect(&pool, user, &random_email(), provider, "secret").await;
            assert_eq!(remove(&pool, user, &email, account).await, StatusCode::OK);
            assert!(!exists(&pool, account).await);
        }

        mock.verify().await;
        clear_env();
        delete_user(&pool, user).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn someone_elses_mailbox_is_neither_removed_nor_revoked() {
        let mock = MockServer::start().await;
        set_env(&mock);
        revoke_mock(&mock, 200, 0, None).await;

        let pool = test_pool().await;
        let (owner_email, other_email) = (random_email(), random_email());
        let owner = insert_local_user(&pool, &owner_email, "pw").await;
        let other = insert_local_user(&pool, &other_email, "pw").await;
        let account = connect(
            &pool,
            owner,
            &random_email(),
            MailProvider::Google,
            "refresh-owner",
        )
        .await;

        assert_eq!(
            remove(&pool, other, &other_email, account).await,
            StatusCode::NOT_FOUND
        );
        assert!(exists(&pool, account).await);

        mock.verify().await;
        clear_env();
        delete_user(&pool, owner).await;
        delete_user(&pool, other).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_personal_accounts_primary_email_cannot_be_removed() {
        let mock = MockServer::start().await;
        set_env(&mock);
        revoke_mock(&mock, 200, 0, None).await;

        let pool = test_pool().await;
        let email = random_email();
        let user = insert_local_user(&pool, &email, "pw").await;
        // Same address as the sign-in email, in a different case.
        let primary = connect(
            &pool,
            user,
            &email.to_uppercase(),
            MailProvider::Google,
            "refresh-primary",
        )
        .await;
        let extra = connect(
            &pool,
            user,
            &random_email(),
            MailProvider::Microsoft,
            "refresh-extra",
        )
        .await;

        let listed = crate::email::account::load_account_summaries_for_user(&pool, user)
            .await
            .unwrap_or_else(|e| panic!("list accounts: {e}"));
        let listed = serde_json::to_value(&listed).unwrap_or_else(|e| panic!("json: {e}"));
        let flag = |id: i32| {
            listed
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["id"] == id))
                .map(|r| r["is_primary"] == true)
        };
        assert_eq!(flag(primary), Some(true));
        assert_eq!(flag(extra), Some(false));

        assert_eq!(
            remove(&pool, user, &email, primary).await,
            StatusCode::CONFLICT
        );
        assert!(exists(&pool, primary).await);
        assert_eq!(remove(&pool, user, &email, extra).await, StatusCode::OK);
        assert!(!exists(&pool, extra).await);

        mock.verify().await;
        clear_env();
        delete_user(&pool, user).await;
    }
}
