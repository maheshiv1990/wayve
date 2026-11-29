//! Table-level privileges of `wayve_app`, the role user-scoped transactions
//! switch to (`db::with_rls_user_tx`). It reads the RLS tables and a few
//! non-secret ones, never a credential table or column, and it can't prune the
//! audit logs. The grants are the "wayve_app: least privilege" block at the end
//! of infra/postgres/init.sql, which the test database must have applied.

#[cfg(test)]
mod tests {
    use crate::test_support::{insert_local_user, random_email, test_pool};
    use sqlx::PgPool;

    /// Whether `sql` runs as `wayve_app` (with `app.user_id = user_id`) without
    /// an error. Always rolled back.
    async fn runs_as_app(pool: &PgPool, user_id: i32, sql: &str) -> bool {
        let mut tx = pool.begin().await.unwrap_or_else(|e| panic!("begin: {e}"));
        sqlx::query("SELECT set_config('app.user_id', $1, true)")
            .bind(user_id.to_string())
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("set guc: {e}"));
        sqlx::query("SET LOCAL ROLE wayve_app")
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("set role: {e}"));
        let ok = sqlx::query(sql).execute(&mut *tx).await.is_ok();
        tx.rollback().await.ok();
        ok
    }

    #[tokio::test]
    async fn the_rls_role_cannot_read_credentials() {
        let pool = test_pool().await;
        let user_id = insert_local_user(&pool, &random_email(), "pw").await;

        for sql in [
            "SELECT password FROM users LIMIT 1",
            "SELECT auth_salt FROM users LIMIT 1",
            "SELECT private_key_encrypted FROM users LIMIT 1",
            "SELECT refresh_token_encrypted FROM email_accounts LIMIT 1",
            "SELECT access_token_iv FROM email_accounts LIMIT 1",
            "SELECT * FROM users LIMIT 1",
            "SELECT 1 FROM api_keys LIMIT 1",
            "SELECT 1 FROM password_reset_tokens LIMIT 1",
            "SELECT 1 FROM email_verification_tokens LIMIT 1",
            "SELECT 1 FROM oauth_states LIMIT 1",
            "SELECT 1 FROM sso_states LIMIT 1",
            "SELECT 1 FROM revoked_sessions LIMIT 1",
            "SELECT 1 FROM organization_wrapped_keys LIMIT 1",
            "SELECT 1 FROM member_wrapped_keys LIMIT 1",
            "SELECT 1 FROM user_wrapped_keys LIMIT 1",
            "SELECT 1 FROM scim_tokens LIMIT 1",
            "SELECT 1 FROM webhook_endpoints LIMIT 1",
            "SELECT 1 FROM org_sso_configs LIMIT 1",
            "SELECT 1 FROM platform_ai_config LIMIT 1",
            "SELECT 1 FROM audit_logs LIMIT 1",
            "SELECT 1 FROM db_server_logs LIMIT 1",
            "SELECT app_prune_log('audit_logs', 7)",
        ] {
            assert!(
                !runs_as_app(&pool, user_id, sql).await,
                "wayve_app may run: {sql}"
            );
        }
    }

    #[tokio::test]
    async fn the_rls_role_keeps_what_user_scoped_queries_need() {
        let pool = test_pool().await;
        let user_id = insert_local_user(&pool, &random_email(), "pw").await;

        for sql in [
            "SELECT id, email, username, first_name, last_name, organization_id, account_type FROM users LIMIT 1",
            "SELECT id, user_id, email, provider, is_shared, shared_label FROM email_accounts LIMIT 1",
            "SELECT id, name FROM organizations LIMIT 1",
            "SELECT 1 FROM notes LIMIT 1",
            "SELECT 1 FROM emails LIMIT 1",
            "SELECT 1 FROM messages LIMIT 1",
            "SELECT 1 FROM shared_inbox_members LIMIT 1",
            "SELECT 1 FROM email_snoozes LIMIT 1",
            "INSERT INTO notes (user_id, content) VALUES (current_setting('app.user_id')::int, 'x')",
        ] {
            assert!(
                runs_as_app(&pool, user_id, sql).await,
                "wayve_app may not run: {sql}"
            );
        }

        // The password helper answers for the caller only.
        let mut tx = pool.begin().await.unwrap_or_else(|e| panic!("begin: {e}"));
        sqlx::query("SELECT set_config('app.user_id', $1, true)")
            .bind(user_id.to_string())
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("set guc: {e}"));
        sqlx::query("SET LOCAL ROLE wayve_app")
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("set role: {e}"));
        let own: Option<bool> = sqlx::query_scalar("SELECT app_user_has_password($1)")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("own: {e}"));
        let other: Option<bool> = sqlx::query_scalar("SELECT app_user_has_password($1)")
            .bind(user_id + 1)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("other: {e}"));
        tx.rollback().await.ok();
        assert_eq!(own, Some(true));
        assert_eq!(other, None);
    }

    #[tokio::test]
    async fn pruning_keeps_a_minimum_and_refuses_other_tables() {
        let pool = test_pool().await;
        let mut tx = pool.begin().await.unwrap_or_else(|e| panic!("begin: {e}"));
        let recent: i64 = sqlx::query_scalar(
            "INSERT INTO audit_logs (action, created_at) VALUES ('grants-test', NOW() - INTERVAL '3 days') RETURNING id",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or_else(|e| panic!("insert: {e}"));
        // Asking for 1 day keeps the 3-day-old row: the floor is 7.
        sqlx::query("SELECT app_prune_log('audit_logs', 1)")
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("prune: {e}"));
        let kept: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_logs WHERE id = $1)")
                .bind(recent)
                .fetch_one(&mut *tx)
                .await
                .unwrap_or_else(|e| panic!("exists: {e}"));
        assert!(kept, "a 3-day-old audit row was pruned");

        let refused = sqlx::query("SELECT app_prune_log('users', 30)")
            .execute(&mut *tx)
            .await
            .is_err();
        assert!(refused, "app_prune_log accepted a non-log table");
        tx.rollback().await.ok();
    }
}
