#[cfg(test)]
mod tests {
    use crate::email::account::{email_owned_by_other_user, load_email_accounts_by_email};
    use crate::test_support::{insert_local_user, random_email, test_pool};

    async fn connect(pool: &sqlx::PgPool, user_id: i32, mailbox: &str) -> i32 {
        sqlx::query_scalar(
            "INSERT INTO email_accounts (email, user_id, provider, token_expiry) \
             VALUES ($1, $2, 'google', NOW()) RETURNING id",
        )
        .bind(mailbox)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("insert mailbox: {e}"))
    }

    #[actix_web::test]
    async fn a_personal_account_may_connect_a_mailbox_someone_else_has() {
        let pool = test_pool().await;
        let owner = insert_local_user(&pool, &random_email(), "pw").await;
        let personal = insert_local_user(&pool, &random_email(), "pw").await;
        let mailbox = random_email();
        connect(&pool, owner, &mailbox).await;

        let conflict = email_owned_by_other_user(&pool, &mailbox.to_uppercase(), personal)
            .await
            .unwrap_or_else(|e| panic!("check: {e}"));
        assert_eq!(conflict, None);
    }

    #[actix_web::test]
    async fn an_organization_account_still_cannot() {
        let pool = test_pool().await;
        let owner = insert_local_user(&pool, &random_email(), "pw").await;
        let member = insert_local_user(&pool, &random_email(), "pw").await;
        sqlx::query("UPDATE users SET account_type = 'organization' WHERE id = $1")
            .bind(member)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("set account type: {e}"));
        let mailbox = random_email();
        connect(&pool, owner, &mailbox).await;

        let conflict = email_owned_by_other_user(&pool, &mailbox, member)
            .await
            .unwrap_or_else(|e| panic!("check: {e}"));
        assert_eq!(conflict, Some(owner));
    }

    #[actix_web::test]
    async fn every_copy_of_a_shared_address_is_found_for_push_sync() {
        let pool = test_pool().await;
        let a = insert_local_user(&pool, &random_email(), "pw").await;
        let b = insert_local_user(&pool, &random_email(), "pw").await;
        let mailbox = random_email();
        let first = connect(&pool, a, &mailbox).await;
        let second = connect(&pool, b, &mailbox).await;

        let ids: Vec<i32> = load_email_accounts_by_email(&pool, &mailbox)
            .await
            .unwrap_or_else(|e| panic!("load: {e}"))
            .into_iter()
            .map(|acct| acct.id)
            .collect();
        assert_eq!(ids, vec![first, second]);
    }
}
