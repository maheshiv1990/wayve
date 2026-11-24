// CASA 3.1.2: POST /admin/users took the new account's role straight from the
// request body, so anyone with members:manage (an org `admin` or `security`
// member, platform `admin` staff) could create an `owner`, and a platform
// account created without a role defaulted to `owner`. The role, requested or
// defaulted, must now be one the creator may grant (`can_assign_role`), only an
// owner may create an owner, and a refused or unknown role writes nothing.
#[cfg(test)]
mod tests {
    use crate::routes::user::admin_create_user;
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::PgPool;

    async fn platform_staff(pool: &PgPool, role: &str) -> (i32, String) {
        let email = random_email();
        let id = insert_local_user(pool, &email, "password123").await;
        sqlx::query("UPDATE users SET account_type = 'platform_admin' WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("set platform_admin: {e}"));
        sqlx::query("INSERT INTO platform_members (user_id, role) VALUES ($1, $2)")
            .bind(id)
            .bind(role)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("platform member: {e}"));
        (id, email)
    }

    async fn org_member(pool: &PgPool, role: &str) -> (i32, String) {
        let org_id: i32 = sqlx::query_scalar(
            "INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id",
        )
        .bind(format!("casa-role-{}", uuid::Uuid::new_v4().simple()))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("org: {e}"));
        let email = random_email();
        let id = insert_local_user(pool, &email, "password123").await;
        sqlx::query(
            "UPDATE users SET account_type = 'organization', organization_id = $2 WHERE id = $1",
        )
        .bind(id)
        .bind(org_id)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("org user: {e}"));
        sqlx::query(
            "INSERT INTO organization_members (organization_id, user_id, role) VALUES ($1, $2, $3)",
        )
        .bind(org_id)
        .bind(id)
        .bind(role)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("org member: {e}"));
        (id, email)
    }

    async fn seed_code(pool: &PgPool, admin_id: i32, account_email: &str) {
        sqlx::query(
            "INSERT INTO admin_create_verifications \
               (requested_by, account_email, delivery_email, code, expires_at) \
             VALUES ($1, $2, $2, '123456', NOW() + INTERVAL '10 minutes')",
        )
        .bind(admin_id)
        .bind(account_email)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("seed code: {e}"));
    }

    async fn create(
        pool: &PgPool,
        actor: (i32, &str),
        new_email: &str,
        account_type: &str,
        role: Option<&str>,
    ) -> StatusCode {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(admin_create_user),
        )
        .await;
        let mut body = serde_json::json!({
            "email": new_email,
            "password": "password-1234",
            "account_type": account_type,
            "verification_code": "123456",
        });
        if let Some(role) = role {
            body["role"] = serde_json::json!(role);
        }
        let req = actix_test::TestRequest::post()
            .uri("/admin/users")
            .insert_header((
                "Authorization",
                format!("Bearer {}", jwt_for(actor.0, actor.1)),
            ))
            .set_json(&body)
            .to_request();
        actix_test::call_service(&app, req).await.status()
    }

    async fn exists(pool: &PgPool, email: &str) -> bool {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
            .bind(email)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|e| panic!("lookup: {e}"))
    }

    async fn platform_role_of(pool: &PgPool, email: &str) -> Option<String> {
        sqlx::query_scalar(
            "SELECT pm.role FROM platform_members pm JOIN users u ON u.id = pm.user_id \
              WHERE u.email = $1",
        )
        .bind(email)
        .fetch_optional(pool)
        .await
        .unwrap_or_else(|e| panic!("lookup role: {e}"))
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn platform_admin_staff_cannot_create_owners_or_admins() {
        let pool = test_pool().await;
        let (admin_id, admin_email) = platform_staff(&pool, "admin").await;
        // An explicit owner, the default (owner) by leaving the role out, and a
        // role at admin level are all beyond what `admin` may grant.
        for role in [Some("owner"), None, Some("admin"), Some("super_admin")] {
            let new_email = random_email();
            seed_code(&pool, admin_id, &new_email).await;
            let status = create(
                &pool,
                (admin_id, &admin_email),
                &new_email,
                "platform_admin",
                role,
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "role {role:?}");
            assert!(
                !exists(&pool, &new_email).await,
                "role {role:?} must create nothing"
            );
        }
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn platform_admin_staff_can_still_create_a_member() {
        let pool = test_pool().await;
        let (admin_id, admin_email) = platform_staff(&pool, "admin").await;
        let new_email = random_email();
        seed_code(&pool, admin_id, &new_email).await;
        let status = create(
            &pool,
            (admin_id, &admin_email),
            &new_email,
            "platform_admin",
            Some("member"),
        )
        .await;
        assert!(status.is_success(), "{status}");
        assert_eq!(
            platform_role_of(&pool, &new_email).await.as_deref(),
            Some("member")
        );
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn only_an_owner_can_create_an_owner() {
        let pool = test_pool().await;
        let (super_id, super_email) = platform_staff(&pool, "super_admin").await;
        let new_email = random_email();
        seed_code(&pool, super_id, &new_email).await;
        let status = create(
            &pool,
            (super_id, &super_email),
            &new_email,
            "platform_admin",
            Some("owner"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!exists(&pool, &new_email).await);

        let (owner_id, owner_email) = platform_staff(&pool, "owner").await;
        let new_email = random_email();
        seed_code(&pool, owner_id, &new_email).await;
        let status = create(
            &pool,
            (owner_id, &owner_email),
            &new_email,
            "platform_admin",
            Some("owner"),
        )
        .await;
        assert!(status.is_success(), "{status}");
        assert_eq!(
            platform_role_of(&pool, &new_email).await.as_deref(),
            Some("owner")
        );
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn an_unknown_role_is_refused_before_anything_is_written() {
        let pool = test_pool().await;
        let (owner_id, owner_email) = platform_staff(&pool, "owner").await;
        let new_email = random_email();
        seed_code(&pool, owner_id, &new_email).await;
        let status = create(
            &pool,
            (owner_id, &owner_email),
            &new_email,
            "platform_admin",
            Some("root"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!exists(&pool, &new_email).await);
    }

    /// A founder (`organization_admin`) opens a NEW org and owns it. Naming an
    /// existing org used to upsert onto it, making the new account that org's
    /// owner.
    #[actix_web::test]
    #[serial_test::serial]
    async fn a_founder_cannot_take_over_an_existing_organization() {
        let pool = test_pool().await;
        let (admin_id, admin_email) = platform_staff(&pool, "admin").await;
        let taken = format!("casa-taken-{}", uuid::Uuid::new_v4().simple());
        let victim_org: i32 = sqlx::query_scalar(
            "INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id",
        )
        .bind(&taken)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("org: {e}"));

        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(admin_create_user),
        )
        .await;
        let founder = |email: String, org: String| {
            actix_test::TestRequest::post()
                .uri("/admin/users")
                .insert_header((
                    "Authorization",
                    format!("Bearer {}", jwt_for(admin_id, &admin_email)),
                ))
                .set_json(serde_json::json!({
                    "email": email,
                    "password": "password-1234",
                    "account_type": "organization_admin",
                    "organization_name": org,
                    "verification_code": "123456",
                }))
                .to_request()
        };

        let new_email = random_email();
        seed_code(&pool, admin_id, &new_email).await;
        let status = actix_test::call_service(&app, founder(new_email.clone(), taken.clone()))
            .await
            .status();
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!exists(&pool, &new_email).await);
        let owners: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM organization_members WHERE organization_id = $1",
        )
        .bind(victim_org)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("count: {e}"));
        assert_eq!(owners, 0, "the existing org must gain no member");

        // A new name still founds a new org, owned by the new account.
        let new_email = random_email();
        seed_code(&pool, admin_id, &new_email).await;
        let fresh = format!("casa-fresh-{}", uuid::Uuid::new_v4().simple());
        let resp = actix_test::call_service(&app, founder(new_email.clone(), fresh.clone())).await;
        assert!(resp.status().is_success(), "{}", resp.status());
        let role: Option<String> = sqlx::query_scalar(
            "SELECT om.role FROM organization_members om \
               JOIN organizations o ON o.id = om.organization_id \
               JOIN users u ON u.id = om.user_id \
              WHERE o.name = $1 AND u.email = $2",
        )
        .bind(&fresh)
        .bind(&new_email)
        .fetch_optional(&pool)
        .await
        .unwrap_or_else(|e| panic!("role: {e}"));
        assert_eq!(role.as_deref(), Some("owner"));
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn an_org_admin_cannot_create_an_org_owner() {
        let pool = test_pool().await;
        for actor_role in ["admin", "security"] {
            let (actor_id, actor_email) = org_member(&pool, actor_role).await;
            let new_email = random_email();
            seed_code(&pool, actor_id, &new_email).await;
            let status = create(
                &pool,
                (actor_id, &actor_email),
                &new_email,
                "organization",
                Some("owner"),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{actor_role}");
            assert!(!exists(&pool, &new_email).await, "{actor_role}");
        }
    }
}
