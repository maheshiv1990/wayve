// Per-repo access, end-to-end through the HTTP endpoints against a mocked GitHub
// (wiremock via GITHUB_API_BASE). Covers: the merged access grid (GitHub
// collaborators + Wayve grants + login→user mapping), an add that syncs to
// GitHub, and the token-lacks-admin (403) path that still succeeds Wayve-side.
#[cfg(test)]
mod tests {
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, test as actix_test, web};
    use sqlx::PgPool;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const OWNER: &str = "acme-access";
    const REPO: &str = "widgets";

    async fn personal_project(pool: &PgPool, user_id: i32) {
        sqlx::query(
            "INSERT INTO projects (name, user_id, github_owner, github_repo)
             VALUES ('P', $1, $2, $3)",
        )
        .bind(user_id)
        .bind(OWNER)
        .bind(REPO)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("insert project: {e}"));
    }

    async fn map_github(pool: &PgPool, user_id: i32, login: &str) {
        sqlx::query(
            "INSERT INTO github_accounts (user_id, github_login, access_token_iv, access_token_encrypted)
             VALUES ($1, $2, 'iv', 'enc')",
        )
        .bind(user_id)
        .bind(login)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("map github: {e}"));
    }

    async fn grant(pool: &PgPool, user_id: i32, level: &str) {
        sqlx::query(
            "INSERT INTO member_project_access (user_id, repo_full_name, access_level)
             VALUES ($1, $2, $3)",
        )
        .bind(user_id)
        .bind(format!("{OWNER}/{REPO}"))
        .bind(level)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("grant: {e}"));
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn grid_merges_github_and_wayve_then_add() {
        let mock = MockServer::start().await;
        // Collaborators: alice=write (push), bob=read (pull only).
        Mock::given(method("GET"))
            .and(path(format!("/repos/{OWNER}/{REPO}/collaborators")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "login": "alice", "permissions": { "admin": false, "push": true,  "pull": true } },
                { "login": "bob",   "permissions": { "admin": false, "push": false, "pull": true } }
            ])))
            .mount(&mock)
            .await;
        // Add carol → GitHub accepts (204). Add dave → 403 (no admin token).
        Mock::given(method("PUT"))
            .and(path(format!("/repos/{OWNER}/{REPO}/collaborators/carol")))
            .respond_with(ResponseTemplate::new(204))
            .mount(&mock)
            .await;
        Mock::given(method("PUT"))
            .and(path(format!("/repos/{OWNER}/{REPO}/collaborators/dave")))
            .respond_with(ResponseTemplate::new(403))
            .mount(&mock)
            .await;

        // SAFETY: serialized via #[serial]; points the GitHub client at the mock.
        unsafe {
            std::env::set_var("GITHUB_API_BASE", mock.uri());
        }

        let pool = test_pool().await;
        // Caller owns the personal project; a separate member maps to "alice".
        let caller_email = random_email();
        let caller = insert_local_user(&pool, &caller_email, "password123").await;
        let bearer = format!("Bearer {}", jwt_for(caller, &caller_email));
        personal_project(&pool, caller).await;

        let member = insert_local_user(&pool, &random_email(), "password123").await;
        map_github(&pool, member, "alice").await;
        grant(&pool, member, "write").await; // alice is in the dashboard

        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(crate::repo_access::handler::get_access)
                .service(crate::repo_access::handler::set_access),
        )
        .await;

        let req = actix_test::TestRequest::get()
            .uri(&format!("/repos/{OWNER}/{REPO}/access"))
            .insert_header(("Authorization", bearer.clone()))
            .to_request();
        let body: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;

        assert_eq!(body["github_readable"], serde_json::json!(true));
        assert_eq!(body["can_manage"], serde_json::json!(true));
        let rows = body["rows"]
            .as_array()
            .unwrap_or_else(|| panic!("rows: {body}"));
        assert_eq!(rows.len(), 2, "expected alice + bob: {body}");

        let alice = rows
            .iter()
            .find(|r| r["github_login"] == serde_json::json!("alice"))
            .unwrap_or_else(|| panic!("no alice row: {body}"));
        assert_eq!(alice["level"], serde_json::json!("write"));
        assert_eq!(alice["is_member"], serde_json::json!(true));
        assert_eq!(alice["user_id"], serde_json::json!(member));
        assert_eq!(alice["in_dashboard"], serde_json::json!(true));
        assert_eq!(alice["source"], serde_json::json!("both"));

        let bob = rows
            .iter()
            .find(|r| r["github_login"] == serde_json::json!("bob"))
            .unwrap_or_else(|| panic!("no bob row: {body}"));
        assert_eq!(bob["level"], serde_json::json!("read"));
        assert_eq!(bob["is_member"], serde_json::json!(false));
        assert_eq!(bob["user_id"], serde_json::json!(null));
        assert_eq!(bob["source"], serde_json::json!("github"));

        let req = actix_test::TestRequest::put()
            .uri(&format!("/repos/{OWNER}/{REPO}/access"))
            .insert_header(("Authorization", bearer.clone()))
            .set_json(serde_json::json!({ "github_login": "carol", "level": "read" }))
            .to_request();
        let res: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(res["github_outcome"], serde_json::json!("synced"));

        // When the GitHub token lacks admin the sync is refused, but the Wayve-side
        // grant must still stand rather than the whole call failing.
        let req = actix_test::TestRequest::put()
            .uri(&format!("/repos/{OWNER}/{REPO}/access"))
            .insert_header(("Authorization", bearer))
            .set_json(serde_json::json!({ "github_login": "dave", "level": "write" }))
            .to_request();
        let res: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(res["github_outcome"], serde_json::json!("forbidden"));
        assert!(res["note"].as_str().unwrap_or("").contains("admin"));

        for uid in [caller, member] {
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(uid)
                .execute(&pool)
                .await;
        }
        unsafe {
            std::env::remove_var("GITHUB_API_BASE");
        }
        drop(mock);
    }

    // Whoever created the project heads the list as an admin: added when they
    // are neither a collaborator nor hold a grant, and raised to admin (never
    // duplicated) when they already have a row.
    #[actix_web::test]
    #[serial_test::serial]
    async fn project_creator_is_listed_first_as_admin() {
        const CREATOR_REPO: &str = "gadgets";
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/repos/{OWNER}/{CREATOR_REPO}/collaborators")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                { "login": "alice", "permissions": { "admin": false, "push": true,  "pull": true } },
                { "login": "bob",   "permissions": { "admin": false, "push": false, "pull": true } }
            ])))
            .mount(&mock)
            .await;
        // SAFETY: serialized via #[serial]; points the GitHub client at the mock.
        unsafe {
            std::env::set_var("GITHUB_API_BASE", mock.uri());
        }

        let pool = test_pool().await;
        let caller_email = random_email();
        let caller = insert_local_user(&pool, &caller_email, "password123").await;
        let bearer = format!("Bearer {}", jwt_for(caller, &caller_email));
        sqlx::query(
            "INSERT INTO projects (name, user_id, github_owner, github_repo, created_by)
             VALUES ('P', $1, $2, $3, $1)",
        )
        .bind(caller)
        .bind(OWNER)
        .bind(CREATOR_REPO)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert project: {e}"));

        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(crate::repo_access::handler::get_access),
        )
        .await;
        let fetch = || async {
            let req = actix_test::TestRequest::get()
                .uri(&format!("/repos/{OWNER}/{CREATOR_REPO}/access"))
                .insert_header(("Authorization", bearer.clone()))
                .to_request();
            let body: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
            body["rows"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| panic!("rows: {body}"))
        };

        // Not a collaborator, no grant: added ahead of alice and bob.
        let rows = fetch().await;
        assert_eq!(rows.len(), 3, "creator + alice + bob: {rows:?}");
        assert_eq!(rows[0]["user_id"], serde_json::json!(caller));
        assert_eq!(rows[0]["email"], serde_json::json!(caller_email));
        assert_eq!(rows[0]["level"], serde_json::json!("admin"));
        assert_eq!(rows[0]["is_member"], serde_json::json!(true));

        // Now the creator is the collaborator "bob" (read on GitHub): the same
        // row, moved first and shown as admin.
        map_github(&pool, caller, "bob").await;
        let rows = fetch().await;
        assert_eq!(rows.len(), 2, "alice + bob only: {rows:?}");
        assert_eq!(rows[0]["github_login"], serde_json::json!("bob"));
        assert_eq!(rows[0]["user_id"], serde_json::json!(caller));
        assert_eq!(rows[0]["level"], serde_json::json!("admin"));
        assert_eq!(rows[1]["github_login"], serde_json::json!("alice"));
        assert_eq!(rows[1]["level"], serde_json::json!("write"));

        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(caller)
            .execute(&pool)
            .await;
        unsafe {
            std::env::remove_var("GITHUB_API_BASE");
        }
        drop(mock);
    }

    /// A user in a new organization, with `role` there. Returns (org, user, email).
    async fn org_user(pool: &PgPool, role: &str) -> (i32, i32, String) {
        let org_id: i32 = sqlx::query_scalar(
            "INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id",
        )
        .bind(format!("repo-access-{}", uuid::Uuid::new_v4().simple()))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("org: {e}"));
        let (id, email) = member_of(pool, org_id, role).await;
        (org_id, id, email)
    }

    async fn member_of(pool: &PgPool, org_id: i32, role: &str) -> (i32, String) {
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

    async fn has_grant(pool: &PgPool, user_id: i32, repo: &str) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM member_project_access
              WHERE user_id = $1 AND repo_full_name = $2)",
        )
        .bind(user_id)
        .bind(format!("{OWNER}/{repo}"))
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("has_grant: {e}"))
    }

    // CASA 3.1.2: a grant is only written or deleted for a user of the caller's
    // own organization, even when another organization links the same repo.
    #[actix_web::test]
    #[serial_test::serial]
    async fn grants_refuse_users_from_another_organization() {
        const TENANT_REPO: &str = "tenant-check";
        // No routes mounted: every GitHub call answers 404, which the handlers
        // treat as a failed best-effort sync.
        let mock = MockServer::start().await;
        // SAFETY: serialized via #[serial]; points the GitHub client at the mock.
        unsafe {
            std::env::set_var("GITHUB_API_BASE", mock.uri());
        }

        let pool = test_pool().await;
        let (org_a, owner_a, owner_email) = org_user(&pool, "owner").await;
        let (member_a, _) = member_of(&pool, org_a, "member").await;
        let (_org_b, foreign, _) = org_user(&pool, "member").await;
        let (_org_c, foreign_granted, _) = org_user(&pool, "member").await;
        let login = format!("fg-{}", uuid::Uuid::new_v4().simple());
        map_github(&pool, foreign_granted, &login).await;
        sqlx::query(
            "INSERT INTO projects (name, organization_id, github_owner, github_repo)
             VALUES ('P', $1, $2, $3)",
        )
        .bind(org_a)
        .bind(OWNER)
        .bind(TENANT_REPO)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("insert project: {e}"));
        // The other organization already granted its own member this repo name.
        sqlx::query(
            "INSERT INTO member_project_access (user_id, repo_full_name, access_level)
             VALUES ($1, $2, 'read')",
        )
        .bind(foreign_granted)
        .bind(format!("{OWNER}/{TENANT_REPO}"))
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("grant: {e}"));

        let bearer = format!("Bearer {}", jwt_for(owner_a, &owner_email));
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(crate::repo_access::handler::set_access)
                .service(crate::repo_access::handler::remove_access),
        )
        .await;
        let uri = format!("/repos/{OWNER}/{TENANT_REPO}/access");

        // Granting a foreign user by id is refused and writes nothing.
        let req = actix_test::TestRequest::put()
            .uri(&uri)
            .insert_header(("Authorization", bearer.clone()))
            .set_json(serde_json::json!({ "user_id": foreign, "level": "write" }))
            .to_request();
        let res = actix_test::call_service(&app, req).await;
        assert_eq!(res.status().as_u16(), 404);
        assert!(!has_grant(&pool, foreign, TENANT_REPO).await);

        // Revoking a foreign user's grant by id is refused; the row stays.
        let req = actix_test::TestRequest::delete()
            .uri(&format!("{uri}?user_id={foreign_granted}"))
            .insert_header(("Authorization", bearer.clone()))
            .to_request();
        let res = actix_test::call_service(&app, req).await;
        assert_eq!(res.status().as_u16(), 404);
        assert!(has_grant(&pool, foreign_granted, TENANT_REPO).await);

        // By GitHub login the foreign user is only a GitHub collaborator: the
        // call goes through, but their grant row is not touched.
        let req = actix_test::TestRequest::delete()
            .uri(&format!("{uri}?login={login}"))
            .insert_header(("Authorization", bearer.clone()))
            .to_request();
        let res: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(res["dashboard_updated"], serde_json::json!(false));
        assert!(has_grant(&pool, foreign_granted, TENANT_REPO).await);

        // The caller's own member is granted as before.
        let req = actix_test::TestRequest::put()
            .uri(&uri)
            .insert_header(("Authorization", bearer.clone()))
            .set_json(serde_json::json!({ "user_id": member_a, "level": "read" }))
            .to_request();
        let res: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(res["dashboard_updated"], serde_json::json!(true));
        assert!(has_grant(&pool, member_a, TENANT_REPO).await);

        // SAFETY: serialized via #[serial].
        unsafe {
            std::env::remove_var("GITHUB_API_BASE");
        }
        drop(mock);
    }
}
