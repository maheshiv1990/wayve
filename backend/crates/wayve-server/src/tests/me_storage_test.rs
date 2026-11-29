// `/api/me` carries the account fields the web app used to fetch `/api/profile`
// for (auth_provider, has_password, username), and `/api/me/storage` returns
// only the storage numbers the banner and bell need.
#[cfg(test)]
mod tests {
    use crate::email::handler::get_me;
    use crate::routes::user::{change_password, get_my_storage, get_profile};
    use crate::test_support::{insert_google_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use serde_json::{Value, json};

    macro_rules! app {
        ($pool:expr) => {
            actix_test::init_service(
                App::new()
                    .app_data(web::Data::new($pool.clone()))
                    .service(get_me)
                    .service(get_my_storage)
                    .service(get_profile)
                    .service(change_password),
            )
            .await
        };
    }

    fn bearer(id: i32, email: &str) -> (&'static str, String) {
        ("Authorization", format!("Bearer {}", jwt_for(id, email)))
    }

    #[actix_web::test]
    async fn me_reports_password_state_and_refreshes_after_create() {
        let pool = test_pool().await;
        let app = app!(pool);
        let email = random_email();
        let id = insert_google_user(&pool, &email).await;
        let me_req = || {
            actix_test::TestRequest::get()
                .uri("/me")
                .insert_header(bearer(id, &email))
                .to_request()
        };

        let body: Value = actix_test::call_and_read_body_json(&app, me_req()).await;
        assert_eq!(body["auth_provider"], "google");
        assert_eq!(body["has_password"], false);
        assert!(body.get("username").is_some(), "username key is present");

        let req = actix_test::TestRequest::post()
            .uri("/profile/password")
            .insert_header(bearer(id, &email))
            .set_json(json!({ "current_password": null, "new_password": "first-pass-1" }))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::OK
        );

        // The /me response is cached; creating a password must drop it.
        let body: Value = actix_test::call_and_read_body_json(&app, me_req()).await;
        assert_eq!(body["has_password"], true);
    }

    #[actix_web::test]
    async fn storage_matches_profile_and_needs_auth() {
        let pool = test_pool().await;
        let app = app!(pool);
        let email = random_email();
        let id = insert_google_user(&pool, &email).await;

        let req = actix_test::TestRequest::get()
            .uri("/me/storage")
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let req = actix_test::TestRequest::get()
            .uri("/me/storage")
            .insert_header(bearer(id, &email))
            .to_request();
        let storage: Value = actix_test::call_and_read_body_json(&app, req).await;
        let req = actix_test::TestRequest::get()
            .uri("/profile")
            .insert_header(bearer(id, &email))
            .to_request();
        let profile: Value = actix_test::call_and_read_body_json(&app, req).await;

        assert!(storage["memory_used_bytes"].is_i64());
        assert_eq!(storage["memory_used_bytes"], profile["memory_used_bytes"]);
        assert_eq!(storage["memory_limit_bytes"], profile["memory_limit_bytes"]);
        assert_eq!(
            storage.as_object().map(|o| o.len()),
            Some(2),
            "only the storage numbers"
        );
    }
}
