// Settings › Public Pages: only the platform owner reads or writes the public
// pages' font and backgrounds, colors must be #rrggbb, and the saved look is
// served unauthenticated through GET /api/config.
#[cfg(test)]
mod tests {
    use crate::platform_ui::{get_public_site, put_public_site};
    use crate::routes::config::public_config;
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::PgPool;

    async fn make_platform_user(pool: &PgPool, role: &str) -> i32 {
        let id = insert_local_user(pool, &random_email(), "password123").await;
        sqlx::query("UPDATE users SET account_type = 'platform_admin' WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("set platform_admin: {e}"));
        sqlx::query(
            "INSERT INTO platform_members (user_id, role) VALUES ($1, $2) \
             ON CONFLICT (user_id) DO UPDATE SET role = EXCLUDED.role, updated_at = NOW()",
        )
        .bind(id)
        .bind(role)
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("set platform role: {e}"));
        id
    }

    async fn cleanup(pool: &PgPool, user_ids: &[i32]) {
        // The singleton row is shared; put the public look back to the default.
        let _ = sqlx::query(
            "UPDATE platform_ui_config
                SET public_font_key = NULL, public_bg_light = NULL, public_bg_dark = NULL,
                    updated_by = NULL
              WHERE id = 1",
        )
        .execute(pool)
        .await;
        for id in user_ids {
            let _ = sqlx::query("DELETE FROM platform_members WHERE user_id = $1")
                .bind(id)
                .execute(pool)
                .await;
            let _ = sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn owner_saves_public_look_and_config_serves_it() {
        let pool = test_pool().await;
        let owner = make_platform_user(&pool, "owner").await;
        let admin = make_platform_user(&pool, "admin").await;
        let owner_token = jwt_for(owner, "ignored@example.com");
        let admin_token = jwt_for(admin, "ignored@example.com");

        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(get_public_site)
                .service(put_public_site)
                .service(public_config),
        )
        .await;

        // A platform admin (not owner) is refused both ways.
        let req = actix_test::TestRequest::get()
            .uri("/platform/public-site")
            .insert_header(("Authorization", format!("Bearer {admin_token}")))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );
        let req = actix_test::TestRequest::put()
            .uri("/platform/public-site")
            .insert_header(("Authorization", format!("Bearer {admin_token}")))
            .set_json(serde_json::json!({ "bg_light": "#ffffff" }))
            .to_request();
        assert_eq!(
            actix_test::call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );

        // Anything but #rrggbb is rejected, as is an unknown font.
        for body in [
            serde_json::json!({ "bg_light": "red" }),
            serde_json::json!({ "bg_dark": "#fff" }),
            serde_json::json!({ "bg_dark": "#12345g" }),
            serde_json::json!({ "bg_light": "#fff;}body{" }),
            serde_json::json!({ "font_key": "comic-sans" }),
        ] {
            let req = actix_test::TestRequest::put()
                .uri("/platform/public-site")
                .insert_header(("Authorization", format!("Bearer {owner_token}")))
                .set_json(&body)
                .to_request();
            assert_eq!(
                actix_test::call_service(&app, req).await.status(),
                StatusCode::BAD_REQUEST,
                "{body} should be refused"
            );
        }

        // The owner saves; colors come back lowercased.
        let req = actix_test::TestRequest::put()
            .uri("/platform/public-site")
            .insert_header(("Authorization", format!("Bearer {owner_token}")))
            .set_json(serde_json::json!({
                "font_key": "serif",
                "bg_light": "#F4EFE6",
                "bg_dark": "#101820",
            }))
            .to_request();
        let saved: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(saved["font_key"], "serif");
        assert_eq!(saved["bg_light"], "#f4efe6");
        assert_eq!(saved["bg_dark"], "#101820");

        // Served to anyone, signed in or not.
        let req = actix_test::TestRequest::get().uri("/config").to_request();
        let cfg: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(cfg["ui"]["public"]["font_key"], "serif");
        assert_eq!(cfg["ui"]["public"]["bg_light"], "#f4efe6");
        assert_eq!(cfg["ui"]["public"]["bg_dark"], "#101820");

        // Clearing a field restores the built-in design for it.
        let req = actix_test::TestRequest::put()
            .uri("/platform/public-site")
            .insert_header(("Authorization", format!("Bearer {owner_token}")))
            .set_json(serde_json::json!({ "font_key": "default", "bg_light": "#f4efe6" }))
            .to_request();
        let saved: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert!(saved["font_key"].is_null());
        assert!(saved["bg_dark"].is_null());

        let req = actix_test::TestRequest::get()
            .uri("/platform/public-site")
            .insert_header(("Authorization", format!("Bearer {owner_token}")))
            .to_request();
        let read: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
        assert_eq!(read, saved);

        cleanup(&pool, &[owner, admin]).await;
    }
}
