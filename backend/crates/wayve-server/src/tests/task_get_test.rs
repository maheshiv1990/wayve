// GET /tasks/{task_number}: one of the caller's own tasks by its # number.
// Another user's number and a number that doesn't exist are the same 404, and
// the fixed `/tasks/assignable-users` route is not captured as a task number.
#[cfg(test)]
mod tests {
    use crate::tasks;
    use crate::test_support::{insert_local_user, jwt_for, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use sqlx::PgPool;

    async fn cleanup(pool: &PgPool, user_id: i32) {
        // tasks cascade from users on delete.
        let _ = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(pool)
            .await;
    }

    async fn new_user(pool: &PgPool) -> (i32, String) {
        let email = random_email();
        let user_id = insert_local_user(pool, &email, "pw123456").await;
        (user_id, jwt_for(user_id, &email))
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn returns_own_task_by_number_and_hides_others() {
        let pool = test_pool().await;
        let (owner_id, owner_token) = new_user(&pool).await;
        let (other_id, other_token) = new_user(&pool).await;
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .configure(tasks::routes),
        )
        .await;

        // Two tasks, so the second one's number (2) differs from its row id.
        let mut numbers = Vec::new();
        for name in ["First", "Second"] {
            let req = actix_test::TestRequest::post()
                .uri("/tasks")
                .insert_header(("Authorization", format!("Bearer {owner_token}")))
                .set_json(serde_json::json!({ "name": name }))
                .to_request();
            let created: serde_json::Value = actix_test::call_and_read_body_json(&app, req).await;
            let number = created["task_number"]
                .as_i64()
                .unwrap_or_else(|| panic!("created task has no task_number: {created}"));
            numbers.push((number, created["id"].clone()));
        }
        let (second_number, second_id) = numbers[1].clone();

        // The owner gets the task by its number.
        let req = actix_test::TestRequest::get()
            .uri(&format!("/tasks/{second_number}"))
            .insert_header(("Authorization", format!("Bearer {owner_token}")))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let task: serde_json::Value = actix_test::read_body_json(resp).await;
        assert_eq!(task["name"], "Second");
        assert_eq!(task["task_number"].as_i64(), Some(second_number));
        assert_eq!(task["id"], second_id);

        // Another user asking for the same number gets 404, not the owner's task.
        let req = actix_test::TestRequest::get()
            .uri(&format!("/tasks/{second_number}"))
            .insert_header(("Authorization", format!("Bearer {other_token}")))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // A number the owner doesn't have, zero and a non-number are all 404.
        for uri in ["/tasks/999999", "/tasks/0", "/tasks/-1", "/tasks/abc"] {
            let req = actix_test::TestRequest::get()
                .uri(uri)
                .insert_header(("Authorization", format!("Bearer {owner_token}")))
                .to_request();
            let resp = actix_test::call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }

        // No credentials: 401.
        let req = actix_test::TestRequest::get()
            .uri(&format!("/tasks/{second_number}"))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        cleanup(&pool, owner_id).await;
        cleanup(&pool, other_id).await;
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn assignable_users_is_not_taken_for_a_task_number() {
        let pool = test_pool().await;
        let (user_id, token) = new_user(&pool).await;
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .configure(tasks::routes),
        )
        .await;

        let req = actix_test::TestRequest::get()
            .uri("/tasks/assignable-users")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = actix_test::read_body_json(resp).await;
        assert!(
            body.is_array(),
            "expected the assignable-users list: {body}"
        );

        cleanup(&pool, user_id).await;
    }
}
