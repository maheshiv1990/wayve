// POST /auth/recover-with-mnemonic must not reveal which emails have an account
// with a recovery phrase. An unknown email, an account without a phrase, and a
// wrong phrase all get the same 400 body, and all of them run the expensive
// PBKDF2 first: skipping it on the first two would answer them measurably
// faster, and the timing alone would tell the cases apart.
#[cfg(test)]
mod tests {
    use crate::routes::auth::{RECOVERY_DERIVATIONS, recover_with_mnemonic};
    use crate::test_support::{insert_local_user, random_email, test_pool};
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use sqlx::PgPool;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const GENERIC: &str = "Invalid email or recovery phrase";

    /// 9 bytes, as the frontend sends: the BIP-39 entropy of a 6-word phrase.
    fn entropy() -> String {
        B64.encode([7u8; 9])
    }

    /// A user with a wrapped envelope on file. The ciphertext is random bytes,
    /// so no phrase decrypts it and every attempt is a wrong phrase.
    async fn user_with_phrase(pool: &PgPool) -> String {
        let email = random_email();
        let id = insert_local_user(pool, &email, "password123").await;
        sqlx::query(
            "INSERT INTO user_wrapped_keys (user_id, v, iv, pub_key, ct) \
             VALUES ($1, 1, $2, 'test-pub', $3)",
        )
        .bind(id)
        .bind(B64.encode([1u8; 12]))
        .bind(B64.encode([2u8; 48]))
        .execute(pool)
        .await
        .unwrap_or_else(|e| panic!("insert envelope: {e}"));
        email
    }

    async fn user_without_phrase(pool: &PgPool) -> String {
        let email = random_email();
        insert_local_user(pool, &email, "password123").await;
        email
    }

    /// Status, response message, derivations run, and time taken.
    async fn recover(
        pool: &PgPool,
        email: &str,
        mnemonic_entropy: &str,
    ) -> (StatusCode, String, usize, Duration) {
        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(recover_with_mnemonic),
        )
        .await;
        let req = actix_test::TestRequest::post()
            .uri("/auth/recover-with-mnemonic")
            .set_json(serde_json::json!({
                "email": email,
                "mnemonic_entropy": mnemonic_entropy,
                "new_password": "new-password-123",
            }))
            .to_request();
        let before = RECOVERY_DERIVATIONS.load(Ordering::SeqCst);
        let started = Instant::now();
        let resp = actix_test::call_service(&app, req).await;
        let took = started.elapsed();
        let derived = RECOVERY_DERIVATIONS.load(Ordering::SeqCst) - before;
        let status = resp.status();
        let body: serde_json::Value = actix_test::read_body_json(resp).await;
        let message = body["message"].as_str().unwrap_or_default().to_string();
        (status, message, derived, took)
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn every_failure_derives_a_key_and_answers_the_same() {
        let pool = test_pool().await;
        let cases = [
            ("unknown email", random_email()),
            ("account without a phrase", user_without_phrase(&pool).await),
            ("wrong phrase", user_with_phrase(&pool).await),
        ];
        for (case, email) in &cases {
            let (status, message, derived, _) = recover(&pool, email, &entropy()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
            assert_eq!(message, GENERIC, "{case}");
            assert_eq!(derived, 1, "{case}: must run exactly one PBKDF2");
        }
    }

    /// The property the counter stands for: an unknown email takes about as
    /// long as a real account with a wrong phrase. PBKDF2 dominates both, so
    /// the ratio sits near 1; before the dummy derivation it was near 0.
    #[actix_web::test]
    #[serial_test::serial]
    async fn an_unknown_email_takes_as_long_as_a_wrong_phrase() {
        let pool = test_pool().await;
        let real = user_with_phrase(&pool).await;
        // Warm up the pool and blocking threads so the first timing isn't skewed.
        recover(&pool, &real, &entropy()).await;

        let (.., wrong_phrase) = recover(&pool, &real, &entropy()).await;
        let (.., unknown) = recover(&pool, &random_email(), &entropy()).await;
        let ratio = unknown.as_secs_f64() / wrong_phrase.as_secs_f64();
        assert!(
            ratio > 0.5,
            "unknown email {unknown:?} vs wrong phrase {wrong_phrase:?} (ratio {ratio:.2})"
        );
    }

    /// A malformed phrase is rejected before the lookup, so its answer doesn't
    /// depend on the account either, and it never pays for a PBKDF2.
    #[actix_web::test]
    #[serial_test::serial]
    async fn a_malformed_phrase_gets_the_same_answer_for_any_email() {
        let pool = test_pool().await;
        for email in [random_email(), user_with_phrase(&pool).await] {
            let (status, message, derived, _) = recover(&pool, &email, "not base64!").await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(message, "Invalid recovery phrase");
            assert_eq!(derived, 0);
        }
    }
}
