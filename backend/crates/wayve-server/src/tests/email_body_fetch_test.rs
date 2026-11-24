#[cfg(test)]
mod tests {
    use crate::email::body_worker::fetch_one;
    use crate::email::utils::{decode_base64, extract_body};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn decodes_gmail_base64_with_or_without_padding() {
        // "hi!?" is 4 bytes, so its base64 needs "==" padding.
        assert_eq!(decode_base64("aGkhPw=="), "hi!?");
        assert_eq!(decode_base64("aGkhPw"), "hi!?");
        // base64url alphabet ("-", "_") and the standard one ("+", "/").
        assert_eq!(decode_base64("Pz8-"), "??>");
        assert_eq!(decode_base64("Pz8+"), "??>");
        assert_eq!(decode_base64("P_8"), decode_base64("P/8="));
    }

    #[test]
    fn extracts_an_unpadded_html_part() {
        let payload = json!({
            "mimeType": "multipart/alternative",
            "parts": [
                { "mimeType": "text/plain", "body": { "data": "aGkhPw" } },
                { "mimeType": "text/html", "body": { "data": "PHA-aGk8L3A-" } },
            ]
        });
        assert_eq!(extract_body(&payload).as_deref(), Some("<p>hi</p>"));
    }

    async fn fetch_with_status(status: u16, body: serde_json::Value) -> anyhow::Result<String> {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gmail/v1/users/me/messages/m1"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&mock)
            .await;
        // SAFETY: tests touching env are #[serial].
        unsafe { std::env::set_var("GMAIL_API_BASE", mock.uri()) };
        let result = fetch_one("token", 1, 1, "m1").await.map(|f| f.body);
        unsafe { std::env::remove_var("GMAIL_API_BASE") };
        result
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_gmail_error_is_not_stored_as_an_empty_body() {
        let error =
            json!({ "error": { "code": 429, "message": "Too many concurrent requests for user" } });
        assert!(
            fetch_with_status(429, error).await.is_err(),
            "a 429 must fail so the row stays pending and is retried"
        );
        let error = json!({ "error": { "code": 401 } });
        assert!(fetch_with_status(401, error).await.is_err());
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_message_gone_from_gmail_is_settled_not_retried_forever() {
        let gone = json!({ "error": { "code": 404 } });
        let body = fetch_with_status(404, gone)
            .await
            .unwrap_or_else(|err| panic!("404 should settle the row: {err}"));
        assert_eq!(body, "");
    }

    #[actix_web::test]
    #[serial_test::serial]
    async fn a_good_reply_yields_the_body() {
        let message = json!({
            "id": "m1",
            "snippet": "hi",
            "payload": { "mimeType": "text/html", "body": { "data": "PHA-aGk8L3A-" } }
        });
        let body = fetch_with_status(200, message)
            .await
            .unwrap_or_else(|err| panic!("200 should yield the body: {err}"));
        assert_eq!(body, "<p>hi</p>");
    }
}
