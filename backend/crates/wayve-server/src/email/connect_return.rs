//! Where a mailbox connect lands when the provider's sign-in finishes.
//!
//! The web app connects in the browser tab, so it returns to `/emails`. The
//! iPhone app runs the sign-in in an `ASWebAuthenticationSession`, which closes
//! itself when the browser reaches its `fluxze://` callback; a connect it
//! started (`?client=ios` on the connect endpoint) returns there instead,
//! never to the web app, which isn't signed in inside that sheet. Errors carry
//! the same codes either way (`email_in_use`, `mailbox_must_match_login`, …).

use actix_web::HttpRequest;

/// The iPhone app's callback. The app passes the `fluxze` scheme to
/// `ASWebAuthenticationSession`; nothing else needs registering.
pub const APP_CALLBACK: &str = "fluxze://mailbox-connected";

/// Whether the connect was started by the iPhone app (`?client=ios`).
pub fn started_in_app(req: &HttpRequest) -> bool {
    req.query_string()
        .split('&')
        .any(|pair| pair == "client=ios")
}

/// The redirect target once the connect is done: success, or `error`.
pub fn connect_landing(frontend: &str, to_app: bool, error: Option<&str>) -> String {
    match (to_app, error) {
        (true, Some(code)) => format!("{APP_CALLBACK}?error={code}"),
        (true, None) => APP_CALLBACK.to_string(),
        (false, Some(code)) => format!("{frontend}/emails?error={code}"),
        (false, None) => format!("{frontend}/emails#connected=true"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    #[test]
    fn the_app_lands_back_in_the_app() {
        assert_eq!(
            connect_landing("https://x.test", true, None),
            "fluxze://mailbox-connected"
        );
        assert_eq!(
            connect_landing("https://x.test", true, Some("email_in_use")),
            "fluxze://mailbox-connected?error=email_in_use"
        );
    }

    #[test]
    fn the_web_lands_on_the_emails_page_as_before() {
        assert_eq!(
            connect_landing("https://x.test", false, None),
            "https://x.test/emails#connected=true"
        );
        assert_eq!(
            connect_landing("https://x.test", false, Some("email_in_use")),
            "https://x.test/emails?error=email_in_use"
        );
    }

    #[test]
    fn only_client_ios_means_the_app() {
        let app = TestRequest::post().uri("/api/email-providers/gmail/connect?client=ios");
        assert!(started_in_app(&app.to_http_request()));
        let web = TestRequest::post().uri("/api/email-providers/gmail/connect");
        assert!(!started_in_app(&web.to_http_request()));
        let other = TestRequest::post().uri("/x?client=iosx");
        assert!(!started_in_app(&other.to_http_request()));
    }
}
