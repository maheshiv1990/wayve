//! The root span for every HTTP request: the same fields tracing-actix-web's
//! default span records, except that `http.target` has secret query values
//! redacted.
//!
//! The default records the raw path and query, so `?token=` on /ws/chat and
//! /ws/call (session JWTs) and on /gmail/push (the push secret) were written to
//! tracing.log in full. A parameter whose name looks secret keeps its name and
//! loses its value: `/ws/chat?token=[REDACTED]`. Other parameters are kept, so
//! the log still shows e.g. `/api/emails?folder=inbox`.
//!
//! The same applies to path parameters: a route segment whose `{name}` looks
//! secret is replaced, so `/api/secure-messages/{token}` logs as
//! `/api/secure-messages/[REDACTED]` while `/api/emails/123` keeps its id.

use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::Version;
use actix_web::{Error, HttpMessage};
use tracing::Span;
use tracing_actix_web::{DefaultRootSpanBuilder, RequestId, RootSpanBuilder};

/// Query parameter names containing any of these (case-insensitive) have their
/// value replaced. Deliberately broad: logging `?code=[REDACTED]` for a
/// harmless code costs nothing, logging a real secret can't be undone.
const SECRET_PARAM_HINTS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "key",
    "code",
    "state",
    "sig",
    "auth",
    "session",
    "jwt",
    "otp",
    "nonce",
    "credential",
    // Not a secret, but personal data with no place in request logs.
    "email",
];

/// Secret parameters whose name is too short to be a substring hint: `t` is
/// the channel invite link token (`/chat/channels/{id}/join?t=…`).
const SECRET_PARAM_EXACT: &[&str] = &["t"];

pub const REDACTED: &str = "[REDACTED]";

fn is_secret_param(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SECRET_PARAM_EXACT.contains(&name.as_str())
        || SECRET_PARAM_HINTS.iter().any(|hint| name.contains(hint))
}

/// `path?query` with the value of every secret-looking parameter replaced by
/// [`REDACTED`]. Parameter order and the other values are left as they were.
pub fn redact_target(path: &str, query: Option<&str>) -> String {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return path.to_string();
    };
    let pairs: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if is_secret_param(name) => format!("{name}={REDACTED}"),
            _ => pair.to_string(),
        })
        .collect();
    format!("{path}?{}", pairs.join("&"))
}

/// Whether a route-pattern segment holds a `{name}` (or `{name:regex}`)
/// parameter whose name looks secret.
fn is_secret_segment(segment: &str) -> bool {
    segment.split('{').skip(1).any(|param| {
        let name = param.split(['}', ':']).next().unwrap_or(param);
        is_secret_param(name)
    })
}

/// `path` with every segment that the matched route `pattern` declares as a
/// secret-looking parameter replaced by [`REDACTED`]. With no pattern, or none
/// of its parameters secret, the path is returned unchanged. When the path and
/// pattern don't align segment by segment (tail matches), the pattern itself is
/// returned, which carries no values at all.
pub fn redact_path(path: &str, pattern: Option<&str>) -> String {
    let Some(pattern) = pattern else {
        return path.to_string();
    };
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    if !pattern_segments.iter().any(|s| is_secret_segment(s)) {
        return path.to_string();
    }
    let path_segments: Vec<&str> = path.split('/').collect();
    if path_segments.len() != pattern_segments.len() {
        return pattern.to_string();
    }
    path_segments
        .iter()
        .zip(&pattern_segments)
        .map(|(seg, pat)| {
            if is_secret_segment(pat) {
                REDACTED
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn http_flavor(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_2 => "2.0",
        Version::HTTP_3 => "3.0",
        _ => "1.1",
    }
}

pub struct RedactingRootSpanBuilder;

impl RootSpanBuilder for RedactingRootSpanBuilder {
    fn on_request_start(request: &ServiceRequest) -> Span {
        let method = request.method().as_str().to_owned();
        let pattern = request.match_pattern();
        let route = pattern.clone().unwrap_or_else(|| "default".to_string());
        let user_agent = request
            .headers()
            .get("User-Agent")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (scheme, host, client_ip) = {
            let conn = request.connection_info();
            (
                conn.scheme().to_owned(),
                conn.host().to_owned(),
                conn.realip_remote_addr().unwrap_or("").to_owned(),
            )
        };
        let request_id = request
            .extensions()
            .get::<RequestId>()
            .map(|id| id.to_string())
            .unwrap_or_default();
        let path = redact_path(request.uri().path(), pattern.as_deref());
        let target = redact_target(&path, request.uri().query());

        tracing::info_span!(
            "HTTP request",
            http.method = %method,
            http.route = %route,
            http.flavor = %http_flavor(request.version()),
            http.scheme = %scheme,
            http.host = %host,
            http.client_ip = %client_ip,
            http.user_agent = %user_agent,
            http.target = %target,
            http.status_code = tracing::field::Empty,
            otel.name = %format!("{method} {route}"),
            otel.kind = "server",
            otel.status_code = tracing::field::Empty,
            trace_id = tracing::field::Empty,
            request_id = %request_id,
            exception.message = tracing::field::Empty,
            exception.details = tracing::field::Empty,
        )
    }

    fn on_request_end<B: MessageBody>(span: Span, outcome: &Result<ServiceResponse<B>, Error>) {
        DefaultRootSpanBuilder::on_request_end(span, outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_session_tokens_and_push_secret() {
        assert_eq!(
            redact_target("/ws/chat", Some("token=eyJhbGciOiJIUzI1NiJ9.x.y")), // gitleaks:allow (fake JWT for the redaction test)
            "/ws/chat?token=[REDACTED]"
        );
        assert_eq!(
            redact_target("/ws/call", Some("token=eyJ.a.b&user_id=42")),
            "/ws/call?token=[REDACTED]&user_id=42"
        );
        assert_eq!(
            redact_target("/gmail/push", Some("token=s3cret")),
            "/gmail/push?token=[REDACTED]"
        );
    }

    #[test]
    fn redacts_other_secret_looking_params_case_insensitively() {
        assert_eq!(
            redact_target("/oauth/callback", Some("code=4/abc&state=xyz&scope=email")),
            "/oauth/callback?code=[REDACTED]&state=[REDACTED]&scope=email"
        );
        assert_eq!(
            redact_target("/x", Some("Access_Token=a&API_KEY=b&reset%5Ftoken=c")),
            "/x?Access_Token=[REDACTED]&API_KEY=[REDACTED]&reset%5Ftoken=[REDACTED]"
        );
        assert_eq!(
            redact_target("/api/auth/sso/start", Some("email=a%40b.com")),
            "/api/auth/sso/start?email=[REDACTED]"
        );
    }

    #[test]
    fn redacts_secret_path_parameters() {
        let token = "q3J8x_Zk2bW9vT1mN4pR7sY0uE6hA5cD8fG2iL3oK1w"; // gitleaks:allow (fake secure-message token)
        assert_eq!(
            redact_path(
                &format!("/api/secure-messages/{token}"),
                Some("/api/secure-messages/{token}")
            ),
            "/api/secure-messages/[REDACTED]"
        );
        assert_eq!(
            redact_path(
                &format!("/api/emails/secure/{token}"),
                Some("/api/emails/secure/{token}")
            ),
            "/api/emails/secure/[REDACTED]"
        );
        assert_eq!(
            redact_path("/x/abc/s3cret", Some("/x/{id}/{reset_token:[A-Za-z0-9]+}")),
            "/x/abc/[REDACTED]"
        );
        // Can't align a tail match: fall back to the value-free pattern.
        assert_eq!(redact_path("/x/a/b/c", Some("/x/{token}*")), "/x/{token}*");
    }

    #[test]
    fn keeps_ordinary_path_parameters() {
        assert_eq!(
            redact_path("/api/emails/123", Some("/api/emails/{id}")),
            "/api/emails/123"
        );
        assert_eq!(redact_path("/api/health", None), "/api/health");
    }

    #[test]
    fn the_channel_invite_parameter_is_redacted_but_other_short_names_are_not() {
        assert_eq!(
            redact_target("/api/chat/channels/7/join", Some("t=abc123&c=7")),
            "/api/chat/channels/7/join?t=[REDACTED]&c=7"
        );
        assert_eq!(
            redact_target("/x", Some("tab=2&sort=date")),
            "/x?tab=2&sort=date"
        );
    }

    #[test]
    fn keeps_ordinary_queries_and_bare_paths() {
        assert_eq!(
            redact_target("/api/emails", Some("folder=inbox&page=2")),
            "/api/emails?folder=inbox&page=2"
        );
        assert_eq!(
            redact_target("/api/chat/presence", Some("ids=1,2,3")),
            "/api/chat/presence?ids=1,2,3"
        );
        assert_eq!(redact_target("/api/health", None), "/api/health");
        assert_eq!(redact_target("/api/health", Some("")), "/api/health");
        // A flag with no value has nothing to hide.
        assert_eq!(redact_target("/x", Some("token")), "/x?token");
    }
}
