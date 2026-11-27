use actix_web::{HttpRequest, HttpResponse};

use wayve_security::jwt::{decode_jwt, token_from_request, token_revoked};

// The error is the ready-made HttpResponse to return (128+ bytes since actix-web 4.20).
#[allow(clippy::result_large_err)]
pub fn get_user_id(req: &HttpRequest) -> Result<i32, HttpResponse> {
    // The JWT may arrive in the Authorization header or the auth cookie: a
    // cookie-only session, such as one from an OAuth login, has no Bearer header.
    let token = token_from_request(req)
        .ok_or_else(|| HttpResponse::Unauthorized().body("Missing token"))?;
    // A logged-out or otherwise revoked session (see `crate::session_revocation`).
    if token_revoked(req) {
        return Err(HttpResponse::Unauthorized().body("Invalid token"));
    }

    let decoded =
        decode_jwt(&token).ok_or_else(|| HttpResponse::Unauthorized().body("Invalid token"))?;

    Ok(decoded.sub)
}
