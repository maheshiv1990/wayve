use crate::email::account::{
    invalidate_email_account_cache, invalidate_user_account_list_cache,
    load_account_summaries_for_user,
};
use crate::email::revoke::{GRANT_COLUMNS, revoke_after_mailbox_delete};
use crate::prelude::*;
use actix_web::{delete, put};
use serde::Deserialize;
use tracing::{info, instrument};
use wayve_security::jwt::get_user_id_from_request;

#[get("/accounts")]
#[instrument(target = "http", skip(req, pool))]
pub(crate) async fn get_accounts(req: HttpRequest, pool: web::Data<PgPool>) -> AppResult {
    let user_id = get_user_id_from_request(&req).ok_or(AppError::Unauthorized)?;

    let rows = load_account_summaries_for_user(pool.get_ref(), user_id).await?;

    Ok(HttpResponse::Ok().json(rows))
}

#[derive(Deserialize)]
pub struct UpdateAccountNameBody {
    display_name: Option<String>,
}

#[put("/accounts/{id}/display-name")]
#[instrument(target = "http", skip(req, pool, body))]
pub async fn update_account_display_name(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<i32>,
    body: web::Json<UpdateAccountNameBody>,
) -> AppResult {
    let user_id = get_user_id_from_request(&req).ok_or(AppError::Unauthorized)?;

    let id = path.into_inner();
    let display_name = body
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let result = sqlx::query(
        r#"
        UPDATE email_accounts
        SET display_name = $1
        WHERE id = $2 AND user_id = $3
        "#,
    )
    .bind(display_name)
    .bind(id)
    .bind(user_id)
    .execute(pool.get_ref())
    .await?;

    if result.rows_affected() == 0 {
        return Ok(HttpResponse::NotFound().json(serde_json::json!({
            "error": "Email account not found"
        })));
    }

    invalidate_user_account_list_cache(user_id).await;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "updated": true })))
}

#[delete("/accounts/{id}")]
#[instrument(target = "http", skip(req, pool))]
pub async fn delete_account(
    req: HttpRequest,
    pool: web::Data<PgPool>,
    path: web::Path<i32>,
) -> AppResult {
    let user_id = get_user_id_from_request(&req).ok_or(AppError::Unauthorized)?;

    let id = path.into_inner();

    // A personal account's own sign-in address is its primary mailbox and
    // stays connected for the life of the account.
    let is_primary: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM email_accounts a
             JOIN users u ON u.id = a.user_id
            WHERE a.id = $1 AND a.user_id = $2
              AND u.account_type = 'personal'
              AND lower(u.email) = lower(a.email))",
    )
    .bind(id)
    .bind(user_id)
    .fetch_one(pool.get_ref())
    .await?;
    if is_primary {
        return Ok(HttpResponse::Conflict().json(serde_json::json!({
            "error": "primary_mailbox",
            "message": "Your account's primary email can't be removed."
        })));
    }

    let deleted = sqlx::query(&format!(
        "DELETE FROM email_accounts WHERE id = $1 AND user_id = $2 RETURNING {GRANT_COLUMNS}"
    ))
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool.get_ref())
    .await?;

    let Some(deleted) = deleted else {
        return Ok(HttpResponse::NotFound().finish());
    };

    invalidate_email_account_cache(id).await;
    invalidate_user_account_list_cache(user_id).await;
    info!("Email account deleted: id={} user_id={}", id, user_id);
    // Best effort, after the row is gone: cancel the grant at Google unless
    // another Hadal account still has this address connected.
    revoke_after_mailbox_delete(pool.get_ref(), &deleted).await;
    crate::audit::record_action(
        pool.get_ref(),
        &req,
        crate::audit::AuditEvent {
            actor_user_id: user_id,
            action: "email_account_delete",
            resource_type: "email_account",
            resource_id: Some(id.to_string()),
            metadata: None,
        },
    )
    .await;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "deleted": true })))
}

pub fn routes(cfg: &mut actix_web::web::ServiceConfig) {
    cfg.service(get_accounts)
        .service(update_account_display_name)
        .service(delete_account);
}
