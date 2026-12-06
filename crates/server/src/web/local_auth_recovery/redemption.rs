use super::{
    local_auth_response, render_local_result_page, AppState, LocalMessage, RecoveryTokenPurpose,
};
use crate::local_credentials::{self, RedeemedRecoveryToken};
use crate::organizations::request_work::async_store::blocking;
use crate::web::presentation::Presentation;
use axum::response::Response;
use http::StatusCode;

pub(super) async fn redeem(
    state: &AppState,
    purpose: RecoveryTokenPurpose,
    token: &str,
    request_id: &str,
    presentation: Presentation<'_>,
    hash_password: impl FnOnce() -> Result<String, String> + Send + 'static,
) -> Result<Option<RedeemedRecoveryToken>, Response> {
    let failure = |message| {
        local_auth_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            render_local_result_page(presentation, LocalMessage::ServerError, message, None),
        )
    };
    let pool = &state.db_pool;
    let issuer = state.issuer.as_str();
    if !local_credentials::recovery_token_is_eligible(pool, issuer, token, purpose)
        .await
        .map_err(|_| failure(LocalMessage::RedemptionFailed))?
    {
        return Ok(None);
    }
    let hash = blocking(hash_password)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "local recovery hash worker failed");
            local_auth_response(
                StatusCode::SERVICE_UNAVAILABLE,
                render_local_result_page(
                    presentation,
                    LocalMessage::TemporarilyUnavailable,
                    LocalMessage::TryAgain,
                    None,
                ),
            )
        })?
        .map_err(|_| failure(LocalMessage::PasswordProcessingFailed))?;
    local_credentials::redeem_recovery_token(pool, issuer, token, purpose, &hash, request_id)
        .await
        .map_err(|_| failure(LocalMessage::RedemptionFailed))
}

#[cfg(test)]
mod tests;
