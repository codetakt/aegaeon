use crate::web::presentation::LocalMessage;
use axum::extract::{OriginalUri, Query, State};
use axum::response::Response;
use http::{HeaderMap, StatusCode};
use serde::Deserialize;

use super::super::{
    enforce_no_credentials_in_uri, local_password_session_acr_with_policy, normalized_acr,
    render_local_login_form, render_local_result_page, validate_return_to, AppState,
};
use crate::web::local_auth_support::{
    local_auth_response, local_password_acr_error_response, try_local_csrf_token_async,
};

#[derive(Deserialize, Default)]
pub(in crate::web) struct LocalLoginQuery {
    return_to: Option<String>,
    acr: Option<String>,
}

pub(in crate::web) async fn local_login_get(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(query): Query<LocalLoginQuery>,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    if let Err(resp) = enforce_no_credentials_in_uri(&uri, state.issuer.as_str()) {
        return resp;
    }
    let presentation = state.presentation_for(&headers, None);
    let return_to = match validate_return_to(query.return_to) {
        Ok(value) => value,
        Err(_) => {
            return local_auth_response(
                StatusCode::BAD_REQUEST,
                render_local_result_page(
                    presentation,
                    LocalMessage::InvalidRequest,
                    LocalMessage::InvalidReturn,
                    None,
                ),
            );
        }
    };
    let requested_acr = normalized_acr(query.acr.as_deref());
    let local_auth_policy = state.cfg.effective_local_auth_policy();
    let webauthn = super::super::local_webauthn::offered(&state, requested_acr.as_deref());
    let password =
        local_password_session_acr_with_policy(&local_auth_policy, requested_acr.as_deref())
            .is_ok()
            || super::super::local_totp::can_complete(&state, requested_acr.as_deref());
    if !password && !webauthn {
        return local_password_acr_error_response(presentation);
    }
    let csrf_token =
        match try_local_csrf_token_async(presentation, state.device.local_auth_csrf_store.clone())
            .await
        {
            Ok(token) => token,
            Err(response) => return response,
        };
    let bound_locale = match super::super::authorize_reauthentication::bind_form(
        &state,
        &headers,
        return_to.as_deref(),
        &csrf_token,
    )
    .await
    {
        Ok(locale) => locale,
        Err(response) => return response,
    };
    let presentation = state.presentation_for(
        &headers,
        bound_locale.map(crate::web::presentation::Locale::tag),
    );
    if webauthn {
        let html = super::super::local_webauthn::login_choice(
            presentation,
            return_to.as_deref(),
            requested_acr.as_deref(),
            &csrf_token,
            password,
        );
        return super::login_form_response(StatusCode::OK, html, &csrf_token);
    }
    super::login_form_response(
        StatusCode::OK,
        render_local_login_form(
            presentation,
            return_to.as_deref(),
            requested_acr.as_deref(),
            &csrf_token,
            None,
        ),
        &csrf_token,
    )
}
