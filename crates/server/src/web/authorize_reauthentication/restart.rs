//! An invalidated login can restart only the captured local authentication flow.
//! The receipt metadata is never converted back into an authorizing session.
use super::*;
use crate::web::presentation::LocalMessage;
use axum::http::{header, HeaderValue};

pub(super) async fn local_only(state: &AppState, ctx: &AuthorizeRequestContext) -> Response {
    let Some(login) = ctx.pending_organization_login.as_ref() else {
        return invalid();
    };
    if ctx.prompt.contains("none")
        || login
            .pending
            .snapshot
            .get("upstream_reauthentication")
            .is_some()
    {
        return invalid();
    }
    let acr =
        match crate::web::authorize_endpoint::authorize_selected_acr(state, ctx, &state.issuer) {
            Ok(acr) => acr,
            Err(response) => return response,
        };
    if crate::web::local_password_session_acr_with_policy(
        &state.cfg.effective_local_auth_policy(),
        acr.as_deref(),
    )
    .is_err()
    {
        return invalid();
    }
    // Rotate the same completed primary row by CAS. Its expiry is unchanged;
    // only one concurrent requester can obtain replacement handles.
    let (resume, cookie) = match start_fresh_organization_login(state, ctx, None, None).await {
        Ok(handles) => handles,
        Err(response) => return response,
    };
    let login =
        crate::web::authorize_login_redirect::build_local_login_redirect(&resume, acr.as_deref());
    let mut response = crate::web::local_auth_support::local_auth_response(
        StatusCode::OK,
        crate::web::render_local_result_page(
            ctx.presentation(state),
            LocalMessage::SignInAgain,
            LocalMessage::SignInTooEarly,
            Some(&login),
        ),
    );
    let Ok(cookie) = HeaderValue::from_str(&cookie) else {
        return unavailable();
    };
    response.headers_mut().append(header::SET_COOKIE, cookie);
    crate::util::apply_no_cache_headers(&mut response);
    response
}
