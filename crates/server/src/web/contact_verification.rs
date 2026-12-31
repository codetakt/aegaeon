//! Authenticated contact changes; this surface never resets credentials or logs in.
mod csrf;
mod input;
mod rendering;
#[cfg(test)]
pub(super) mod tests;

use super::{
    auth_session::AuthSession,
    presentation::{LocalMessage, Presentation},
    AppState,
};
use crate::contact_primitives::verification::{self, BrowserBinding};
use crate::local_credentials::FreshLocalAuthentication;
use crate::organizations::{repository::RepositoryError, AuthorityError};
use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, State},
    http::{HeaderMap, Method, Request, StatusCode, Uri},
    response::Response,
};
use std::{net::SocketAddr, sync::Arc};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Begin,
    Verify,
    Status,
}

impl Action {
    fn path(self) -> &'static str {
        match self {
            Self::Begin => "/auth/contact",
            Self::Verify => "/auth/contact/verify",
            Self::Status => "/auth/contact/status",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Begin => "begin",
            Self::Verify => "verify",
            Self::Status => "status",
        }
    }
    fn csrf_cookie(self) -> &'static str {
        match self {
            Self::Begin => "__Host-aegaeon-contact-begin",
            Self::Verify => "__Host-aegaeon-contact-verify",
            Self::Status => "__Host-aegaeon-contact-status",
        }
    }
    fn from_path(path: &str) -> Result<Self, ContactError> {
        match path {
            "/auth/contact" => Ok(Self::Begin),
            "/auth/contact/verify" => Ok(Self::Verify),
            "/auth/contact/status" => Ok(Self::Status),
            _ => Err(invalid()),
        }
    }
}

struct ContactError {
    status: StatusCode,
    message: LocalMessage,
}

impl ContactError {
    fn status(&self) -> StatusCode {
        self.status
    }

    fn render(&self, presentation: Presentation<'_>) -> Response {
        rendering::result(presentation, self.status(), self.message)
    }
}

fn error(status: StatusCode, message: LocalMessage) -> ContactError {
    ContactError { status, message }
}
fn invalid() -> ContactError {
    error(StatusCode::BAD_REQUEST, LocalMessage::ContactInvalid)
}
fn unavailable() -> ContactError {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        LocalMessage::ContactUnavailable,
    )
}
fn repository_error(e: &RepositoryError) -> ContactError {
    match e {
        RepositoryError::Authority(AuthorityError::Exhausted) => {
            error(StatusCode::TOO_MANY_REQUESTS, LocalMessage::ContactLimit)
        }
        RepositoryError::Authority(_) => invalid(),
        _ => unavailable(),
    }
}

struct Browser {
    session: AuthSession,
    binding: BrowserBinding,
}

async fn browser(state: &AppState, headers: &HeaderMap) -> Result<Browser, ContactError> {
    let id = input::cookie(headers, super::AUTH_SESSION_COOKIE_NAME)?
        .filter(|s| Uuid::parse_str(s).is_ok_and(|id| !id.is_nil() && id.to_string() == *s))
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, LocalMessage::ContactSignIn))?;
    let session = state
        .browser_auth
        .auth_sessions
        .try_get_async(id.clone())
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, LocalMessage::ContactExpiredSignIn))?;
    let authority = session.local_authentication.as_ref().ok_or_else(invalid)?;
    if authority.environment_id() != state.environment_id
        || authority.issuer() != state.issuer.as_str()
        || authority.subject() != session.user_id
        || session.original_authentication.is_some()
        || session.upstream_logout.is_some()
    {
        return Err(invalid());
    }
    let (selection, current) = verification::browser_session_policy(
        &state.db_pool,
        state.environment_id,
        &state.issuer,
        authority,
        session.acr.as_deref(),
        i64::try_from(session.auth_time_epoch_secs).map_err(|_| invalid())?,
    )
    .await
    .map_err(|error| repository_error(&error))?;
    if !current {
        return Err(invalid());
    }
    let binding = state
        .browser_auth
        .auth_sessions
        .contact_binding(
            &state.db_pool,
            state.environment_id,
            selection.generation(),
            &id,
            &session,
        )
        .map_err(|_| unavailable())?;
    Ok(Browser { session, binding })
}

async fn budget(state: &AppState, browser: &Browser) -> Result<(), ContactError> {
    // Stable across sessions and runtime generations. Only an authenticated,
    // immutable account key can allocate a bucket; no supplied address is a key.
    let authority = browser
        .session
        .local_authentication
        .as_ref()
        .ok_or_else(invalid)?;
    let limiter = Arc::new(crate::device_authz::VerificationRateLimiter::from_postgres(
        state.db_pool.clone(),
        &crate::config::RuntimeStateNamespace::from_environment_id(state.environment_id),
        "contact-browser",
    ));
    if !limiter
        .try_check_async(authority.end_user_id().to_string())
        .await
        .map_err(|_| unavailable())?
    {
        return Err(error(
            StatusCode::TOO_MANY_REQUESTS,
            LocalMessage::ContactThrottled,
        ));
    }
    Ok(())
}

async fn process(
    state: &AppState,
    presentation: Presentation<'_>,
    uri: &Uri,
    request: Request<Body>,
) -> Result<Response, ContactError> {
    let action = Action::from_path(uri.path())?;
    let headers = request.headers().clone();
    let method = request.method().clone();
    if method == Method::POST {
        input::same_origin(state, &headers)?;
    }
    let browser = browser(state, &headers).await?;
    budget(state, &browser).await?;
    if method == Method::GET || method == Method::HEAD {
        let operation = input::query_operation(uri, action)?;
        if method == Method::HEAD {
            return Ok(rendering::result(
                presentation,
                StatusCode::OK,
                LocalMessage::ContactAvailable,
            ));
        }
        let token = csrf::create(state, &browser.binding, action).await?;
        return rendering::form(presentation, action, operation, &token);
    }
    if method != Method::POST || uri.query().is_some_and(|q| !q.is_empty()) {
        return Err(invalid());
    }
    if let Err(response) = super::request_admission::enforce_content_type(
        request.headers(),
        "application/x-www-form-urlencoded",
        &state.issuer,
    ) {
        return Ok(response);
    }
    let submitted = input::submission(request, action).await?;
    csrf::consume(state, &browser.binding, action, &headers, &submitted.csrf).await?;
    let authority = browser
        .session
        .local_authentication
        .as_ref()
        .ok_or_else(invalid)?;
    let fresh = FreshLocalAuthentication::verify(&state.db_pool, authority, &submitted.password)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(|| {
            error(
                StatusCode::UNAUTHORIZED,
                LocalMessage::ContactIncorrectPassword,
            )
        })?;
    // No new session is created. These APIs recheck and lock the original
    // session, current password, policy and generation through the same commit.
    match action {
        Action::Begin => {
            let challenge = verification::begin_change_bound(
                &state.db_pool,
                &fresh,
                Some(&browser.binding),
                &submitted.address,
                submitted.operation,
            )
            .await
            .map_err(|error| repository_error(&error))?;
            Ok(rendering::requested(presentation, &challenge))
        }
        Action::Verify => {
            verification::complete_change_bound(
                &state.db_pool,
                &fresh,
                Some(&browser.binding),
                submitted.operation,
                &submitted.proof,
            )
            .await
            .map_err(|error| repository_error(&error))?;
            Ok(rendering::result(
                presentation,
                StatusCode::OK,
                LocalMessage::ContactVerified,
            ))
        }
        Action::Status => {
            let result = verification::inspect_change_bound(
                &state.db_pool,
                &fresh,
                Some(&browser.binding),
                submitted.operation,
            )
            .await
            .map_err(|error| repository_error(&error))?;
            Ok(rendering::result(
                presentation,
                StatusCode::OK,
                if result.is_some() {
                    LocalMessage::ContactCompleted
                } else {
                    LocalMessage::ContactPending
                },
            ))
        }
    }
}

pub(super) async fn handle(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    request: Request<Body>,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    if let Err(kind) = state.transport.enforce(Some(remote), request.headers()) {
        return super::transport_rejection(&state, kind);
    }
    let presentation = state.presentation_for(request.headers(), None);
    match process(&state, presentation, &uri, request).await {
        Ok(response) => response,
        Err(error) => error.render(presentation),
    }
}

pub(super) fn routes() -> axum::Router<AppState> {
    use axum::routing::get;
    axum::Router::new()
        .route("/auth/contact", get(handle).post(handle))
        .route("/auth/contact/verify", get(handle).post(handle))
        .route("/auth/contact/status", get(handle).post(handle))
}
