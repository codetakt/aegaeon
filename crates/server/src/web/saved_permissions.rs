//! A browser can list and explicitly withdraw only its own durable approvals.
mod identity;

pub(super) async fn browser_owner(
    state: &AppState,
    tx: &mut sqlx::PgTransaction<'_>,
    sid: &str,
) -> Result<Uuid, StatusCode> {
    identity::Browser {
        sid: sid.to_owned(),
    }
    .owner(state, tx)
    .await
}

pub(super) async fn browser_authority(
    state: &AppState,
    tx: &mut sqlx::PgTransaction<'_>,
    sid: &str,
) -> Result<(Uuid, crate::offline_consent::Origin), StatusCode> {
    identity::Browser {
        sid: sid.to_owned(),
    }
    .authority(state, tx)
    .await
}

mod rendering;
#[cfg(test)]
pub(super) mod tests;
use super::{presentation::Presentation, AppState};
use crate::remembered_consent as approvals;
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, OriginalUri, State},
    http::{header, HeaderMap, Method, Request, StatusCode, Uri},
    response::Response,
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::net::SocketAddr;
use uuid::Uuid;

const PATH: &str = "/auth/permissions";
const COOKIE: &str = "__Host-aegaeon-permission";
const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const INVALID: StatusCode = StatusCode::BAD_REQUEST;

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route(PATH, get(handle))
        .route("/auth/permissions/:approval", get(handle).post(handle))
}

fn canonical_id(raw: &str) -> Result<Uuid, StatusCode> {
    Uuid::parse_str(raw)
        .ok()
        .filter(|v| !v.is_nil() && v.to_string() == raw)
        .ok_or(INVALID)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: Uuid,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    csrf_token: String,
    confirmation: String,
}

fn confirmation_input(state: &AppState, sid: &str, id: Uuid) -> String {
    // The session and approval IDs have canonical, fixed-width UUID encodings.
    format!(
        "aegaeon:revoke-consent:v1:{}:{sid}:{id}",
        state.environment_id
    )
}

async fn handle(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    request: Request<Body>,
) -> Response {
    if let Err(r) = state.require_subject_namespace() {
        return r;
    }
    if let Err(e) = state.transport.enforce(Some(remote), request.headers()) {
        return super::transport_rejection(&state, e);
    }
    let settings = state.presentation_for(request.headers(), None);
    match process(&state, settings, &uri, request).await {
        Ok(r) => r,
        Err(status) => rendering::error(settings, status),
    }
}

async fn process(
    state: &AppState,
    settings: Presentation<'_>,
    uri: &Uri,
    request: Request<Body>,
) -> Result<Response, StatusCode> {
    let id = if uri.path() == PATH {
        None
    } else {
        Some(canonical_id(
            uri.path()
                .strip_prefix("/auth/permissions/")
                .ok_or(INVALID)?,
        )?)
    };
    let after = match uri.query() {
        Some(q) if id.is_none() && q.len() <= 64 => Some(
            serde_urlencoded::from_str::<Cursor>(q)
                .map_err(|_| INVALID)?
                .after,
        ),
        Some(_) => return Err(INVALID),
        None => None,
    };
    let headers = request.headers().clone();
    let method = request.method().clone();
    let browser = identity::browser(&headers)?;
    if method == Method::POST {
        verify_confirmation(
            state,
            &browser,
            id.ok_or(INVALID)?,
            &headers,
            request.into_body(),
        )
        .await?;
    }
    let action = fetch(state, &browser, id, after, method).await?;
    match action {
        Action::List(items) => Ok(rendering::list(settings, &items)),
        Action::Revoked => Ok(rendering::revoked(settings)),
        Action::Head => Ok(rendering::page(settings, StatusCode::OK, "")),
        Action::Confirm(item) => {
            let token = state
                .device
                .local_auth_csrf_store
                .clone()
                .try_generate_async()
                .await
                .map_err(|_| DOWN)?;
            let tag = URL_SAFE_NO_PAD.encode(
                aegaeon_crypto::mac::HmacSha256Key::new(token.as_bytes())
                    .sign(confirmation_input(state, &browser.sid, item.id).as_bytes()),
            );
            Ok(rendering::confirm(settings, &item, &token, &tag))
        }
    }
}

async fn verify_confirmation(
    state: &AppState,
    browser: &identity::Browser,
    id: Uuid,
    headers: &HeaderMap,
    body: Body,
) -> Result<(), StatusCode> {
    let origin = crate::util::single_header_str(headers, "origin").map_err(|_| INVALID)?;
    let expected = url::Url::parse(state.issuer.as_str())
        .map_err(|_| DOWN)?
        .origin()
        .ascii_serialization();
    if origin != Some(expected.as_str()) {
        return Err(StatusCode::FORBIDDEN);
    }
    super::request_admission::enforce_content_type(
        headers,
        "application/x-www-form-urlencoded",
        &state.issuer,
    )
    .map_err(|_| StatusCode::UNSUPPORTED_MEDIA_TYPE)?;
    let bytes = to_bytes(body, 512).await.map_err(|_| INVALID)?;
    let form: Confirm = serde_urlencoded::from_bytes(&bytes).map_err(|_| INVALID)?;
    let cookie = super::form_helpers::unique_cookie(headers, COOKIE)
        .map_err(|_| INVALID)?
        .ok_or(INVALID)?;
    let tag = URL_SAFE_NO_PAD
        .decode(form.confirmation)
        .map_err(|_| INVALID)?;
    if cookie.len() != 43
        || cookie != form.csrf_token
        || !aegaeon_crypto::mac::HmacSha256Key::new(cookie.as_bytes())
            .verify(confirmation_input(state, &browser.sid, id).as_bytes(), &tag)
        || !state
            .device
            .local_auth_csrf_store
            .clone()
            .try_validate_async(cookie)
            .await
            .map_err(|_| DOWN)?
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

enum Action {
    List(approvals::ApprovalPage),
    Confirm(approvals::Overview),
    Revoked,
    Head,
}

async fn fetch(
    state: &AppState,
    browser: &identity::Browser,
    id: Option<Uuid>,
    after: Option<Uuid>,
    method: Method,
) -> Result<Action, StatusCode> {
    let mut conn =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| DOWN)?;
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut tx = conn.begin().await.map_err(|_| DOWN)?;
        let owner = browser.owner(state, &mut tx).await?;
        let response = match id {
            Some(id) if method == Method::POST => {
                if !approvals::revoke(&mut tx, state.environment_id, owner, id)
                    .await
                    .map_err(|_| DOWN)?
                {
                    return Err(StatusCode::NOT_FOUND);
                }
                #[cfg(test)]
                crate::offline_consent::publication_probe::locked(
                    crate::offline_consent::publication_probe::Phase::Withdrawal,
                    &mut tx,
                )
                .await
                .map_err(|_| DOWN)?;
                Action::Revoked
            }
            Some(id) => {
                let active_policy = state.cfg.effective_local_auth_policy();
                let item = approvals::get_with_policy(
                    &mut tx,
                    state.environment_id,
                    owner,
                    id,
                    Some(&active_policy),
                )
                .await
                .map_err(|_| DOWN)?
                .ok_or(StatusCode::NOT_FOUND)?;
                if method == Method::HEAD {
                    Action::Head
                } else {
                    Action::Confirm(item)
                }
            }
            None => {
                let active_policy = state.cfg.effective_local_auth_policy();
                Action::List(
                    approvals::list_with_policy(
                        &mut tx,
                        state.environment_id,
                        owner,
                        after,
                        Some(&active_policy),
                    )
                    .await
                    .map_err(|_| DOWN)?,
                )
            }
        };
        // A row lock prevents session deletion, but the clock can cross the
        // session deadline while the approval row is locked by another request.
        if browser.owner(state, &mut tx).await? != owner {
            return Err(StatusCode::UNAUTHORIZED);
        }
        crate::organizations::request_work::async_store::admit_current_commit()
            .map_err(|_| DOWN)?;
        tx.commit().await.map_err(|_| DOWN)?;
        Ok(response)
    })
    .await
    .map_err(|_| DOWN)
    .and_then(|r| r);
    conn.release().await;
    result
}
