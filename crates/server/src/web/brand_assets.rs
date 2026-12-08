use super::AppState;
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension,
};
use std::{
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

mod budget;
#[cfg(test)]
mod tests;

const PREFIX: &str = "/assets/branding/";
pub(super) const ROUTE: &str = "/assets/branding/:file";
static BUDGET: LazyLock<budget::Budget> = LazyLock::new(|| budget::Budget::new(Instant::now()));

#[derive(Clone)]
pub(super) struct AssetRead {
    digest: String,
    permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}

fn refusal(status: StatusCode) -> Response {
    let mut response = (status, [(header::CACHE_CONTROL, "no-store")]).into_response();
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

// This middleware runs outside the observed dispatcher. Malformed and throttled
// requests cannot consume its witness admission or check out a primary connection.
pub(super) async fn admit(req: Request<Body>, next: Next) -> Response {
    admit_at(&BUDGET, Instant::now(), req, next).await
}

async fn admit_at(
    budget: &budget::Budget,
    now: Instant,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    if req.uri().path() == "/assets/branding" {
        return refusal(StatusCode::NOT_FOUND);
    }
    let Some(file) = req.uri().path().strip_prefix(PREFIX) else {
        return next.run(req).await;
    };
    let Some(hash) = file
        .strip_suffix(".png")
        .filter(|s| super::presentation::BrandAssets::valid_digest(s))
    else {
        return refusal(StatusCode::NOT_FOUND);
    };
    if req.method() != Method::GET {
        return refusal(StatusCode::METHOD_NOT_ALLOWED);
    }
    if req.uri().query().is_some() {
        return refusal(StatusCode::NOT_FOUND);
    }
    let Some(permit) = budget.acquire(now) else {
        return refusal(StatusCode::TOO_MANY_REQUESTS);
    };
    let read = AssetRead {
        digest: hash.to_owned(),
        permit: Arc::new(permit),
    };
    req.extensions_mut().insert(read);
    next.run(req).await
}

pub(super) fn admitted(req: &Request<Body>) -> bool {
    req.extensions().get::<AssetRead>().is_some()
}

pub(super) fn permits_restart(state: &AppState) -> bool {
    use crate::runtime_restart::RuntimeRestartReason::*;
    state.runtime_restart.request().is_some_and(|request| {
        matches!(
            request.reason(),
            RuntimeCriticalMutation {
                mutation: "configuration_version_activate"
            } | RuntimeAuthorityDrift {
                surface: "runtime_authority_database" | "runtime_config_monitor"
            }
        )
    })
}

pub(super) async fn read(
    State(state): State<AppState>,
    Extension(read): Extension<AssetRead>,
    headers: HeaderMap,
) -> Response {
    let result = tokio::time::timeout(Duration::from_secs(2), lookup(&state, &read)).await;
    let png = match result {
        Ok(Ok(Some(png))) => png,
        Ok(Ok(None)) => return refusal(StatusCode::NOT_FOUND),
        _ => return refusal(StatusCode::SERVICE_UNAVAILABLE),
    };
    let tag = format!("\"{}\"", read.digest);
    let matches = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|s| {
            let v = s.trim();
            v == "*" || v.strip_prefix("W/").unwrap_or(v) == tag
        });
    let mut response = if matches {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(header::CONTENT_TYPE, "image/png")], png).into_response()
    };
    let Ok(validator) = HeaderValue::from_str(&tag) else {
        return refusal(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let h = response.headers_mut();
    h.insert(header::ETAG, validator);
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

// The ordinary restart guard allows client projections to refresh independently.
// An image read can tolerate a presentation-only configuration change, while
// the issuer's key and credential revision must still match the loaded server.
static LOOKUP: LazyLock<String> = LazyLock::new(|| {
    format!(
    "WITH authority AS ({})
     SELECT (SELECT b.png
               FROM aegaeon.hosted_brand_assets b
               JOIN aegaeon.hosted_brand_web_pins p USING (environment_id, digest)
              WHERE b.environment_id=a.environment_id AND b.digest=$2
                AND (p.active OR p.rollback OR p.render_until>clock_timestamp()
                     OR (p.drained_deployment,p.drained_generation)
                        IS DISTINCT FROM (g.deployment_id,g.generation)))
       FROM authority r
       JOIN aegaeon.active_runtime_environments a ON a.configuration_version_id=r.active_configuration_version_id
       JOIN aegaeon.configuration_versions old ON old.id=$5 AND old.environment_id=a.environment_id
       JOIN aegaeon_lifecycle.current g ON g.singleton AND g.deployment_id=$6 AND g.generation=$7
      WHERE a.environment_id=$3 AND a.issuer_url=$4 AND NOT pg_is_in_recovery()
        AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
            old.configuration_document::text, pg_catalog.getdatabaseencoding())), 'hex')=$8
        AND old.configuration_document-'presentation'=a.configuration_document-'presentation'
        AND r.active_runtime_key_set_fingerprint=$9 AND r.active_dcr_bearer_token_fingerprint=$10",
    crate::runtime_authority_queries::ACTIVE_RUNTIME_AUTHORITY_REVISION_FOR_ISSUER_HOST
)
});

async fn lookup(state: &AppState, read: &AssetRead) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let unavailable = || sqlx::Error::Protocol("asset authority unavailable".into());
    let owner =
        crate::organizations::request_work::async_store::current_epoch_owner(state.environment_id)?;
    let selection = owner
        .epoch_binding()?
        .runtime_selection()
        .map_err(|_| unavailable())?;
    let loaded = state
        .runtime_authority
        .revision()
        .map_err(|_| unavailable())?;
    let mut connection = owner
        .connection_retaining(&state.db_pool, Some(Arc::clone(&read.permit)))
        .await?;
    // A missing authority row must fail closed even if the digest is unknown.
    // A present authority with no live web pin returns one NULL result.
    let result = sqlx::query_scalar(&LOOKUP)
        .bind(state.runtime_authority.issuer_host())
        .bind(&read.digest)
        .bind(state.environment_id)
        .bind(state.issuer.as_str())
        .bind(loaded.active_configuration_version_id())
        .bind(selection.deployment_id())
        .bind(selection.generation())
        .bind(loaded.active_configuration_document_fingerprint())
        .bind(loaded.active_runtime_key_set_fingerprint())
        .bind(loaded.active_dcr_bearer_token_fingerprint())
        .fetch_one(connection.as_mut()?)
        .await;
    connection.release().await;
    result
}
