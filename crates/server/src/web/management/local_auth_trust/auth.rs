use axum::{
    http::{header::IF_MATCH, HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::management::types::ApiKeyCapability;
use crate::web::management::{
    ensure_environment_visible, error_response, management_internal_error,
    management_single_header, parse_team_environment_scope, require_environment_lifecycle_scope,
    require_team_lifecycle_role_in_transaction, session_support, sha256_array,
    state::ManagementSession, AppState, ManagementEnvironmentScope, TeamEnvironmentPath,
};

pub(super) fn validate_non_empty_reason<'a>(
    reason: &'a str,
    request_id: &str,
) -> Result<&'a str, Response> {
    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "reason must be a non-empty string up to 1024 bytes without control characters",
            None,
            Some(request_id),
        ));
    }
    Ok(trimmed)
}

pub(super) fn format_trust_etag(revision: i64, fingerprint: &str) -> String {
    format!("\"local-auth-trust-v{revision}-{fingerprint}\"")
}

pub(super) fn trust_etag_header(
    revision: i64,
    fingerprint: &str,
    request_id: &str,
) -> Result<HeaderValue, Response> {
    HeaderValue::from_str(&format_trust_etag(revision, fingerprint))
        .map_err(|_| management_internal_error(request_id, "Failed to construct trust ETag"))
}

pub(super) fn require_exact_if_match(
    headers: &HeaderMap,
    expected_etag: &str,
    request_id: &str,
) -> Result<(), Response> {
    let Some(supplied) =
        management_single_header(headers, IF_MATCH.as_str(), "If-Match", request_id)?
            .map(str::trim)
            .filter(|s| !s.is_empty())
    else {
        return Err(error_response(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match header is required",
            None,
            Some(request_id),
        ));
    };
    if supplied == "*" || supplied.starts_with("W/") || supplied != expected_etag {
        return Err(error_response(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "If-Match ETag did not match the current resource state",
            None,
            Some(request_id),
        ));
    }
    Ok(())
}

/// Authorize read access to Environment local-auth trust status & pinned anchors
/// for either an interactive Team member or a same-Team `#317` service principal
/// with `Read` or `LocalAuthTrustRefresh`.
pub(super) async fn require_trust_read_scope(
    pool: &PgPool,
    params: &TeamEnvironmentPath,
    session: &ManagementSession,
    request_id: &str,
) -> Result<ManagementEnvironmentScope, Response> {
    let (team_id, environment_id) = parse_team_environment_scope(params, request_id)?;
    if session.is_human_session() || session.api_key_has_capability(ApiKeyCapability::Read) {
        ensure_environment_visible(pool, team_id, environment_id, session, request_id).await?;
        let tenant_id =
            verify_environment_belongs_to_team(pool, team_id, environment_id, request_id).await?;
        return Ok(ManagementEnvironmentScope {
            team: team_id,
            tenant: tenant_id,
            environment: environment_id,
        });
    }
    if session.api_key_team_id() == Some(team_id)
        && session.api_key_has_capability(ApiKeyCapability::LocalAuthTrustRefresh)
    {
        let tenant_id =
            verify_environment_belongs_to_team(pool, team_id, environment_id, request_id).await?;
        return Ok(ManagementEnvironmentScope {
            team: team_id,
            tenant: tenant_id,
            environment: environment_id,
        });
    }
    Err(error_response(
        StatusCode::FORBIDDEN,
        "forbidden",
        "Insufficient permissions to read local authentication trust state",
        None,
        Some(request_id),
    ))
}

/// Authorize routine offline MDS / CRL refreshes (no `#315` step-up required):
/// accepts either a human Environment lifecycle administrator OR a same-Team
/// `#317` service principal with explicit `LocalAuthTrustRefresh`.
pub(super) async fn require_routine_trust_refresh_scope(
    pool: &PgPool,
    params: &TeamEnvironmentPath,
    session: &ManagementSession,
    request_id: &str,
) -> Result<ManagementEnvironmentScope, Response> {
    if session.is_human_session() {
        return require_environment_lifecycle_scope(
            pool,
            params,
            session,
            request_id,
            "Insufficient permissions for offline MDS/CRL refresh operations",
        )
        .await;
    }
    let (team_id, environment_id) = parse_team_environment_scope(params, request_id)?;
    if session.api_key_team_id() != Some(team_id)
        || !session.api_key_has_capability(ApiKeyCapability::LocalAuthTrustRefresh)
    {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Service-principal MDS/CRL refreshes require explicit localAuthTrustRefresh capability for this Team",
            None,
            Some(request_id),
        ));
    }
    let tenant_id =
        verify_environment_belongs_to_team(pool, team_id, environment_id, request_id).await?;
    Ok(ManagementEnvironmentScope {
        team: team_id,
        tenant: tenant_id,
        environment: environment_id,
    })
}

/// Re-verify and lock the caller's human role or `#317` `LocalAuthTrustRefresh`
/// API key inside the mutation transaction through commit.
pub(super) async fn lock_routine_trust_refresh_caller_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    state: &AppState,
    headers: &HeaderMap,
    scope: ManagementEnvironmentScope,
    session: &ManagementSession,
    request_id: &str,
) -> Result<(), Response> {
    if session.is_human_session() {
        require_team_lifecycle_role_in_transaction(
            tx,
            scope.team,
            session,
            request_id,
            "Insufficient permissions for offline MDS/CRL refresh operations",
        )
        .await?;
        session_support::confirm_current_session(tx, state, headers, session, request_id).await
    } else {
        lock_trust_refresh_api_key(tx, headers, scope.team, session, request_id).await
    }
}

async fn lock_trust_refresh_api_key(
    tx: &mut Transaction<'_, Postgres>,
    headers: &HeaderMap,
    team_id: Uuid,
    session: &ManagementSession,
    request_id: &str,
) -> Result<(), Response> {
    let key_id = session.api_key_id().ok_or_else(|| {
        error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Missing API key authority",
            None,
            Some(request_id),
        )
    })?;
    let raw =
        session_support::management_bearer_api_key(headers, request_id)?.ok_or_else(|| {
            error_response(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "Bearer API key required",
                None,
                Some(request_id),
            )
        })?;
    let found: Option<Uuid> = sqlx::query_scalar(
        "WITH credential AS MATERIALIZED (
            SELECT ak.id, ak.expires_at
            FROM aegaeon.api_keys ak
            JOIN aegaeon.administrators a ON a.id = ak.service_administrator_id
            JOIN aegaeon.api_key_capabilities c ON c.api_key_id = ak.id
            WHERE ak.id = $1
              AND ak.team_id = $2
              AND a.id = $3
              AND ak.key_hash = $4
              AND ak.status = 'ACTIVE'
              AND a.status = 'ACTIVE'
              AND a.kind = 'SERVICE'
              AND c.capability::text = 'LOCAL_AUTH_TRUST_REFRESH'
            FOR SHARE OF ak, a, c
        )
        SELECT id FROM credential WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
    )
    .bind(key_id)
    .bind(team_id)
    .bind(session.administrator_id)
    .bind(sha256_array(raw.as_bytes()).as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| {
        error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "Failed to verify API key authority",
            None,
            Some(request_id),
        )
    })?;
    if found != Some(key_id) {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "API key is invalid, revoked, expired, or missing localAuthTrustRefresh capability",
            None,
            Some(request_id),
        ));
    }
    Ok(())
}

async fn verify_environment_belongs_to_team(
    pool: &PgPool,
    team_id: Uuid,
    environment_id: Uuid,
    request_id: &str,
) -> Result<Uuid, Response> {
    let tenant_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT e.tenant_id
         FROM aegaeon.environments e
         JOIN aegaeon.tenants tn ON tn.id = e.tenant_id
         JOIN aegaeon.teams tm ON tm.id = tn.team_id
         WHERE e.id = $1
           AND tm.id = $2
           AND e.status <> 'DELETED'
           AND tn.status <> 'DELETED'
           AND tm.status <> 'DELETED'",
    )
    .bind(environment_id)
    .bind(team_id)
    .fetch_optional(pool)
    .await
    .map_err(|err| {
        crate::web::management::http_errors::management_database_error(
            request_id,
            &err,
            "Failed to verify Environment scope",
        )
    })?;
    tenant_id.ok_or_else(|| {
        crate::web::management::http_errors::management_environment_not_found(request_id)
    })
}
