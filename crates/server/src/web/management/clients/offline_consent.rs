use crate::offline_consent::{policy, registration, GrantKind, Registration, Target};
use crate::web::management::{
    begin_management_transaction, commit_management_transaction, ensure_base_configuration_matches,
    error_response, management_db_pool, require_management_session_async,
    require_team_lifecycle_role, require_team_lifecycle_role_in_transaction, transactions,
    write_management_control_plane_audit_event, ManagementControlPlaneAuditEvent, RequestContext,
    TeamEnvironmentClientPath,
};
use crate::web::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Lookup {
    grant_kind: GrantKind,
    resource: String,
    audience: Option<String>,
}
impl From<Lookup> for Target {
    fn from(value: Lookup) -> Self {
        Self {
            kind: value.grant_kind,
            resource: value.resource,
            audience: value.audience,
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Change {
    Enable {
        first_party: bool,
        expected_registration: Registration,
        conditions: policy::Conditions,
    },
    Withdraw {
        policy_id: Uuid,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Mutation {
    base_configuration_version_id: Uuid,
    target: Target,
    expected_policy_revision: i64,
    change: Change,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct View {
    current_registration: Option<Registration>,
    policy: Option<policy::Policy>,
    effective: bool,
}
fn fail(status: StatusCode, code: &'static str, message: &'static str, id: &str) -> Response {
    error_response(status, code, message, None, Some(id))
}
fn unavailable(id: &str) -> Response {
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "Offline consent policy unavailable",
        id,
    )
}
fn conflict(id: &str) -> Response {
    fail(
        StatusCode::CONFLICT,
        "revision_mismatch",
        "The registration or policy has changed",
        id,
    )
}

pub(super) async fn get(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(path): Path<TeamEnvironmentClientPath>,
    Query(query): Query<Lookup>,
) -> Response {
    let target = Target::from(query);
    finish(&state, &headers, &ctx, &path, &target, None)
        .await
        .unwrap_or_else(|r| r)
}

pub(super) async fn put(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Path(path): Path<TeamEnvironmentClientPath>,
    Json(mutation): Json<Mutation>,
) -> Response {
    finish(
        &state,
        &headers,
        &ctx,
        &path,
        &mutation.target,
        Some(&mutation),
    )
    .await
    .unwrap_or_else(|r| r)
}

async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &RequestContext,
    path: &TeamEnvironmentClientPath,
    target: &Target,
    mutation: Option<&Mutation>,
) -> Result<Response, Response> {
    let id = &ctx.request_id;
    let pool = management_db_pool(state, id)?;
    let session = require_management_session_async(state, headers, id).await?;
    let (team, environment, client) = path.ids(id)?;
    let message = "Insufficient permissions for client operations";
    require_team_lifecycle_role(pool, team, &session, id, message).await?;
    if target.resource.is_empty()
        || target.resource.len() > 2048
        || target
            .audience
            .as_ref()
            .is_some_and(|a| a.is_empty() || a.len() > 2048)
        || matches!(target.kind, GrantKind::OrganizationOffline) != target.audience.is_some()
    {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Provide an exact resource and audience for this grant kind",
            id,
        ));
    }
    let mut connection = transactions::connection(pool, id).await?;
    let mut tx = begin_management_transaction(&mut connection, id).await?;
    let result = async {
        if mutation.is_some() {
            require_team_lifecycle_role_in_transaction(&mut tx, team, &session, id, message).await?;
        } else {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *tx).await.map_err(|_| unavailable(id))?;
            super::super::scope::require_team_lifecycle_role_for_read_in_transaction(&mut tx, team, &session, id, message).await?;
        }
        let env = super::super::environment_support::load_environment_in_transaction(&mut tx, team, environment, id, mutation.is_some()).await?;
        if let Some(change) = mutation {
            ensure_base_configuration_matches(change.base_configuration_version_id, &env, id)?;
        }
        let registration: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM aegaeon.clients WHERE environment_id=$1 AND id=$2 AND configuration_version_id=$3"
        )
        .bind(environment)
        .bind(client)
        .bind(env.active_configuration_version_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| unavailable(id))?;
        if registration.is_none() {
            return Err(super::super::client_store::client_not_found(id));
        }
        let current = registration::current(&mut tx, environment, client, mutation.is_some())
            .await.map_err(|_| unavailable(id))?;
        if let Some(change) = mutation {
            let (policy_id, revision) = apply(&mut tx, environment, client, current.as_ref(), change, id).await?;
            write_management_control_plane_audit_event(&mut tx, ManagementControlPlaneAuditEvent {
                scope: env.scope,
                administrator_id: session.administrator_id,
                request_id: id,
                event_type: "management.client.offline_consent_policy.updated.v1",
                target_type: "CLIENT",
                target_id: client.to_string(),
                data: serde_json::json!({
                    "policyId": policy_id, "revision": revision, "configurationVersionId": env.active_configuration_version_id,
                    "target": target, "enabled": matches!(change.change, Change::Enable { .. }),
                }),
            }).await?;
        }
        let policy = policy::read(&mut tx, environment, client, target, false).await.map_err(|_| unavailable(id))?;
        let effective = match (current.as_ref(), policy.as_ref()) {
            (Some(c), Some(p)) if p.enabled && p.binding.registration == c.binding && p.conditions.valid_for(c, target) =>
                c.permits_target(&mut tx, target, &p.conditions.privileges, mutation.is_some()).await.map_err(|_| unavailable(id))?,
            _ => false,
        };
        commit_management_transaction(tx, id).await?;
        Ok(Json(View { current_registration: current.map(|c| c.binding), policy, effective }).into_response())
    }.await;
    transactions::finish(result, connection, id).await
}

async fn apply(
    tx: &mut sqlx::PgTransaction<'_>,
    environment: Uuid,
    client: Uuid,
    current: Option<&registration::CurrentClient>,
    mutation: &Mutation,
    id: &str,
) -> Result<(Uuid, i64), Response> {
    match &mutation.change {
        Change::Enable {
            first_party,
            expected_registration,
            conditions,
        } => {
            let Some(current) = current else {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "ineligible_client",
                    "The client is ineligible for offline consent",
                    id,
                ));
            };
            if current.binding != *expected_registration {
                return Err(conflict(id));
            }
            if !first_party
                || !conditions.valid_for(current, &mutation.target)
                || !current
                    .permits_target(tx, &mutation.target, &conditions.privileges, true)
                    .await
                    .map_err(|_| unavailable(id))?
            {
                return Err(fail(StatusCode::BAD_REQUEST,"invalid_policy","Confirm the application's ownership and permitted resources, scopes and privileges",id));
            }
            policy::enable(
                tx,
                &current.binding,
                &mutation.target,
                conditions,
                mutation.expected_policy_revision,
            )
            .await
            .map_err(|_| unavailable(id))?
            .ok_or_else(|| conflict(id))
        }
        Change::Withdraw { policy_id } => {
            let row = policy::read(tx, environment, client, &mutation.target, true)
                .await
                .map_err(|_| unavailable(id))?;
            if row.is_none_or(|row| row.binding.policy_id != *policy_id) {
                return Err(conflict(id));
            }
            let rev = policy::withdraw(
                tx,
                environment,
                client,
                *policy_id,
                mutation.expected_policy_revision,
            )
            .await
            .map_err(|_| unavailable(id))?
            .ok_or_else(|| conflict(id))?;
            #[cfg(test)]
            crate::offline_consent::publication_probe::locked(
                crate::offline_consent::publication_probe::Phase::Withdrawal,
                tx,
            )
            .await
            .map_err(|_| unavailable(id))?;
            Ok((*policy_id, rev))
        }
    }
}
