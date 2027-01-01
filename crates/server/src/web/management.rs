#![allow(clippy::result_large_err)] // Management API handlers intentionally return detailed HTTP responses on error.

mod account_link;
mod account_link_conflict;
mod account_link_relink;
mod account_link_support;
mod api_keys;
mod audit_csv;
mod audit_events;
mod audit_query;
mod audit_redaction;
mod audit_time;
mod brand_assets;
mod client_audit;
mod client_input;
mod client_secret_support;
mod client_secrets;
mod client_store;
mod client_validation;
mod clients;
mod configuration_documents;
mod configuration_federation;
mod configuration_policy_rows;
mod configuration_revocation;
mod configuration_version_store;
mod configuration_versions;
mod connections;
mod connections_audit;
mod connections_store;
mod connections_support;
mod core;
mod credential_support;
mod dcr_bearer_tokens;
mod environment_support;
mod etag_support;
mod federation;
mod federation_cache;
mod federation_entity_cache_handlers;
mod federation_logout_recovery;
mod federation_support;
mod hash_support;
mod host_validation;
#[doc(hidden)]
pub mod hosted_bootstrap;
mod http_boundary;
mod http_errors;
#[doc(hidden)]
pub mod initialization;
mod installation_inventory;
mod issuer_identity;
mod key_stores;
mod key_support;
mod local_auth_factors;
mod local_auth_recovery;
pub mod local_auth_trust;
pub(crate) mod lti;
mod normalization;
mod oauth_profile_store;
mod oauth_profiles;
mod oauth_profiles_support;
mod operations;
mod organizations;
mod pagination;
mod policy_patch;
mod prelude;
mod request_support;
mod routes;
mod row_mappers;
mod runtime_clients;
mod runtime_key_store;
mod runtime_keys;
mod runtime_restart;
mod scope;
mod security;
mod session_support;
mod state;
pub mod step_up;
mod target_scope_boundary;
mod team_support;
#[cfg(test)]
mod test_prelude;
mod topology;
mod topology_environment;
mod topology_support;
mod transactions;
mod user_credentials;
mod user_inventory;
mod user_inventory_support;
mod user_support;
mod users;

pub(crate) use audit_redaction::redacted_audit_data;
use clients::get_client_inner;
use connections::get_connection_inner;
use key_stores::get_key_store_inner;
use oauth_profiles::get_oauth_profile_inner;
use prelude::*;
pub use state::{ManagementConfig, ManagementState};
use topology::{get_team_inner, get_tenant_inner};
use topology_environment::get_environment_inner;

pub(crate) const MGMT_SESSION_COOKIE_NAME: &str = "aegaeon_admin_session";
const CSRF_COOKIE_NAME: &str = "csrf_token";
const MAX_SQL_INTEGER_SECONDS: u32 = 2_147_483_647;
const MAX_MANAGEMENT_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;
pub(in crate::web) use routes::observed_router;
pub use routes::router;

/// Authenticate shared management authority before exposing a selected runtime.
pub(in crate::web) async fn authenticate_observed_environment(
    state: &super::AppState,
    headers: &axum::http::HeaderMap,
    team: uuid::Uuid,
    request_id: &str,
    audit_delivery: bool,
) -> Result<(), axum::response::Response> {
    let session =
        session_support::require_management_session_async(state, headers, request_id).await?;
    if audit_delivery
        && session.api_key_has_capability(
            crate::management::types::ApiKeyCapability::OrganizationAuditExport,
        )
    {
        if session.api_key_team_id() == Some(team) {
            // Authentication already checked the current key. Full active topology
            // and domain Export are checked under locks inside the delivery tx.
            return Ok(());
        }
        return Err(http_errors::management_environment_not_found(request_id));
    }
    scope::ensure_team_visible_as(
        &state.db_pool,
        team,
        &session,
        request_id,
        http_errors::management_environment_not_found,
    )
    .await
}

pub(in crate::web) fn unselected_observed_environment(
    request_id: &str,
) -> axum::response::Response {
    http_errors::management_environment_not_found(request_id)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod request_object_keyring_tests;
