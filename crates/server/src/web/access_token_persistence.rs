use crate::authcode::store::{ExchangeCommitError, TokenStore};
use crate::authcode::types::{
    AccessToken, BearerTokenMeta, BearerTokenMetaInput, CnfClaim, SenderBinding,
};
use crate::middleware::tls::mtls_fingerprint_to_x5t_s256;
use serde_json::Value;
use std::time::{Duration, SystemTime};

pub(super) fn scope_members(
    scope: Option<&str>,
) -> Result<Vec<String>, crate::oauth_scope::ScopeStringError> {
    crate::oauth_scope::parse_optional_scope_string(scope)
}

pub(super) fn access_token_expires_at(
    created_at: SystemTime,
    expires_in: u64,
) -> Result<SystemTime, String> {
    created_at
        .checked_add(Duration::from_secs(expires_in))
        .ok_or_else(|| "access token expiry overflow".to_string())
}

pub(super) struct AccessTokenPersistence {
    pub(super) selected_organization: Option<crate::organizations::selected::SelectedAuthority>,
    pub(super) application_grant: Option<crate::application_authorization::grant::Grant>,
    pub(super) exchange_grant: Option<crate::policy::token_exchange::ExchangeGrant>,
    pub(super) exchange_subject: BearerTokenMeta,
    pub(super) audience: String,
    pub(super) refresh_parent: Option<String>,
    pub(super) sender_binding: Option<SenderBinding>,
    pub(super) authorization_details: Option<Value>,
    pub(super) auth_time_epoch_secs: Option<i64>,
    pub(super) acr: Option<String>,
    pub(super) amr: Option<Vec<String>>,
}

pub(super) async fn persist_access_with_meta_async(
    store: &TokenStore,
    mut access: AccessToken,
    persistence: AccessTokenPersistence,
) -> Result<(), ExchangeCommitError> {
    let AccessTokenPersistence {
        selected_organization,
        application_grant,
        exchange_grant,
        exchange_subject,
        audience,
        refresh_parent,
        sender_binding,
        authorization_details,
        auth_time_epoch_secs,
        acr,
        amr,
    } = persistence;

    access.refresh_grant = exchange_subject.refresh_grant.clone();
    access.exchange_root = exchange_grant
        .as_ref()
        .and_then(|grant| grant.root())
        .cloned();
    access.cnf = match &sender_binding {
        Some(SenderBinding::DPoP { jkt }) => Some(CnfClaim::Jkt(jkt.clone())),
        Some(SenderBinding::Mtls { fingerprint }) => {
            mtls_fingerprint_to_x5t_s256(fingerprint).map(CnfClaim::X5tS256)
        }
        None => None,
    };
    access.token_type = AccessToken::type_for_confirmation(access.cnf.as_ref()).to_string();
    let created_at = access.created_at;
    let expires_at = access_token_expires_at(created_at, access.expires_in)?;
    let token_id = access.token.clone();
    let client_id = access.client_id.clone();
    let user_id = access.user_id.clone();
    let granted_scopes = scope_members(access.scope.as_deref())
        .map_err(|error| format!("access token scope is invalid: {error}"))?;
    let mut meta = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id,
        client_id,
        user_id,
        granted_scopes,
        audience,
        sender_binding: sender_binding.clone(),
        authorization_details,
        auth_time_epoch_secs,
        acr,
        issued_at: created_at,
        expires_at,
        refresh_parent,
    });
    meta.local_authentication = exchange_subject.local_authentication.clone();
    meta.amr = amr.or_else(|| exchange_subject.amr.clone()).or_else(|| {
        exchange_subject
            .local_authentication
            .as_ref()
            .map(crate::local_credentials::LocalCredentialAuthority::amr_strings)
    });
    meta.refresh_grant = exchange_subject.refresh_grant.clone();
    meta.client_credentials_grant = exchange_subject
        .client_credentials_grant
        .as_ref()
        .map(|grant| grant.attenuate(&meta.granted_scopes))
        .transpose()
        .map_err(ExchangeCommitError::from)?;
    access.client_credentials_digest = meta
        .client_credentials_grant
        .as_ref()
        .map(crate::policy::client_credentials::ClientCredentialsGrant::digest)
        .transpose()
        .map_err(ExchangeCommitError::from)?;
    meta.selected_organization = selected_organization;
    meta.exchange_grant = exchange_grant;
    meta.offline_dependency = exchange_subject.offline_dependency.clone();
    meta.application_grant = application_grant;
    store
        .store_exchanged_access_async(access, meta, exchange_subject)
        .await
        .map(|_| ())
}
