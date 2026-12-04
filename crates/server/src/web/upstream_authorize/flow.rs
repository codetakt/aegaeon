use super::super::oauth_errors::json_error_with_iss;
use super::super::{no_cache_redirect_response, AppState};
use super::{UpstreamAuthorizeContext, UpstreamAuthorizeInput};
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use std::time::SystemTime;
use url::Url;

use crate::oidc::OidcDiscovery;
use crate::upstream::{
    pkce_challenge, random_token, UpstreamAuthRequest, UpstreamConnectionContext,
};

pub(in crate::web) fn build_upstream_redirect_uri(base_url: &str, connection: &str) -> String {
    format!(
        "{}/oauth/upstream/{}/callback",
        base_url.trim_end_matches('/'),
        connection
    )
}

pub(in crate::web) struct UpstreamAuthorizeFlowState {
    redirect_uri: String,
    state_token: String,
    nonce: String,
    code_challenge: Option<String>,
    browser_secret: String,
    expires_at: SystemTime,
    ttl_secs: u64,
}

pub(in crate::web) async fn store_upstream_authorize_request(
    state: &AppState,
    connection_id: &str,
    input: &UpstreamAuthorizeInput,
    context: &UpstreamAuthorizeContext,
    discovery: &OidcDiscovery,
    issuer_base: &str,
) -> Result<UpstreamAuthorizeFlowState, Response> {
    let require_pkce = context.profile.require_pkce;
    let code_verifier = require_pkce.then(|| random_token(64));
    let code_challenge = code_verifier.as_deref().map(pkce_challenge);
    let state_token = random_token(32);
    let nonce = random_token(32);
    let browser_secret = random_token(32);
    let redirect_uri = build_upstream_redirect_uri(state.base_url.as_str(), connection_id);
    let issued_at = SystemTime::now();
    let Some(expires_at) = issued_at.checked_add(state.upstream.auth_store.ttl()) else {
        return Err(json_error_with_iss(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            Some("upstream authorize state expiry is outside representable time"),
            issuer_base,
        ));
    };

    let stored_request = UpstreamAuthRequest {
        browser_binding_digest: Some(aegaeon_crypto::hash::sha256_hex(browser_secret.as_bytes())),
        state: state_token.clone(),
        nonce: nonce.clone(),
        code_verifier,
        acr: input.acr.clone(),
        issuer: context.issuer.clone(),
        client_id: context.connection.client_id.clone(),
        client_secret: None,
        client_auth_method: context.auth_method.clone(),
        context: UpstreamConnectionContext::new(
            context.connection.id,
            context.connection.team_id,
            context.connection.tenant_id,
            context.connection.environment_id,
            context.connection.configuration_version_id,
        ),
        token_endpoint: discovery.token_endpoint.clone(),
        jwks_uri: discovery.jwks_uri.clone(),
        redirect_uri: redirect_uri.clone(),
        return_to: input.return_to.clone(),
        max_age: input.max_age,
        require_iss_parameter: aegaeon_pure::upstream_issuer::requires_issuer(
            context.profile.require_iss_parameter,
            discovery.authorization_response_iss_parameter_supported,
        ),
        jit_provisioning_policy: context.connection.jit_provisioning_policy.clone(),
        attribute_mappings: context.connection.attribute_mappings.clone(),
        claim_release_policy: context.connection.claim_release_policy.clone(),
        logout_policy: context.connection.logout_policy.clone(),
        issued_at,
        expires_at,
    };
    let flow = UpstreamAuthorizeFlowState {
        redirect_uri,
        state_token,
        nonce,
        code_challenge,
        browser_secret,
        expires_at,
        ttl_secs: state.upstream.auth_store.ttl().as_secs(),
    };
    // Resolve endpoint collisions before inserting transaction state or issuing a cookie.
    build_upstream_authorize_url(
        issuer_base,
        discovery,
        &context.connection.client_id,
        input,
        &flow,
        matches!(
            context.active_logout_recovery_policy,
            Some(crate::upstream::UpstreamLogoutRecoveryPolicy::ForcePromptLogin)
        ),
    )?;
    if let Err(err) = state
        .upstream
        .auth_store
        .try_insert_async(stored_request)
        .await
    {
        tracing::error!(error = %err, "upstream authorization state store insert failed");
        return Err(json_error_with_iss(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            Some("failed to store upstream authorize state"),
            issuer_base,
        ));
    }

    Ok(flow)
}

pub(in crate::web) fn build_upstream_authorize_redirect_response(
    issuer_base: &str,
    discovery: &OidcDiscovery,
    client_id: &str,
    input: &UpstreamAuthorizeInput,
    flow: &UpstreamAuthorizeFlowState,
    force_prompt_login: bool,
) -> Result<Response, Response> {
    let auth_url = build_upstream_authorize_url(
        issuer_base,
        discovery,
        client_id,
        input,
        flow,
        force_prompt_login,
    )?;

    let mut response = no_cache_redirect_response(auth_url.as_str());
    let remaining = cookie_max_age(flow.expires_at, SystemTime::now(), flow.ttl_secs);
    let cookie = super::super::upstream_browser_binding::cookie_value(
        &flow.state_token,
        &flow.browser_secret,
        remaining,
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

fn build_upstream_authorize_url(
    issuer_base: &str,
    discovery: &OidcDiscovery,
    client_id: &str,
    input: &UpstreamAuthorizeInput,
    flow: &UpstreamAuthorizeFlowState,
    force_prompt_login: bool,
) -> Result<Url, Response> {
    let query_error = |message: &str| {
        json_error_with_iss(
            StatusCode::BAD_GATEWAY,
            "server_error",
            Some(message),
            issuer_base,
        )
    };
    let mut url = Url::parse(&discovery.authorization_endpoint)
        .map_err(|_| query_error("authorization_endpoint invalid"))?;
    let max_age = input.max_age.map(|value| value.to_string());
    let mut parameters = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", &flow.redirect_uri),
        ("scope", &input.scope),
        ("state", &flow.state_token),
        ("nonce", &flow.nonce),
    ];
    if let Some(challenge) = flow.code_challenge.as_deref() {
        parameters.push(("code_challenge", challenge));
        parameters.push(("code_challenge_method", "S256"));
    }
    if let Some(acr) = input.acr.as_deref() {
        parameters.push(("acr_values", acr));
    }
    if let Some(age) = max_age.as_deref() {
        parameters.push(("max_age", age));
    }
    let continuation = crate::web::authorize_reauthentication::federated::continuation_token(
        input.return_to.as_deref(),
    )?;
    if continuation.is_some() {
        parameters.push(("claims", r#"{"id_token":{"auth_time":{"essential":true}}}"#));
    }
    if force_prompt_login || continuation.is_some() {
        parameters.push(("prompt", "login"));
    }
    super::super::upstream_endpoint_query::append_endpoint_parameters(
        &mut url,
        &parameters,
        &["request", "request_uri"],
    )
    .map_err(|message| query_error(&message))?;
    Ok(url)
}

fn cookie_max_age(expires_at: SystemTime, now: SystemTime, ttl_secs: u64) -> u64 {
    expires_at.duration_since(now).map_or(0, |remaining| {
        remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() > 0))
            .min(ttl_secs)
    })
}

#[cfg(test)]
mod tests {
    use super::cookie_max_age;
    use std::time::{Duration, SystemTime};

    #[test]
    fn upstream_browser_binding_cookie_lifetime_preserves_one_second_transactions() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        assert_eq!(cookie_max_age(now + Duration::from_millis(999), now, 1), 1);
        assert_eq!(cookie_max_age(now + Duration::from_nanos(1), now, 1), 1);
        assert_eq!(cookie_max_age(now + Duration::from_secs(10), now, 1), 1);
        assert_eq!(cookie_max_age(now, now, 1), 0);
        assert_eq!(cookie_max_age(now - Duration::from_secs(1), now, 1), 0);
    }
}

#[cfg(test)]
pub(in crate::web) mod query_tests;
