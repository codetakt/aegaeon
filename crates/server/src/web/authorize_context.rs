use super::authorize_input::AdmittedAuthorizationInput;
use axum::response::Response;

use crate::authcode::types::AuthorizationRequest as AuthzReq;
use crate::oauth_profile;

use super::authorize_request::{
    parse_authorize_request_with_runtime_blocking, request_object_extra_string,
    OwnedRequestObjectAuthorizeDeps, RequestObjectAuthorizeDeps,
};
use super::authorize_validation::{
    authorize_error_response, validate_authorize_request, AuthorizeErrorContext,
    AuthorizeValidationContext,
};
use super::oauth_errors::registry_state_error_response;
use super::presentation::{from_ui_locales, Locale};
use super::profile_policy::{record_downstream_profile_rejection, record_downstream_profile_usage};
use super::prompt::Prompt;
use super::AppState;

pub(super) struct AuthorizeRequestContext {
    pub(super) offline_terms: Option<crate::offline_consent::policy::Conditions>,
    pub(super) offline_capacity_reached: bool,
    pub(super) offline_dependency: Option<Box<crate::offline_consent::Dependency>>,
    pub(super) offline_consent: Option<crate::offline_consent::Binding>,
    pub(super) organization_approval: Option<crate::organizations::consent::Consent>,
    pub(super) input: AdmittedAuthorizationInput,
    pub(super) observation: crate::runtime_configuration::AuthorizationObservation,
    pub(super) request_id: String,
    pub(super) req: AuthzReq,
    pub(super) par_authorize_continuation: Option<String>,
    pub(super) response_mode: crate::form_post::ResponseMode,
    pub(super) prompt: Prompt,
    pub(super) pending_organization_login:
        Option<super::authorize_reauthentication::CompletedLogin>,
    pub(super) reauthenticated: bool,
    pub(super) reauthentication_session: Option<serde_json::Value>,
    pub(super) client_id_for_error: String,
    pub(super) state_for_echo: Option<String>,
    pub(super) redirect_uri_for_error: Option<String>,
    pub(super) pkce_required: bool,
    pub(super) profile_pkce_required: bool,
    /// Bundled catalog selected for this interaction.
    pub(super) locale: Option<Locale>,
}

impl AuthorizeRequestContext {
    /// Select once, after the effective request or continuation has been admitted.
    pub(super) fn with_browser_locale(
        mut self,
        state: &AppState,
        headers: &axum::http::HeaderMap,
    ) -> Self {
        self.locale
            .get_or_insert_with(|| state.presentation_for(headers, None).locale);
        self
    }

    /// The presentation for pages rendered within this authorization.
    pub(super) fn presentation<'a>(
        &self,
        state: &'a AppState,
    ) -> super::presentation::Presentation<'a> {
        state
            .presentation
            .for_request(self.locale.map(Locale::tag), None)
    }
}

struct AuthorizePolicyDecision {
    pkce_required: bool,
    profile_pkce_required: bool,
}

pub(super) fn authorize_request_object_deps(state: &AppState) -> RequestObjectAuthorizeDeps<'_> {
    #[cfg(test)]
    let request_object_decryption_key = state
        .oidc
        .config
        .as_deref()
        .and_then(|cfg| cfg.request_object_encryption_key.as_ref());
    RequestObjectAuthorizeDeps {
        #[cfg(test)]
        clients: state.clients.as_ref(),
        request_object_jti_store: state.protocol.request_object_jti_store.as_ref(),
        #[cfg(test)]
        jose_header_max_len: state.cfg.jose_header_max_len,
        #[cfg(test)]
        request_object_decryption_key,
        #[cfg(test)]
        crypto_profile: state.cfg.crypto_profile,
        jwt_leeway_secs: state.cfg.jwt_runtime().leeway_secs(),
        request_object_everparse_runtime_enabled: state
            .cfg
            .request_object_everparse_runtime_enabled,
    }
}

fn owned_authorize_request_object_deps(state: &AppState) -> OwnedRequestObjectAuthorizeDeps {
    let request_object_decryption_key = state
        .oidc
        .config
        .as_deref()
        .and_then(|cfg| cfg.request_object_encryption_key.as_ref().cloned());
    OwnedRequestObjectAuthorizeDeps {
        clients: state.clients.clone(),
        request_object_jti_store: state.protocol.request_object_jti_store.clone(),
        jose_header_max_len: state.cfg.jose_header_max_len,
        request_object_decryption_key,
        crypto_profile: state.cfg.crypto_profile,
        jwt_leeway_secs: state.cfg.jwt_runtime().leeway_secs(),
        request_object_everparse_runtime_enabled: state
            .cfg
            .request_object_everparse_runtime_enabled,
    }
}

fn authorize_prompt_from_request(
    context: AuthorizeErrorContext<'_>,
    outer_prompt: Option<String>,
) -> Result<Prompt, Response> {
    let req = context.req;
    let raw = match req.request_object_claims.as_ref() {
        Some(claims) => request_object_extra_string(claims, "prompt").map_err(|err| {
            authorize_error_response(context, err.error, Some(&err.error_description))
        })?,
        None => outer_prompt,
    };
    Prompt::parse(raw.unwrap_or_default()).map_err(|description| {
        authorize_error_response(context, "invalid_request", Some(description))
    })
}

async fn authorize_parse_request_context(
    state: &AppState,
    input: &AdmittedAuthorizationInput,
    par_continuation: Option<&str>,
    issuer_base: &str,
    fallback_locale: Locale,
) -> Result<
    (
        crate::runtime_configuration::AuthorizationObservation,
        AuthzReq,
        Option<crate::offline_consent::Binding>,
        Prompt,
        Locale,
        crate::form_post::ResponseMode,
        Option<String>,
    ),
    Response,
> {
    let raw = input
        .raw(par_continuation)
        .map_err(|error| error.into_response(issuer_base))?;
    let selected_client_id = raw.client_id.as_deref().unwrap_or("");
    let observation = observe_authorization(state, selected_client_id, issuer_base).await?;
    let selected_state = state_for_authorization_observation(state, &observation);
    let state = &selected_state;
    let parsed = parse_authorize_request_with_runtime_blocking(
        raw,
        state.protocol.par_store.clone(),
        issuer_base.to_string(),
        state.cfg.authorization_details_types_supported.clone(),
        Some(owned_authorize_request_object_deps(state)),
        state.cfg.require_pushed_authorization_requests,
    )
    .await?;
    let req = parsed.request;
    let response_mode = crate::form_post::parse_response_mode(parsed.response_mode.as_deref())
        .map_err(|_| {
            authorize_error_response(
                AuthorizeErrorContext::for_request(
                    state,
                    &req,
                    crate::form_post::ResponseMode::Query,
                    issuer_base,
                    fallback_locale,
                ),
                "unsupported_response_mode",
                Some("response_mode is not supported"),
            )
        })?;
    let context = AuthorizeErrorContext::for_request(
        state,
        &req,
        response_mode,
        issuer_base,
        fallback_locale,
    );
    let ui_locales = match req.request_object_claims.as_ref() {
        Some(claims) => request_object_extra_string(claims, "ui_locales"),
        None => Ok(parsed.ui_locales),
    };
    let locale = ui_locales
        .as_ref()
        .ok()
        .and_then(|raw| raw.as_deref())
        .and_then(from_ui_locales)
        .unwrap_or(fallback_locale);
    // Prompt errors precede malformed locale claims as on the query response path.
    let prompt =
        authorize_prompt_from_request(AuthorizeErrorContext { locale, ..context }, parsed.prompt)?;
    ui_locales.map_err(|err| {
        authorize_error_response(context, err.error, Some(&err.error_description))
    })?;
    Ok((
        observation,
        req,
        parsed.offline_consent,
        prompt,
        locale,
        response_mode,
        parsed.par_authorize_continuation,
    ))
}

fn authorize_resolve_profile(
    context: AuthorizeErrorContext<'_>,
    observation: &crate::runtime_configuration::AuthorizationObservation,
) -> Result<oauth_profile::ResolvedProfile, Response> {
    let profile = observation.profile.clone().ok_or_else(|| {
        record_downstream_profile_rejection("profile_missing", "authorize");
        authorize_error_response(
            context,
            "invalid_request",
            Some("oauth profile is required"),
        )
    })?;
    record_downstream_profile_usage(&profile, "authorize");
    Ok(profile)
}

fn authorize_enforce_profile_issuer(
    context: AuthorizeErrorContext<'_>,
    profile: &oauth_profile::ResolvedProfile,
) -> Result<(), Response> {
    let req = context.req;
    let issuer_base = context.issuer_base;
    if !profile.require_iss_parameter {
        return Ok(());
    }
    let iss = req
        .iss
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match iss {
        Some(value) if value == issuer_base => Ok(()),
        Some(_) => {
            record_downstream_profile_rejection("iss_mismatch", "authorize");
            Err(authorize_error_response(
                context,
                "invalid_request",
                Some("iss must match issuer"),
            ))
        }
        None => {
            record_downstream_profile_rejection("iss_required", "authorize");
            Err(authorize_error_response(
                context,
                "invalid_request",
                Some("iss is required"),
            ))
        }
    }
}

fn authorize_validate_policy(
    state: &AppState,
    context: AuthorizeErrorContext<'_>,
    profile: &oauth_profile::ResolvedProfile,
) -> Result<AuthorizePolicyDecision, Response> {
    let req = context.req;
    let issuer_base = context.issuer_base;
    let require_state = state.cfg.require_state || profile.require_state_parameter;
    validate_authorize_request(AuthorizeValidationContext {
        error: context,
        oidc: state.oidc.config.as_deref(),
        require_state,
    })?;
    let response_type = oauth_profile::normalize_response_type(&req.response_type);
    if response_type != "code" {
        record_downstream_profile_rejection("response_type_not_allowed", "authorize");
        return Err(authorize_error_response(
            context,
            "unauthorized_client",
            Some("response_type is not allowed"),
        ));
    }
    if !profile
        .allowed_grant_types
        .iter()
        .any(|value| value == "authorization_code")
    {
        record_downstream_profile_rejection("grant_type_not_allowed", "authorize");
        return Err(authorize_error_response(
            context,
            "unauthorized_client",
            Some("authorization_code grant is not allowed"),
        ));
    }
    let client_confidential =
        state
            .clients
            .try_is_confidential(&req.client_id)
            .map_err(|error| {
                registry_state_error_response(
                    issuer_base,
                    "authorize_policy_is_confidential",
                    error,
                )
            })?;
    let base_pkce_required = state.cfg.security_policy.require_pkce && !client_confidential;
    let pkce_required = base_pkce_required || profile.require_pkce;
    let profile_pkce_required = profile.require_pkce;
    Ok(AuthorizePolicyDecision {
        pkce_required,
        profile_pkce_required,
    })
}

pub(super) async fn build_authorize_input_context(
    state: &AppState,
    input: AdmittedAuthorizationInput,
    par_continuation: Option<String>,
    issuer_base: &str,
    request_id: String,
    fallback_locale: Locale,
) -> Result<AuthorizeRequestContext, Response> {
    let (
        observation,
        req,
        offline_consent,
        prompt,
        locale,
        response_mode,
        par_authorize_continuation,
    ) = authorize_parse_request_context(
        state,
        &input,
        par_continuation.as_deref(),
        issuer_base,
        fallback_locale,
    )
    .await?;
    let selected_state = state_for_authorization_observation(state, &observation);
    let state = &selected_state;
    let context =
        AuthorizeErrorContext::for_request(state, &req, response_mode, issuer_base, locale);
    if offline_consent
        .as_ref()
        .is_some_and(|b| observation.offline_registration.as_ref() != Some(&b.registration))
    {
        return Err(authorize_error_response(
            context,
            "access_denied",
            Some("offline permission registration changed"),
        ));
    }
    let profile = authorize_resolve_profile(context, &observation)?;
    authorize_enforce_profile_issuer(context, &profile)?;
    let policy = authorize_validate_policy(state, context, &profile)?;
    #[cfg(test)]
    if let Some(barriers) = state
        .runtime_authority
        .authorization_context_barriers
        .as_ref()
    {
        barriers.observed.wait().await;
        barriers.resume.wait().await;
    }
    Ok(AuthorizeRequestContext {
        offline_terms: None,
        offline_capacity_reached: false,
        offline_dependency: None,
        offline_consent,
        organization_approval: None,
        input,
        observation,
        request_id,
        client_id_for_error: req.client_id.clone(),
        state_for_echo: req.state.clone(),
        redirect_uri_for_error: req.redirect_uri.clone(),
        par_authorize_continuation,
        req,
        response_mode,
        prompt,
        pending_organization_login: None,
        reauthenticated: false,
        reauthentication_session: None,
        pkce_required: policy.pkce_required,
        profile_pkce_required: policy.profile_pkce_required,
        locale: Some(locale),
    })
}

/// All later session, issuance and error consumers use this same request view.
pub(super) fn state_for_authorization_observation(
    state: &AppState,
    observation: &crate::runtime_configuration::AuthorizationObservation,
) -> AppState {
    let mut selected = state.clone();
    selected.clients = observation.selected_clients.clone();
    selected
}

pub(super) async fn observe_authorization(
    state: &AppState,
    client_id: &str,
    issuer: &str,
) -> Result<crate::runtime_configuration::AuthorizationObservation, Response> {
    let refused = || {
        super::oauth_errors::no_cache_json_error_with_iss(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            Some("authorization configuration snapshot unavailable"),
            issuer,
        )
    };
    let runtime = state
        .runtime_authority
        .authorization_runtime()
        .ok_or_else(refused)?;
    if !runtime.uses_instances(&state.cfg, state.oidc.config.as_ref()) {
        return Err(refused());
    }
    runtime
        .observe(
            &state.db_pool,
            state.environment_id,
            issuer,
            client_id,
            state.clients.as_ref(),
            #[cfg(test)]
            state.runtime_authority.authorization_read_barriers.as_ref(),
        )
        .await
        .map_err(|_| refused())
}

#[cfg(test)]
pub(super) async fn build_authorize_request_context(
    state: &AppState,
    uri: &axum::http::Uri,
    issuer_base: &str,
    request_id: String,
) -> Result<AuthorizeRequestContext, Response> {
    let input = AdmittedAuthorizationInput::query(uri).map_err(|e| e.into_response(issuer_base))?;
    build_authorize_input_context(
        state,
        input,
        None,
        issuer_base,
        request_id,
        state.presentation.default_locale(),
    )
    .await
}
