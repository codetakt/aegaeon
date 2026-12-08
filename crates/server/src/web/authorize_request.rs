use axum::{http::StatusCode, response::Response};

use crate::authcode::types::AuthorizationRequest as AuthzReq;
use crate::par::ParStore;
use crate::util;
use std::sync::Arc;

use super::oauth_errors::json_error_with_iss;

mod par;
mod plain;
mod query;
mod request_object;

#[cfg(test)]
use par::authorize_request_from_par;
#[cfg(test)]
pub(super) use par::par_authorize_error_response;
use plain::{authorize_request_from_plain_query, PlainAuthorizeInput};
pub(super) use query::RawAuthzQuery;

pub(super) use request_object::enforce_request_object_jti;
#[cfg(test)]
pub(super) use request_object::request_object_jti_retention;
pub(super) use request_object::{
    request_object_extra_string, request_object_jti_authorization_code_commit_context,
    request_object_resolution_error_json_response, request_object_resolution_error_response,
    resolve_authorize_request_object_blocking, OwnedRequestObjectAuthorizeDeps,
    RequestObjectAuthorizeDeps, RequestObjectReplayPolicy, ResolvedAuthorizeRequestObject,
};

struct AuthorizeRequestParsingRuntime<'a> {
    issuer_base: &'a str,
    authorization_details_types_supported: &'a [String],
    #[cfg(test)]
    request_object_deps: Option<RequestObjectAuthorizeDeps<'a>>,
    require_pushed_authorization_requests: bool,
}

pub(super) struct ParsedAuthorizeRequest {
    pub(super) offline_consent: Option<crate::offline_consent::Binding>,
    pub(super) request: AuthzReq,
    // Selected by request source. Wrapped absence never falls back to the query.
    pub(super) prompt: Option<String>,
    pub(super) ui_locales: Option<String>,
    pub(super) response_mode: Option<String>,
    pub(super) par_authorize_continuation: Option<String>,
}

fn require_authorize_client_id(
    client_id: Option<String>,
    runtime: &AuthorizeRequestParsingRuntime<'_>,
) -> Result<String, Response> {
    match client_id {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(authorize_json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("client_id is required"),
            runtime.issuer_base,
        )),
    }
}

struct RequestObjectAuthorizeInput {
    client_id: Option<String>,
    request_jwt: String,
}

#[cfg(test)]
fn authorize_request_from_request_object(
    input: RequestObjectAuthorizeInput,
    runtime: &AuthorizeRequestParsingRuntime<'_>,
) -> Result<ParsedAuthorizeRequest, Response> {
    let client_id = require_authorize_client_id(input.client_id, runtime)?;
    let Some(deps) = runtime.request_object_deps.as_ref() else {
        return Err(json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("request parameter unsupported in this context"),
            runtime.issuer_base,
        ));
    };
    let resolved = request_object::resolve_authorize_request_object(
        deps,
        &client_id,
        &input.request_jwt,
        runtime.issuer_base,
        runtime.authorization_details_types_supported,
        RequestObjectReplayPolicy::Defer,
    )
    .map_err(|err| request_object_resolution_error_response(runtime.issuer_base, &err))?;
    Ok(parsed_from_request_object(client_id, resolved))
}

fn parsed_from_request_object(
    client_id: String,
    resolved: ResolvedAuthorizeRequestObject,
) -> ParsedAuthorizeRequest {
    let response_mode = resolved.request_object_claims.response_mode.clone();
    let request = AuthzReq {
        dpop_jkt: resolved.dpop_jkt,
        response_type: resolved.response_type,
        client_id,
        // RFC 9101: use the admitted AS recipient, not JWT iss or an outer
        // query parameter. The original signed issuer remains in claims.
        iss: Some(resolved.authorization_server_issuer),
        redirect_uri: Some(resolved.redirect_uri),
        resource: resolved.resource,
        authorization_details: resolved.authorization_details,
        scope: Some(resolved.scope),
        state: resolved.state,
        nonce: resolved.nonce,
        code_challenge: Some(resolved.code_challenge),
        code_challenge_method: Some(resolved.code_challenge_method),
        request_uri: None,
        request_object: Some(resolved.request_object),
        request_object_claims: Some(resolved.request_object_claims),
        acr_values: resolved.acr_values,
        max_age: resolved.max_age,
    };
    ParsedAuthorizeRequest {
        request,
        response_mode,
        prompt: None,
        ui_locales: None,
        offline_consent: None,
        par_authorize_continuation: None,
    }
}

fn invalid_authorize_request_response(issuer_base: &str, description: &'static str) -> Response {
    authorize_json_error_with_iss(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        Some(description),
        issuer_base,
    )
}

fn authorize_json_error_with_iss(
    status: StatusCode,
    error: &str,
    description: Option<&str>,
    issuer_base: &str,
) -> Response {
    let mut response = json_error_with_iss(status, error, description, issuer_base);
    util::apply_no_cache_headers(&mut response);
    response
}

fn enforce_wrapped_authorize_request_exclusivity(
    request: Option<&str>,
    request_uri: Option<&str>,
    issuer_base: &str,
) -> Result<(), Response> {
    if request.is_some() && request_uri.is_some() {
        Err(invalid_authorize_request_response(
            issuer_base,
            "request and request_uri are mutually exclusive",
        ))
    } else {
        Ok(())
    }
}

fn wrapped_authorize_request_present(request: Option<&str>, request_uri: Option<&str>) -> bool {
    request.is_some() || request_uri.is_some()
}

fn enforce_wrapped_authorize_request_outer_policy(
    request: Option<&str>,
    request_uri: Option<&str>,
    resource: &[String],
    authorization_details: Option<&str>,
    prompt: Option<&str>,
    response_mode: Option<&str>,
    issuer_base: &str,
) -> Result<(), Response> {
    if !wrapped_authorize_request_present(request, request_uri) {
        return Ok(());
    }
    if !resource.is_empty() {
        return Err(invalid_authorize_request_response(
            issuer_base,
            "resource must not be supplied outside request or request_uri",
        ));
    }
    if authorization_details.is_some() {
        return Err(invalid_authorize_request_response(
            issuer_base,
            "authorization_details must not be supplied outside request or request_uri",
        ));
    }
    if prompt.is_some() {
        return Err(invalid_authorize_request_response(
            issuer_base,
            "prompt must not be supplied outside request or request_uri",
        ));
    }
    if response_mode.is_some() {
        return Err(invalid_authorize_request_response(
            issuer_base,
            "response_mode must not be supplied outside request or request_uri",
        ));
    }
    Ok(())
}

fn enforce_pushed_authorization_request_requirement(
    request_uri: Option<&str>,
    runtime: &AuthorizeRequestParsingRuntime<'_>,
) -> Result<(), Response> {
    if runtime.require_pushed_authorization_requests && request_uri.is_none() {
        return Err(invalid_authorize_request_response(
            runtime.issuer_base,
            "authorization request must use a pushed authorization request_uri",
        ));
    }
    Ok(())
}

fn parse_authorize_resource_indicator(
    resource: &[String],
    issuer_base: &str,
) -> Result<Option<String>, Response> {
    util::parse_single_resource_indicator(resource).map_err(|desc| {
        authorize_json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            Some(&desc),
            issuer_base,
        )
    })
}

enum PreparedAuthorizeInput {
    Par {
        client_id: Option<String>,
        request_uri: String,
        continuation: Option<String>,
        iss: Option<String>,
    },
    RequestObject(RequestObjectAuthorizeInput),
    Plain(Box<ParsedAuthorizeRequest>),
}

fn prepare_authorize_input(
    raw: RawAuthzQuery,
    runtime: &AuthorizeRequestParsingRuntime<'_>,
) -> Result<PreparedAuthorizeInput, Response> {
    let issuer_base = runtime.issuer_base;
    let RawAuthzQuery {
        dpop_jkt,
        client_id,
        response_type,
        response_mode,
        iss,
        redirect_uri,
        resource,
        authorization_details,
        scope,
        state,
        nonce,
        prompt,
        ui_locales,
        max_age,
        acr_values,
        code_challenge,
        code_challenge_method,
        request,
        request_uri,
        aeg_par_continue,
    } = raw;

    enforce_wrapped_authorize_request_exclusivity(
        request.as_deref(),
        request_uri.as_deref(),
        issuer_base,
    )?;
    enforce_pushed_authorization_request_requirement(request_uri.as_deref(), runtime)?;
    enforce_wrapped_authorize_request_outer_policy(
        request.as_deref(),
        request_uri.as_deref(),
        &resource,
        authorization_details.as_deref(),
        prompt.as_deref(),
        response_mode.as_deref(),
        issuer_base,
    )?;
    let resource = parse_authorize_resource_indicator(&resource, issuer_base)?;
    let raw_authorization_details = authorization_details;

    if let Some(request_uri) = request_uri {
        return Ok(PreparedAuthorizeInput::Par {
            client_id,
            request_uri,
            continuation: aeg_par_continue,
            iss,
        });
    }
    if let Some(request_jwt) = request {
        return Ok(PreparedAuthorizeInput::RequestObject(
            RequestObjectAuthorizeInput {
                client_id,
                request_jwt,
            },
        ));
    }

    let request = authorize_request_from_plain_query(
        PlainAuthorizeInput {
            dpop_jkt,
            client_id,
            response_type,
            iss,
            redirect_uri,
            resource,
            raw_authorization_details,
            scope,
            state,
            nonce,
            code_challenge,
            code_challenge_method,
            acr_values,
            max_age,
        },
        runtime,
    )?;
    Ok(PreparedAuthorizeInput::Plain(Box::new(
        ParsedAuthorizeRequest {
            request,
            prompt,
            ui_locales,
            response_mode,
            offline_consent: None,
            par_authorize_continuation: None,
        },
    )))
}

#[cfg(test)]
pub(super) fn parse_authorize_request_with_runtime(
    raw: RawAuthzQuery,
    par_store: &ParStore,
    issuer_base: &str,
    authorization_details_types_supported: &[String],
    request_object_deps: Option<RequestObjectAuthorizeDeps<'_>>,
    require_pushed_authorization_requests: bool,
) -> Result<AuthzReq, Response> {
    let runtime = AuthorizeRequestParsingRuntime {
        issuer_base,
        authorization_details_types_supported,
        request_object_deps,
        require_pushed_authorization_requests,
    };
    match prepare_authorize_input(raw, &runtime)? {
        PreparedAuthorizeInput::Par {
            client_id,
            request_uri,
            continuation,
            iss,
        } => authorize_request_from_par(
            par_store,
            client_id.as_deref(),
            &request_uri,
            continuation.as_deref(),
            iss.as_deref(),
            issuer_base,
        )
        .map(|parsed| parsed.request),
        PreparedAuthorizeInput::RequestObject(input) => {
            authorize_request_from_request_object(input, &runtime).map(|parsed| parsed.request)
        }
        PreparedAuthorizeInput::Plain(parsed) => Ok(parsed.request),
    }
}

pub(super) async fn parse_authorize_request_with_runtime_blocking(
    raw: RawAuthzQuery,
    par_store: Arc<ParStore>,
    issuer_base: String,
    authorization_details_types_supported: Vec<String>,
    request_object_deps: Option<OwnedRequestObjectAuthorizeDeps>,
    require_pushed_authorization_requests: bool,
) -> Result<ParsedAuthorizeRequest, Response> {
    // Validate all outer discriminators before a one-use PAR reservation can run.
    let prepared = {
        let runtime = AuthorizeRequestParsingRuntime {
            issuer_base: &issuer_base,
            authorization_details_types_supported: &authorization_details_types_supported,
            #[cfg(test)]
            request_object_deps: request_object_deps
                .as_ref()
                .map(OwnedRequestObjectAuthorizeDeps::as_borrowed),
            require_pushed_authorization_requests,
        };
        prepare_authorize_input(raw, &runtime)?
    };
    let input = match prepared {
        PreparedAuthorizeInput::Par {
            client_id,
            request_uri,
            continuation,
            iss,
        } => {
            let parsed = par::authorize_request_from_par_async(
                par_store,
                client_id.as_deref(),
                &request_uri,
                continuation.as_deref(),
                iss.as_deref(),
                &issuer_base,
            )
            .await?;
            return Ok(ParsedAuthorizeRequest {
                offline_consent: parsed.offline_consent,
                request: parsed.request,
                prompt: parsed.prompt,
                ui_locales: parsed.ui_locales,
                response_mode: parsed.response_mode,
                par_authorize_continuation: Some(parsed.continuation),
            });
        }
        PreparedAuthorizeInput::Plain(parsed) => return Ok(*parsed),
        PreparedAuthorizeInput::RequestObject(input) => input,
    };
    let client_id = input.client_id.filter(|id| !id.is_empty()).ok_or_else(|| {
        authorize_json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("client_id is required"),
            &issuer_base,
        )
    })?;
    let deps = request_object_deps.ok_or_else(|| {
        json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("request parameter unsupported in this context"),
            &issuer_base,
        )
    })?;
    let resolved = resolve_authorize_request_object_blocking(
        deps,
        client_id.clone(),
        input.request_jwt,
        issuer_base.clone(),
        authorization_details_types_supported,
        RequestObjectReplayPolicy::Defer,
    )
    .await
    .map_err(|e| request_object_resolution_error_response(&issuer_base, &e))?;
    Ok(parsed_from_request_object(client_id, resolved))
}

#[cfg(test)]
pub(super) fn parse_authorize_request(
    raw: RawAuthzQuery,
    par_store: &ParStore,
    issuer_base: &str,
    authorization_details_types_supported: &[String],
) -> Result<AuthzReq, Response> {
    parse_authorize_request_with_runtime(
        raw,
        par_store,
        issuer_base,
        authorization_details_types_supported,
        None,
        false,
    )
}
