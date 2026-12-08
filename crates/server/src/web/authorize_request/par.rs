use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use crate::authcode::types::AuthorizationRequest as AuthzReq;
use crate::par::ParStore;
#[cfg(test)]
use crate::par::{reserve_authorize_with_par, resume_authorize_with_par};
use crate::util;

use super::json_error_with_iss;

pub(super) struct ParAuthorizeRequest {
    pub(super) offline_consent: Option<crate::offline_consent::Binding>,
    pub(super) request: AuthzReq,
    pub(super) prompt: Option<String>,
    pub(super) ui_locales: Option<String>,
    pub(super) response_mode: Option<String>,
    pub(super) continuation: String,
}

pub(in crate::web) fn par_authorize_error_response(
    issuer_base: &str,
    err: &crate::par::ParError,
) -> Response {
    let mut body = crate::oauth_error::json_body(&err.error, err.error_description.as_deref());
    body["iss"] = json!(issuer_base);
    let mut response = (StatusCode::BAD_REQUEST, Json(body)).into_response();
    util::apply_no_cache_headers(&mut response);
    response
}

fn authz_req_from_par_request(
    request_uri: &str,
    iss: Option<&str>,
    par_req: crate::par::ParRequest,
) -> Result<AuthzReq, crate::par::ParError> {
    let iss = merge_par_authorize_issuer(par_req.iss, iss)?;
    Ok(AuthzReq {
        dpop_jkt: par_req.dpop_jkt,
        response_type: par_req.response_type,
        client_id: par_req.client_id,
        iss,
        redirect_uri: Some(par_req.redirect_uri),
        resource: par_req.resource,
        authorization_details: par_req.authorization_details,
        scope: par_req.scope,
        state: par_req.state,
        nonce: par_req.nonce,
        code_challenge: par_req.code_challenge,
        code_challenge_method: par_req.code_challenge_method,
        request_uri: Some(request_uri.to_string()),
        request_object: par_req.request_object,
        request_object_claims: par_req.request_object_claims,
        acr_values: par_req.acr_values,
        max_age: par_req.max_age,
    })
}

fn merge_par_authorize_issuer(
    stored_iss: Option<String>,
    outer_iss: Option<&str>,
) -> Result<Option<String>, crate::par::ParError> {
    match (stored_iss, outer_iss) {
        (Some(stored), Some(outer)) if stored != outer => Err(crate::par::ParError {
            error: "invalid_request".to_string(),
            error_description: Some("request_uri iss mismatch".to_string()),
        }),
        (Some(stored), _) => Ok(Some(stored)),
        (None, outer) => Ok(outer.map(ToString::to_string)),
    }
}

#[cfg(test)]
pub(super) fn authorize_request_from_par(
    par_store: &ParStore,
    client_id: Option<&str>,
    request_uri: &str,
    continuation: Option<&str>,
    iss: Option<&str>,
    issuer_base: &str,
) -> Result<ParAuthorizeRequest, Response> {
    let client_id = par_client_id(client_id, issuer_base)?;

    let (par_req, continuation) = continuation
        .map_or_else(
            || {
                reserve_authorize_with_par(par_store, request_uri, &client_id)
                    .map(|reserved| (reserved.request, reserved.continuation))
            },
            |continuation| {
                resume_authorize_with_par(par_store, request_uri, &client_id, continuation)
                    .map(|request| (request, continuation.to_string()))
            },
        )
        .map_err(|err| par_authorize_error_response(issuer_base, &err))?;
    finish_par_request(
        request_uri,
        iss,
        &client_id,
        par_req,
        continuation,
        issuer_base,
    )
}

fn par_client_id(client_id: Option<&str>, issuer_base: &str) -> Result<String, Response> {
    let Some(client_id) = client_id
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
    else {
        return Err(json_error_with_iss(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("client_id is required when request_uri is used"),
            issuer_base,
        ));
    };

    Ok(client_id)
}

pub(super) async fn authorize_request_from_par_async(
    par_store: std::sync::Arc<ParStore>,
    client_id: Option<&str>,
    request_uri: &str,
    continuation: Option<&str>,
    iss: Option<&str>,
    issuer_base: &str,
) -> Result<ParAuthorizeRequest, Response> {
    let client_id = par_client_id(client_id, issuer_base)?;
    let (request, continuation) = match continuation {
        Some(continuation) => par_store
            .resume_request_for_client_async(
                request_uri.to_owned(),
                client_id.clone(),
                continuation.to_owned(),
            )
            .await
            .map(|request| (request, continuation.to_owned())),
        None => par_store
            .reserve_request_for_client_async(request_uri.to_owned(), client_id.clone())
            .await
            .map(|reserved| (reserved.request, reserved.continuation)),
    }
    .map_err(|error| par_authorize_error_response(issuer_base, &error))?;
    finish_par_request(
        request_uri,
        iss,
        &client_id,
        request,
        continuation,
        issuer_base,
    )
}

fn finish_par_request(
    request_uri: &str,
    iss: Option<&str>,
    client_id: &str,
    par_req: crate::par::ParRequest,
    continuation: String,
    issuer_base: &str,
) -> Result<ParAuthorizeRequest, Response> {
    if par_req.client_id != client_id {
        return Err(par_authorize_error_response(
            issuer_base,
            &crate::par::ParError {
                error: "invalid_request".into(),
                error_description: Some("request_uri client_id mismatch".into()),
            },
        ));
    }
    if par_req
        .authenticated_dpop_jkt
        .as_ref()
        .is_some_and(|key| !par_req.client_authenticated || par_req.dpop_jkt.as_ref() != Some(key))
    {
        return Err(super::invalid_authorize_request_response(
            issuer_base,
            "inconsistent pushed proof binding; push a new request",
        ));
    }
    if par_req.request_object.is_some() || par_req.request_object_claims.is_some() {
        // Stored requests may predate canonical AS audience validation. Never
        // upgrade an old JWT-issuer value into a new recipient binding.
        let current_binding = par_req.request_object.is_some()
            && par_req.iss.as_deref() == Some(issuer_base)
            && par_req
                .request_object_claims
                .as_ref()
                .is_some_and(|claims| {
                    claims.client_id.as_deref() == Some(client_id)
                        && claims.aud.as_ref().is_some_and(|audiences| {
                            audiences.iter().any(|audience| audience == issuer_base)
                        })
                });
        if !current_binding {
            return Err(par_authorize_error_response(
                issuer_base,
                &crate::par::ParError {
                    error: "invalid_request".to_string(),
                    error_description: Some(
                        "Request Object recipient binding is obsolete; push a new request"
                            .to_string(),
                    ),
                },
            ));
        }
    }
    if par_req
        .request_object_claims
        .as_ref()
        .is_some_and(|claims| claims.response_mode != par_req.response_mode)
    {
        return Err(par_authorize_error_response(
            issuer_base,
            &crate::par::ParError {
                error: "invalid_request".to_string(),
                error_description: Some(
                    "stored response_mode disagrees with Request Object; push a new request"
                        .to_string(),
                ),
            },
        ));
    }
    if let Some(claims) = par_req.request_object_claims.as_ref() {
        let signed = super::request_object::request_object_dpop_jkt(claims).map_err(|error| {
            super::request_object_resolution_error_response(issuer_base, &error)
        })?;
        // Only PAR can retain a header-derived key when the signed claim is absent.
        if signed
            .as_ref()
            .is_some_and(|key| Some(key) != par_req.dpop_jkt.as_ref())
        {
            return Err(super::invalid_authorize_request_response(
                issuer_base,
                "stored dpop_jkt disagrees with Request Object; push a new request",
            ));
        }
    }
    if par_req.offline_consent.is_some()
        && (par_req.authenticated_dpop_jkt.is_none()
            || par_req.code_challenge_method.as_deref() != Some("S256")
            || par_req.code_challenge.is_none())
    {
        return Err(super::invalid_authorize_request_response(
            issuer_base,
            "missing authenticated offline permission evidence",
        ));
    }
    let offline_consent = par_req.offline_consent.clone();
    let response_mode = par_req.response_mode.clone();
    let prompt = par_req.prompt.clone();
    let ui_locales = par_req.ui_locales.clone();
    let request = authz_req_from_par_request(request_uri, iss, par_req)
        .map_err(|err| par_authorize_error_response(issuer_base, &err))?;
    Ok(ParAuthorizeRequest {
        offline_consent,
        request,
        prompt,
        ui_locales,
        response_mode,
        continuation,
    })
}

#[cfg(test)]
mod tests;
