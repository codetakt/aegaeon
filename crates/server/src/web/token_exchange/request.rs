use axum::{http::StatusCode, response::Response};

use super::super::{
    optional_token_param, required_token_param, token_error_response, TokenEndpointContext,
    OAUTH_TOKEN_TYPE_ACCESS_TOKEN,
};

pub(super) struct TokenExchangeRequest {
    pub(super) subject_token: String,
}

pub(super) fn parse_token_exchange_request(
    ctx: &TokenEndpointContext,
    issuer_base: &str,
) -> Result<TokenExchangeRequest, Response> {
    let subject_token = required_token_param(&ctx.params, "subject_token", issuer_base)?;
    let subject_token_type = required_token_param(&ctx.params, "subject_token_type", issuer_base)?;
    if subject_token_type != OAUTH_TOKEN_TYPE_ACCESS_TOKEN {
        return Err(token_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("unsupported subject_token_type"),
        ));
    }
    let actor_token = optional_token_param(&ctx.params, "actor_token", issuer_base)?;
    let actor_token_type = optional_token_param(&ctx.params, "actor_token_type", issuer_base)?;
    if actor_token.is_some() != actor_token_type.is_some() {
        return Err(token_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("actor_token and actor_token_type must be provided together"),
        ));
    }
    if actor_token.is_some() {
        return Err(token_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("actor_token is not supported"),
        ));
    }
    let requested_token_type =
        optional_token_param(&ctx.params, "requested_token_type", issuer_base)?;
    if requested_token_type
        .as_deref()
        .is_some_and(|value| value != OAUTH_TOKEN_TYPE_ACCESS_TOKEN)
    {
        return Err(token_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("unsupported requested_token_type"),
        ));
    }
    Ok(TokenExchangeRequest { subject_token })
}

pub(super) fn hosted_expiry_field(
    params: &[(String, String)],
    issuer_base: &str,
) -> Result<&'static str, Response> {
    use crate::web::hosted_oauth::{EXPIRY_FORMAT, RECIPIENT_EXPIRES_AT};

    match optional_token_param(params, EXPIRY_FORMAT, issuer_base)?.as_deref() {
        None => Ok("expires_at"),
        Some("2") => Ok(RECIPIENT_EXPIRES_AT),
        Some(_) => Err(token_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("unsupported invitation expiry format"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_exchange_refuses_unknown_and_repeated_expiry_formats() {
        for formats in [vec!["3"], vec!["2", "2"], vec!["2", "3"]] {
            let params = formats
                .into_iter()
                .map(|format| {
                    (
                        "aegaeon_invitation_expiry_format".to_owned(),
                        format.to_owned(),
                    )
                })
                .collect::<Vec<_>>();
            let error = hosted_expiry_field(&params, "https://issuer.example").unwrap_err();
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        }
    }
}
