mod audit;
mod get;
mod logout;
pub(super) mod post;
pub(super) mod retirement;
pub(super) mod submission;

#[cfg(test)]
pub(super) use audit::{local_login_failure_audit_data, local_login_success_audit_data};
pub(super) use get::local_login_get;
pub(super) use logout::local_logout_post;
pub(super) use post::local_login_post;
#[cfg(test)]
pub(super) use submission::parse_local_login_submission;

// A native POST needs an Origin even when scripts are disabled. Scope this
// policy to login forms, including malformed-submission and retry responses.
fn login_form_response(
    status: http::StatusCode,
    html: String,
    csrf_token: &str,
) -> axum::response::Response {
    let mut response =
        super::local_auth_support::local_auth_response_with_csrf_cookie(status, html, csrf_token);
    response.headers_mut().insert(
        http::header::REFERRER_POLICY,
        http::HeaderValue::from_static("same-origin"),
    );
    response
}
