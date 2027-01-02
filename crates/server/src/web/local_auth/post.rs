use crate::web::presentation::LocalMessage;
use axum::extract::{ConnectInfo, State};
use axum::response::Response;
use http::{header, HeaderMap, HeaderValue, StatusCode};
use sqlx::PgPool;
use std::net::SocketAddr;

use super::super::{
    auth_session_cookie, build_session_set_cookie, clock_error_response,
    create_local_auth_session_or_error_response_async, local_password_session_acr_with_policy,
    now_epoch_secs, render_local_result_page, request_id_from_headers, transport_rejection,
    AppState, AuthSessionTimes,
};
use super::audit::{local_login_failure_audit_data, local_login_success_audit_data};
use super::submission::{
    local_login_form_response_async, parse_local_login_submission_async, LocalLoginSubmission,
};
use crate::local_credentials;
use crate::web::authorize_endpoint::{authorize_requested_max_age, stepup_request_id};
use crate::web::browser_continuation;
use crate::web::local_auth_audit::{
    load_local_auth_audit_environment, local_auth_audit_failure_response, write_local_auth_audit,
    LocalAuthAuditEvent,
};
use crate::web::local_auth_support::{
    local_auth_response, local_auth_unavailable_response, local_password_acr_error_response,
    login_rate_limit_allows_async, login_rate_limit_keys_for_subject,
};

async fn local_login_success_response(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    submission: &LocalLoginSubmission,
    user: local_credentials::AuthenticatedLocalUser,
    request_id: &str,
) -> Response {
    let presentation = state.presentation_for(headers, None);
    let local_auth_policy = state.cfg.effective_local_auth_policy();
    let session_acr = match local_password_session_acr_with_policy(
        &local_auth_policy,
        submission.requested_acr.as_deref(),
    ) {
        Ok(acr) => acr,
        Err(_) => return local_password_acr_error_response(presentation),
    };
    let now = match now_epoch_secs() {
        Ok(now) => now,
        Err(_) => return clock_error_response(state.issuer.as_str()),
    };
    finish_login(
        state,
        pool,
        headers,
        submission,
        user,
        request_id,
        session_acr,
        now,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "committed authentication and original primary time"
)]
pub(in crate::web) async fn finish_login(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    submission: &LocalLoginSubmission,
    user: local_credentials::AuthenticatedLocalUser,
    request_id: &str,
    session_acr: Option<String>,
    primary_time: u64,
) -> Response {
    let presentation = state.presentation_for(headers, None);
    let end_user_id = user.end_user_id.to_string();
    if write_local_auth_audit(
        pool,
        LocalAuthAuditEvent {
            environment: &user.environment,
            event_type: "auth.local.login.authorized.v1",
            outcome: "authorized",
            severity: "info",
            actor_type: "end_user",
            actor_id: Some(&user.subject),
            target_type: "end_user",
            target_id: Some(end_user_id.as_str()),
            request_id,
            data: local_login_success_audit_data(&submission.identifier),
        },
    )
    .await
    .is_err()
    {
        return local_auth_audit_failure_response(presentation);
    }
    let now = match now_epoch_secs() {
        Ok(now) => now,
        Err(_) => return clock_error_response(state.issuer.as_str()),
    };
    // The completed authority conditions any durable step-up transfer; the
    // session's auth_time stays the primary factor's time (#581 F-4).
    let authentication = StepUpCompletion {
        pool,
        authority: user.authority.clone(),
        primary_time,
    };
    let sid = match create_local_auth_session_or_error_response_async(
        &state.browser_auth.auth_sessions,
        state.issuer.as_str(),
        user.subject.clone(),
        AuthSessionTimes {
            created_at_epoch_secs: now,
            auth_time_epoch_secs: primary_time,
        },
        session_acr,
        user.authority,
    )
    .await
    {
        Ok(sid) => sid,
        Err(response) => return response,
    };
    let bound_locale =
        match complete_authorization_login(state, headers, submission, &sid, now, &authentication)
            .await
        {
            Ok(locale) => locale,
            Err(response) => return response,
        };
    let presentation = state.presentation_for(
        headers,
        bound_locale.map(crate::web::presentation::Locale::tag),
    );
    let cookie = build_session_set_cookie(&sid, state.browser_auth.auth_sessions.cookie_ttl_secs());

    if let Some(return_to) = submission.return_to.as_deref() {
        let mut response = match browser_continuation::local_response(presentation, return_to) {
            Ok(response) => response,
            Err(response) => return response,
        };
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().insert(header::SET_COOKIE, value);
        }
        response
    } else {
        let mut response = local_auth_response(
            StatusCode::OK,
            render_local_result_page(
                presentation,
                LocalMessage::SignedIn,
                LocalMessage::SignInSucceeded,
                None,
            ),
        );
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            response.headers_mut().insert(header::SET_COOKIE, value);
        }
        response
    }
}

/// The committed local authentication that may complete a bound step-up.
struct StepUpCompletion<'a> {
    pool: &'a PgPool,
    authority: local_credentials::LocalCredentialAuthority,
    /// First-factor time of a multi-factor sign-in, also the session's
    /// `auth_time`; a later factor never refreshes it.
    primary_time: u64,
}

impl StepUpCompletion<'_> {
    /// Whether this authentication may mark the bound challenge complete:
    /// the achieved profile satisfies the policy and selected ACR, the primary
    /// `auth_time` is fresh enough for a positive `max_age`, and the subject's
    /// server-resolved role assurance holds after the ceremony (#581 F-3/F-4).
    /// Refusing only withholds the transfer; the authorization gate still
    /// rechecks and `prompt=none` keeps returning `login_required`.
    async fn accepted(
        &self,
        state: &AppState,
        req: &crate::authcode::types::AuthorizationRequest,
        selected_acr: Option<&str>,
        now: u64,
    ) -> bool {
        use aegaeon_pure::local_auth::continuation::{
            stepup_completion_accepted, stepup_completion_max_age, CompletedAuthentication,
            RoleAssurance,
        };
        let policy = state.cfg.effective_local_auth_policy();
        let roles = &state.cfg.local_auth_role_backup;
        let resolved = if roles.is_empty() {
            Ok((RoleAssurance::default(), None))
        } else {
            self.resolve_roles(roles).await
        };
        let Ok((role, backup_eligible)) = resolved else {
            tracing::warn!(
                client_id = %req.client_id,
                "step-up completion withheld: role assurance could not be resolved"
            );
            return false;
        };
        stepup_completion_accepted(
            &policy,
            CompletedAuthentication {
                profile: self.authority.achieved_profile(),
                backup_eligible,
                auth_time_epoch_secs: self.primary_time,
            },
            selected_acr,
            stepup_completion_max_age(authorize_requested_max_age(req)),
            now,
            role,
        )
    }

    async fn resolve_roles(
        &self,
        roles: &crate::local_auth_role_assurance::RoleBackupPolicy,
    ) -> Result<
        (
            aegaeon_pure::local_auth::continuation::RoleAssurance,
            Option<bool>,
        ),
        sqlx::Error,
    > {
        match crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(self.pool)
            .await
        {
            Ok(mut conn) => {
                let resolved = match conn.as_mut() {
                    Ok(c) => {
                        crate::local_auth_role_assurance::resolve_held(c, roles, &self.authority)
                            .await
                    }
                    Err(err) => Err(err),
                };
                conn.release().await;
                resolved
            }
            Err(err) => Err(err),
        }
    }
}

async fn complete_authorization_login(
    state: &AppState,
    headers: &HeaderMap,
    submission: &LocalLoginSubmission,
    sid: &str,
    now: u64,
    authentication: &StepUpCompletion<'_>,
) -> Result<Option<crate::web::presentation::Locale>, Response> {
    if let Some(completed) = super::super::authorize_reauthentication::complete(
        state,
        headers,
        submission.return_to.as_deref(),
        &submission.csrf_token,
        sid,
    )
    .await?
    {
        let ctx = match completed {
            super::super::authorize_reauthentication::LocalLoginCompletion::Ready(ctx) => ctx,
            super::super::authorize_reauthentication::LocalLoginCompletion::Restart(locale) => {
                return Ok(locale);
            }
        };
        let selected_acr =
            crate::web::authorize_endpoint::authorize_selected_acr(state, &ctx, &state.issuer)?;
        if authentication
            .accepted(state, &ctx.req, selected_acr.as_deref(), now)
            .await
        {
            complete_stepup_for_bound_request(
                state.protocol.stepup_store.as_ref(),
                headers,
                &ctx.req,
                selected_acr.as_deref(),
                sid,
                now,
            )
            .await;
        } else {
            crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
                metrics.record_stepup_event("completion_withheld");
            });
            tracing::info!(
                client_id = %ctx.req.client_id,
                event = "stepup_completion_withheld",
                "local sign-in did not satisfy the bound step-up requirement"
            );
        }
        return Ok(ctx.locale);
    }
    Ok(None)
}

#[cfg(test)]
fn authorize_request_from_return_to(
    return_to: &str,
) -> Option<crate::authcode::types::AuthorizationRequest> {
    let (path, query) = return_to.split_once('?').unwrap_or((return_to, ""));
    if path != "/authorize" || query.is_empty() {
        return None;
    }
    // This legacy test adapter materializes an explicitly unbound admitted
    // request. Production login uses the current, opaque bound snapshot.
    let pairs: Vec<(String, String)> = serde_urlencoded::from_str(query).ok()?;
    let mut request = serde_json::Map::new();
    for (name, value) in pairs {
        let value = if name == "max_age" {
            serde_json::json!(value.parse::<u64>().ok()?)
        } else {
            serde_json::Value::String(value)
        };
        if request.insert(name, value).is_some() {
            return None;
        }
    }
    request.entry("dpop_jkt").or_insert(serde_json::Value::Null);
    serde_json::from_value(serde_json::Value::Object(request)).ok()
}

async fn complete_stepup_for_bound_request(
    store: &crate::stepup::StepUpStore,
    headers: &HeaderMap,
    req: &crate::authcode::types::AuthorizationRequest,
    selected_acr: Option<&str>,
    new_session_id: &str,
    now: u64,
) {
    // Session identifiers and opaque store errors are not diagnostic fields.
    // Keep operation messages and request/challenge correlation only.
    let old_session_id = match auth_session_cookie(headers) {
        Ok(Some(session_id)) => session_id,
        Ok(None) => return,
        Err(err) => {
            tracing::warn!(error = ?err, "step-up completion ignored invalid auth-session cookie");
            return;
        }
    };
    let request_id = stepup_request_id(req, selected_acr, authorize_requested_max_age(req));
    let completed = match store
        .try_complete_for_request_async(&req.client_id, &old_session_id, &request_id, now)
        .await
    {
        Ok(Some(challenge)) => challenge,
        Ok(None) => return,
        Err(_) => {
            tracing::warn!(
                client_id = %req.client_id,
                request_id = %request_id,
                "step-up challenge completion failed after local login"
            );
            return;
        }
    };

    let successor = match store
        .try_issue_challenge_async(&req.client_id, new_session_id, &request_id, now)
        .await
    {
        Ok(Some(challenge)) => challenge,
        Ok(None) => {
            tracing::warn!(
                client_id = %req.client_id,
                request_id = %request_id,
                "step-up successor challenge expiry overflowed"
            );
            return;
        }
        Err(_) => {
            tracing::warn!(
                client_id = %req.client_id,
                request_id = %request_id,
                "step-up successor challenge issue failed"
            );
            return;
        }
    };
    match store
        .try_complete_for_request_async(&req.client_id, new_session_id, &request_id, now)
        .await
    {
        Ok(Some(_)) => {
            crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
                metrics.record_stepup_event("challenge_completed");
            });
            tracing::info!(
                client_id = %req.client_id,
                challenge_id = %completed.id,
                successor_challenge_id = %successor.id,
                event = "stepup_challenge_completed",
                request_id = %request_id,
                "step-up challenge completed and transferred to the new auth session"
            );
        }
        Ok(None) => tracing::warn!(
            client_id = %req.client_id,
            request_id = %request_id,
            "step-up successor challenge was not available for completion"
        ),
        Err(_) => tracing::warn!(
            client_id = %req.client_id,
            request_id = %request_id,
            "step-up successor challenge completion failed"
        ),
    }
}

#[cfg(test)]
async fn complete_stepup_for_local_login(
    store: &crate::stepup::StepUpStore,
    headers: &HeaderMap,
    submission: &LocalLoginSubmission,
    new_session_id: &str,
    now: u64,
) {
    if let Some(req) = submission
        .return_to
        .as_deref()
        .and_then(authorize_request_from_return_to)
    {
        complete_stepup_for_bound_request(
            store,
            headers,
            &req,
            submission.requested_acr.as_deref(),
            new_session_id,
            now,
        )
        .await;
    }
}

pub(in crate::web) async fn audit_login_failure(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    identifier: &str,
    request_id: &str,
) -> Result<(), Response> {
    let presentation = state.presentation_for(headers, None);
    let environment =
        match load_local_auth_audit_environment(presentation, pool, state.issuer.as_str()).await {
            Ok(Some(environment)) => environment,
            Ok(None) => return Err(local_auth_unavailable_response(presentation)),
            Err(response) => return Err(response),
        };
    if write_local_auth_audit(
        pool,
        LocalAuthAuditEvent {
            environment: &environment,
            event_type: "auth.local.login.failed.v1",
            outcome: "failure",
            severity: "warn",
            actor_type: "anonymous",
            actor_id: None,
            target_type: "environment",
            target_id: Some(&environment.environment_id.to_string()),
            request_id,
            data: local_login_failure_audit_data(identifier),
        },
    )
    .await
    .is_err()
    {
        return Err(local_auth_audit_failure_response(presentation));
    }
    Ok(())
}

pub(in crate::web) async fn local_login_failure_response(
    state: &AppState,
    pool: &PgPool,
    headers: &HeaderMap,
    submission: &LocalLoginSubmission,
    request_id: &str,
) -> Response {
    if let Err(response) =
        audit_login_failure(state, pool, headers, &submission.identifier, request_id).await
    {
        return response;
    }
    local_login_form_response_async(
        state,
        headers,
        StatusCode::UNAUTHORIZED,
        submission.return_to.as_deref(),
        submission.requested_acr.as_deref(),
        LocalMessage::SignInFailed,
    )
    .await
}

pub(in crate::web) async fn local_login_post(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    form: Result<
        axum::extract::Form<Vec<(String, String)>>,
        axum::extract::rejection::FormRejection,
    >,
) -> Response {
    if let Err(response) = state.require_subject_namespace() {
        return response;
    }
    let pool = &state.db_pool;
    let request_id = request_id_from_headers(&headers);
    let submission = match parse_local_login_submission_async(&state, &headers, form).await {
        Ok(submission) => submission,
        Err(response) => return response,
    };

    let rate_limit_subject = match state.transport.rate_limit_subject(Some(remote), &headers) {
        Ok(subject) => subject,
        Err(kind) => return transport_rejection(&state, kind),
    };
    let rate_limit_keys = login_rate_limit_keys_for_subject(
        "local-login",
        &rate_limit_subject,
        &submission.identifier,
    );
    match login_rate_limit_allows_async(
        state.device.local_login_rate_limiter.clone(),
        rate_limit_keys.to_vec(),
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            return local_login_form_response_async(
                &state,
                &headers,
                StatusCode::TOO_MANY_REQUESTS,
                submission.return_to.as_deref(),
                submission.requested_acr.as_deref(),
                LocalMessage::TooManyAttempts,
            )
            .await;
        }
        Err(err) => {
            tracing::error!(error = %err, "local login rate limiter unavailable");
            return local_login_form_response_async(
                &state,
                &headers,
                StatusCode::SERVICE_UNAVAILABLE,
                submission.return_to.as_deref(),
                submission.requested_acr.as_deref(),
                LocalMessage::LoginUnavailable,
            )
            .await;
        }
    }

    match local_credentials::authenticate_local_user(
        pool,
        state.issuer.as_str(),
        &submission.identifier,
        &submission.password,
    )
    .await
    {
        Ok(Some(user)) => {
            if let Some(response) =
                super::super::local_totp::begin_login(&state, &headers, &submission, &user).await
            {
                return response;
            }
            local_login_success_response(&state, pool, &headers, &submission, user, &request_id)
                .await
        }
        Ok(None) => {
            local_login_failure_response(&state, pool, &headers, &submission, &request_id).await
        }
        Err(_) => local_auth_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            render_local_result_page(
                state.presentation_for(&headers, None),
                LocalMessage::ServerError,
                LocalMessage::LoginRequestFailed,
                None,
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{header, HeaderValue};
    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
        time::Duration,
    };

    #[derive(Clone)]
    struct DiagnosticWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for DiagnosticWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("diagnostic buffer lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    async fn capture_diagnostics(
        run: impl std::future::Future<Output = ()>,
    ) -> Vec<serde_json::Value> {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer = DiagnosticWriter(Arc::clone(&buffer));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_target(true)
            .with_level(true)
            .with_thread_ids(true)
            .with_thread_names(true)
            .json()
            .with_writer(move || writer.clone())
            .finish();
        use tracing::instrument::WithSubscriber;
        run.with_subscriber(subscriber).await;
        let bytes = buffer.lock().expect("diagnostic buffer lock").clone();
        let output = String::from_utf8(bytes).expect("diagnostics should be UTF-8");
        assert!(
            !output.contains("old-session"),
            "old session must not be logged"
        );
        assert!(
            !output.contains("new-session"),
            "new session must not be logged"
        );
        output
            .lines()
            .map(|line| serde_json::from_str(line).expect("diagnostics should be JSON"))
            .collect()
    }

    fn assert_diagnostic_fields(record: &serde_json::Value, expected: &[&str]) {
        let fields = record["fields"].as_object().expect("diagnostic fields");
        let mut names: Vec<_> = fields.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, expected);
    }

    fn return_to() -> &'static str {
        "/authorize?response_type=code&client_id=stepup-client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=openid&state=state&nonce=nonce&acr_values=urn%3Amfa&max_age=0"
    }

    fn submission(return_to: Option<&str>) -> LocalLoginSubmission {
        LocalLoginSubmission {
            return_to: return_to.map(ToString::to_string),
            requested_acr: Some("urn:mfa".to_string()),
            identifier: "user@example.com".to_string(),
            password: "password".to_string(),
            csrf_token: "csrf".to_string(),
        }
    }

    fn request_and_id() -> (crate::authcode::types::AuthorizationRequest, String) {
        let req = authorize_request_from_return_to(return_to())
            .expect("authorize return_to should deserialize");
        let request_id =
            stepup_request_id(&req, Some("urn:mfa"), authorize_requested_max_age(&req));
        (req, request_id)
    }

    fn old_session_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("aegaeon_auth_session=old-session"),
        );
        headers
    }

    fn install_test_metrics() {
        if crate::metrics_integration::MetricsIntegration::with_global(|_| ()).is_some() {
            return;
        }
        let registry = prometheus::Registry::new();
        let metrics = aegaeon_observability::metrics::OAuthMetrics::new(&registry)
            .expect("test metrics should initialize");
        let integration = Arc::new(crate::metrics_integration::MetricsIntegration::new(
            Arc::new(metrics),
        ));
        crate::metrics_integration::MetricsIntegration::register_global(&integration);
    }

    fn completed_metric() -> f64 {
        crate::metrics_integration::MetricsIntegration::with_global(|metrics| {
            metrics
                .metrics
                .stepup_events
                .with_label_values(&["challenge_completed"])
                .get()
        })
        .unwrap_or(0.0)
    }

    #[tokio::test]
    async fn local_login_transfers_completed_stepup_to_new_session() {
        install_test_metrics();
        let store = crate::stepup::StepUpStore::new_process_local_with_ttl_for_tests(
            Duration::from_secs(60),
        );
        let (req, request_id) = request_and_id();
        let challenge = store
            .try_issue_challenge(&req.client_id, "old-session", &request_id, 100)
            .expect("challenge issue should succeed")
            .expect("challenge should be issued");
        assert_eq!(challenge.session_id, "old-session");
        let metric_before = completed_metric();

        let records = capture_diagnostics(async {
            complete_stepup_for_local_login(
                &store,
                &old_session_headers(),
                &submission(Some(return_to())),
                "new-session",
                101,
            )
            .await;
        })
        .await;
        assert_eq!(records.len(), 1);
        assert_diagnostic_fields(
            &records[0],
            &[
                "challenge_id",
                "client_id",
                "event",
                "message",
                "request_id",
                "successor_challenge_id",
            ],
        );
        assert_eq!(records[0]["fields"]["challenge_id"], challenge.id);
        assert_eq!(records[0]["fields"]["client_id"], req.client_id);
        assert_eq!(records[0]["fields"]["request_id"], request_id);
        assert_eq!(records[0]["fields"]["event"], "stepup_challenge_completed");

        assert!(store
            .try_consume_completed(&req.client_id, "old-session", &request_id, 101)
            .expect("old challenge should be completed"));
        assert!(store
            .try_consume_completed(&req.client_id, "new-session", &request_id, 101)
            .expect("successor challenge should be completed"));
        assert!(!store
            .try_consume_completed(&req.client_id, "new-session", &request_id, 101)
            .expect("successor replay check should succeed"));
        assert!(completed_metric() >= metric_before + 1.0);
    }

    #[tokio::test]
    async fn local_login_without_challenge_does_not_create_successor() {
        let store = crate::stepup::StepUpStore::new_process_local_with_ttl_for_tests(
            Duration::from_secs(60),
        );
        let (req, request_id) = request_and_id();

        complete_stepup_for_local_login(
            &store,
            &old_session_headers(),
            &submission(Some(return_to())),
            "new-session",
            101,
        )
        .await;

        assert!(!store
            .try_consume_completed(&req.client_id, "new-session", &request_id, 101)
            .expect("missing challenge should remain fail-closed"));
    }

    #[tokio::test]
    async fn local_login_stepup_expiry_warning_omits_sessions() {
        let store = crate::stepup::StepUpStore::new_process_local_with_ttl_for_tests(
            Duration::from_secs(60),
        );
        let (req, request_id) = request_and_id();
        store
            .try_issue_challenge(&req.client_id, "old-session", &request_id, u64::MAX - 60)
            .expect("old challenge issue should succeed")
            .expect("old challenge expiry should fit");
        let records = capture_diagnostics(async {
            complete_stepup_for_local_login(
                &store,
                &old_session_headers(),
                &submission(Some(return_to())),
                "new-session",
                u64::MAX - 1,
            )
            .await;
        })
        .await;
        assert_eq!(records.len(), 1);
        assert_diagnostic_fields(&records[0], &["client_id", "message", "request_id"]);
        assert_eq!(records[0]["level"], "WARN");
        assert_eq!(records[0]["fields"]["client_id"], req.client_id);
        assert_eq!(records[0]["fields"]["request_id"], request_id);
        assert_eq!(
            records[0]["fields"]["message"],
            "step-up successor challenge expiry overflowed"
        );
        assert!(!store
            .try_consume_completed(&req.client_id, "new-session", &request_id, u64::MAX - 1)
            .expect("overflow should not create a successor"));
    }

    async fn assert_stepup_backend_failure_is_redacted(
        failed_operation: usize,
        expected_message: &str,
        old_completed: bool,
        successor_issued: bool,
    ) {
        const ERROR_SENTINEL: &str = "synthetic-backend-error-sentinel";
        let opaque_error = format!("{ERROR_SENTINEL}: old-session -> new-session");
        let store = crate::stepup::StepUpStore::new_process_local_failing_on_operation_for_tests(
            failed_operation,
            &opaque_error,
        );
        let (req, request_id) = request_and_id();
        // Fixture issue is operation 1; login completes, issues, then completes.
        store
            .try_issue_challenge(&req.client_id, "old-session", &request_id, 100)
            .expect("fixture issue should succeed")
            .expect("fixture challenge should be issued");

        let records = capture_diagnostics(async {
            complete_stepup_for_local_login(
                &store,
                &old_session_headers(),
                &submission(Some(return_to())),
                "new-session",
                101,
            )
            .await;
        })
        .await;
        assert!(
            !serde_json::to_string(&records)
                .expect("diagnostics should serialize")
                .contains(ERROR_SENTINEL),
            "opaque backend errors must not be logged"
        );
        assert_eq!(records.len(), 1);
        assert_diagnostic_fields(&records[0], &["client_id", "message", "request_id"]);
        assert_eq!(records[0]["level"], "WARN");
        assert_eq!(records[0]["fields"]["client_id"], req.client_id);
        assert_eq!(records[0]["fields"]["request_id"], request_id);
        assert_eq!(records[0]["fields"]["message"], expected_message);

        assert_eq!(
            store
                .try_consume_completed(&req.client_id, "old-session", &request_id, 101)
                .expect("old challenge state should remain readable"),
            old_completed
        );
        assert!(!store
            .try_consume_completed(&req.client_id, "new-session", &request_id, 101)
            .expect("successor must not be completed after a backend failure"));
        assert_eq!(
            store
                .try_complete_for_request(&req.client_id, "new-session", &request_id, 101)
                .expect("successor state should remain readable")
                .is_some(),
            successor_issued
        );
    }

    #[tokio::test]
    async fn local_login_stepup_original_completion_failure_is_redacted() {
        assert_stepup_backend_failure_is_redacted(
            2,
            "step-up challenge completion failed after local login",
            false,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn local_login_stepup_successor_issue_failure_is_redacted() {
        assert_stepup_backend_failure_is_redacted(
            3,
            "step-up successor challenge issue failed",
            true,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn local_login_stepup_successor_completion_failure_is_redacted() {
        assert_stepup_backend_failure_is_redacted(
            4,
            "step-up successor challenge completion failed",
            true,
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn local_login_stepup_cookie_warning_contains_only_error_kind() {
        let store = crate::stepup::StepUpStore::new_process_local_for_tests();
        let mut duplicate = old_session_headers();
        duplicate.append(
            header::COOKIE,
            HeaderValue::from_static("aegaeon_auth_session=another-old-session"),
        );
        let mut invalid = HeaderMap::new();
        invalid.insert(
            header::COOKIE,
            HeaderValue::from_bytes(b"aegaeon_auth_session=old-session\x80")
                .expect("non-ASCII header should be representable"),
        );
        for (headers, kind) in [(duplicate, "Multiple"), (invalid, "InvalidValue")] {
            let records = capture_diagnostics(async {
                complete_stepup_for_local_login(
                    &store,
                    &headers,
                    &submission(Some(return_to())),
                    "new-session",
                    101,
                )
                .await;
            })
            .await;
            assert_eq!(records.len(), 1);
            assert_diagnostic_fields(&records[0], &["error", "message"]);
            assert_eq!(records[0]["fields"]["error"], kind);
        }
    }

    #[tokio::test]
    async fn local_login_ignores_non_authorize_return_to_for_stepup() {
        let store = crate::stepup::StepUpStore::new_process_local_with_ttl_for_tests(
            Duration::from_secs(60),
        );
        complete_stepup_for_local_login(
            &store,
            &old_session_headers(),
            &submission(Some("/auth/login?client_id=stepup-client")),
            "new-session",
            101,
        )
        .await;
    }
}
