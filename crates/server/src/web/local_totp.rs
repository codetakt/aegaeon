//! Plain-HTML TOTP ceremonies. Only authenticated ciphertext goes into a
//! browser cookie; single-use shared CSRF membership also prevents replay of
//! earlier pending continuations. No password, seed or code is logged.
mod keys;
mod pages;
mod pending;
mod rate;
mod support;
use super::form_helpers::unique_cookie;
use super::local_auth::submission::LocalLoginSubmission;
use super::local_auth_support::{
    local_auth_response, login_rate_limit_allows_async, login_rate_limit_keys_for_subject,
};
use super::presentation::LocalMessage;
use super::{now_epoch_secs, AppState};
use crate::local_credentials::factors::{
    AccountFactors, Incarnation, SeedAlgorithm, TotpAttempt, TotpPolicy,
};
use crate::local_credentials::{self, LocalCredentialAuthority};
use aegaeon_pure::local_auth::{
    authority::LocalFactorKind,
    policy::{AmrValue, LocalAuthProfile},
};
use axum::{
    extract::{ConnectInfo, Form, State},
    response::Response,
};
use http::{header, HeaderMap, HeaderValue, StatusCode};
pub use keys::TotpKeys;
use pending::{Pending, Purpose};
use sqlx::Row;
use std::{net::SocketAddr, num::NonZeroU32};
use support::{audit, first_enrollment_allowed, has_history, strict_cookie};
use zeroize::Zeroizing;

fn failure(state: &AppState, headers: &HeaderMap, status: StatusCode) -> Response {
    local_auth_response(
        status,
        super::render_local_result_page(
            state.presentation_for(headers, None),
            LocalMessage::Unavailable,
            match status {
                StatusCode::BAD_REQUEST => LocalMessage::TotpExpired,
                StatusCode::TOO_MANY_REQUESTS => LocalMessage::TooManyAttempts,
                StatusCode::SERVICE_UNAVAILABLE => LocalMessage::LocalUnavailable,
                StatusCode::FORBIDDEN => LocalMessage::TotpRefused,
                _ => LocalMessage::TotpUnavailable,
            },
            None,
        ),
    )
}
fn origin_ok(state: &AppState, headers: &HeaderMap) -> bool {
    let Ok(url) = url::Url::parse(&state.issuer) else {
        return false;
    };
    crate::util::single_header_str(headers, "origin")
        .ok()
        .flatten()
        == Some(url.origin().ascii_serialization().as_str())
}
fn permitted(p: &aegaeon_pure::local_auth::policy::LocalAuthPolicy) -> bool {
    !p.require_phishing_resistant
        && p.password_plus_totp.enabled
        && p.effective_accepted_profile_mask() & LocalAuthProfile::PasswordPlusTotp.bit() != 0
}
pub(super) fn can_complete(state: &AppState, requested_acr: Option<&str>) -> bool {
    let Ok(p) = state.cfg.try_effective_local_auth_policy() else {
        return false;
    };
    permitted(&p)
        && state.device.totp_keys.is_some()
        && super::auth_session_flow::local_profile_session_acr(
            &p,
            LocalAuthProfile::PasswordPlusTotp,
            requested_acr,
        )
        .is_ok()
}
fn clear_pending(response: &mut Response) {
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "aegaeon_totp_pending=; Path=/auth; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        ),
    );
}
fn set_pending(response: &mut Response, value: &str) -> Result<(), ()> {
    let cookie = format!(
        "{}={value}; Path=/auth; HttpOnly; Secure; SameSite=Strict; Max-Age=300",
        pending::COOKIE
    );
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ())?,
    );
    Ok(())
}
async fn page(
    state: &AppState,
    headers: &HeaderMap,
    mut pending: Pending,
    status: StatusCode,
    message: Option<LocalMessage>,
) -> Response {
    let Some(keys) = state.device.totp_keys.as_deref() else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(csrf) = state
        .device
        .local_auth_csrf_store
        .clone()
        .try_generate_async()
        .await
    else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    pending.csrf = csrf.clone();
    let Ok(policy) = state.cfg.try_effective_local_auth_policy() else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let seed = pending::seed_base32(&pending.seed);
    let algorithm = if pending.sha1 {
        SeedAlgorithm::Sha1
    } else {
        SeedAlgorithm::Sha256
    };
    let screen = match pending.purpose {
        Purpose::SignIn => pages::Screen::SignIn,
        Purpose::Manage => pages::Screen::Manage {
            enrolled: pending.expected.is_some(),
            sha1_allowed: policy.totp.allow_sha1_compatibility
                && state.management.cfg.rc8_totp_sha1_contract_confirmed,
        },
        Purpose::Enroll => pages::Screen::Enroll {
            seed_base32: &seed,
            algorithm,
        },
        Purpose::Rotate => pages::Screen::RotateConfirm {
            seed_base32: &seed,
            algorithm,
        },
    };
    let Ok(sealed) = pending.seal(keys, &state.issuer) else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let mut response = local_auth_response(
        status,
        pages::render(
            state.presentation_for(headers, None),
            screen,
            &csrf,
            message,
        ),
    );
    // Chromium otherwise sends Origin: null on the following native POST.
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    strict_cookie(&mut response, pending::CSRF, &csrf);
    if set_pending(&mut response, &sealed).is_err() {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    }
    response
}
async fn active_factor(
    state: &AppState,
    authority: &LocalCredentialAuthority,
) -> Result<Option<Incarnation>, ()> {
    let mut c =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&state.db_pool)
            .await
            .map_err(|_| ())?;
    let result=async {
        if !authority.current_on(c.as_mut().map_err(|_| ())?,authority.subject(),false).await.map_err(|_| ())? { return Err(()); }
        let row=sqlx::query("SELECT id,security_revision FROM aegaeon.end_user_totp_factors WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL")
            .bind(authority.environment_id()).bind(authority.end_user_id()).fetch_optional(c.as_mut().map_err(|_| ())?).await.map_err(|_| ())?;
        row.map(|r| Ok(Incarnation{id:r.try_get("id").map_err(|_| ())?,revision:r.try_get("security_revision").map_err(|_| ())?})).transpose()
    }.await;
    c.release().await;
    result
}
pub(super) async fn begin_login(
    state: &AppState,
    headers: &HeaderMap,
    submission: &LocalLoginSubmission,
    user: &local_credentials::AuthenticatedLocalUser,
) -> Option<Response> {
    let Ok(p) = state.cfg.try_effective_local_auth_policy() else {
        return Some(failure(state, headers, StatusCode::SERVICE_UNAVAILABLE));
    };
    if !p.password_plus_totp.enabled
        || !permitted(&p)
        || super::auth_session_flow::local_profile_session_acr(
            &p,
            LocalAuthProfile::PasswordPlusTotp,
            submission.requested_acr.as_deref(),
        )
        .is_err()
    {
        // This dispatcher owns only achievable TOTP continuations. Another
        // factor dispatcher may handle stronger profiles; the ordinary password
        // finisher still enforces the policy if no dispatcher can do so.
        return None;
    }
    let Ok(primary_time) = now_epoch_secs() else {
        return Some(failure(state, headers, StatusCode::SERVICE_UNAVAILABLE));
    };
    let factor = match active_factor(state, &user.authority).await {
        Ok(v) => v,
        Err(()) => return Some(failure(state, headers, StatusCode::SERVICE_UNAVAILABLE)),
    };
    let required =
        super::local_password_session_acr_with_policy(&p, submission.requested_acr.as_deref())
            .is_err();
    if factor.is_none() && !required {
        return None;
    }
    // Login proves an already enrolled factor. Enrollment has a separate,
    // session-free entry; another factor ceremony may handle other profiles.
    if factor.is_none() || !origin_ok(state, headers) {
        return Some(failure(state, headers, StatusCode::FORBIDDEN));
    }
    Some(
        begin(
            state,
            headers,
            &user.authority,
            primary_time,
            factor,
            submission.return_to.clone(),
            submission.requested_acr.clone(),
            submission.csrf_token.clone(),
            &submission.identifier,
            true,
        )
        .await,
    )
}
#[expect(
    clippy::too_many_arguments,
    reason = "explicit binding of primary authentication to browser continuation"
)]
async fn begin(
    state: &AppState,
    headers: &HeaderMap,
    password: &LocalCredentialAuthority,
    primary_time: u64,
    factor: Option<Incarnation>,
    return_to: Option<String>,
    requested_acr: Option<String>,
    original_csrf: String,
    identifier: &str,
    login: bool,
) -> Response {
    let Ok(now) = i64::try_from(primary_time) else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let device = match unique_cookie(headers, "aegaeon_totp_device") {
        Ok(Some(v))
            if v.len() == 43
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            v
        }
        _ => aegaeon_crypto::rand::random_base64url(32),
    };
    let pending = Pending {
        purpose: if login && factor.is_some() {
            Purpose::SignIn
        } else {
            Purpose::Manage
        },
        password: password.clone(),
        expires: now.saturating_add(pending::TTL),
        primary_time,
        csrf: String::new(),
        original_csrf,
        identifier: identifier.to_owned(),
        return_to,
        requested_acr,
        expected: factor.map(|v| (v.id, v.revision)),
        seed: Vec::new(),
        sha1: false,
        device: device.clone(),
    };
    let mut response = page(state, headers, pending, StatusCode::OK, None).await;
    strict_cookie(&mut response, "aegaeon_totp_device", &device);
    response
}
pub(super) async fn get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Ok(policy) = state.cfg.try_effective_local_auth_policy() else {
        return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    if state.require_subject_namespace().is_err()
        || !permitted(&policy)
        || state.device.totp_keys.is_none()
    {
        return failure(&state, &headers, StatusCode::NOT_FOUND);
    }
    management_form(&state, &headers, StatusCode::OK, None).await
}

async fn retry_management(state: &AppState, headers: &HeaderMap, identifier: &str) -> Response {
    if let Err(response) = super::local_auth::post::audit_login_failure(
        state,
        &state.db_pool,
        headers,
        identifier,
        &super::request_id_from_headers(headers),
    )
    .await
    {
        return response;
    }
    management_form(
        state,
        headers,
        StatusCode::UNAUTHORIZED,
        Some(LocalMessage::SignInFailed),
    )
    .await
}

async fn management_form(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    message: Option<LocalMessage>,
) -> Response {
    let Ok(csrf) = state
        .device
        .local_auth_csrf_store
        .clone()
        .try_generate_async()
        .await
    else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let mut response = local_auth_response(
        status,
        pages::render(
            state.presentation_for(headers, None),
            pages::Screen::Begin,
            &csrf,
            message,
        ),
    );
    // Chromium otherwise sends Origin: null on the following native POST.
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    strict_cookie(&mut response, pending::CSRF, &csrf);
    clear_pending(&mut response);
    response
}
type Submitted = Result<Form<Vec<(String, String)>>, axum::extract::rejection::FormRejection>;
fn fields(form: Submitted, allowed: &[&str]) -> Result<Vec<(String, String)>, ()> {
    let Form(p) = form.map_err(|_| ())?;
    if p.len() > allowed.len()
        || p.iter()
            .any(|(k, v)| !allowed.contains(&k.as_str()) || v.len() > 4096)
        || super::reject_duplicate_form_fields(&p, allowed).is_err()
    {
        return Err(());
    }
    Ok(p)
}
fn field(params: &[(String, String)], name: &str) -> Result<String, ()> {
    super::form_field(params, name)
        .map_err(|_| ())?
        .filter(|v| !v.is_empty())
        .ok_or(())
}
async fn csrf(state: &AppState, headers: &HeaderMap, p: &[(String, String)]) -> bool {
    let Ok(value) = field(p, "csrf_token") else {
        return false;
    };
    let Ok(Some(cookie)) = unique_cookie(headers, pending::CSRF) else {
        return false;
    };
    crate::util::constant_time_eq(value.as_bytes(), cookie.as_bytes())
        && state
            .device
            .local_auth_csrf_store
            .clone()
            .try_validate_async(value)
            .await
            .unwrap_or(false)
}
pub(super) async fn start(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    form: Submitted,
) -> Response {
    let Ok(policy) = state.cfg.try_effective_local_auth_policy() else {
        return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    if state.require_subject_namespace().is_err()
        || !origin_ok(&state, &headers)
        || !permitted(&policy)
    {
        return failure(&state, &headers, StatusCode::FORBIDDEN);
    }
    let Ok(p) = fields(form, &["identifier", "password", "csrf_token"]) else {
        return failure(&state, &headers, StatusCode::BAD_REQUEST);
    };
    if !csrf(&state, &headers, &p).await {
        return failure(&state, &headers, StatusCode::BAD_REQUEST);
    }
    let (Ok(identifier), Ok(password)) = (field(&p, "identifier"), field(&p, "password")) else {
        return failure(&state, &headers, StatusCode::BAD_REQUEST);
    };
    let password = Zeroizing::new(password);
    let Ok(subject) = state.transport.rate_limit_subject(Some(remote), &headers) else {
        return failure(&state, &headers, StatusCode::BAD_REQUEST);
    };
    match login_rate_limit_allows_async(
        state.device.local_login_rate_limiter.clone(),
        login_rate_limit_keys_for_subject("local-login", &subject, &identifier).to_vec(),
    )
    .await
    {
        Ok(true) => (),
        Ok(false) => return failure(&state, &headers, StatusCode::TOO_MANY_REQUESTS),
        Err(_) => return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE),
    }
    let user = match local_credentials::authenticate_local_user(
        &state.db_pool,
        &state.issuer,
        &identifier,
        &password,
    )
    .await
    {
        Ok(Some(user)) => user,
        Ok(None) => return retry_management(&state, &headers, &identifier).await,
        Err(_) => return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE),
    };
    let Ok(primary_time) = now_epoch_secs() else {
        return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(factor) = active_factor(&state, &user.authority).await else {
        return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    if factor.is_none() {
        match has_history(&state, &user.authority).await {
            Ok(false) if first_enrollment_allowed(&state) => (),
            Ok(_) => {
                return local_auth_response(
                    StatusCode::FORBIDDEN,
                    super::render_local_result_page(
                        state.presentation_for(&headers, None),
                        LocalMessage::Unavailable,
                        LocalMessage::TotpRecoveryRequired,
                        None,
                    ),
                )
            }
            Err(()) => return failure(&state, &headers, StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    begin(
        &state,
        &headers,
        &user.authority,
        primary_time,
        factor,
        None,
        None,
        String::new(),
        &identifier,
        false,
    )
    .await
}

#[derive(Clone, Copy)]
pub(super) enum Action {
    Verify,
    Enroll,
    Rotate,
    Revoke,
    Confirm,
}
async fn admitted_form(
    state: &AppState,
    headers: &HeaderMap,
    remote: SocketAddr,
    action: Action,
    form: Submitted,
) -> Result<(Pending, Vec<(String, String)>), Response> {
    let reject = |status| failure(state, headers, status);
    let policy = state
        .cfg
        .try_effective_local_auth_policy()
        .map_err(|_| reject(StatusCode::SERVICE_UNAVAILABLE))?;
    if state.require_subject_namespace().is_err()
        || !origin_ok(state, headers)
        || !permitted(&policy)
    {
        return Err(reject(StatusCode::FORBIDDEN));
    }
    let keys = state
        .device
        .totp_keys
        .as_deref()
        .ok_or_else(|| reject(StatusCode::SERVICE_UNAVAILABLE))?;
    let now = now_epoch_secs()
        .ok()
        .and_then(|n| i64::try_from(n).ok())
        .ok_or_else(|| reject(StatusCode::SERVICE_UNAVAILABLE))?;
    let params = fields(form, &["csrf_token", "code", "algorithm"])
        .map_err(|()| reject(StatusCode::BAD_REQUEST))?;
    let raw = unique_cookie(headers, pending::COOKIE)
        .ok()
        .flatten()
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST))?;
    let mut pending = Pending::open(&raw, keys, &state.issuer, now)
        .map_err(|()| reject(StatusCode::BAD_REQUEST))?;
    if unique_cookie(headers, "aegaeon_totp_device")
        .ok()
        .flatten()
        .as_deref()
        != Some(pending.device.as_str())
        || field(&params, "csrf_token").ok().as_deref() != Some(pending.csrf.as_str())
        || !csrf(state, headers, &params).await
    {
        return Err(reject(StatusCode::BAD_REQUEST));
    }
    if !matches!(
        (action, pending.purpose),
        (Action::Verify, Purpose::SignIn)
            | (
                Action::Enroll | Action::Rotate | Action::Revoke,
                Purpose::Manage
            )
            | (Action::Confirm, Purpose::Enroll | Purpose::Rotate)
    ) {
        return Err(reject(StatusCode::BAD_REQUEST));
    }
    if !matches!(action, Action::Enroll) {
        match rate::admit(state, headers, remote, &pending).await {
            Ok(true) => (),
            Ok(false) => {
                if audit(
                    state,
                    headers,
                    &pending,
                    "auth.local.totp.throttled.v1",
                    "denied",
                )
                .await
                .is_err()
                {
                    return Err(reject(StatusCode::SERVICE_UNAVAILABLE));
                }
                return Err(page(
                    state,
                    headers,
                    pending,
                    StatusCode::TOO_MANY_REQUESTS,
                    Some(LocalMessage::TooManyAttempts),
                )
                .await);
            }
            Err(()) => return Err(reject(StatusCode::SERVICE_UNAVAILABLE)),
        }
    }
    if matches!(action, Action::Enroll | Action::Rotate) {
        pending.sha1 = match super::form_field(&params, "algorithm")
            .ok()
            .flatten()
            .as_deref()
        {
            None | Some("SHA256") => false,
            Some("SHA1")
                if policy.totp.allow_sha1_compatibility
                    && state.management.cfg.rc8_totp_sha1_contract_confirmed =>
            {
                true
            }
            _ => return Err(reject(StatusCode::FORBIDDEN)),
        };
    } else if params.iter().any(|(k, _)| k == "algorithm") {
        return Err(reject(StatusCode::BAD_REQUEST));
    }
    Ok((pending, params))
}
async fn retire_totp(
    state: &AppState,
    pending: &Pending,
    factors: &AccountFactors,
    expected: Incarnation,
    attempt: TotpAttempt<'_>,
) -> Result<(), crate::local_credentials::factors::FactorError> {
    // Do not acquire a second pool connection under the account lock.
    let inputs = if state.device.webauthn_keys.is_some() {
        // Trust is needed only if the locked policy requires a key.
        Box::pin(state.local_auth_trust_inputs()).await.ok()
    } else {
        None
    };
    factors
        .revoke_totp_authorized(
            attempt,
            &pending.password,
            pending.primary_time,
            expected,
            async |db| {
                Box::pin(super::local_webauthn::after_totp_retirement(
                    db,
                    state,
                    factors,
                    inputs.as_ref(),
                ))
                .await
            },
        )
        .await
}

async fn perform(
    state: &AppState,
    pending: &mut Pending,
    action: Action,
    attempt: TotpAttempt<'_>,
) -> Result<Option<Incarnation>, crate::local_credentials::factors::FactorError> {
    use crate::local_credentials::factors::FactorError;
    let expected = pending
        .expected
        .map(|(id, revision)| Incarnation { id, revision });
    let factors = AccountFactors::new(
        state.db_pool.clone(),
        pending.password.environment_id(),
        pending.password.end_user_id(),
    );
    match action {
        Action::Enroll if expected.is_none() => {
            let allowed = pending.original_csrf.is_empty()
                && first_enrollment_allowed(state)
                && !has_history(state, &pending.password)
                    .await
                    .map_err(|()| FactorError::Unavailable)?;
            if !allowed
                || active_factor(state, &pending.password)
                    .await
                    .map_err(|()| FactorError::Unavailable)?
                    .is_some()
            {
                return Err(FactorError::Invalid);
            }
            fresh_seed(pending)?;
            pending.purpose = Purpose::Enroll;
            Ok(None)
        }
        Action::Rotate => {
            factors
                .verify_totp_for_rotation_authorized(
                    attempt,
                    &pending.password,
                    pending.primary_time,
                    expected.ok_or(FactorError::Invalid)?,
                )
                .await?;
            fresh_seed(pending)?;
            pending.purpose = Purpose::Rotate;
            Ok(None)
        }
        Action::Revoke => {
            Box::pin(retire_totp(
                state,
                pending,
                &factors,
                expected.ok_or(FactorError::Invalid)?,
                attempt,
            ))
            .await?;
            Ok(None)
        }
        Action::Verify => factors
            .verify_totp_authorized(
                attempt,
                &pending.password,
                pending.primary_time,
                expected.ok_or(FactorError::Invalid)?,
            )
            .await
            .map(Some),
        Action::Confirm => {
            if !pending.original_csrf.is_empty()
                || (expected.is_none() && !first_enrollment_allowed(state))
            {
                return Err(FactorError::Invalid);
            }
            let seed = Zeroizing::new(std::mem::take(&mut pending.seed));
            pending.seed = seed.to_vec(); // Explicit private retry display only.
            factors
                .enroll_totp_authorized(
                    attempt,
                    if pending.sha1 {
                        SeedAlgorithm::Sha1
                    } else {
                        SeedAlgorithm::Sha256
                    },
                    seed,
                    &pending.password,
                    pending.primary_time,
                    expected,
                )
                .await
                .map(Some)
        }
        Action::Enroll => Err(FactorError::Invalid),
    }
}
fn fresh_seed(pending: &mut Pending) -> Result<(), crate::local_credentials::factors::FactorError> {
    let mut seed = generate_seed(pending.sha1, |bytes| {
        aegaeon_crypto::rand::fill_random(bytes).map_err(|_| ())
    })?;
    pending.seed = std::mem::take(&mut *seed);
    Ok(())
}
fn generate_seed(
    sha1: bool,
    fill: impl FnOnce(&mut [u8]) -> Result<(), ()>,
) -> Result<Zeroizing<Vec<u8>>, crate::local_credentials::factors::FactorError> {
    let mut seed = Zeroizing::new(vec![0; if sha1 { 20 } else { 32 }]);
    fill(&mut seed).map_err(|()| crate::local_credentials::factors::FactorError::Unavailable)?;
    Ok(seed)
}

fn factor_limits(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
) -> Result<(NonZeroU32, NonZeroU32), ()> {
    let failures = NonZeroU32::new(policy.recovery_lockout.max_failed_attempts).ok_or(())?;
    let duration = u32::try_from(policy.recovery_lockout.lockout_duration_secs).map_err(|_| ())?;
    Ok((failures, NonZeroU32::new(duration).ok_or(())?))
}
pub(super) async fn available_on(
    state: &AppState,
    selected: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    acct: &AccountFactors,
    db: &mut sqlx::PgConnection,
) -> Result<bool, crate::local_credentials::factors::FactorError> {
    use crate::local_credentials::factors::FactorError;
    if !permitted(selected) || !can_complete(state, None) {
        return Ok(false);
    }
    let keys = state
        .device
        .totp_keys
        .as_deref()
        .ok_or(FactorError::Unavailable)?;
    let effective = state
        .cfg
        .try_effective_local_auth_policy()
        .map_err(|_| FactorError::Unavailable)?;
    let (active, previous) = keys.wrapping();
    let (max_failures, lockout_seconds) =
        factor_limits(&effective).map_err(|()| FactorError::Invalid)?;
    let policy = TotpPolicy {
        skew_steps: effective.totp.skew_steps,
        wrapping_keys: TotpKeys::ring(active, &previous),
        compatibility: aegaeon_crypto::mac::TotpCompatibility::from_policy(
            effective.totp.allow_sha1_compatibility && selected.totp.allow_sha1_compatibility,
            state.management.cfg.rc8_totp_sha1_contract_confirmed,
        ),
        max_failures,
        lockout_seconds,
    };
    acct.has_usable_totp_on(db, &policy).await
}
async fn process(
    state: &AppState,
    headers: &HeaderMap,
    remote: SocketAddr,
    action: Action,
    form: Submitted,
) -> Response {
    let (mut pending, params) = match admitted_form(state, headers, remote, action, form).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Some(keys) = state.device.totp_keys.as_deref() else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some(now) = now_epoch_secs().ok().and_then(|n| i64::try_from(n).ok()) else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let (active, previous) = keys.wrapping();
    let Ok(effective) = state.cfg.try_effective_local_auth_policy() else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };

    let Ok((max_failures, lockout_seconds)) = factor_limits(&effective) else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let policy = TotpPolicy {
        skew_steps: effective.totp.skew_steps,
        wrapping_keys: TotpKeys::ring(active, &previous),
        compatibility: aegaeon_crypto::mac::TotpCompatibility::from_policy(
            effective.totp.allow_sha1_compatibility,
            state.management.cfg.rc8_totp_sha1_contract_confirmed,
        ),
        max_failures,
        lockout_seconds,
    };
    let code = match field(&params, "code") {
        Ok(code) => Zeroizing::new(code),
        Err(()) if matches!(action, Action::Enroll) => Zeroizing::new(String::new()),
        Err(()) => return failure(state, headers, StatusCode::BAD_REQUEST),
    };
    let result = perform(
        state,
        &mut pending,
        action,
        TotpAttempt {
            now,
            code: code.as_bytes(),
            policy: &policy,
        },
    )
    .await;
    use crate::local_credentials::factors::FactorError;
    // Neither a policy veto nor a storage failure is a bad code. Both
    // transactions rolled back, including the tentative replay-floor update.
    if matches!(result, Err(FactorError::RetirementDenied)) {
        let mut response = local_auth_response(
            StatusCode::FORBIDDEN,
            super::render_local_result_page(
                state.presentation_for(headers, None),
                LocalMessage::Unavailable,
                LocalMessage::TotpRetirementDenied,
                None,
            ),
        );
        clear_pending(&mut response);
        return response;
    }
    if matches!(result, Err(FactorError::Unavailable))
        || support::audit_result(state, headers, &pending, action, &result, now)
            .await
            .is_err()
    {
        let mut response = failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
        clear_pending(&mut response);
        return response;
    }
    match result {
        Err(_) => support::failed_attempt(state, headers, pending, now).await,
        Ok(None) if matches!(action, Action::Revoke) => {
            let mut response = local_auth_response(
                StatusCode::OK,
                super::render_local_result_page(
                    state.presentation_for(headers, None),
                    LocalMessage::SignedIn,
                    LocalMessage::TotpRevoked,
                    None,
                ),
            );
            clear_pending(&mut response);
            response
        }
        Ok(None) => {
            page(
                state,
                headers,
                pending,
                StatusCode::OK,
                if matches!(action, Action::Rotate) {
                    Some(LocalMessage::TotpWaitForNext)
                } else {
                    None
                },
            )
            .await
        }
        Ok(Some(factor)) => complete(state, headers, pending, factor).await,
    }
}
async fn complete(
    state: &AppState,
    headers: &HeaderMap,
    pending: Pending,
    factor: Incarnation,
) -> Response {
    if !pending.original_csrf.is_empty() && pending.purpose != Purpose::SignIn {
        return failure(state, headers, StatusCode::FORBIDDEN);
    }
    if pending.original_csrf.is_empty() {
        // Self service preserves the existing enrolling session and its time.
        let message = if pending.purpose == Purpose::Rotate {
            LocalMessage::TotpRotated
        } else {
            LocalMessage::TotpEnrolled
        };
        let mut response = local_auth_response(
            StatusCode::OK,
            super::render_local_result_page(
                state.presentation_for(headers, None),
                LocalMessage::SignedIn,
                message,
                None,
            ),
        );
        clear_pending(&mut response);
        return response;
    }
    // A store result is returned only after COMMIT. Session publication then
    // locks and rechecks both contributing factor incarnations once again.
    let Ok(authority) = combine(&pending.password, factor) else {
        return failure(state, headers, StatusCode::FORBIDDEN);
    };
    let Ok(policy) = state.cfg.try_effective_local_auth_policy() else {
        return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(acr) = super::auth_session_flow::local_profile_session_acr(
        &policy,
        LocalAuthProfile::PasswordPlusTotp,
        pending.requested_acr.as_deref(),
    ) else {
        return failure(state, headers, StatusCode::FORBIDDEN);
    };
    let user = match user_for(state, &authority).await {
        Ok(value) => value,
        Err(()) => return failure(state, headers, StatusCode::SERVICE_UNAVAILABLE),
    };
    let submission = LocalLoginSubmission {
        return_to: pending.return_to.clone(),
        requested_acr: pending.requested_acr.clone(),
        identifier: pending.identifier.clone(),
        password: String::new(),
        csrf_token: pending.original_csrf.clone(),
    };
    let mut response = super::local_auth::post::finish_login(
        state,
        &state.db_pool,
        headers,
        &submission,
        user,
        &super::request_id_from_headers(headers),
        acr,
        pending.primary_time,
    )
    .await;
    clear_pending(&mut response);
    response
}

fn combine(
    password: &LocalCredentialAuthority,
    totp: Incarnation,
) -> Result<LocalCredentialAuthority, &'static str> {
    let (id, revision) = password.password_factor().ok_or("missing primary factor")?;
    let revision = revision.ok_or("legacy primary authority")?;
    LocalCredentialAuthority::new_v2(
        password.issuer().to_owned(),
        password.environment_id(),
        password.end_user_id(),
        password.subject().to_owned(),
        password.identity_revision(),
        LocalAuthProfile::PasswordPlusTotp,
        vec![AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa],
        vec![
            local_credentials::VerifiedLocalFactor {
                kind: LocalFactorKind::Password,
                factor_id: id,
                security_revision: revision,
            },
            local_credentials::VerifiedLocalFactor {
                kind: LocalFactorKind::Totp,
                factor_id: totp.id,
                security_revision: totp.revision,
            },
        ],
    )
}
async fn user_for(
    state: &AppState,
    authority: &LocalCredentialAuthority,
) -> Result<local_credentials::AuthenticatedLocalUser, ()> {
    let environment =
        local_credentials::load_runtime_environment_context(&state.db_pool, &state.issuer)
            .await
            .map_err(|_| ())?
            .ok_or(())?;
    if environment.environment_id != authority.environment_id() {
        return Err(());
    }
    Ok(local_credentials::AuthenticatedLocalUser {
        end_user_id: authority.end_user_id(),
        subject: authority.subject().to_owned(),
        email: None,
        environment,
        authority: authority.clone(),
    })
}
macro_rules! handler {
    ($name:ident,$action:ident) => {
        pub(super) async fn $name(
            State(state): State<AppState>,
            ConnectInfo(remote): ConnectInfo<SocketAddr>,
            headers: HeaderMap,
            form: Submitted,
        ) -> Response {
            process(&state, &headers, remote, Action::$action, form).await
        }
    };
}
handler!(verify, Verify);
handler!(enroll, Enroll);
handler!(rotate, Rotate);
handler!(revoke, Revoke);
handler!(confirm, Confirm);
#[cfg(test)]
mod tests;
