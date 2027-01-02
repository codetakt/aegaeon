//! Hosted, same-origin end-user WebAuthn. Only the dedicated page may run
//! ceremony script. All enrollment flows terminate without issuing a session.
mod pages;
mod pending;
mod site;
mod store;
pub(super) use pages::login_choice;
pub(super) use store::after_totp_retirement;

use super::local_auth::submission::LocalLoginSubmission;
use super::local_auth_support::{login_rate_limit_allows_async, login_rate_limit_keys_for_subject};
use super::management::local_auth_trust::replica::OfflineLocalAuthTrustInputs;
use super::AppState;
use crate::local_credentials::{
    self,
    challenges::PostgresChallenges,
    factors::{AccountFactors, FactorError},
    LocalCredentialAuthority as Authority,
};
use aegaeon_pure::local_auth::{
    challenge::{Binding, ClientData, Purpose, Transaction},
    policy::LocalAuthProfile as Profile,
};
use axum::{
    extract::{ConnectInfo, Form, OriginalUri, Query, Request, State},
    response::Response,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http::{header, HeaderMap, HeaderValue, StatusCode};
pub use pending::WebAuthnCeremonyKeys;
use pending::{Mode, Pending, Step};
use serde::Deserialize;
use site::Site;
use std::net::SocketAddr;
use uuid::Uuid;

const MODES: [Mode; 4] = [
    Mode::Passkey,
    Mode::SecurityKey,
    Mode::Hardware,
    Mode::HardwarePassword,
];
#[derive(Debug)]
enum Error {
    Invalid,
    Disabled,
    Unavailable,
    Limited,
    Factor(FactorError),
}
type Result<T> = std::result::Result<T, Error>;
impl From<FactorError> for Error {
    fn from(e: FactorError) -> Self {
        Self::Factor(e)
    }
}
impl Error {
    fn factor(self) -> FactorError {
        match self {
            Self::Factor(e) => e,
            Self::Unavailable => FactorError::Unavailable,
            _ => FactorError::Invalid,
        }
    }
    fn status(&self) -> StatusCode {
        match self {
            Self::Disabled => StatusCode::NOT_FOUND,
            Self::Unavailable | Self::Factor(FactorError::Unavailable) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::Limited => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::FORBIDDEN,
        }
    }
}
fn decode(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() {
        return Err(Error::Invalid);
    }
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Invalid)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    acr: Option<String>,
    return_to: Option<String>,
}

pub(super) fn offered(state: &AppState, acr: Option<&str>) -> bool {
    Site::load(state).is_ok_and(|site| MODES.iter().any(|m| site.acr(*m, acr).is_ok()))
}
pub(super) async fn entry(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(input): Query<Entry>,
) -> Response {
    if let Err(r) = super::enforce_no_credentials_in_uri(&uri, &state.issuer) {
        return r;
    }
    let site = match Site::load(&state) {
        Ok(s) => s,
        Err(e) => return pages::failure(&state, &headers, &e),
    };
    let Ok(return_to) = super::validate_return_to(input.return_to) else {
        return pages::failure(&state, &headers, &Error::Invalid);
    };
    let Ok(csrf) = site.csrf().await else {
        return pages::failure(&state, &headers, &Error::Unavailable);
    };
    let bound = match super::authorize_reauthentication::bind_form(
        &state,
        &headers,
        return_to.as_deref(),
        &csrf,
    )
    .await
    {
        Ok(locale) => locale,
        Err(r) => return r,
    };
    let p = Pending {
        step: Step::Entry,
        proof: None,
        started: site.now,
        primary_time: None,
        browser: Uuid::new_v4(),
        challenge: [0; 32],
        original: csrf.clone(),
        csrf,
        return_to,
        acr: super::normalized_acr(input.acr.as_deref()),
        configuration: site.version,
        trust_revision: None,
    };
    let ui = state.presentation_for(&headers, bound.map(super::presentation::Locale::tag));
    p.send(&site, pages::entry(&site, &p, ui))
        .unwrap_or_else(|e| pages::failure(&state, &headers, &e))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    csrf_token: String,
    action: String,
    identifier: Option<String>,
    password: Option<String>,
}

pub(super) async fn start(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(input): Form<Start>,
) -> Response {
    Box::pin(begin(&state, remote, &headers, input))
        .await
        .unwrap_or_else(|e| pages::failure(&state, &headers, &e))
}
async fn begin(
    state: &AppState,
    remote: SocketAddr,
    headers: &HeaderMap,
    input: Start,
) -> Result<Response> {
    let site = Site::load(state)?;
    let mut p = Pending::receive(&site, headers)?;
    if !matches!(p.step, Step::Entry) {
        return Err(Error::Invalid);
    }
    p.validate(&site, &input.csrf_token).await?;
    let manage = input.action.starts_with("manage_");
    let action = input
        .action
        .strip_prefix("manage_")
        .unwrap_or(&input.action);
    let first = manage && action == "first";
    let mode = if first {
        Mode::Passkey
    } else {
        Mode::parse(action)?
    };
    if first {
        super::local_password_session_acr_with_policy(&site.policy, None)
            .map_err(|_| Error::Invalid)?;
    } else {
        site.acr(mode, if manage { None } else { p.acr.as_deref() })?;
    }
    let mut allowed = Vec::new();
    if first || mode.password() {
        let identifier = input.identifier.ok_or(Error::Invalid)?.trim().to_owned();
        let password = zeroize::Zeroizing::new(input.password.ok_or(Error::Invalid)?);
        if identifier.is_empty() || password.is_empty() {
            return Err(Error::Invalid);
        }
        let subject = state
            .transport
            .rate_limit_subject(Some(remote), headers)
            .map_err(|_| Error::Invalid)?;
        if !login_rate_limit_allows_async(
            state.device.local_login_rate_limiter.clone(),
            login_rate_limit_keys_for_subject("local-login", &subject, &identifier).to_vec(),
        )
        .await
        .map_err(|_| Error::Unavailable)?
        {
            return Err(Error::Limited);
        }
        let Some(user) = local_credentials::authenticate_local_user(
            &state.db_pool,
            &state.issuer,
            &identifier,
            &password,
        )
        .await
        .map_err(|_| Error::Unavailable)?
        else {
            if let Err(response) = super::local_auth::post::audit_login_failure(
                state,
                &state.db_pool,
                headers,
                &identifier,
                &super::request_id_from_headers(headers),
            )
            .await
            {
                return Ok(response);
            }
            // Replace only the consumed CSRF token. The original token binds
            // the authorization continuation, including the requested ACR.
            p.refresh(&site).await?;
            let mut response = pages::entry(&site, &p, state.presentation_for(headers, None));
            *response.status_mut() = StatusCode::UNAUTHORIZED;
            return p.send(&site, response);
        };
        let acct = store::account(&site, &user.authority)?;
        p.primary_time = Some(site.now);
        p.proof = Some(user.authority);
        if first {
            return manage_page(&site, headers, p, None).await;
        }
        allowed = store::ids(&site, &acct).await?;
        if allowed.is_empty() {
            return Err(Error::Invalid);
        }
    }
    p.step = Step::Authenticate { mode, manage };
    p.issue(&site).await?;
    p.refresh(&site).await?;
    let opts = serde_json::json!({"rpId":site.rp,"challenge":URL_SAFE_NO_PAD.encode(p.challenge),"timeout":120000,
        "userVerification":if mode.password(){"preferred"}else{"required"},"allowCredentials":allowed});
    p.send(
        &site,
        pages::ceremony(
            state.presentation_for(headers, None),
            &p,
            &opts,
            mode == Mode::Passkey && !manage,
        ),
    )
}
async fn trust(state: &AppState) -> Result<OfflineLocalAuthTrustInputs> {
    state
        .local_auth_trust_inputs()
        .await
        .map_err(|_| Error::Unavailable)
}
async fn manage_page(
    site: &Site<'_>,
    headers: &HeaderMap,
    mut p: Pending,
    inputs: Option<&OfflineLocalAuthTrustInputs>,
) -> Result<Response> {
    p.step = Step::Manage;
    p.original.clear();
    p.return_to = None;
    p.acr = None;
    // A direct-attestation key may also have been presented in ordinary
    // mode. The locked authorization below independently checks provenance.
    let additional;
    let proof_trust = if store::needs_hardware(site, p.proof()?).await? {
        if let Some(inputs) = inputs {
            Some(inputs)
        } else {
            additional = trust(site.state).await?;
            Some(&additional)
        }
    } else {
        None
    };
    p.trust_revision = proof_trust.map(OfflineLocalAuthTrustInputs::revision);
    let ids = store::list(site, &p, proof_trust).await?;
    p.refresh(site).await?;
    p.send(
        site,
        pages::manage(site, &p, site.state.presentation_for(headers, None), &ids),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    csrf_token: String,
    action: String,
    id: Option<Uuid>,
}

pub(super) async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(input): Form<Change>,
) -> Response {
    Box::pin(mutate(&state, &headers, input))
        .await
        .unwrap_or_else(|e| pages::failure(&state, &headers, &e))
}
async fn mutate(state: &AppState, headers: &HeaderMap, input: Change) -> Result<Response> {
    let site = Site::load(state)?;
    let mut p = Pending::receive(&site, headers)?;
    if !matches!(p.step, Step::Manage) {
        return Err(Error::Invalid);
    }
    p.validate(&site, &input.csrf_token).await?;
    let proof_inputs = if p.trust_revision.is_some() {
        Some(trust(state).await?)
    } else {
        None
    };
    if input.action == "revoke" {
        let inputs = site.for_availability(proof_inputs).await;
        store::revoke(
            &site,
            &p,
            input.id.ok_or(Error::Invalid)?,
            inputs.as_ref(),
            &super::request_id_from_headers(headers),
        )
        .await?;
        return pages::done(state, headers);
    }
    let mode = Mode::parse(&input.action)?;
    if !site.enabled(mode) {
        return Err(Error::Invalid);
    }
    let ids = store::list(&site, &p, proof_inputs.as_ref()).await?;
    if mode.hardware() && proof_inputs.is_none() {
        p.trust_revision = Some(trust(state).await?.revision());
    }
    if input.id.is_some_and(|id| !ids.contains(&id)) {
        return Err(Error::Invalid);
    }
    let acct = store::account(&site, p.proof()?)?;
    let exclude = store::ids(&site, &acct).await?;
    let handle = URL_SAFE_NO_PAD.encode(acct.webauthn_handle().await?);
    p.step = Step::Register {
        mode,
        replace: input.id,
    };
    p.issue(&site).await?;
    p.refresh(&site).await?;
    let params: Vec<_> = site
        .ext
        .pub_key_cred_params
        .iter()
        .map(|alg| serde_json::json!({"type":"public-key","alg":alg}))
        .collect();
    let opts = serde_json::json!({
        "rp":{"id":site.rp,"name":site.rp},"user":{"id":handle,"name":handle,"displayName":handle},
        "challenge":URL_SAFE_NO_PAD.encode(p.challenge),"timeout":120000,"pubKeyCredParams":params,
        "excludeCredentials":exclude,"attestation":if mode.hardware(){"direct"}else{"none"},
        "authenticatorSelection":{"residentKey":if mode.password(){"discouraged"}else{"required"},
           "userVerification":if mode.password(){"preferred"}else{"required"}}});
    p.send(
        &site,
        pages::ceremony(state.presentation_for(headers, None), &p, &opts, false),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    csrf_token: String,
    id: String,
    client: String,
    #[serde(default)]
    attestation: String,
    #[serde(default)]
    authenticator: String,
    #[serde(default)]
    signature: String,
    handle: Option<String>,
}

pub(super) async fn finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    Box::pin(verify(&state, &headers, req))
        .await
        .unwrap_or_else(|e| pages::failure(&state, &headers, &e))
}
async fn verify(state: &AppState, headers: &HeaderMap, req: Request) -> Result<Response> {
    let site = Site::load(state)?;
    let p = Pending::receive(&site, headers)?;
    p.consume(&site).await?;
    // Only a committed challenge consumption admits a failure audit.
    let mut target = None;
    let result = Box::pin(verify_consumed(state, headers, req, p, &mut target)).await;
    if let Err(error) = &result {
        if !matches!(error, Error::Factor(FactorError::RetirementDenied)) {
            audit_failure(state, headers, error, target).await?;
        }
    }
    result
}

async fn verify_consumed(
    state: &AppState,
    headers: &HeaderMap,
    req: Request,
    mut p: Pending,
    target: &mut Option<(Uuid, Uuid)>,
) -> Result<Response> {
    if crate::util::single_header_str(headers, "content-type")
        .ok()
        .flatten()
        != Some("application/x-www-form-urlencoded")
    {
        return Err(Error::Invalid);
    }
    let body = axum::body::to_bytes(req.into_body(), 192 * 1024)
        .await
        .map_err(|_| Error::Invalid)?;
    let reply: Reply = serde_urlencoded::from_bytes(&body).map_err(|_| Error::Invalid)?;
    // A slow upload must not extend the lifetime of the pending proof or
    // carry the pre-upload time into certificate validity checks.
    let site = Site::load(state)?;
    p.check_fresh(&site)?;
    p.validate(&site, &reply.csrf_token).await?;
    let request_id = super::request_id_from_headers(headers);
    let Step::Authenticate { mode, manage } = p.step else {
        store::register(&site, &p, &reply, &request_id).await?;
        return pages::done(state, headers);
    };
    let acr = site.acr(mode, if manage { None } else { p.acr.as_deref() })?;
    let inputs = if mode.hardware() {
        Some(trust(state).await?)
    } else if !manage && site.ext.passkey.require_minimum_two_authenticators {
        site.for_availability(None).await
    } else {
        None
    };
    let proof =
        store::authenticate(&site, inputs.as_ref(), &p, &reply, target, &request_id).await?;
    if !mode.password() {
        // Keep the exact instant checked against the locked account cutoff.
        p.primary_time = Some(site.now);
    }
    if manage {
        p.proof = Some(proof);
        return manage_page(&site, headers, p, inputs.as_ref()).await;
    }
    publish(state, headers, p, proof, acr).await
}
async fn publish(
    state: &AppState,
    headers: &HeaderMap,
    p: Pending,
    proof: Authority,
    acr: Option<String>,
) -> Result<Response> {
    if p.original.is_empty() || !matches!(p.step, Step::Authenticate { manage: false, .. }) {
        return Err(Error::Invalid);
    }
    let environment =
        local_credentials::load_runtime_environment_context(&state.db_pool, &state.issuer)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unavailable)?;
    if environment.environment_id != proof.environment_id() {
        return Err(Error::Invalid);
    }
    let user = local_credentials::AuthenticatedLocalUser {
        end_user_id: proof.end_user_id(),
        subject: proof.subject().to_owned(),
        email: None,
        environment,
        authority: proof,
    };
    let sub = LocalLoginSubmission {
        return_to: p.return_to,
        requested_acr: p.acr,
        identifier: user.subject.clone(),
        password: String::new(),
        csrf_token: p.original,
    };
    let mut r = Box::pin(super::local_auth::post::finish_login(
        state,
        &state.db_pool,
        headers,
        &sub,
        user,
        &super::request_id_from_headers(headers),
        acr,
        u64::try_from(p.primary_time.ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)?,
    ))
    .await;
    pending::cookie(&mut r, "", 0)?;
    Ok(r)
}
async fn audit_failure(
    state: &AppState,
    headers: &HeaderMap,
    error: &Error,
    target: Option<(Uuid, Uuid)>,
) -> Result<()> {
    use super::local_auth_audit::{write_local_auth_audit, LocalAuthAuditEvent};
    let environment =
        local_credentials::load_runtime_environment_context(&state.db_pool, &state.issuer)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unavailable)?;
    let event_type = match error {
        Error::Factor(FactorError::SuspectedClone) => "auth.local.webauthn.suspected_clone.v1",
        Error::Factor(FactorError::Exhausted) => "auth.local.webauthn.counter_exhausted.v1",
        _ => "auth.local.webauthn.failed.v1",
    };
    let user = target.map(|(id, _)| id.to_string());
    let mut data = serde_json::json!({"factor":"webauthn"});
    if let Some((_, id)) = target {
        data["factor_id"] = serde_json::json!(id);
    }
    write_local_auth_audit(
        &state.db_pool,
        LocalAuthAuditEvent {
            environment: &environment,
            event_type,
            outcome: "failure",
            severity: "warn",
            actor_type: "anonymous",
            actor_id: None,
            target_type: if user.is_some() {
                "end_user"
            } else {
                "environment"
            },
            target_id: user.as_deref(),
            request_id: &super::request_id_from_headers(headers),
            data,
        },
    )
    .await
    .map_err(|_| Error::Unavailable)
}
#[cfg(test)]
pub(super) mod tests;
