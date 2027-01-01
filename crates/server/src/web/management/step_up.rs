//! Asymmetric `#315` strong management step-up consumer contract and
//! environment-agnostic recovery-availability gate (`#572`).
//!
//! Zero staging/production environment-name branches exist here: capability
//! availability is determined strictly by the running installation's configured
//! [`ManagementStepUpProvider`]. Until `#315` installs an active phishing-resistant
//! WebAuthn management step-up provider, step-up-gated operations fail closed
//! (`403 management_step_up_unavailable`) with zero password-only bypass.

use axum::{
    http::{HeaderMap, StatusCode},
    response::Response,
};
#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::{Arc, RwLock};
use uuid::Uuid;

use crate::management::local_auth_actions::LocalAuthManagementAction;
use crate::management::types::PolicyDocument;
use crate::policy::local_authentication::{
    is_local_authentication_relaxation, requires_recovery_availability_gate,
};

use super::{
    error_response, management_internal_error, management_single_header,
    session_support::get_management_session_id, state::ManagementSession, AppState,
};

pub const MANAGEMENT_STEP_UP_HEADER: &str = "x-aegaeon-management-step-up";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedManagementStepUp {
    pub evidence_id: Uuid,
    pub administrator_id: Uuid,
    pub verified_at_epoch_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepUpVerificationError {
    CapabilityUnavailable,
    StepUpRequired,
    InvalidOrExpiredEvidence,
}

pub trait ManagementStepUpProvider: Send + Sync {
    /// True only when `#315` phishing-resistant management step-up and
    /// recovery-permit verification are active on this installation.
    fn is_active(&self) -> bool;

    /// Verify single-action phishing-resistant management step-up evidence bound
    /// to the caller's live interactive administrator session and target scope.
    fn verify_step_up(
        &self,
        administrator_id: Uuid,
        session_id: &str,
        action: LocalAuthManagementAction,
        environment_id: Uuid,
        raw_token: Option<&str>,
        now_epoch_secs: u64,
    ) -> Result<VerifiedManagementStepUp, StepUpVerificationError>;
}

/// Default fail-closed provider used until `#315` mounts live management WebAuthn
/// step-up ceremonies. Never permits a password-only interim bypass.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledManagementStepUpProvider;

impl ManagementStepUpProvider for DisabledManagementStepUpProvider {
    fn is_active(&self) -> bool {
        false
    }

    fn verify_step_up(
        &self,
        _administrator_id: Uuid,
        _session_id: &str,
        _action: LocalAuthManagementAction,
        _environment_id: Uuid,
        _raw_token: Option<&str>,
        _now_epoch_secs: u64,
    ) -> Result<VerifiedManagementStepUp, StepUpVerificationError> {
        Err(StepUpVerificationError::CapabilityUnavailable)
    }
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct IssuedStepUpGrant {
    evidence_id: Uuid,
    administrator_id: Uuid,
    session_id: String,
    action: LocalAuthManagementAction,
    environment_id: Uuid,
    issued_at_epoch_secs: u64,
    expires_at_epoch_secs: u64,
    phishing_resistant: bool,
    consumed: bool,
}

/// Deterministic `#315` phishing-resistant step-up evidence registry for
/// PostgreSQL integration tests of the `#572` consumer contract.
#[cfg(test)]
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct RegistryManagementStepUpProvider {
    grants: Arc<RwLock<HashMap<[u8; 32], IssuedStepUpGrant>>>,
}

#[cfg(test)]
impl RegistryManagementStepUpProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a single-use test step-up token bound to `(administrator_id, session_id, action, environment_id)`.
    pub fn issue_phishing_resistant_token(
        &self,
        administrator_id: Uuid,
        session_id: &str,
        action: LocalAuthManagementAction,
        environment_id: Uuid,
        now_epoch_secs: u64,
        ttl_secs: u64,
    ) -> Result<(String, Uuid), String> {
        self.issue_token_with_assurance(
            administrator_id,
            session_id,
            action,
            environment_id,
            now_epoch_secs,
            ttl_secs,
            true,
        )
    }

    /// Issue a negative-control phishable token (which MUST be rejected by `#572`).
    pub fn issue_non_phishing_resistant_token(
        &self,
        administrator_id: Uuid,
        session_id: &str,
        action: LocalAuthManagementAction,
        environment_id: Uuid,
        now_epoch_secs: u64,
        ttl_secs: u64,
    ) -> Result<(String, Uuid), String> {
        self.issue_token_with_assurance(
            administrator_id,
            session_id,
            action,
            environment_id,
            now_epoch_secs,
            ttl_secs,
            false,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test step-up fixture binds every security dimension explicitly"
    )]
    fn issue_token_with_assurance(
        &self,
        administrator_id: Uuid,
        session_id: &str,
        action: LocalAuthManagementAction,
        environment_id: Uuid,
        now_epoch_secs: u64,
        ttl_secs: u64,
        phishing_resistant: bool,
    ) -> Result<(String, Uuid), String> {
        let mut raw = [0u8; 32];
        aegaeon_crypto::rand::fill_random(&mut raw)
            .map_err(|_| "failed to generate step-up token".to_string())?;
        let token = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw);
        let digest = aegaeon_crypto::hash::sha256_digest(token.as_bytes());
        let evidence_id = Uuid::new_v4();
        let mut guard = self
            .grants
            .write()
            .map_err(|_| "step-up registry poisoned".to_string())?;
        guard.insert(
            digest,
            IssuedStepUpGrant {
                evidence_id,
                administrator_id,
                session_id: session_id.to_string(),
                action,
                environment_id,
                issued_at_epoch_secs: now_epoch_secs,
                expires_at_epoch_secs: now_epoch_secs.saturating_add(ttl_secs),
                phishing_resistant,
                consumed: false,
            },
        );
        Ok((token, evidence_id))
    }
}

#[cfg(test)]
impl ManagementStepUpProvider for RegistryManagementStepUpProvider {
    fn is_active(&self) -> bool {
        true
    }

    fn verify_step_up(
        &self,
        administrator_id: Uuid,
        session_id: &str,
        action: LocalAuthManagementAction,
        environment_id: Uuid,
        raw_token: Option<&str>,
        now_epoch_secs: u64,
    ) -> Result<VerifiedManagementStepUp, StepUpVerificationError> {
        let Some(token) = raw_token.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(StepUpVerificationError::StepUpRequired);
        };
        let digest = aegaeon_crypto::hash::sha256_digest(token.as_bytes());
        let Ok(mut guard) = self.grants.write() else {
            return Err(StepUpVerificationError::CapabilityUnavailable);
        };
        let Some(grant) = guard.get_mut(&digest) else {
            return Err(StepUpVerificationError::InvalidOrExpiredEvidence);
        };
        if grant.consumed
            || !grant.phishing_resistant
            || grant.administrator_id != administrator_id
            || grant.session_id != session_id
            || grant.action != action
            || grant.environment_id != environment_id
            || now_epoch_secs < grant.issued_at_epoch_secs
            || now_epoch_secs >= grant.expires_at_epoch_secs
            || grant.evidence_id.is_nil()
        {
            return Err(StepUpVerificationError::InvalidOrExpiredEvidence);
        }
        grant.consumed = true;
        Ok(VerifiedManagementStepUp {
            evidence_id: grant.evidence_id,
            administrator_id: grant.administrator_id,
            verified_at_epoch_secs: now_epoch_secs,
        })
    }
}

pub(in crate::web::management) fn require_strong_management_step_up(
    state: &AppState,
    headers: &HeaderMap,
    session: &ManagementSession,
    action: LocalAuthManagementAction,
    environment_id: Uuid,
    request_id: &str,
) -> Result<VerifiedManagementStepUp, Response> {
    if !session.is_human_session() {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Strong management step-up requires an interactive administrator session",
            None,
            Some(request_id),
        ));
    }
    let Some(session_id) = get_management_session_id(headers, request_id)? else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Interactive management session cookie required",
            None,
            Some(request_id),
        ));
    };
    let token = management_single_header(
        headers,
        MANAGEMENT_STEP_UP_HEADER,
        "X-Aegaeon-Management-Step-Up",
        request_id,
    )?;
    let now_epoch_secs = crate::web::now_epoch_secs()
        .map_err(|_| management_internal_error(request_id, "System clock unavailable"))?;

    state
        .management
        .step_up
        .verify_step_up(
            session.administrator_id,
            &session_id,
            action,
            environment_id,
            token,
            now_epoch_secs,
        )
        .map_err(|err| match err {
            StepUpVerificationError::CapabilityUnavailable => error_response(
                StatusCode::FORBIDDEN,
                "management_step_up_unavailable",
                "This operation requires #315 phishing-resistant management step-up, which is not active on this installation",
                Some(serde_json::json!({
                    "managementActionId": action.id(),
                })),
                Some(request_id),
            ),
            StepUpVerificationError::StepUpRequired => error_response(
                StatusCode::FORBIDDEN,
                "management_step_up_required",
                "Phishing-resistant management step-up evidence is required for this operation",
                Some(serde_json::json!({
                    "managementActionId": action.id(),
                })),
                Some(request_id),
            ),
            StepUpVerificationError::InvalidOrExpiredEvidence => error_response(
                StatusCode::FORBIDDEN,
                "invalid_management_step_up",
                "Management step-up evidence is invalid, expired, replayed, or not bound to this action and Environment",
                Some(serde_json::json!({
                    "managementActionId": action.id(),
                })),
                Some(request_id),
            ),
        })
}

#[derive(Clone, Debug)]
pub(in crate::web::management) struct LocalAuthPolicyActivationOutcome {
    pub(in crate::web::management) action: LocalAuthManagementAction,
    pub(in crate::web::management) step_up_evidence_id: Option<Uuid>,
    pub(in crate::web::management) acknowledged_no_recovery_path: bool,
    pub(in crate::web::management) obsolete_no_recovery_acknowledgment_warning: bool,
}

/// Enforce `#572` Scope 1 activation gates:
/// 1. End-user RP host & `rp_ids_overlap` disjointness against management RP ID.
/// 2. `RC-8` provider qualification gate for `totp.allowSha1Compatibility`.
/// 3. `#315` strong management step-up gate on `is_local_authentication_relaxation(old, new) == true`.
/// 4. Environment-agnostic `#315` recovery-availability gate (requiring declarative
///    `acknowledgeNoRecoveryPath: true` when `#315` is inactive, and emitting a
///    non-blocking hygiene warning once `#315` becomes active).
#[expect(
    clippy::too_many_arguments,
    reason = "activation check binds previous/new policy, issuer host/url, session, headers, and installation state"
)]
pub(in crate::web::management) fn enforce_local_auth_policy_activation_gates(
    state: &AppState,
    headers: &HeaderMap,
    session: &ManagementSession,
    environment_id: Uuid,
    issuer_host: &str,
    issuer_url: &str,
    previous_policy: &PolicyDocument,
    candidate_policy: &PolicyDocument,
    request_id: &str,
) -> Result<LocalAuthPolicyActivationOutcome, Response> {
    let invalid_policy = |_| {
        error_response(
            StatusCode::CONFLICT,
            "invalid_local_auth_policy",
            "Local authentication policy cannot be evaluated",
            None,
            Some(request_id),
        )
    };
    let old_pure = previous_policy
        .try_effective_local_auth_policy()
        .map_err(invalid_policy)?;
    let new_pure = candidate_policy
        .try_effective_local_auth_policy()
        .map_err(invalid_policy)?;

    crate::policy::local_authentication::validate_local_auth_installation(
        &new_pure,
        candidate_policy.local_authentication.is_some(),
        issuer_host,
        issuer_url,
        state.management.cfg.management_rp_id.as_deref(),
        state.management.cfg.rc8_totp_sha1_contract_confirmed,
    ).map_err(|error| match error {
        crate::policy::local_authentication::LocalAuthInstallationError::RpBoundary(message) => error_response(
            StatusCode::BAD_REQUEST, "rp_boundary_conflict", &message, None, Some(request_id),
        ),
        crate::policy::local_authentication::LocalAuthInstallationError::Rc8Unconfirmed => error_response(
            StatusCode::FORBIDDEN, "rc8_provider_contract_unconfirmed",
            "totp.allowSha1Compatibility cannot be activated unless the installation confirms the RC-8 HMAC-SHA-1 provider contract",
            None, Some(request_id),
        ),
    })?;

    let is_relaxation = is_local_authentication_relaxation(
        &old_pure,
        previous_policy.local_authentication.as_ref(),
        &new_pure,
        candidate_policy.local_authentication.as_ref(),
    );
    let (action, step_up_evidence_id): (LocalAuthManagementAction, Option<Uuid>) = if is_relaxation
    {
        let verified = require_strong_management_step_up(
            state,
            headers,
            session,
            LocalAuthManagementAction::PolicyRelax,
            environment_id,
            request_id,
        )?;
        (
            LocalAuthManagementAction::PolicyRelax,
            Some(verified.evidence_id),
        )
    } else {
        (LocalAuthManagementAction::PolicyUpdate, None)
    };

    let step_up_active = state.management.step_up.is_active();
    let ack_flag = new_pure.recovery_lockout.acknowledge_no_recovery_path;
    let needs_recovery_gate = requires_recovery_availability_gate(&new_pure);

    if !step_up_active && needs_recovery_gate && !ack_flag {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "recovery_path_unavailable",
            "Cannot enable extended MFA profiles or mandatory MFA while #315 recovery permits are inactive unless localAuthentication.recovery.acknowledgeNoRecoveryPath is explicitly set to true",
            Some(serde_json::json!({
                "managementActionId": action.id(),
            })),
            Some(request_id),
        ));
    }

    let obsolete_warning = step_up_active && ack_flag;
    if obsolete_warning {
        tracing::warn!(
            target: "management_local_auth_policy",
            request_id,
            %environment_id,
            "acknowledgeNoRecoveryPath remains true while #315 management step-up and recovery permits are active; flag has no enforcement effect and should be cleared"
        );
    }

    Ok(LocalAuthPolicyActivationOutcome {
        action,
        step_up_evidence_id,
        acknowledged_no_recovery_path: !step_up_active && needs_recovery_gate && ack_flag,
        obsolete_no_recovery_acknowledgment_warning: obsolete_warning,
    })
}
