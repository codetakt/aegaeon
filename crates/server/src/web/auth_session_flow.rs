use super::auth_session::{AuthSession, AuthSessionTimes, SessionAuthentication};
use super::form_helpers::apply_auth_session_clear_cookie;
use super::oauth_errors::{json_error_with_iss, no_cache_json_error_with_iss};
use super::upstream_logout_sessions::build_upstream_logout_redirect_target;
use super::AuthSessionStore;
use axum::{http::StatusCode, response::Response};

#[cfg(test)]
pub(super) fn local_logout_redirect_target(session: Option<&AuthSession>) -> String {
    local_logout_redirect_target_with_policy(session, &[])
}

pub(super) fn local_logout_redirect_target_with_policy(
    session: Option<&AuthSession>,
    allowed_domains: &[String],
) -> String {
    session
        .and_then(|session| session.upstream_logout.as_ref())
        .and_then(|session| build_upstream_logout_redirect_target(session, allowed_domains))
        .unwrap_or_else(|| "/auth/login".to_string())
}

pub(super) fn validate_return_to(value: Option<String>) -> Result<Option<String>, String> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains("://")
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err("return_to must be a relative path".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

pub(super) fn normalized_acr(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// Evaluate whether a browser session's achieved ACR satisfies the
/// Environment's local assurance policy and any optional `required_acr`.
///
/// - Federated / upstream sessions (and legacy sessions without explicit local
///   origin) remain separately attributable and use exact-string comparison
///   only; local profile dominance is never synthesized from an upstream ACR
///   label or `OriginalAuthentication`.
/// - Local sessions carrying typed credential provenance (`bound_local_authority`
///   / `bound_local_profile`, across all five profiles under #580 v2) delegate
///   to [`LocalCredentialAuthority::session_satisfies_policy`] /
///   [`LocalAuthPolicy::local_bound_session_satisfies`], rejecting stale
///   sessions if an ACR string was renamed, retired, or reassigned to a
///   stronger profile, or if `PasskeyUv` `amr` no longer matches
///   `policy.passkey.multifactor_eligible`.
/// - Unbound local sessions (`None`) are rejected unconditionally in production
///   and under every non-legacy policy, permitting ACR-only `#[cfg(test)]`
///   protocol fixtures solely under legacy single-ACR password-only mode.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn session_acr_satisfies_required(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    origin: Option<super::auth_session::AuthenticationOrigin>,
    has_original_authentication: bool,
    bound_local_profile: Option<aegaeon_pure::local_auth::policy::LocalAuthProfile>,
    achieved_acr: Option<&str>,
    required_acr: Option<&str>,
) -> bool {
    session_acr_satisfies_required_with_mode(
        policy,
        origin,
        has_original_authentication,
        bound_local_profile,
        achieved_acr,
        required_acr,
        cfg!(not(test)),
    )
}

pub(super) fn session_acr_satisfies_required_with_mode(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    origin: Option<super::auth_session::AuthenticationOrigin>,
    has_original_authentication: bool,
    bound_local_profile: Option<aegaeon_pure::local_auth::policy::LocalAuthProfile>,
    achieved_acr: Option<&str>,
    required_acr: Option<&str>,
    strict_unbound: bool,
) -> bool {
    if origin != Some(super::auth_session::AuthenticationOrigin::Local)
        || has_original_authentication
    {
        let Some(required) = normalized_acr(required_acr) else {
            return true;
        };
        return achieved_acr == Some(required.as_str());
    }
    match bound_local_profile {
        Some(achieved_profile) => {
            policy.local_bound_session_satisfies(achieved_profile, achieved_acr, required_acr)
        }
        None if strict_unbound => false,
        None => {
            policy.is_legacy_password_only_mode()
                && policy.local_session_satisfies(achieved_acr, required_acr)
        }
    }
}

pub(super) fn session_authority_acr_satisfies_required(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    origin: Option<super::auth_session::AuthenticationOrigin>,
    has_original_authentication: bool,
    bound_local_authority: Option<&crate::local_credentials::LocalCredentialAuthority>,
    achieved_acr: Option<&str>,
    required_acr: Option<&str>,
) -> bool {
    session_authority_acr_satisfies_required_with_mode(
        policy,
        origin,
        has_original_authentication,
        bound_local_authority,
        achieved_acr,
        required_acr,
        cfg!(not(test)),
    )
}

pub(super) fn session_authority_acr_satisfies_required_with_mode(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    origin: Option<super::auth_session::AuthenticationOrigin>,
    has_original_authentication: bool,
    bound_local_authority: Option<&crate::local_credentials::LocalCredentialAuthority>,
    achieved_acr: Option<&str>,
    required_acr: Option<&str>,
    strict_unbound: bool,
) -> bool {
    if origin != Some(super::auth_session::AuthenticationOrigin::Local)
        || has_original_authentication
    {
        let Some(required) = normalized_acr(required_acr) else {
            return true;
        };
        return achieved_acr == Some(required.as_str());
    }
    match bound_local_authority {
        Some(authority) => authority.session_satisfies_policy(policy, achieved_acr, required_acr),
        None if strict_unbound => false,
        None => {
            policy.is_legacy_password_only_mode()
                && policy.local_session_satisfies(achieved_acr, required_acr)
        }
    }
}

pub(super) fn auth_session_acr_satisfies_required(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    session: Option<&AuthSession>,
    required_acr: Option<&str>,
) -> bool {
    session_authority_acr_satisfies_required(
        policy,
        session.and_then(|s| s.origin),
        session.is_some_and(|s| s.original_authentication.is_some()),
        session.and_then(|s| s.local_authentication.as_ref()),
        session.and_then(|s| s.acr.as_deref()),
        required_acr,
    )
}

/// Resolve the actually achieved ACR for a verified local authentication
/// profile, checking optional `requested_acr` under the Environment policy.
///
/// Always returns the actually achieved ACR (OIDC Core §2), never downgrading
/// or echoing a weaker `requested_acr`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn local_profile_session_acr(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    achieved_profile: aegaeon_pure::local_auth::policy::LocalAuthProfile,
    requested_acr: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let requested_acr = normalized_acr(requested_acr);
    policy
        .evaluate_achieved_acr(achieved_profile, requested_acr.as_deref())
        .map(|acr| acr.map(str::to_string))
        .map_err(|_| "requested acr cannot be satisfied by local authentication")
}

pub(super) fn local_password_session_acr_with_policy(
    policy: &aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    requested_acr: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let requested_acr = normalized_acr(requested_acr);
    policy
        .evaluate_achieved_acr(
            aegaeon_pure::local_auth::policy::LocalAuthProfile::PasswordOnly,
            requested_acr.as_deref(),
        )
        .map(|acr| acr.map(str::to_string))
        .map_err(|_| "requested acr cannot be satisfied by local password authentication")
}

#[cfg(test)]
pub(super) fn local_password_session_acr(
    local_password_acr: Option<&str>,
    requested_acr: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let policy = aegaeon_pure::local_auth::policy::LocalAuthPolicy::legacy_password_only(
        normalized_acr(local_password_acr),
    );
    local_password_session_acr_with_policy(&policy, requested_acr)
}

pub(super) fn auth_session_store_lookup_error_response(issuer_base: &str, error: &str) -> Response {
    tracing::error!(error, "auth session store lookup failed");
    no_cache_json_error_with_iss(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("authentication session store unavailable"),
        issuer_base,
    )
}

pub(super) async fn create_local_auth_session_or_error_response_async(
    auth_sessions: &AuthSessionStore,
    issuer_base: &str,
    user_id: String,
    times: AuthSessionTimes,
    acr: Option<String>,
    authority: crate::local_credentials::LocalCredentialAuthority,
) -> Result<String, Response> {
    create_bound_auth_session_or_error_response_async(
        auth_sessions,
        issuer_base,
        user_id,
        times,
        SessionAuthentication {
            origin: super::auth_session::AuthenticationOrigin::Local,
            acr,
            amr: Some(authority.amr_strings()),
            claim_release_policy: None,
            upstream_logout: None,
            upstream_owner: None,
            original: None,
            local: Some(authority),
        },
    )
    .await
}

pub(super) async fn create_bound_auth_session_or_error_response_async(
    auth_sessions: &AuthSessionStore,
    issuer_base: &str,
    user_id: String,
    times: AuthSessionTimes,
    authentication: SessionAuthentication,
) -> Result<String, Response> {
    match auth_sessions
        .try_create_bound_async(user_id, times, authentication)
        .await
    {
        Ok(Some(sid)) => Ok(sid),
        Ok(None) => Err(json_error_with_iss(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            Some("failed to create authentication session"),
            issuer_base,
        )),
        Err(err) => Err(auth_session_store_create_error_response(issuer_base, &err)),
    }
}

fn auth_session_store_create_error_response(issuer_base: &str, error: &str) -> Response {
    tracing::error!(error, "auth session store create failed");
    no_cache_json_error_with_iss(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("authentication session store unavailable"),
        issuer_base,
    )
}

pub(super) fn auth_session_store_logout_error_response(issuer_base: &str, error: &str) -> Response {
    tracing::error!(error, "auth session store operation failed during logout");
    let mut response = no_cache_json_error_with_iss(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        Some("failed to update authentication session"),
        issuer_base,
    );
    apply_auth_session_clear_cookie(&mut response);
    response
}

#[cfg(test)]
mod tests {
    use super::super::auth_session::AuthenticationOrigin;
    use super::*;
    use aegaeon_pure::local_auth::policy::{
        LocalAuthPolicy, LocalAuthProfile, PasskeyPolicy, ProfileConfig,
    };

    fn five_profile_policy(passkey_mfa: bool) -> LocalAuthPolicy {
        LocalAuthPolicy {
            password_only: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:pwd"),
            password_plus_totp: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:totp"),
            password_plus_security_key: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:sec-key"),
            passkey_uv: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:passkey"),
            attested_hardware_key: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:hw"),
            passkey: PasskeyPolicy {
                multifactor_eligible: passkey_mfa,
                disallow_backup_eligible: false,
            },
            ..LocalAuthPolicy::default()
        }
    }

    #[test]
    fn ordered_acr_lattice_enforces_local_dominance_and_separates_federated_attribution() {
        // Legacy single-ACR password-only Environment reduces identically to exact match.
        let legacy = LocalAuthPolicy::legacy_password_only(Some("urn:pwd".to_string()));
        assert!(session_acr_satisfies_required(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            Some("urn:pwd"),
            Some("urn:pwd"),
        ));
        assert!(!session_acr_satisfies_required(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            Some("urn:pwd"),
            Some("urn:mfa"),
        ));
        assert!(!session_acr_satisfies_required(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            None,
            Some("urn:pwd"),
        ));

        // Five-profile local policy (passkey_uv not multifactor-eligible).
        let policy = five_profile_policy(false);
        assert!(session_acr_satisfies_required(
            &policy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::AttestedHardwareKey),
            Some("urn:aegaeon:acr:hw"),
            Some("urn:aegaeon:acr:pwd"),
        ));
        assert!(session_acr_satisfies_required(
            &policy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordPlusSecurityKey),
            Some("urn:aegaeon:acr:sec-key"),
            Some("urn:aegaeon:acr:totp"),
        ));
        // Non-MFA passkey cannot satisfy password_plus_totp.
        assert!(!session_acr_satisfies_required(
            &policy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasskeyUv),
            Some("urn:aegaeon:acr:passkey"),
            Some("urn:aegaeon:acr:totp"),
        ));
        // Phishable TOTP never satisfies phishing-resistant profiles.
        for pr_acr in [
            "urn:aegaeon:acr:sec-key",
            "urn:aegaeon:acr:passkey",
            "urn:aegaeon:acr:hw",
        ] {
            assert!(!session_acr_satisfies_required(
                &policy,
                Some(AuthenticationOrigin::Local),
                false,
                Some(LocalAuthProfile::PasswordPlusTotp),
                Some("urn:aegaeon:acr:totp"),
                Some(pr_acr),
            ));
        }

        // Achieved ACR emission: never downgrade to echo weaker requested ACR.
        assert_eq!(
            local_profile_session_acr(
                &policy,
                LocalAuthProfile::AttestedHardwareKey,
                Some("urn:aegaeon:acr:pwd"),
            ),
            Ok(Some("urn:aegaeon:acr:hw".to_string()))
        );
        assert!(local_profile_session_acr(
            &policy,
            LocalAuthProfile::PasskeyUv,
            Some("urn:aegaeon:acr:totp"),
        )
        .is_err());

        // MFA-eligible passkey dominates TOTP, emits its own achieved ACR, remains incomparable with sec-key.
        let policy_mfa = five_profile_policy(true);
        assert!(session_acr_satisfies_required(
            &policy_mfa,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasskeyUv),
            Some("urn:aegaeon:acr:passkey"),
            Some("urn:aegaeon:acr:totp"),
        ));
        assert_eq!(
            local_profile_session_acr(
                &policy_mfa,
                LocalAuthProfile::PasskeyUv,
                Some("urn:aegaeon:acr:totp"),
            ),
            Ok(Some("urn:aegaeon:acr:passkey".to_string()))
        );
        assert!(!session_acr_satisfies_required(
            &policy_mfa,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasskeyUv),
            Some("urn:aegaeon:acr:passkey"),
            Some("urn:aegaeon:acr:sec-key"),
        ));
        assert!(!session_acr_satisfies_required(
            &policy_mfa,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordPlusSecurityKey),
            Some("urn:aegaeon:acr:sec-key"),
            Some("urn:aegaeon:acr:passkey"),
        ));

        // Federated / upstream sessions (and legacy unknown-origin rows) NEVER
        // synthesize local profile dominance from an ACR string.
        let upstream = Some(AuthenticationOrigin::Upstream {
            connection_id: uuid::Uuid::nil(),
        });
        assert!(!session_acr_satisfies_required(
            &policy_mfa,
            upstream,
            false,
            None,
            Some("urn:aegaeon:acr:hw"),
            Some("urn:aegaeon:acr:pwd"),
        ));
        assert!(session_acr_satisfies_required(
            &policy_mfa,
            upstream,
            false,
            None,
            Some("urn:aegaeon:acr:hw"),
            Some("urn:aegaeon:acr:hw"),
        ));
        // Signed upstream ACR strings are opaque and matched verbatim (no trimming).
        assert!(!session_acr_satisfies_required(
            &policy_mfa,
            upstream,
            false,
            None,
            Some(" urn:aegaeon:acr:hw "),
            Some("urn:aegaeon:acr:hw"),
        ));
        assert!(!session_acr_satisfies_required(
            &policy_mfa,
            Some(AuthenticationOrigin::Local),
            true,
            Some(LocalAuthProfile::AttestedHardwareKey),
            Some("urn:aegaeon:acr:hw"),
            Some("urn:aegaeon:acr:pwd"),
        ));
        assert!(!session_acr_satisfies_required(
            &policy_mfa,
            None,
            false,
            None,
            Some("urn:aegaeon:acr:hw"),
            Some("urn:aegaeon:acr:pwd"),
        ));

        // Phishing-resistant policy fails closed on local password login even without requested ACR,
        // and NEVER retroactively upgrades a bound PasswordOnly session even if the hardware-key
        // profile reuses the old password session's ACR string (Claude N-1 / N-1').
        let pr_only = LocalAuthPolicy {
            password_only: ProfileConfig::disabled(),
            attested_hardware_key: ProfileConfig::enabled_with_acr("urn:aegaeon:acr:hw"),
            require_phishing_resistant: true,
            ..LocalAuthPolicy::default()
        };
        assert!(local_password_session_acr_with_policy(&pr_only, None).is_err());
        assert!(!session_acr_satisfies_required(
            &pr_only,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            Some("urn:aegaeon:acr:pwd"),
            None,
        ));
        assert!(!session_acr_satisfies_required(
            &pr_only,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            Some("urn:aegaeon:acr:hw"),
            Some("urn:aegaeon:acr:hw"),
        ));
        assert!(!session_acr_satisfies_required(
            &pr_only,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            Some("urn:aegaeon:acr:hw"),
            None,
        ));
        assert!(session_acr_satisfies_required(
            &pr_only,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::AttestedHardwareKey),
            Some("urn:aegaeon:acr:hw"),
            None,
        ));

        // Omitted requested_acr still enforces Environment minimum_profile on existing local sessions,
        // while keeping federated/upstream sessions and legacy single-ACR password Environments unchanged.
        let mut min_totp = five_profile_policy(false);
        min_totp.minimum_profile = Some(LocalAuthProfile::PasswordPlusTotp);
        assert!(!session_acr_satisfies_required(
            &min_totp,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            Some("urn:aegaeon:acr:pwd"),
            None,
        ));
        assert!(session_acr_satisfies_required(
            &min_totp,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordPlusTotp),
            Some("urn:aegaeon:acr:totp"),
            None,
        ));
        assert!(session_acr_satisfies_required(
            &min_totp,
            upstream,
            false,
            None,
            Some("urn:upstream:custom"),
            None,
        ));
        assert!(session_acr_satisfies_required(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            Some(LocalAuthProfile::PasswordOnly),
            None,
            None,
        ));

        // Production strict_unbound=true rejects unbound local sessions even under legacy mode.
        assert!(!session_acr_satisfies_required_with_mode(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            None,
            None,
            None,
            true,
        ));
        assert!(!session_authority_acr_satisfies_required_with_mode(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            None,
            None,
            None,
            true,
        ));
        assert!(session_acr_satisfies_required_with_mode(
            &legacy,
            Some(AuthenticationOrigin::Local),
            false,
            None,
            None,
            None,
            false,
        ));
        let store = AuthSessionStore::new_process_local_for_tests();
        assert!(store
            .prepare_with_mode(
                "strict-user",
                AuthSessionTimes::local(1_700_000_000),
                SessionAuthentication::default(),
                true,
            )
            .is_err());
    }
}
