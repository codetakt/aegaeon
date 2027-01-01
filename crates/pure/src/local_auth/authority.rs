//! Pure structural invariants linking [`LocalAuthProfile`], contributing local
//! factor kinds, RFC 8176 `amr` vectors, and active [`LocalAuthPolicy`] checks.
//!
//! These invariants back tagged `version == 2` `LocalCredentialAuthority`
//! records across sessions, authorization codes, refresh/access tokens, device
//! grants, offline/remembered consents, Organizations authorities, and contact
//! verification proofs.

use super::mds::Aaguid;
use super::policy::{
    derive_local_amr, AmrValue, AttestedHardwarePairing, LocalAuthEvidence, LocalAuthPolicy,
    LocalAuthProfile, PasskeyEvidence, PasskeyPolicy,
};

/// Persistent factor table category contributing to a verified local authority.
///
/// Discriminant order (`Password < WebAuthn < Totp`) defines the canonical
/// strictly ascending sort order of `factors` in `LocalCredentialAuthority` v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalFactorKind {
    Password,
    WebAuthn,
    Totp,
}

impl LocalFactorKind {
    pub const ALL: [Self; 3] = [Self::Password, Self::WebAuthn, Self::Totp];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::WebAuthn => "webauthn",
            Self::Totp => "totp",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "password" => Some(Self::Password),
            "webauthn" => Some(Self::WebAuthn),
            "totp" => Some(Self::Totp),
            _ => None,
        }
    }
}

/// Wire name for [`LocalAuthProfile`] in `LocalCredentialAuthority` v2.
#[must_use]
pub const fn profile_as_str(profile: LocalAuthProfile) -> &'static str {
    match profile {
        LocalAuthProfile::PasswordOnly => "password_only",
        LocalAuthProfile::PasswordPlusTotp => "password_plus_totp",
        LocalAuthProfile::PasswordPlusSecurityKey => "password_plus_security_key",
        LocalAuthProfile::PasskeyUv => "passkey_uv",
        LocalAuthProfile::AttestedHardwareKey => "attested_hardware_key",
    }
}

/// Parse wire name for [`LocalAuthProfile`].
#[must_use]
pub fn parse_profile(raw: &str) -> Option<LocalAuthProfile> {
    match raw {
        "password_only" => Some(LocalAuthProfile::PasswordOnly),
        "password_plus_totp" => Some(LocalAuthProfile::PasswordPlusTotp),
        "password_plus_security_key" => Some(LocalAuthProfile::PasswordPlusSecurityKey),
        "passkey_uv" => Some(LocalAuthProfile::PasskeyUv),
        "attested_hardware_key" => Some(LocalAuthProfile::AttestedHardwareKey),
        _ => None,
    }
}

/// Parse wire name from the closed local [`AmrValue`] vocabulary.
#[must_use]
pub fn parse_amr_value(raw: &str) -> Option<AmrValue> {
    match raw {
        "pwd" => Some(AmrValue::Pwd),
        "otp" => Some(AmrValue::Otp),
        "user" => Some(AmrValue::User),
        "hwk" => Some(AmrValue::Hwk),
        "mfa" => Some(AmrValue::Mfa),
        _ => None,
    }
}

/// Verify that `factor_kinds` is non-empty (`1..=2`), strictly sorted without
/// duplicates, and forms an exact bijection with `(achieved_profile, amr)`
/// matching [`derive_local_amr`].
#[must_use]
pub fn validate_local_authority_shape(
    achieved_profile: LocalAuthProfile,
    factor_kinds: &[LocalFactorKind],
    amr: &[AmrValue],
) -> bool {
    match factor_kinds {
        [only] => validate_single_factor_shape(achieved_profile, *only, amr),
        [first, second] if (*first as u8) < (*second as u8) => {
            validate_two_factor_shape(achieved_profile, *first, *second, amr)
        }
        _ => false,
    }
}

fn validate_single_factor_shape(
    achieved_profile: LocalAuthProfile,
    only: LocalFactorKind,
    amr: &[AmrValue],
) -> bool {
    match (achieved_profile, only) {
        (LocalAuthProfile::PasswordOnly, LocalFactorKind::Password) => {
            matches_derived_amr(LocalAuthEvidence::PasswordOnly, false, amr)
        }
        (LocalAuthProfile::PasskeyUv, LocalFactorKind::WebAuthn) => {
            let ev = LocalAuthEvidence::PasskeyUv(PasskeyEvidence {
                registration_up: true,
                registration_uv: true,
                assertion_up: true,
                assertion_uv: true,
                backup_eligible: false,
            });
            matches_derived_amr(ev, false, amr) || matches_derived_amr(ev, true, amr)
        }
        (LocalAuthProfile::AttestedHardwareKey, LocalFactorKind::WebAuthn) => {
            let ev = LocalAuthEvidence::AttestedHardwareKey {
                proven_hardware_attestation: true,
                backup_eligible: false,
                pairing: AttestedHardwarePairing::PasswordlessUv {
                    registration_up: true,
                    registration_uv: true,
                    assertion_up: true,
                    assertion_uv: true,
                },
            };
            matches_derived_amr(ev, false, amr)
        }
        _ => false,
    }
}

fn validate_two_factor_shape(
    achieved_profile: LocalAuthProfile,
    first: LocalFactorKind,
    second: LocalFactorKind,
    amr: &[AmrValue],
) -> bool {
    match (achieved_profile, first, second) {
        (LocalAuthProfile::PasswordPlusTotp, LocalFactorKind::Password, LocalFactorKind::Totp) => {
            matches_derived_amr(LocalAuthEvidence::PasswordPlusTotp, false, amr)
        }
        (
            LocalAuthProfile::PasswordPlusSecurityKey,
            LocalFactorKind::Password,
            LocalFactorKind::WebAuthn,
        ) => matches_derived_amr(
            LocalAuthEvidence::PasswordPlusSecurityKey { assertion_up: true },
            false,
            amr,
        ),
        (
            LocalAuthProfile::AttestedHardwareKey,
            LocalFactorKind::Password,
            LocalFactorKind::WebAuthn,
        ) => matches_derived_amr(
            LocalAuthEvidence::AttestedHardwareKey {
                proven_hardware_attestation: true,
                backup_eligible: false,
                pairing: AttestedHardwarePairing::WithPassword,
            },
            false,
            amr,
        ),
        _ => false,
    }
}

fn matches_derived_amr(
    evidence: LocalAuthEvidence,
    passkey_multifactor_eligible: bool,
    amr: &[AmrValue],
) -> bool {
    let policy = PasskeyPolicy {
        multifactor_eligible: passkey_multifactor_eligible,
        disallow_backup_eligible: false,
    };
    matches!(derive_local_amr(evidence, policy), Ok(expected) if expected.as_slice() == amr)
}

/// Allocation-free scalar policy snapshot used by
/// [`scalar_authority_satisfies_active_policy`] and
/// [`scalar_factor_attributes_satisfy_policy`], proved symbolically by Kani.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScalarAuthorityPolicy {
    pub enabled_mask: u8,
    pub minimum_profile: Option<LocalAuthProfile>,
    pub require_phishing_resistant: bool,
    pub passkey_multifactor_eligible: bool,
    pub totp_allow_sha1: bool,
    pub passkey_disallow_backup_eligible: bool,
}

impl ScalarAuthorityPolicy {
    #[must_use]
    pub const fn from_policy(policy: &LocalAuthPolicy) -> Self {
        Self {
            enabled_mask: policy.enabled_profile_mask(),
            minimum_profile: policy.minimum_profile,
            require_phishing_resistant: policy.require_phishing_resistant,
            passkey_multifactor_eligible: policy.passkey.multifactor_eligible,
            totp_allow_sha1: policy.totp.allow_sha1_compatibility,
            passkey_disallow_backup_eligible: policy.passkey.disallow_backup_eligible,
        }
    }

    #[must_use]
    pub const fn is_legacy_password_only_mode(self) -> bool {
        self.enabled_mask == LocalAuthProfile::PasswordOnly.bit()
            && self.minimum_profile.is_none()
            && !self.require_phishing_resistant
    }
}

/// Allocation-free scalar decision kernel for [`authority_satisfies_active_policy`].
#[must_use]
pub fn scalar_authority_satisfies_active_policy(
    policy: ScalarAuthorityPolicy,
    achieved_profile: LocalAuthProfile,
    factor_kinds: &[LocalFactorKind],
    amr: &[AmrValue],
) -> bool {
    if !validate_local_authority_shape(achieved_profile, factor_kinds, amr) {
        return false;
    }
    if achieved_profile == LocalAuthProfile::PasskeyUv
        && amr.contains(&AmrValue::Mfa) != policy.passkey_multifactor_eligible
    {
        return false;
    }
    if policy.is_legacy_password_only_mode() {
        return achieved_profile == LocalAuthProfile::PasswordOnly;
    }
    (policy.enabled_mask & achieved_profile.bit()) != 0
        && policy.minimum_profile.is_none_or(|min_profile| {
            achieved_profile.dominates(min_profile, policy.passkey_multifactor_eligible)
        })
        && (!policy.require_phishing_resistant || achieved_profile.is_phishing_resistant())
}

/// Evaluate whether a shape-valid authority remains admissible under the
/// Environment's active [`LocalAuthPolicy`] for token/grant/consent reuse.
///
/// Enforces:
/// 1. Structural `(achieved_profile, factor_kinds, amr)` validity.
/// 2. For `PasskeyUv`, exact agreement between `amr` containing `"mfa"` and
///    `policy.passkey.multifactor_eligible` (preventing non-MFA passkeys from
///    satisfying `PasswordPlusTotp` after a policy toggle, and preventing old
///    MFA-tagged passkeys from continuing to emit `"mfa"` when disabled).
/// 3. Profile enablement, active minimum/phishing-resistance satisfaction, and
///    non-legacy injective ACR availability.
#[must_use]
pub fn authority_satisfies_active_policy(
    policy: &LocalAuthPolicy,
    achieved_profile: LocalAuthProfile,
    factor_kinds: &[LocalFactorKind],
    amr: &[AmrValue],
) -> bool {
    if !scalar_authority_satisfies_active_policy(
        ScalarAuthorityPolicy::from_policy(policy),
        achieved_profile,
        factor_kinds,
        amr,
    ) {
        return false;
    }
    policy.is_legacy_password_only_mode()
        || policy.evaluate_achieved_acr(achieved_profile, None).is_ok()
}

/// Evaluate whether a local browser session carrying typed authority satisfies
/// both [`authority_satisfies_active_policy`] and any `required_acr` under
/// [`LocalAuthPolicy::local_bound_session_satisfies`].
#[must_use]
pub fn authority_session_satisfies_policy(
    policy: &LocalAuthPolicy,
    achieved_profile: LocalAuthProfile,
    factor_kinds: &[LocalFactorKind],
    amr: &[AmrValue],
    session_acr: Option<&str>,
    required_acr: Option<&str>,
) -> bool {
    authority_satisfies_active_policy(policy, achieved_profile, factor_kinds, amr)
        && policy.local_bound_session_satisfies(achieved_profile, session_acr, required_acr)
}

/// Allocation-free scalar decision kernel for [`factor_attributes_satisfy_policy`].
#[must_use]
pub const fn scalar_factor_attributes_satisfy_policy(
    policy: ScalarAuthorityPolicy,
    achieved_profile: LocalAuthProfile,
    totp_is_sha1: Option<bool>,
    webauthn_backup_eligible: Option<bool>,
    webauthn_attested_direct: Option<bool>,
) -> bool {
    if let Some(is_sha1) = totp_is_sha1 {
        if is_sha1 && !policy.totp_allow_sha1 {
            return false;
        }
    }
    if let Some(backup_eligible) = webauthn_backup_eligible {
        if matches!(achieved_profile, LocalAuthProfile::PasskeyUv)
            && policy.passkey_disallow_backup_eligible
            && backup_eligible
        {
            return false;
        }
        if matches!(achieved_profile, LocalAuthProfile::AttestedHardwareKey) && backup_eligible {
            return false;
        }
    }
    if matches!(achieved_profile, LocalAuthProfile::AttestedHardwareKey)
        && !matches!(webauthn_attested_direct, Some(true))
    {
        return false;
    }
    true
}

/// Check live factor attributes read from PostgreSQL against active policy
/// constraints (TOTP SHA-1 compatibility, passkey/hardware `BE=0`, and AAGUID
/// allow/deny lists).
#[must_use]
pub fn factor_attributes_satisfy_policy(
    policy: &LocalAuthPolicy,
    achieved_profile: LocalAuthProfile,
    totp_is_sha1: Option<bool>,
    webauthn_backup_eligible: Option<bool>,
    webauthn_attested_direct: Option<bool>,
    webauthn_aaguid: Option<&Aaguid>,
) -> bool {
    if !scalar_factor_attributes_satisfy_policy(
        ScalarAuthorityPolicy::from_policy(policy),
        achieved_profile,
        totp_is_sha1,
        webauthn_backup_eligible,
        webauthn_attested_direct,
    ) {
        return false;
    }
    if let Some(aaguid) = webauthn_aaguid {
        if achieved_profile == LocalAuthProfile::AttestedHardwareKey
            && !policy.hardware.allows(aaguid)
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_auth::policy::ProfileConfig;

    #[test]
    fn hardware_aaguid_denial_does_not_disable_ordinary_webauthn() {
        let aaguid = [7; 16];
        let mut policy = LocalAuthPolicy::legacy_password_only(None);
        policy.hardware.denied_aaguids.insert(aaguid);
        for profile in [
            LocalAuthProfile::PasskeyUv,
            LocalAuthProfile::PasswordPlusSecurityKey,
        ] {
            assert!(factor_attributes_satisfy_policy(
                &policy,
                profile,
                None,
                Some(false),
                Some(true),
                Some(&aaguid)
            ));
        }
        assert!(!factor_attributes_satisfy_policy(
            &policy,
            LocalAuthProfile::AttestedHardwareKey,
            None,
            Some(false),
            Some(true),
            Some(&aaguid)
        ));
    }

    #[test]
    fn authority_shape_accepts_only_canonical_profile_factor_amr_tuples() {
        assert!(validate_local_authority_shape(
            LocalAuthProfile::PasswordOnly,
            &[LocalFactorKind::Password],
            &[AmrValue::Pwd],
        ));
        assert!(validate_local_authority_shape(
            LocalAuthProfile::PasswordPlusTotp,
            &[LocalFactorKind::Password, LocalFactorKind::Totp],
            &[AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa],
        ));
        assert!(validate_local_authority_shape(
            LocalAuthProfile::PasswordPlusSecurityKey,
            &[LocalFactorKind::Password, LocalFactorKind::WebAuthn],
            &[AmrValue::Pwd, AmrValue::User, AmrValue::Mfa],
        ));
        assert!(validate_local_authority_shape(
            LocalAuthProfile::PasskeyUv,
            &[LocalFactorKind::WebAuthn],
            &[AmrValue::User],
        ));
        assert!(validate_local_authority_shape(
            LocalAuthProfile::PasskeyUv,
            &[LocalFactorKind::WebAuthn],
            &[AmrValue::User, AmrValue::Mfa],
        ));
        assert!(validate_local_authority_shape(
            LocalAuthProfile::AttestedHardwareKey,
            &[LocalFactorKind::WebAuthn],
            &[AmrValue::Hwk, AmrValue::User, AmrValue::Mfa],
        ));
        assert!(validate_local_authority_shape(
            LocalAuthProfile::AttestedHardwareKey,
            &[LocalFactorKind::Password, LocalFactorKind::WebAuthn],
            &[AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa],
        ));

        // Reject unsorted, duplicate, empty, oversized, or cross-wired shapes.
        assert!(!validate_local_authority_shape(
            LocalAuthProfile::PasswordOnly,
            &[],
            &[AmrValue::Pwd],
        ));
        assert!(!validate_local_authority_shape(
            LocalAuthProfile::PasswordPlusTotp,
            &[LocalFactorKind::Totp, LocalFactorKind::Password],
            &[AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa],
        ));
        assert!(!validate_local_authority_shape(
            LocalAuthProfile::PasswordPlusSecurityKey,
            &[LocalFactorKind::WebAuthn, LocalFactorKind::WebAuthn],
            &[AmrValue::Pwd, AmrValue::User, AmrValue::Mfa],
        ));
        assert!(!validate_local_authority_shape(
            LocalAuthProfile::PasswordPlusSecurityKey,
            &[LocalFactorKind::Password, LocalFactorKind::WebAuthn],
            &[AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa],
        ));
        assert!(!validate_local_authority_shape(
            LocalAuthProfile::PasskeyUv,
            &[LocalFactorKind::Password, LocalFactorKind::WebAuthn],
            &[AmrValue::User, AmrValue::Mfa],
        ));
    }

    #[test]
    fn passkey_mfa_mode_mismatch_and_factor_policy_tightening_fail_closed() {
        let mut policy = LocalAuthPolicy {
            password_only: ProfileConfig::disabled(),
            password_plus_totp: ProfileConfig::enabled_with_acr("urn:acr:totp"),
            passkey_uv: ProfileConfig::enabled_with_acr("urn:acr:passkey"),
            ..LocalAuthPolicy::default()
        };
        policy.passkey.multifactor_eligible = true;
        policy.passkey.disallow_backup_eligible = true;

        // Single-factor passkey authority (`["user"]`) cannot satisfy active MFA-eligible policy.
        assert!(!authority_session_satisfies_policy(
            &policy,
            LocalAuthProfile::PasskeyUv,
            &[LocalFactorKind::WebAuthn],
            &[AmrValue::User],
            Some("urn:acr:passkey"),
            Some("urn:acr:totp"),
        ));
        assert!(authority_session_satisfies_policy(
            &policy,
            LocalAuthProfile::PasskeyUv,
            &[LocalFactorKind::WebAuthn],
            &[AmrValue::User, AmrValue::Mfa],
            Some("urn:acr:passkey"),
            Some("urn:acr:totp"),
        ));

        // Backup-eligible credential fails live attribute recheck when policy disallows BE=1.
        assert!(!factor_attributes_satisfy_policy(
            &policy,
            LocalAuthProfile::PasskeyUv,
            None,
            Some(true),
            None,
            Some(&[1u8; 16]),
        ));
        // SHA-1 TOTP fails live attribute recheck when SHA-1 compatibility is disabled.
        assert!(!factor_attributes_satisfy_policy(
            &policy,
            LocalAuthProfile::PasswordPlusTotp,
            Some(true),
            None,
            None,
            None,
        ));
    }
}
