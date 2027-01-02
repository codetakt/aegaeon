//! Assurance admission for continuations that establish less than a full
//! sign-in (#581): email password reset and verified-contact changes.
//!
//! A continuation may be configured under a stronger Environment policy only
//! when at least one enabled, *mounted* completion profile satisfies that
//! policy. Until a ceremony registers itself as mounted, only `PasswordOnly`
//! is available, so non-legacy policies are refused exactly as before.
use super::policy::{LocalAuthPolicy, LocalAuthProfile};

/// Profiles whose completion ceremony is mounted for one continuation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountedCeremonies(u8);

impl MountedCeremonies {
    /// The fail-closed default: only the existing password ceremony.
    pub const PASSWORD_ONLY: Self = Self(LocalAuthProfile::PasswordOnly.bit());

    #[must_use]
    pub const fn with(self, profile: LocalAuthProfile) -> Self {
        Self(self.0 | profile.bit())
    }

    #[must_use]
    pub const fn contains(self, profile: LocalAuthProfile) -> bool {
        self.0 & profile.bit() != 0
    }

    #[must_use]
    pub const fn mask(self) -> u8 {
        self.0
    }

    /// Reconstruct from a stored mask; `PasswordOnly` is always present.
    #[must_use]
    pub const fn from_mask(mask: u8) -> Self {
        Self((mask & 0b1_1111) | LocalAuthProfile::PasswordOnly.bit())
    }
}

/// A continuation that proves something narrower than a full sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continuation {
    /// Sets a new password on an account that already has one. Completing a
    /// session afterwards still needs every other factor the policy requires.
    PasswordReset,
    /// Changes a verified contact after fresh local re-authentication.
    ContactVerification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverRefusal {
    /// The configured local-authentication document could not be converted
    /// to a pure policy, or the converted extended policy is invalid. Never
    /// substituted by a legacy or default policy (#581 F-2).
    InvalidPolicy,
    NoEnabledProfile,
    /// Legacy single-ACR Environment whose `default_acr` differs from the
    /// password ACR: the pre-#581 guard, unchanged.
    LegacyAcrMismatch,
    /// No enabled, mounted profile can satisfy the policy for this continuation.
    NoReachableCompletion,
}

/// Whether a profile includes the password factor that a reset replaces.
#[must_use]
pub const fn uses_password(profile: LocalAuthProfile) -> bool {
    matches!(
        profile,
        LocalAuthProfile::PasswordOnly
            | LocalAuthProfile::PasswordPlusTotp
            | LocalAuthProfile::PasswordPlusSecurityKey
    )
}

/// Return the mask of profiles through which `continuation` can be completed
/// under `policy` and `default_acr`, or refuse the configuration.
///
/// Legacy password-only Environments keep the exact pre-#581 comparison
/// (`default_acr` absent or equal to `local_password_acr`).
///
/// # Errors
/// Refuses when the policy has no enabled profile, when the legacy guard
/// fails, or when no enabled and mounted profile reaches the requirement.
pub fn completion_profiles(
    policy: &LocalAuthPolicy,
    default_acr: Option<&str>,
    local_password_acr: Option<&str>,
    mounted: MountedCeremonies,
    continuation: Continuation,
) -> Result<u8, CutoverRefusal> {
    if policy.enabled_profile_mask() == 0 {
        return Err(CutoverRefusal::NoEnabledProfile);
    }
    if policy.is_legacy_password_only_mode() {
        return if default_acr.is_some_and(|required| Some(required) != local_password_acr) {
            Err(CutoverRefusal::LegacyAcrMismatch)
        } else {
            Ok(LocalAuthProfile::PasswordOnly.bit())
        };
    }
    let mut reachable = 0u8;
    for profile in LocalAuthProfile::ALL {
        if !policy.is_profile_enabled(profile) || !mounted.contains(profile) {
            continue;
        }
        if continuation == Continuation::PasswordReset && !uses_password(profile) {
            continue;
        }
        if policy.evaluate_achieved_acr(profile, default_acr).is_ok() {
            reachable |= profile.bit();
        }
    }
    if reachable == 0 {
        Err(CutoverRefusal::NoReachableCompletion)
    } else {
        Ok(reachable)
    }
}

/// Fail-closed admission of `continuation` for an Environment policy that was
/// converted with `try_effective_local_auth_policy()` (#581 F-2).
///
/// `converted` is `None` when the persisted document failed conversion; that
/// is refused rather than replaced by the legacy password-only policy. An
/// extended policy must also pass [`LocalAuthPolicy::validate`] against the
/// normalized `acr_values_supported` before its completion set is computed.
///
/// # Errors
/// [`CutoverRefusal::InvalidPolicy`] for a failed conversion or an invalid
/// extended policy; otherwise the refusals of [`completion_profiles`].
pub fn admit_continuation(
    converted: Option<&LocalAuthPolicy>,
    acr_values_supported: &[String],
    default_acr: Option<&str>,
    local_password_acr: Option<&str>,
    mounted: MountedCeremonies,
    continuation: Continuation,
) -> Result<u8, CutoverRefusal> {
    let policy = converted.ok_or(CutoverRefusal::InvalidPolicy)?;
    if !policy.is_legacy_password_only_mode() {
        let supported: Vec<String> = acr_values_supported
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect();
        if policy.validate(&supported).is_err() {
            return Err(CutoverRefusal::InvalidPolicy);
        }
    }
    completion_profiles(
        policy,
        default_acr,
        local_password_acr,
        mounted,
        continuation,
    )
}

/// Account state a password reset would act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetTarget {
    HasPassword,
    /// Passkey-only or otherwise password-less account (#321): a reset must
    /// never create the first password row.
    NoPassword,
}

/// A reset only replaces an existing password; it never adds a factor.
#[must_use]
pub const fn reset_permitted(target: ResetTarget) -> bool {
    matches!(target, ResetTarget::HasPassword)
}

/// Role-derived assurance, resolved from current server-side membership at the
/// time of the check (never from a client-supplied role).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoleAssurance {
    pub minimum_profile: Option<LocalAuthProfile>,
    pub require_phishing_resistant: bool,
    /// `roleDisallowBackupEligible`: synced (BE=1) WebAuthn credentials do
    /// not satisfy this role.
    pub disallow_backup_eligible: bool,
}

/// Role assurance derived from the role keys the server resolved for the
/// subject (`held`) and the Environment's `roleDisallowBackupEligible` list.
/// Exact, case-sensitive key comparison; any held listed role applies.
#[must_use]
pub fn role_assurance<'a>(
    held: impl IntoIterator<Item = &'a str>,
    disallow_backup_eligible_roles: &[String],
) -> RoleAssurance {
    RoleAssurance {
        disallow_backup_eligible: held.into_iter().any(|role| {
            disallow_backup_eligible_roles
                .iter()
                .any(|listed| listed == role)
        }),
        ..RoleAssurance::default()
    }
}

/// Facts about the authentication that completed a ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletedAuthentication {
    pub profile: LocalAuthProfile,
    /// WebAuthn backup eligibility of the asserting credential, when the
    /// profile used WebAuthn. `None` for a WebAuthn profile fails closed.
    pub backup_eligible: Option<bool>,
    pub auth_time_epoch_secs: u64,
}

/// Whether a profile asserts a WebAuthn credential whose backup eligibility
/// (`BE`) is a role-relevant fact.
#[must_use]
pub const fn uses_webauthn(profile: LocalAuthProfile) -> bool {
    matches!(
        profile,
        LocalAuthProfile::PasswordPlusSecurityKey
            | LocalAuthProfile::PasskeyUv
            | LocalAuthProfile::AttestedHardwareKey
    )
}

/// Whether a completed authentication satisfies the current role assurance.
#[must_use]
pub fn satisfies_role(
    policy: &LocalAuthPolicy,
    completed: CompletedAuthentication,
    role: RoleAssurance,
) -> bool {
    role_permits(policy, completed.profile, completed.backup_eligible, role)
}

/// Time-independent core of [`satisfies_role`], for use-time rechecks that
/// hold an authority but no fresh ceremony: the profile meets the role's
/// minimum and phishing-resistance requirement, and a role that disallows
/// backup-eligible credentials accepts a WebAuthn profile only when the live
/// credential row reports `BE=0` (an unknown `BE` fails closed).
#[must_use]
pub fn role_permits(
    policy: &LocalAuthPolicy,
    profile: LocalAuthProfile,
    backup_eligible: Option<bool>,
    role: RoleAssurance,
) -> bool {
    let required = role
        .minimum_profile
        .unwrap_or(LocalAuthProfile::PasswordOnly);
    if !profile.satisfies_requirement(
        required,
        role.require_phishing_resistant || policy.require_phishing_resistant,
        policy.passkey.multifactor_eligible,
    ) {
        return false;
    }
    !(role.disallow_backup_eligible && uses_webauthn(profile) && backup_eligible != Some(false))
}

/// The `max_age` that conditions durable step-up completion after a local
/// ceremony. `max_age=0` is enforced at the authorization gate through the
/// request's own fresh re-authentication marker, not by comparing a
/// multi-factor session's primary-factor `auth_time` with the completion time,
/// so it imposes no additional completion bound here.
#[must_use]
pub const fn stepup_completion_max_age(requested: Option<u64>) -> Option<u64> {
    match requested {
        Some(0) | None => None,
        Some(max_age) => Some(max_age),
    }
}

/// The decision that may complete a durable step-up challenge: the achieved
/// profile satisfies the Environment policy and `required_acr`, the
/// authentication is fresh enough for `max_age`, and the role assurance
/// rechecked after the ceremony still holds.
#[must_use]
pub fn stepup_completion_accepted(
    policy: &LocalAuthPolicy,
    completed: CompletedAuthentication,
    required_acr: Option<&str>,
    max_age_secs: Option<u64>,
    now_epoch_secs: u64,
    role: RoleAssurance,
) -> bool {
    if completed.auth_time_epoch_secs > now_epoch_secs {
        return false;
    }
    let fresh = max_age_secs
        .is_none_or(|max_age| now_epoch_secs - completed.auth_time_epoch_secs <= max_age);
    fresh
        && policy
            .evaluate_achieved_acr(completed.profile, required_acr)
            .is_ok()
        && satisfies_role(policy, completed, role)
}

#[cfg(test)]
mod tests;
