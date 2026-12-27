//! Internal local-authentication policy model, five-profile RFC 8176 `amr`
//! derivation, fixed-rank ordered ACR dominance lattice, and policy-diff
//! relaxation classifier.
//!
//! Design invariants:
//! - Fail-closed defaults disable all new WebAuthn/TOTP profiles while
//!   preserving exact single-ACR password-only behavior for existing
//!   Environments.
//! - Federated / upstream `acr` and `amr` claims remain separately
//!   attributable; callers MUST NOT pass upstream labels or
//!   `OriginalAuthentication` into local profile derivation or dominance.
//! - For voluntary `acr_values` requests and Environment/role minimum
//!   assurance requirements, the server emits the **actually achieved** `acr`
//!   of the verified authentication (OIDC Core §2), never downgrading or
//!   echoing a weaker `requested_acr`.
//! - Aegaeon currently advertises `claims_parameter_supported: false`
//!   (`crates/server/src/oidc/discovery/construction.rs`). If OIDC Core
//!   §5.5.1.1 `claims` parameter support is ever enabled, essential
//!   `claims.id_token.acr` `value`/`values` requests MUST either match one of
//!   the explicitly requested values or fail closed.

use std::collections::BTreeSet;

use super::mds::Aaguid;

/// The five distinct local authentication profiles.
///
/// Operators configure ACR string names per enabled profile, never arbitrary
/// re-ranking between profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalAuthProfile {
    PasswordOnly,
    PasswordPlusTotp,
    PasswordPlusSecurityKey,
    PasskeyUv,
    AttestedHardwareKey,
}

impl LocalAuthProfile {
    pub const ALL: [Self; 5] = [
        Self::PasswordOnly,
        Self::PasswordPlusTotp,
        Self::PasswordPlusSecurityKey,
        Self::PasskeyUv,
        Self::AttestedHardwareKey,
    ];

    /// Bitmask index in `0..5` for compact, allocation-free set operations.
    #[must_use]
    pub const fn bit(self) -> u8 {
        match self {
            Self::PasswordOnly => 1 << 0,
            Self::PasswordPlusTotp => 1 << 1,
            Self::PasswordPlusSecurityKey => 1 << 2,
            Self::PasskeyUv => 1 << 3,
            Self::AttestedHardwareKey => 1 << 4,
        }
    }

    /// Orthogonal phishing-resistant capability flag.
    ///
    /// `PasswordPlusTotp` is NEVER phishing-resistant regardless of ACR naming.
    #[must_use]
    pub const fn is_phishing_resistant(self) -> bool {
        matches!(
            self,
            Self::PasswordPlusSecurityKey | Self::PasskeyUv | Self::AttestedHardwareKey
        )
    }

    /// Whether RFC 8176 `amr` for this profile includes `"mfa"`.
    ///
    /// `PasskeyUv` emits `"mfa"` ONLY when Environment policy explicitly marks
    /// it multifactor-eligible (with `UP=1 && UV=1` verified at registration
    /// and assertion and any `disallow_backup_eligible` constraint enforced).
    #[must_use]
    pub const fn emits_mfa(self, passkey_multifactor_eligible: bool) -> bool {
        match self {
            Self::PasswordOnly => false,
            Self::PasswordPlusTotp | Self::PasswordPlusSecurityKey | Self::AttestedHardwareKey => {
                true
            }
            Self::PasskeyUv => passkey_multifactor_eligible,
        }
    }

    /// Server-enforced fixed partial order over the five local profiles:
    ///
    /// - `PasswordOnly < PasswordPlusTotp < PasswordPlusSecurityKey < AttestedHardwareKey`
    /// - `PasswordOnly < PasskeyUv < AttestedHardwareKey`
    /// - `PasskeyUv > PasswordPlusTotp` **only when** `passkey_multifactor_eligible`
    ///   is `true` (the exact condition under which `PasskeyUv` emits `"mfa"`).
    /// - `PasswordPlusSecurityKey` and `PasskeyUv` are mutually incomparable.
    #[must_use]
    pub const fn dominates(self, required: Self, passkey_multifactor_eligible: bool) -> bool {
        match (self, required) {
            (a, b) if a as u8 == b as u8 => true,
            (Self::AttestedHardwareKey, _) | (_, Self::PasswordOnly) => true,
            (Self::PasswordPlusSecurityKey, Self::PasswordPlusTotp) => true,
            (Self::PasskeyUv, Self::PasswordPlusTotp) => passkey_multifactor_eligible,
            _ => false,
        }
    }

    /// Strict dominance (`self > other`).
    #[must_use]
    pub const fn strictly_dominates(self, other: Self, passkey_multifactor_eligible: bool) -> bool {
        (self as u8 != other as u8) && self.dominates(other, passkey_multifactor_eligible)
    }

    /// Evaluates whether an achieved local profile satisfies both the required
    /// local profile (under the fixed partial order) and the orthogonal
    /// phishing-resistant requirement.
    #[must_use]
    pub const fn satisfies_requirement(
        self,
        required: Self,
        require_phishing_resistant: bool,
        passkey_multifactor_eligible: bool,
    ) -> bool {
        self.dominates(required, passkey_multifactor_eligible)
            && (!require_phishing_resistant || self.is_phishing_resistant())
    }
}

/// Closed set of RFC 8176 `amr` values that local authentication may emit.
///
/// `pin` and `fpt` are intentionally absent: they are NEVER inferred from
/// WebAuthn UV or `BE=0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AmrValue {
    Pwd,
    Otp,
    User,
    Hwk,
    Mfa,
}

impl AmrValue {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pwd => "pwd",
            Self::Otp => "otp",
            Self::User => "user",
            Self::Hwk => "hwk",
            Self::Mfa => "mfa",
        }
    }
}

/// Bounded inline RFC 8176 `amr` vector for verified local authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAmr {
    values: [AmrValue; 3],
    len: usize,
}

impl LocalAmr {
    const fn one(a: AmrValue) -> Self {
        Self {
            values: [a, a, a],
            len: 1,
        }
    }

    const fn two(a: AmrValue, b: AmrValue) -> Self {
        Self {
            values: [a, b, b],
            len: 2,
        }
    }

    const fn three(a: AmrValue, b: AmrValue, c: AmrValue) -> Self {
        Self {
            values: [a, b, c],
            len: 3,
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[AmrValue] {
        &self.values[..self.len]
    }

    #[must_use]
    pub fn contains(&self, value: AmrValue) -> bool {
        self.as_slice().contains(&value)
    }

    #[must_use]
    pub fn to_strings(&self) -> Vec<String> {
        self.as_slice()
            .iter()
            .map(|value| value.as_str().to_string())
            .collect()
    }
}

/// Verified ceremony evidence for a discoverable UV passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasskeyEvidence {
    pub registration_up: bool,
    pub registration_uv: bool,
    pub assertion_up: bool,
    pub assertion_uv: bool,
    pub backup_eligible: bool,
}

/// Pairing mode for an attested hardware-only security key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestedHardwarePairing {
    WithPassword,
    PasswordlessUv {
        registration_up: bool,
        registration_uv: bool,
        assertion_up: bool,
        assertion_uv: bool,
    },
}

/// Verified local authentication evidence (never constructed from an ACR label
/// or upstream `OriginalAuthentication`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalAuthEvidence {
    PasswordOnly,
    PasswordPlusTotp,
    PasswordPlusSecurityKey {
        assertion_up: bool,
    },
    PasskeyUv(PasskeyEvidence),
    AttestedHardwareKey {
        proven_hardware_attestation: bool,
        backup_eligible: bool,
        pairing: AttestedHardwarePairing,
    },
}

impl LocalAuthEvidence {
    #[must_use]
    pub const fn profile(self) -> LocalAuthProfile {
        match self {
            Self::PasswordOnly => LocalAuthProfile::PasswordOnly,
            Self::PasswordPlusTotp => LocalAuthProfile::PasswordPlusTotp,
            Self::PasswordPlusSecurityKey { .. } => LocalAuthProfile::PasswordPlusSecurityKey,
            Self::PasskeyUv(_) => LocalAuthProfile::PasskeyUv,
            Self::AttestedHardwareKey { .. } => LocalAuthProfile::AttestedHardwareKey,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmrDerivationError {
    UserPresenceRequired,
    UserVerificationRequired,
    BackupEligibleDisallowed,
    HardwareAttestationRequired,
}

/// Derive RFC 8176 `amr` strictly from verified local ceremony evidence and
/// Environment passkey policy.
///
/// Guarantees:
/// - `PasswordOnly` -> `["pwd"]`
/// - `PasswordPlusTotp` -> `["pwd", "otp", "mfa"]`
/// - `PasswordPlusSecurityKey` -> `["pwd", "user", "mfa"]` (`hwk` NEVER emitted)
/// - `PasskeyUv` -> `["user"]` by default, or `["user", "mfa"]` ONLY when
///   `UP=1 && UV=1` at both registration and assertion, `disallow_backup_eligible`
///   is satisfied, and `passkey_policy.multifactor_eligible == true` (`hwk`,
///   `pin`, `fpt` NEVER inferred from UV or `BE=0`)
/// - `AttestedHardwareKey` -> `["pwd", "hwk", "mfa"]` (with password) or
///   `["hwk", "user", "mfa"]` (passwordless UV), requiring proven hardware
///   attestation and `BE=0`.
pub const fn derive_local_amr(
    evidence: LocalAuthEvidence,
    passkey_policy: PasskeyPolicy,
) -> Result<LocalAmr, AmrDerivationError> {
    match evidence {
        LocalAuthEvidence::PasswordOnly => Ok(LocalAmr::one(AmrValue::Pwd)),
        LocalAuthEvidence::PasswordPlusTotp => {
            Ok(LocalAmr::three(AmrValue::Pwd, AmrValue::Otp, AmrValue::Mfa))
        }
        LocalAuthEvidence::PasswordPlusSecurityKey { assertion_up } => {
            if !assertion_up {
                return Err(AmrDerivationError::UserPresenceRequired);
            }
            Ok(LocalAmr::three(
                AmrValue::Pwd,
                AmrValue::User,
                AmrValue::Mfa,
            ))
        }
        LocalAuthEvidence::PasskeyUv(ev) => {
            if !ev.registration_up || !ev.assertion_up {
                return Err(AmrDerivationError::UserPresenceRequired);
            }
            if !ev.registration_uv || !ev.assertion_uv {
                return Err(AmrDerivationError::UserVerificationRequired);
            }
            if passkey_policy.disallow_backup_eligible && ev.backup_eligible {
                return Err(AmrDerivationError::BackupEligibleDisallowed);
            }
            if passkey_policy.multifactor_eligible {
                Ok(LocalAmr::two(AmrValue::User, AmrValue::Mfa))
            } else {
                Ok(LocalAmr::one(AmrValue::User))
            }
        }
        LocalAuthEvidence::AttestedHardwareKey {
            proven_hardware_attestation,
            backup_eligible,
            pairing,
        } => {
            if !proven_hardware_attestation {
                return Err(AmrDerivationError::HardwareAttestationRequired);
            }
            if backup_eligible {
                return Err(AmrDerivationError::BackupEligibleDisallowed);
            }
            match pairing {
                AttestedHardwarePairing::WithPassword => {
                    Ok(LocalAmr::three(AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa))
                }
                AttestedHardwarePairing::PasswordlessUv {
                    registration_up,
                    registration_uv,
                    assertion_up,
                    assertion_uv,
                } => {
                    if !registration_up || !assertion_up {
                        return Err(AmrDerivationError::UserPresenceRequired);
                    }
                    if !registration_uv || !assertion_uv {
                        return Err(AmrDerivationError::UserVerificationRequired);
                    }
                    Ok(LocalAmr::three(
                        AmrValue::Hwk,
                        AmrValue::User,
                        AmrValue::Mfa,
                    ))
                }
            }
        }
    }
}

/// Enablement and ACR mapping for a single local profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileConfig {
    pub enabled: bool,
    pub acr: Option<String>,
}

impl ProfileConfig {
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            acr: None,
        }
    }

    #[must_use]
    pub fn enabled_with_acr(acr: impl Into<String>) -> Self {
        Self {
            enabled: true,
            acr: Some(acr.into()),
        }
    }
}

/// TOTP profile policy. Defaults fail-closed to SHA-256 only, 6 digits,
/// 30-second period, and `±1` step skew window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpPolicy {
    pub allow_sha1_compatibility: bool,
    /// Decimal code length (fixed to `6`, matching [`super::totp::truncate_six`]).
    pub digits: u8,
    /// Time-step period in seconds (fixed to `30`, matching [`super::totp::TOTP_PERIOD_SECS`]).
    pub period_secs: u16,
    /// Permitted clock-skew steps in `0..=1` (`±skew_steps` around the current step).
    pub skew_steps: u8,
}

impl Default for TotpPolicy {
    fn default() -> Self {
        Self {
            allow_sha1_compatibility: false,
            digits: 6,
            period_secs: 30,
            skew_steps: 1,
        }
    }
}

/// Discoverable UV passkey policy. Defaults fail-closed (`amr: ["user"]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasskeyPolicy {
    /// Explicit Environment designation permitting `passkey_uv` to emit `"mfa"`
    /// and dominate `password_plus_totp`.
    pub multifactor_eligible: bool,
    /// When `true`, rejects backup-eligible (`BE=1`) passkeys.
    pub disallow_backup_eligible: bool,
}

/// Attested hardware-only key policy. Empty allowlist is fail-closed;
/// `disallow_backup_eligible` defaults to `true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareKeyPolicy {
    pub allowed_aaguids: BTreeSet<Aaguid>,
    pub denied_aaguids: BTreeSet<Aaguid>,
    pub disallow_backup_eligible: bool,
}

impl Default for HardwareKeyPolicy {
    fn default() -> Self {
        Self {
            allowed_aaguids: BTreeSet::new(),
            denied_aaguids: BTreeSet::new(),
            disallow_backup_eligible: true,
        }
    }
}

impl HardwareKeyPolicy {
    #[must_use]
    pub fn allows(&self, aaguid: &Aaguid) -> bool {
        !self.denied_aaguids.contains(aaguid) && self.allowed_aaguids.contains(aaguid)
    }
}

pub const MIN_RECOVERY_PERMIT_TTL_SECS: u64 = 60;
pub const MIN_RECOVERY_SESSION_TTL_SECS: u64 = 15 * 60;
pub const MAX_RECOVERY_SESSION_TTL_SECS: u64 = 72 * 60 * 60;
pub const DEFAULT_RECOVERY_SESSION_TTL_SECS: u64 = 24 * 60 * 60;

/// Recovery and lockout bounds for local authentication factors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryLockoutPolicy {
    /// Maximum consecutive failed attempts before lockout.
    pub max_failed_attempts: u32,
    /// Lockout duration in seconds.
    pub lockout_duration_secs: u64,
    /// Recovery permit validity window in seconds (`60..=recovery_session_ttl_secs`).
    pub recovery_permit_ttl_secs: u64,
    /// Pending recovery-request session lifetime in seconds (`15m..=72h`, `900..=259_200`).
    pub recovery_session_ttl_secs: u64,
    /// Environment-agnostic declarative opt-in acknowledging that local MFA
    /// profiles are enabled before #315 independent recovery is active.
    pub acknowledge_no_recovery_path: bool,
}

impl Default for RecoveryLockoutPolicy {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            lockout_duration_secs: 900,
            recovery_permit_ttl_secs: 600,
            recovery_session_ttl_secs: DEFAULT_RECOVERY_SESSION_TTL_SECS,
            acknowledge_no_recovery_path: false,
        }
    }
}

/// Internal Environment local-authentication policy.
///
/// Default construction is fail-closed: only `password_only` is enabled with no
/// forced ACR, and all four new WebAuthn/TOTP profiles are disabled, preserving
/// zero behavioral change for existing single-ACR password Environments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAuthPolicy {
    pub password_only: ProfileConfig,
    pub password_plus_totp: ProfileConfig,
    pub password_plus_security_key: ProfileConfig,
    pub passkey_uv: ProfileConfig,
    pub attested_hardware_key: ProfileConfig,
    pub minimum_profile: Option<LocalAuthProfile>,
    pub require_phishing_resistant: bool,
    pub totp: TotpPolicy,
    pub passkey: PasskeyPolicy,
    pub hardware: HardwareKeyPolicy,
    pub recovery_lockout: RecoveryLockoutPolicy,
}

impl Default for LocalAuthPolicy {
    fn default() -> Self {
        Self {
            password_only: ProfileConfig {
                enabled: true,
                acr: None,
            },
            password_plus_totp: ProfileConfig::disabled(),
            password_plus_security_key: ProfileConfig::disabled(),
            passkey_uv: ProfileConfig::disabled(),
            attested_hardware_key: ProfileConfig::disabled(),
            minimum_profile: None,
            require_phishing_resistant: false,
            totp: TotpPolicy::default(),
            passkey: PasskeyPolicy::default(),
            hardware: HardwareKeyPolicy::default(),
            recovery_lockout: RecoveryLockoutPolicy::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalPolicyValidationError {
    NoEnabledProfile,
    InvalidTotpParameters,
    InvalidRecoveryLockoutBounds,
    HardwareMustDisallowBackupEligible,
    PhishingResistantPolicyAllowsPhishableProfile(LocalAuthProfile),
    MinimumProfileUnsatisfiable(LocalAuthProfile),
    MissingProfileAcr(LocalAuthProfile),
    InvalidProfileAcr {
        profile: LocalAuthProfile,
        acr: String,
    },
    DuplicateProfileAcr {
        first: LocalAuthProfile,
        second: LocalAuthProfile,
        acr: String,
    },
    UnadvertisedProfileAcr {
        profile: LocalAuthProfile,
        acr: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalAcrError {
    ProfileDisabled,
    PolicyNotSatisfied,
    MissingProfileAcr,
    RequestedAcrNotSatisfied,
}

fn is_valid_acr_string(raw: &str) -> bool {
    !raw.is_empty() && !raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

fn normalized_non_empty_acr(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

impl LocalAuthPolicy {
    /// Construct the legacy single-ACR password-only Environment policy.
    #[must_use]
    pub fn legacy_password_only(local_password_acr: Option<String>) -> Self {
        Self {
            password_only: ProfileConfig {
                enabled: true,
                acr: local_password_acr,
            },
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn profile_config(&self, profile: LocalAuthProfile) -> &ProfileConfig {
        match profile {
            LocalAuthProfile::PasswordOnly => &self.password_only,
            LocalAuthProfile::PasswordPlusTotp => &self.password_plus_totp,
            LocalAuthProfile::PasswordPlusSecurityKey => &self.password_plus_security_key,
            LocalAuthProfile::PasskeyUv => &self.passkey_uv,
            LocalAuthProfile::AttestedHardwareKey => &self.attested_hardware_key,
        }
    }

    #[must_use]
    pub const fn is_profile_enabled(&self, profile: LocalAuthProfile) -> bool {
        self.profile_config(profile).enabled
    }

    /// True if any of the four new WebAuthn/TOTP local profiles is enabled.
    #[must_use]
    pub const fn has_extended_profiles_enabled(&self) -> bool {
        self.password_plus_totp.enabled
            || self.password_plus_security_key.enabled
            || self.passkey_uv.enabled
            || self.attested_hardware_key.enabled
    }

    /// True when the policy operates in pure legacy password-only mode (only
    /// `password_only` is enabled, with no `minimum_profile` and
    /// `!require_phishing_resistant`), preserving bit-identical pre-#579
    /// validation and session behavior.
    #[must_use]
    pub const fn is_legacy_password_only_mode(&self) -> bool {
        self.password_only.enabled
            && !self.has_extended_profiles_enabled()
            && self.minimum_profile.is_none()
            && !self.require_phishing_resistant
    }

    /// Bitmask of profiles that are enabled AND satisfy the Environment's
    /// `require_phishing_resistant` and `minimum_profile` constraints.
    #[must_use]
    pub fn effective_accepted_profile_mask(&self) -> u8 {
        effective_accepted_mask(
            self.enabled_profile_mask(),
            self.minimum_profile,
            self.require_phishing_resistant,
            self.passkey.multifactor_eligible,
        )
    }

    #[must_use]
    pub const fn enabled_profile_mask(&self) -> u8 {
        let mut mask = 0u8;
        if self.password_only.enabled {
            mask |= LocalAuthProfile::PasswordOnly.bit();
        }
        if self.password_plus_totp.enabled {
            mask |= LocalAuthProfile::PasswordPlusTotp.bit();
        }
        if self.password_plus_security_key.enabled {
            mask |= LocalAuthProfile::PasswordPlusSecurityKey.bit();
        }
        if self.passkey_uv.enabled {
            mask |= LocalAuthProfile::PasskeyUv.bit();
        }
        if self.attested_hardware_key.enabled {
            mask |= LocalAuthProfile::AttestedHardwareKey.bit();
        }
        mask
    }

    /// True when the policy actively enforces phishing-resistant local
    /// authentication (either via `require_phishing_resistant` or because every
    /// accepted local profile is phishing-resistant).
    #[must_use]
    pub fn is_phishing_resistant_active(&self) -> bool {
        is_phishing_resistant_active_mask(
            self.effective_accepted_profile_mask(),
            self.require_phishing_resistant,
        )
    }

    /// Validate all local-auth policy invariants against the Environment's
    /// advertised `acr_values_supported`.
    pub fn validate(
        &self,
        acr_values_supported: &[String],
    ) -> Result<(), LocalPolicyValidationError> {
        if self.enabled_profile_mask() == 0 {
            return Err(LocalPolicyValidationError::NoEnabledProfile);
        }
        if self.totp.digits != 6 || self.totp.period_secs != 30 || self.totp.skew_steps > 1 {
            return Err(LocalPolicyValidationError::InvalidTotpParameters);
        }
        if self.recovery_lockout.max_failed_attempts == 0
            || self.recovery_lockout.lockout_duration_secs == 0
            || !(MIN_RECOVERY_SESSION_TTL_SECS..=MAX_RECOVERY_SESSION_TTL_SECS)
                .contains(&self.recovery_lockout.recovery_session_ttl_secs)
            || self.recovery_lockout.recovery_permit_ttl_secs < MIN_RECOVERY_PERMIT_TTL_SECS
            || self.recovery_lockout.recovery_permit_ttl_secs
                > self.recovery_lockout.recovery_session_ttl_secs
        {
            return Err(LocalPolicyValidationError::InvalidRecoveryLockoutBounds);
        }
        if self.attested_hardware_key.enabled && !self.hardware.disallow_backup_eligible {
            return Err(LocalPolicyValidationError::HardwareMustDisallowBackupEligible);
        }
        if self.require_phishing_resistant {
            for profile in LocalAuthProfile::ALL {
                if self.is_profile_enabled(profile) && !profile.is_phishing_resistant() {
                    return Err(
                        LocalPolicyValidationError::PhishingResistantPolicyAllowsPhishableProfile(
                            profile,
                        ),
                    );
                }
            }
        }
        if let Some(min) = self.minimum_profile {
            if self.effective_accepted_profile_mask() == 0 {
                return Err(LocalPolicyValidationError::MinimumProfileUnsatisfiable(min));
            }
        }

        let legacy_mode = self.is_legacy_password_only_mode();
        let mut assigned: [Option<(LocalAuthProfile, &str)>; 5] = [None; 5];
        let mut assigned_len = 0usize;

        for profile in LocalAuthProfile::ALL {
            let cfg = self.profile_config(profile);
            if !cfg.enabled {
                if let Some(acr) = cfg.acr.as_deref() {
                    if !is_valid_acr_string(acr) {
                        return Err(LocalPolicyValidationError::InvalidProfileAcr {
                            profile,
                            acr: acr.to_string(),
                        });
                    }
                }
                continue;
            }
            match cfg.acr.as_deref() {
                None => {
                    if !legacy_mode {
                        return Err(LocalPolicyValidationError::MissingProfileAcr(profile));
                    }
                }
                Some(raw_acr) => {
                    let acr = if legacy_mode && profile == LocalAuthProfile::PasswordOnly {
                        let Some(trimmed) = normalized_non_empty_acr(raw_acr) else {
                            return Err(LocalPolicyValidationError::InvalidProfileAcr {
                                profile,
                                acr: raw_acr.to_string(),
                            });
                        };
                        trimmed
                    } else {
                        if !is_valid_acr_string(raw_acr) {
                            return Err(LocalPolicyValidationError::InvalidProfileAcr {
                                profile,
                                acr: raw_acr.to_string(),
                            });
                        }
                        raw_acr
                    };
                    for entry in &assigned[..assigned_len] {
                        if let Some((first, existing)) = *entry {
                            if existing == acr {
                                return Err(LocalPolicyValidationError::DuplicateProfileAcr {
                                    first,
                                    second: profile,
                                    acr: acr.to_string(),
                                });
                            }
                        }
                    }
                    let requires_supported_entry = !legacy_mode || !acr_values_supported.is_empty();
                    if requires_supported_entry
                        && !acr_values_supported
                            .iter()
                            .any(|supported| supported.trim() == acr)
                    {
                        return Err(LocalPolicyValidationError::UnadvertisedProfileAcr {
                            profile,
                            acr: acr.to_string(),
                        });
                    }
                    assigned[assigned_len] = Some((profile, acr));
                    assigned_len += 1;
                }
            }
        }

        Ok(())
    }

    /// True when enabled profile ACR mappings are strictly injective (no two
    /// enabled profiles share the same ACR string).
    #[must_use]
    pub fn has_injective_acr_mapping(&self) -> bool {
        if self.is_legacy_password_only_mode() {
            return self
                .password_only
                .acr
                .as_deref()
                .is_none_or(|raw| normalized_non_empty_acr(raw).is_some());
        }
        let mut seen: [&str; 5] = [""; 5];
        let mut count = 0usize;
        for profile in LocalAuthProfile::ALL {
            let cfg = self.profile_config(profile);
            if !cfg.enabled {
                continue;
            }
            if let Some(acr) = cfg.acr.as_deref() {
                if !is_valid_acr_string(acr) {
                    return false;
                }
                if seen[..count].contains(&acr) {
                    return false;
                }
                seen[count] = acr;
                count += 1;
            }
        }
        true
    }

    /// Resolve a unique enabled local profile for an ACR string. Fails closed
    /// (`None`) if the policy has duplicate ACR assignments or no enabled
    /// profile maps to `acr`.
    #[must_use]
    pub fn profile_for_acr(&self, acr: &str) -> Option<LocalAuthProfile> {
        if self.is_legacy_password_only_mode() {
            let target = normalized_non_empty_acr(acr)?;
            return (self.acr_for_profile(LocalAuthProfile::PasswordOnly) == Some(target))
                .then_some(LocalAuthProfile::PasswordOnly);
        }
        if !is_valid_acr_string(acr) || !self.has_injective_acr_mapping() {
            return None;
        }
        for profile in LocalAuthProfile::ALL {
            let cfg = self.profile_config(profile);
            if cfg.enabled && cfg.acr.as_deref() == Some(acr) {
                return Some(profile);
            }
        }
        None
    }

    /// Return the configured ACR string for an enabled profile, failing closed
    /// (`None`) if the profile is disabled or mappings are non-injective.
    #[must_use]
    pub fn acr_for_profile(&self, profile: LocalAuthProfile) -> Option<&str> {
        if self.is_legacy_password_only_mode() {
            return (profile == LocalAuthProfile::PasswordOnly)
                .then_some(self.password_only.acr.as_deref())
                .flatten()
                .and_then(normalized_non_empty_acr);
        }
        if !self.has_injective_acr_mapping() {
            return None;
        }
        let cfg = self.profile_config(profile);
        cfg.enabled
            .then_some(cfg.acr.as_deref())
            .flatten()
            .filter(|acr| is_valid_acr_string(acr))
    }

    /// Evaluate whether a **local** session carrying `achieved_acr` satisfies
    /// `required_acr` under this Environment's fixed-rank partial order.
    ///
    /// - For pure legacy single-ACR password-only Environments (no extended
    ///   profiles, no `minimum_profile`, and `!require_phishing_resistant`),
    ///   reduces identically to trimmed non-empty exact string comparison.
    /// - Otherwise, both `achieved_acr` and `required_acr` must resolve
    ///   uniquely to enabled local profiles, and the achieved profile must
    ///   dominate the required profile while meeting the Environment's
    ///   `require_phishing_resistant` and `minimum_profile` invariants.
    /// - Callers MUST NOT invoke this for federated / upstream sessions; those
    ///   remain separately attributable and exact-match only.
    #[must_use]
    pub fn acr_satisfies(&self, achieved_acr: &str, required_acr: &str) -> bool {
        if self.enabled_profile_mask() == 0 {
            return false;
        }
        if self.is_legacy_password_only_mode() {
            let (Some(achieved), Some(required)) = (
                normalized_non_empty_acr(achieved_acr),
                normalized_non_empty_acr(required_acr),
            ) else {
                return false;
            };
            return achieved == required;
        }
        if !is_valid_acr_string(achieved_acr) || !is_valid_acr_string(required_acr) {
            return false;
        }
        let (Some(achieved), Some(required)) = (
            self.profile_for_acr(achieved_acr),
            self.profile_for_acr(required_acr),
        ) else {
            return false;
        };
        if !achieved.satisfies_requirement(
            required,
            self.require_phishing_resistant,
            self.passkey.multifactor_eligible,
        ) {
            return false;
        }
        self.minimum_profile
            .is_none_or(|min| achieved.dominates(min, self.passkey.multifactor_eligible))
    }

    /// Evaluate whether an existing **local** browser session with typed
    /// credential provenance (`achieved_profile`) and recorded `session_acr`
    /// satisfies both the Environment's active local assurance policy and any
    /// optional `required_acr`.
    ///
    /// - In pure legacy single-ACR password-only mode, requires
    ///   `achieved_profile == LocalAuthProfile::PasswordOnly` and preserves
    ///   exact pre-#579 behavior (`required_acr == None` returns `true`;
    ///   `Some(req)` checks trimmed string equality against `session_acr`).
    /// - Otherwise, verifies BOTH that `achieved_profile` currently resolves to
    ///   `expected_acr` under [`Self::evaluate_achieved_acr`] AND that the
    ///   session's stored `session_acr` still matches `expected_acr`. Renaming,
    ///   retiring, or reassigning an ACR string (whether directly after #315
    ///   approval or across multi-step `P0 -> P1 -> P2` retire-and-reuse
    ///   sequences) therefore rejects stale sessions instead of reinterpreting
    ///   `session_acr` as a stronger profile.
    /// - Callers MUST NOT invoke this for federated / upstream sessions.
    #[must_use]
    pub fn local_bound_session_satisfies(
        &self,
        achieved_profile: LocalAuthProfile,
        session_acr: Option<&str>,
        required_acr: Option<&str>,
    ) -> bool {
        let achieved = session_acr.and_then(normalized_non_empty_acr);
        let required = required_acr.and_then(normalized_non_empty_acr);
        if self.is_legacy_password_only_mode() {
            if achieved_profile != LocalAuthProfile::PasswordOnly {
                return false;
            }
            return match required {
                None => true,
                Some(req) => achieved == Some(req),
            };
        }
        let Ok(expected_acr) = self.evaluate_achieved_acr(achieved_profile, required) else {
            return false;
        };
        achieved == expected_acr
    }

    /// Evaluate whether an unbound ACR-only **local** session fixture carrying
    /// `achieved_acr` (without typed `LocalCredentialAuthority` provenance)
    /// satisfies the Environment's active local assurance policy and any
    /// optional `required_acr`.
    ///
    /// Production browser sessions carry `LocalCredentialAuthority` (`v1`
    /// `PasswordOnly` today; `v2` five-profile authority in #580) and MUST use
    /// [`Self::local_bound_session_satisfies`] so retired/reused ACR strings
    /// are never reinterpreted across policy transitions.
    ///
    /// - In pure legacy password-only mode, preserves exact pre-#579 behavior
    ///   (`required_acr == None` returns `true`; `Some(req)` checks equality).
    /// - Whenever extended profiles, `minimum_profile`,
    ///   `require_phishing_resistant`, or `password_only` disablement is
    ///   active, `required_acr == None` still enforces the Environment's
    ///   effective minimum guarantee so existing weaker sessions must step up.
    /// - Callers MUST NOT invoke this for federated / upstream sessions.
    #[must_use]
    pub fn local_session_satisfies(
        &self,
        achieved_acr: Option<&str>,
        required_acr: Option<&str>,
    ) -> bool {
        let achieved = achieved_acr.and_then(normalized_non_empty_acr);
        let required = required_acr.and_then(normalized_non_empty_acr);
        if self.is_legacy_password_only_mode() {
            return match required {
                None => true,
                Some(req) => achieved == Some(req),
            };
        }
        let Some(ach) = achieved else {
            return false;
        };
        let Some(achieved_profile) = self.profile_for_acr(ach) else {
            return false;
        };
        self.evaluate_achieved_acr(achieved_profile, required)
            .is_ok()
    }

    /// Resolve the ACR to record on a newly established **local** session for
    /// `achieved_profile`, checking optional `requested_acr`.
    ///
    /// Always returns the **actually achieved** ACR string (OIDC Core §2),
    /// never downgrading or fabricating a weaker `requested_acr`.
    pub fn evaluate_achieved_acr(
        &self,
        achieved_profile: LocalAuthProfile,
        requested_acr: Option<&str>,
    ) -> Result<Option<&str>, LocalAcrError> {
        if !self.is_profile_enabled(achieved_profile) {
            return Err(LocalAcrError::ProfileDisabled);
        }
        if !profile_satisfies_active_policy(
            achieved_profile,
            self.enabled_profile_mask(),
            self.minimum_profile,
            self.require_phishing_resistant,
            self.passkey.multifactor_eligible,
        ) {
            return Err(LocalAcrError::PolicyNotSatisfied);
        }
        if !self.has_injective_acr_mapping() {
            return Err(LocalAcrError::PolicyNotSatisfied);
        }
        let achieved_acr = self.acr_for_profile(achieved_profile);
        if !self.is_legacy_password_only_mode() && achieved_acr.is_none() {
            return Err(LocalAcrError::MissingProfileAcr);
        }
        match requested_acr {
            Some(requested) => {
                let Some(achieved) = achieved_acr else {
                    return Err(LocalAcrError::RequestedAcrNotSatisfied);
                };
                if self.acr_satisfies(achieved, requested) {
                    Ok(Some(achieved))
                } else {
                    Err(LocalAcrError::RequestedAcrNotSatisfied)
                }
            }
            None => Ok(achieved_acr),
        }
    }
}

/// Allocation-free snapshot of the scalar and equivalence-class ACR-slot
/// policy dimensions used by [`is_policy_relaxation`] and verified
/// symbolically by Kani.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyRelaxationSnapshot {
    pub enabled_mask: u8,
    /// Canonical equivalence-class slot IDs for `LocalAuthProfile::ALL` ACR
    /// strings across an `(old, new)` policy comparison (`0..10`).
    pub acr_slots: [Option<u8>; 5],
    pub minimum_profile: Option<LocalAuthProfile>,
    pub require_phishing_resistant: bool,
    pub totp_allow_sha1: bool,
    pub totp_skew_steps: u8,
    pub passkey_multifactor_eligible: bool,
    pub passkey_disallow_backup_eligible: bool,
    pub hardware_disallow_backup_eligible: bool,
    pub max_failed_attempts: u32,
    pub lockout_duration_secs: u64,
    pub recovery_permit_ttl_secs: u64,
    pub recovery_session_ttl_secs: u64,
}

fn intern_acr_slot<'a>(
    interned: &mut [&'a str; 10],
    len: &mut usize,
    raw: Option<&'a str>,
) -> Option<u8> {
    let trimmed = raw.and_then(normalized_non_empty_acr)?;
    let mut k = 0usize;
    while k < *len {
        if interned[k] == trimmed {
            return Some(k as u8);
        }
        k += 1;
    }
    let id = *len;
    interned[id] = trimmed;
    *len += 1;
    Some(id as u8)
}

impl PolicyRelaxationSnapshot {
    const fn from_policy_with_slots(policy: &LocalAuthPolicy, acr_slots: [Option<u8>; 5]) -> Self {
        Self {
            enabled_mask: policy.enabled_profile_mask(),
            acr_slots,
            minimum_profile: policy.minimum_profile,
            require_phishing_resistant: policy.require_phishing_resistant,
            totp_allow_sha1: policy.totp.allow_sha1_compatibility,
            totp_skew_steps: policy.totp.skew_steps,
            passkey_multifactor_eligible: policy.passkey.multifactor_eligible,
            passkey_disallow_backup_eligible: policy.passkey.disallow_backup_eligible,
            hardware_disallow_backup_eligible: policy.hardware.disallow_backup_eligible,
            max_failed_attempts: policy.recovery_lockout.max_failed_attempts,
            lockout_duration_secs: policy.recovery_lockout.lockout_duration_secs,
            recovery_permit_ttl_secs: policy.recovery_lockout.recovery_permit_ttl_secs,
            recovery_session_ttl_secs: policy.recovery_lockout.recovery_session_ttl_secs,
        }
    }

    #[must_use]
    pub fn from_policy(policy: &LocalAuthPolicy) -> Self {
        let mut interned = [""; 10];
        let mut len = 0usize;
        let mut slots = [None; 5];
        for (idx, profile) in LocalAuthProfile::ALL.into_iter().enumerate() {
            slots[idx] = intern_acr_slot(
                &mut interned,
                &mut len,
                policy.profile_config(profile).acr.as_deref(),
            );
        }
        Self::from_policy_with_slots(policy, slots)
    }

    /// Intern ACR strings across `(old_policy, new_policy)` into shared
    /// canonical slot IDs (`0..10`) without heap allocation so ACR swaps and
    /// reassignments reduce to pure scalar slot comparisons.
    #[must_use]
    pub fn from_policy_pair(
        old_policy: &LocalAuthPolicy,
        new_policy: &LocalAuthPolicy,
    ) -> (Self, Self) {
        let mut interned = [""; 10];
        let mut len = 0usize;
        let mut old_slots = [None; 5];
        let mut new_slots = [None; 5];
        for (idx, profile) in LocalAuthProfile::ALL.into_iter().enumerate() {
            old_slots[idx] = intern_acr_slot(
                &mut interned,
                &mut len,
                old_policy.profile_config(profile).acr.as_deref(),
            );
        }
        for (idx, profile) in LocalAuthProfile::ALL.into_iter().enumerate() {
            new_slots[idx] = intern_acr_slot(
                &mut interned,
                &mut len,
                new_policy.profile_config(profile).acr.as_deref(),
            );
        }
        (
            Self::from_policy_with_slots(old_policy, old_slots),
            Self::from_policy_with_slots(new_policy, new_slots),
        )
    }
}

#[must_use]
pub const fn has_injective_enabled_acr_slots(enabled_mask: u8, acr_slots: [Option<u8>; 5]) -> bool {
    let mut i = 0usize;
    while i < LocalAuthProfile::ALL.len() {
        let p_i = LocalAuthProfile::ALL[i];
        if (enabled_mask & p_i.bit()) != 0 {
            if let Some(slot_i) = acr_slots[i] {
                let mut j = i + 1;
                while j < LocalAuthProfile::ALL.len() {
                    let p_j = LocalAuthProfile::ALL[j];
                    if (enabled_mask & p_j.bit()) != 0 {
                        if let Some(slot_j) = acr_slots[j] {
                            if slot_i == slot_j {
                                return false;
                            }
                        }
                    }
                    j += 1;
                }
            }
        }
        i += 1;
    }
    true
}

const fn opt_u8_eq(lhs: Option<u8>, rhs: Option<u8>) -> bool {
    matches!((lhs, rhs), (None, None)) || matches!((lhs, rhs), (Some(x), Some(y)) if x == y)
}

const fn opt_profile_eq(lhs: Option<LocalAuthProfile>, rhs: Option<LocalAuthProfile>) -> bool {
    matches!(
        (lhs, rhs),
        (None, None)
            | (
                Some(LocalAuthProfile::PasswordOnly),
                Some(LocalAuthProfile::PasswordOnly)
            )
            | (
                Some(LocalAuthProfile::PasswordPlusTotp),
                Some(LocalAuthProfile::PasswordPlusTotp)
            )
            | (
                Some(LocalAuthProfile::PasswordPlusSecurityKey),
                Some(LocalAuthProfile::PasswordPlusSecurityKey)
            )
            | (
                Some(LocalAuthProfile::PasskeyUv),
                Some(LocalAuthProfile::PasskeyUv)
            )
            | (
                Some(LocalAuthProfile::AttestedHardwareKey),
                Some(LocalAuthProfile::AttestedHardwareKey)
            )
    )
}

const fn snapshot_eq(a: PolicyRelaxationSnapshot, b: PolicyRelaxationSnapshot) -> bool {
    a.enabled_mask == b.enabled_mask
        && opt_u8_eq(a.acr_slots[0], b.acr_slots[0])
        && opt_u8_eq(a.acr_slots[1], b.acr_slots[1])
        && opt_u8_eq(a.acr_slots[2], b.acr_slots[2])
        && opt_u8_eq(a.acr_slots[3], b.acr_slots[3])
        && opt_u8_eq(a.acr_slots[4], b.acr_slots[4])
        && opt_profile_eq(a.minimum_profile, b.minimum_profile)
        && a.require_phishing_resistant == b.require_phishing_resistant
        && a.totp_allow_sha1 == b.totp_allow_sha1
        && a.totp_skew_steps == b.totp_skew_steps
        && a.passkey_multifactor_eligible == b.passkey_multifactor_eligible
        && a.passkey_disallow_backup_eligible == b.passkey_disallow_backup_eligible
        && a.hardware_disallow_backup_eligible == b.hardware_disallow_backup_eligible
        && a.max_failed_attempts == b.max_failed_attempts
        && a.lockout_duration_secs == b.lockout_duration_secs
        && a.recovery_permit_ttl_secs == b.recovery_permit_ttl_secs
        && a.recovery_session_ttl_secs == b.recovery_session_ttl_secs
}

/// True when `new` has non-injective enabled ACR slots, when an enabled
/// profile's existing non-empty ACR token is renamed or cleared while that
/// profile remains enabled in `new`, or when an ACR token bound to `p_old` in
/// `old` is reassigned in `new` to any different enabled profile
/// `p_new != p_old` (unless `p_old` was disabled in `old` and `p_new` already
/// owned that exact slot as an enabled profile in `old`).
///
/// Note: `is_policy_relaxation` is a single-step `(old, new)` policy-diff
/// classifier for #315 admin step-up gating; preventing existing sessions from
/// being upgraded across `#315`-approved reassignments or multi-step
/// disable-then-reuse sequences is enforced at session verification time by
/// [`LocalAuthPolicy::local_bound_session_satisfies`] (and #580's typed v2
/// session authority).
#[must_use]
pub const fn is_acr_slot_relaxation(
    old: PolicyRelaxationSnapshot,
    new: PolicyRelaxationSnapshot,
) -> bool {
    if !has_injective_enabled_acr_slots(new.enabled_mask, new.acr_slots) {
        return true;
    }

    let mut i = 0usize;
    while i < LocalAuthProfile::ALL.len() {
        if let Some(slot) = old.acr_slots[i] {
            let p_old = LocalAuthProfile::ALL[i];
            let p_old_enabled = (old.enabled_mask & p_old.bit()) != 0;
            if p_old_enabled
                && (new.enabled_mask & p_old.bit()) != 0
                && !opt_u8_eq(new.acr_slots[i], Some(slot))
            {
                return true;
            }
            let mut j = 0usize;
            while j < LocalAuthProfile::ALL.len() {
                let p_new = LocalAuthProfile::ALL[j];
                let p_new_enabled = (new.enabled_mask & p_new.bit()) != 0;
                if i != j && p_new_enabled && matches!(new.acr_slots[j], Some(s) if s == slot) {
                    let p_new_already_owned_in_old = !p_old_enabled
                        && (old.enabled_mask & p_new.bit()) != 0
                        && matches!(old.acr_slots[j], Some(s) if s == slot);
                    if !p_new_already_owned_in_old {
                        return true;
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }
    false
}

#[must_use]
pub const fn profile_satisfies_active_policy(
    achieved: LocalAuthProfile,
    enabled_mask: u8,
    minimum_profile: Option<LocalAuthProfile>,
    require_phishing_resistant: bool,
    passkey_multifactor_eligible: bool,
) -> bool {
    let is_enabled = (enabled_mask & achieved.bit()) != 0;
    let pr_ok = !require_phishing_resistant || achieved.is_phishing_resistant();
    let min_ok = match minimum_profile {
        None => true,
        Some(min) => achieved.dominates(min, passkey_multifactor_eligible),
    };
    is_enabled && pr_ok && min_ok
}

#[must_use]
pub const fn effective_accepted_mask(
    enabled_mask: u8,
    minimum_profile: Option<LocalAuthProfile>,
    require_phishing_resistant: bool,
    passkey_multifactor_eligible: bool,
) -> u8 {
    let mut accepted = 0u8;
    let mut idx = 0usize;
    while idx < LocalAuthProfile::ALL.len() {
        let profile = LocalAuthProfile::ALL[idx];
        if profile_satisfies_active_policy(
            profile,
            enabled_mask,
            minimum_profile,
            require_phishing_resistant,
            passkey_multifactor_eligible,
        ) {
            accepted |= profile.bit();
        }
        idx += 1;
    }
    accepted
}

/// Minimal members of an accepted set under its own policy's MFA mode.
///
/// Fix this set before comparing another mode: a formerly stronger accepted
/// passkey must not mask a loss of the old effective TOTP floor by matching
/// itself reflexively after its MFA eligibility is removed.
#[must_use]
pub const fn minimal_accepted_mask(accepted_mask: u8, passkey_multifactor_eligible: bool) -> u8 {
    let mut minimal = 0u8;
    let mut i = 0usize;
    while i < LocalAuthProfile::ALL.len() {
        let candidate = LocalAuthProfile::ALL[i];
        if (accepted_mask & candidate.bit()) != 0 {
            let mut has_weaker = false;
            let mut j = 0usize;
            while j < LocalAuthProfile::ALL.len() {
                let other = LocalAuthProfile::ALL[j];
                if (accepted_mask & other.bit()) != 0
                    && candidate.strictly_dominates(other, passkey_multifactor_eligible)
                {
                    has_weaker = true;
                }
                j += 1;
            }
            if !has_weaker {
                minimal |= candidate.bit();
            }
        }
        i += 1;
    }
    minimal
}

const PHISHABLE_MASK: u8 =
    LocalAuthProfile::PasswordOnly.bit() | LocalAuthProfile::PasswordPlusTotp.bit();

#[must_use]
pub const fn is_phishing_resistant_active_mask(
    accepted_mask: u8,
    require_phishing_resistant: bool,
) -> bool {
    require_phishing_resistant || (accepted_mask != 0 && (accepted_mask & PHISHABLE_MASK) == 0)
}

/// Pure scalar relaxation check (verified exhaustively in Kani).
///
/// Note: `acknowledge_no_recovery_path` is intentionally excluded because it is
/// an explicit audited opt-in enabling initial MFA rollout before #315 exists.
#[must_use]
pub const fn is_scalar_policy_relaxation(
    old: PolicyRelaxationSnapshot,
    new: PolicyRelaxationSnapshot,
) -> bool {
    if snapshot_eq(old, new) {
        return false;
    }

    if old.require_phishing_resistant && !new.require_phishing_resistant {
        return true;
    }

    // Cross-mode comparisons (`old.passkey_multifactor_eligible !=
    // new.passkey_multifactor_eligible`) may count `PasskeyUv >=
    // PasswordPlusTotp` only when multifactor eligibility holds in BOTH `old`
    // and `new`; otherwise changing `minimum_profile: PasswordPlusTotp ->
    // PasskeyUv` while turning `multifactor_eligible: true -> false` would drop
    // the MFA guarantee undetected.
    let both_mfa = old.passkey_multifactor_eligible && new.passkey_multifactor_eligible;

    let old_accepted = effective_accepted_mask(
        old.enabled_mask,
        old.minimum_profile,
        old.require_phishing_resistant,
        old.passkey_multifactor_eligible,
    );
    let new_accepted = effective_accepted_mask(
        new.enabled_mask,
        new.minimum_profile,
        new.require_phishing_resistant,
        new.passkey_multifactor_eligible,
    );

    if let Some(old_min) = old.minimum_profile {
        if old_accepted == 0 || new_accepted == 0 {
            match new.minimum_profile {
                None => return true,
                Some(new_min) => {
                    if !new_min.dominates(old_min, both_mfa) {
                        return true;
                    }
                }
            }
        } else {
            // Compare effective accepted profiles before flagging minimum_profile
            // removal or replacement so strict tightening (e.g. disabling weaker
            // profiles while clearing a redundant minimum_profile) returns false,
            // while still preserving old_min across both MFA modes.
            let mut i = 0usize;
            while i < LocalAuthProfile::ALL.len() {
                let candidate = LocalAuthProfile::ALL[i];
                if (new_accepted & candidate.bit()) != 0 && !candidate.dominates(old_min, both_mfa)
                {
                    return true;
                }
                i += 1;
            }
        }
    }

    // Preserve guarantees common to every old accepted ceremony, including
    // MFA carried by a passkey whose profile tag does not change. Reflexive
    // profile dominance alone cannot express a loss of that conditional bit.
    let old_guarantees_mfa = old_accepted != 0
        && (old_accepted & LocalAuthProfile::PasswordOnly.bit()) == 0
        && (old.passkey_multifactor_eligible
            || (old_accepted & LocalAuthProfile::PasskeyUv.bit()) == 0);
    let new_permits_non_mfa = (new_accepted & LocalAuthProfile::PasswordOnly.bit()) != 0
        || (!new.passkey_multifactor_eligible
            && (new_accepted & LocalAuthProfile::PasskeyUv.bit()) != 0);
    if old_guarantees_mfa && new_permits_non_mfa {
        return true;
    }

    if old_accepted != 0 {
        // Preserve the old set's minimal profiles, computed in the OLD mode.
        // Comparing every old accepted profile would let a formerly MFA-eligible
        // passkey match itself after losing the effective TOTP guarantee.
        let old_minimal = minimal_accepted_mask(old_accepted, old.passkey_multifactor_eligible);
        let mut i = 0usize;
        while i < LocalAuthProfile::ALL.len() {
            let candidate = LocalAuthProfile::ALL[i];
            if (new_accepted & candidate.bit()) != 0 {
                let mut dominated_existing = false;
                let mut j = 0usize;
                while j < LocalAuthProfile::ALL.len() {
                    let prev = LocalAuthProfile::ALL[j];
                    if (old_minimal & prev.bit()) != 0 && candidate.dominates(prev, both_mfa) {
                        dominated_existing = true;
                    }
                    j += 1;
                }
                if !dominated_existing {
                    return true;
                }
            }
            i += 1;
        }

        // Under an active phishing-resistant policy, disabling phishing
        // resistance or broadening accepted factors is a relaxation. A replacement
        // is strict tightening when every added profile strictly dominates every
        // removed profile; retained profiles do not need to dominate themselves.
        if is_phishing_resistant_active_mask(old_accepted, old.require_phishing_resistant) {
            if !is_phishing_resistant_active_mask(new_accepted, new.require_phishing_resistant) {
                return true;
            }
            let added = new_accepted & !old_accepted;
            if added != 0 {
                let removed = old_accepted & !new_accepted;
                let mut all_strictly_stronger = removed != 0;
                let mut i = 0usize;
                while i < LocalAuthProfile::ALL.len() {
                    let candidate = LocalAuthProfile::ALL[i];
                    if (added & candidate.bit()) != 0 {
                        let mut j = 0usize;
                        while j < LocalAuthProfile::ALL.len() {
                            let prev = LocalAuthProfile::ALL[j];
                            if (removed & prev.bit()) != 0
                                && !candidate.strictly_dominates(prev, both_mfa)
                            {
                                all_strictly_stronger = false;
                            }
                            j += 1;
                        }
                    }
                    i += 1;
                }
                if !all_strictly_stronger {
                    return true;
                }
            }
        }
    }

    if is_acr_slot_relaxation(old, new) {
        return true;
    }

    // Legacy SHA-1 TOTP compatibility opt-in or skew-window widening weakens posture.
    if (!old.totp_allow_sha1 && new.totp_allow_sha1) || new.totp_skew_steps > old.totp_skew_steps {
        return true;
    }

    // Passkey backup-eligibility relaxation or elevating passkey_uv to MFA once
    // passkey_uv, password_plus_totp, or a PasswordPlusTotp minimum_profile was
    // already active.
    let old_passkey = (old.enabled_mask & LocalAuthProfile::PasskeyUv.bit()) != 0;
    let new_passkey = (new.enabled_mask & LocalAuthProfile::PasskeyUv.bit()) != 0;
    let old_totp = (old.enabled_mask & LocalAuthProfile::PasswordPlusTotp.bit()) != 0;
    let old_totp_minimum = matches!(
        old.minimum_profile,
        Some(LocalAuthProfile::PasswordPlusTotp)
    );
    if old_passkey
        && new_passkey
        && old.passkey_disallow_backup_eligible
        && !new.passkey_disallow_backup_eligible
    {
        return true;
    }
    if (old_passkey || old_totp || old_totp_minimum)
        && !old.passkey_multifactor_eligible
        && new.passkey_multifactor_eligible
    {
        return true;
    }

    // Hardware key backup-eligibility relaxation.
    if old.hardware_disallow_backup_eligible && !new.hardware_disallow_backup_eligible {
        return true;
    }

    // Recovery and lockout protections weakened.
    if new.max_failed_attempts > old.max_failed_attempts
        || new.lockout_duration_secs < old.lockout_duration_secs
        || new.recovery_permit_ttl_secs > old.recovery_permit_ttl_secs
        || new.recovery_session_ttl_secs > old.recovery_session_ttl_secs
    {
        return true;
    }

    false
}

/// Deterministic policy-diff relaxation classifier (consumed by #572).
///
/// Returns `true` when changing from `old_policy` to `new_policy`:
/// - lowers the effective minimum assurance (including across
///   `passkey.multifactor_eligible` mode changes), renames or clears an
///   existing ACR token on a still-enabled profile, or reassigns an existing
///   ACR token between different profiles in either direction (flagging single-step
///   ACR meaning changes for #315 gating, while
///   [`LocalAuthPolicy::local_bound_session_satisfies`] and #580 prevent
///   existing sessions from being reinterpreted across approved or multi-step
///   policy transitions),
/// - introduces duplicate enabled ACR mappings (fail-closed),
/// - broadens accepted factors under an active phishing-resistant policy,
/// - relaxes `disallow_backup_eligible`, TOTP SHA-1 compatibility / skew window,
///   or AAGUID allow/deny restrictions, or
/// - weakens recovery/lockout protections.
///
/// Returns `false` for initial enablement from the disabled default or strict
/// policy tightening. Pinned trust-anchor addition/replacement is classified
/// separately as trust-root management requiring #315.
#[must_use]
pub fn is_policy_relaxation(old_policy: &LocalAuthPolicy, new_policy: &LocalAuthPolicy) -> bool {
    if old_policy == new_policy {
        return false;
    }
    if !new_policy.has_injective_acr_mapping() {
        return true;
    }
    let (old_snapshot, new_snapshot) =
        PolicyRelaxationSnapshot::from_policy_pair(old_policy, new_policy);
    if is_scalar_policy_relaxation(old_snapshot, new_snapshot) {
        return true;
    }

    // Removing an explicitly denied AAGUID is always a relaxation.
    if old_policy
        .hardware
        .denied_aaguids
        .iter()
        .any(|id| !new_policy.hardware.denied_aaguids.contains(id))
    {
        return true;
    }

    // Expanding effective allowed AAGUIDs while hardware-only is already active
    // is a relaxation. Initial allowlist population on first enablement from
    // the disabled default is gated separately by trust-anchor management.
    if old_policy.attested_hardware_key.enabled
        && new_policy.attested_hardware_key.enabled
        && new_policy.hardware.allowed_aaguids.iter().any(|id| {
            !new_policy.hardware.denied_aaguids.contains(id) && !old_policy.hardware.allows(id)
        })
    {
        return true;
    }

    false
}

#[cfg(test)]
mod tests;
