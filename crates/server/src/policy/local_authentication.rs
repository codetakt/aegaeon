//! Declarative Environment `configurationDocument.policy.localAuthentication`
//! schema, validation, and `#579` [`LocalAuthPolicy`] mapping (`#572`).

use aegaeon_pure::local_auth::{
    cose::Algorithm,
    mds::Aaguid,
    policy::{
        HardwareKeyPolicy, LocalAuthPolicy, LocalAuthProfile, LocalPolicyValidationError,
        PasskeyPolicy, ProfileConfig, RecoveryLockoutPolicy, TotpPolicy,
        MAX_RECOVERY_SESSION_TTL_SECS, MIN_RECOVERY_PERMIT_TTL_SECS, MIN_RECOVERY_SESSION_TTL_SECS,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

pub const DEFAULT_PUB_KEY_CRED_PARAMS: [i32; 3] = [-7, -35, -8];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub enum LocalAuthenticationProfileName {
    PasswordOnly,
    PasswordPlusTotp,
    PasswordPlusSecurityKey,
    PasskeyUv,
    AttestedHardwareKey,
}

impl From<LocalAuthenticationProfileName> for LocalAuthProfile {
    fn from(value: LocalAuthenticationProfileName) -> Self {
        match value {
            LocalAuthenticationProfileName::PasswordOnly => Self::PasswordOnly,
            LocalAuthenticationProfileName::PasswordPlusTotp => Self::PasswordPlusTotp,
            LocalAuthenticationProfileName::PasswordPlusSecurityKey => {
                Self::PasswordPlusSecurityKey
            }
            LocalAuthenticationProfileName::PasskeyUv => Self::PasskeyUv,
            LocalAuthenticationProfileName::AttestedHardwareKey => Self::AttestedHardwareKey,
        }
    }
}

impl From<LocalAuthProfile> for LocalAuthenticationProfileName {
    fn from(value: LocalAuthProfile) -> Self {
        match value {
            LocalAuthProfile::PasswordOnly => Self::PasswordOnly,
            LocalAuthProfile::PasswordPlusTotp => Self::PasswordPlusTotp,
            LocalAuthProfile::PasswordPlusSecurityKey => Self::PasswordPlusSecurityKey,
            LocalAuthProfile::PasskeyUv => Self::PasskeyUv,
            LocalAuthProfile::AttestedHardwareKey => Self::AttestedHardwareKey,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationProfileRule {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
}

impl LocalAuthenticationProfileRule {
    const fn enabled_default_password() -> Self {
        Self {
            enabled: true,
            acr: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationProfiles {
    #[serde(default = "LocalAuthenticationProfileRule::enabled_default_password")]
    pub password_only: LocalAuthenticationProfileRule,
    #[serde(default)]
    pub password_plus_totp: LocalAuthenticationProfileRule,
    #[serde(default)]
    pub password_plus_security_key: LocalAuthenticationProfileRule,
    #[serde(default)]
    pub passkey_uv: LocalAuthenticationProfileRule,
    #[serde(default)]
    pub attested_hardware_key: LocalAuthenticationProfileRule,
}

impl Default for LocalAuthenticationProfiles {
    fn default() -> Self {
        Self {
            password_only: LocalAuthenticationProfileRule::enabled_default_password(),
            password_plus_totp: LocalAuthenticationProfileRule::default(),
            password_plus_security_key: LocalAuthenticationProfileRule::default(),
            passkey_uv: LocalAuthenticationProfileRule::default(),
            attested_hardware_key: LocalAuthenticationProfileRule::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationTotpPolicy {
    #[serde(default)]
    pub allow_sha1_compatibility: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationPasskeyPolicy {
    #[serde(default)]
    pub multifactor_eligible: bool,
    #[serde(default)]
    pub disallow_backup_eligible: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_disallow_backup_eligible: Vec<String>,
    #[serde(default)]
    pub require_minimum_two_authenticators: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationHardwarePolicy {
    #[serde(default = "default_true")]
    pub disallow_backup_eligible: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_aaguids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_aaguids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mds_trust_anchor_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestation_trust_anchor_digests: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mds_snapshot_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_mds_serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crl_digests: Vec<String>,
}

impl Default for LocalAuthenticationHardwarePolicy {
    fn default() -> Self {
        Self {
            disallow_backup_eligible: true,
            allowed_aaguids: Vec::new(),
            denied_aaguids: Vec::new(),
            mds_trust_anchor_digests: Vec::new(),
            attestation_trust_anchor_digests: Vec::new(),
            mds_snapshot_digest: None,
            minimum_mds_serial: None,
            crl_digests: Vec::new(),
        }
    }
}

const fn default_recovery_session_ttl_seconds() -> u32 {
    86_400
}
const fn default_recovery_permit_ttl_seconds() -> u32 {
    600
}
const fn default_max_failed_attempts() -> u32 {
    5
}
const fn default_lockout_duration_seconds() -> u32 {
    900
}
const fn default_per_account_pending_cap() -> u32 {
    2
}
const fn default_per_source_pending_cap() -> u32 {
    5
}
const fn default_aggregate_pending_cap() -> u32 {
    1_000
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationRecoveryPolicy {
    #[serde(default = "default_recovery_session_ttl_seconds")]
    pub recovery_session_ttl_seconds: u32,
    #[serde(default = "default_recovery_permit_ttl_seconds")]
    pub recovery_permit_ttl_seconds: u32,
    #[serde(default = "default_max_failed_attempts")]
    pub max_failed_attempts: u32,
    #[serde(default = "default_lockout_duration_seconds")]
    pub lockout_duration_seconds: u32,
    #[serde(default = "default_per_account_pending_cap")]
    pub max_pending_password_verified_per_account: u32,
    #[serde(default = "default_per_account_pending_cap")]
    pub max_pending_unauthenticated_per_account: u32,
    #[serde(default = "default_per_source_pending_cap")]
    pub max_pending_per_source: u32,
    #[serde(default = "default_aggregate_pending_cap")]
    pub max_pending_aggregate: u32,
    #[serde(default)]
    pub acknowledge_no_recovery_path: bool,
}

impl Default for LocalAuthenticationRecoveryPolicy {
    fn default() -> Self {
        Self {
            recovery_session_ttl_seconds: default_recovery_session_ttl_seconds(),
            recovery_permit_ttl_seconds: default_recovery_permit_ttl_seconds(),
            max_failed_attempts: default_max_failed_attempts(),
            lockout_duration_seconds: default_lockout_duration_seconds(),
            max_pending_password_verified_per_account: default_per_account_pending_cap(),
            max_pending_unauthenticated_per_account: default_per_account_pending_cap(),
            max_pending_per_source: default_per_source_pending_cap(),
            max_pending_aggregate: default_aggregate_pending_cap(),
            acknowledge_no_recovery_path: false,
        }
    }
}

fn default_pub_key_cred_params() -> Vec<i32> {
    DEFAULT_PUB_KEY_CRED_PARAMS.to_vec()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LocalAuthenticationPolicy {
    #[serde(default)]
    pub profiles: LocalAuthenticationProfiles,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_profile: Option<LocalAuthenticationProfileName>,
    #[serde(default)]
    pub require_phishing_resistant: bool,
    #[serde(default = "default_pub_key_cred_params")]
    pub pub_key_cred_params: Vec<i32>,
    #[serde(default)]
    pub totp: LocalAuthenticationTotpPolicy,
    #[serde(default)]
    pub passkey: LocalAuthenticationPasskeyPolicy,
    #[serde(default)]
    pub hardware: LocalAuthenticationHardwarePolicy,
    #[serde(default)]
    pub recovery: LocalAuthenticationRecoveryPolicy,
}

impl Default for LocalAuthenticationPolicy {
    fn default() -> Self {
        Self {
            profiles: LocalAuthenticationProfiles::default(),
            minimum_profile: None,
            require_phishing_resistant: false,
            pub_key_cred_params: default_pub_key_cred_params(),
            totp: LocalAuthenticationTotpPolicy::default(),
            passkey: LocalAuthenticationPasskeyPolicy::default(),
            hardware: LocalAuthenticationHardwarePolicy::default(),
            recovery: LocalAuthenticationRecoveryPolicy::default(),
        }
    }
}

pub fn parse_strict_aaguid(value: &str) -> Result<Aaguid, String> {
    let parsed = Uuid::parse_str(value)
        .map_err(|_| format!("invalid AAGUID `{value}`: must be a canonical UUID"))?;
    if parsed.is_nil() || value != parsed.hyphenated().to_string() {
        return Err(format!(
            "invalid AAGUID `{value}`: must be lowercase hyphenated non-nil UUID"
        ));
    }
    Ok(*parsed.as_bytes())
}

fn validate_aaguid_list(values: &[String], field: &str) -> Result<BTreeSet<Aaguid>, String> {
    if values.len() > 1024 {
        return Err(format!("{field} exceeds maximum 1024 entries"));
    }
    let mut set = BTreeSet::new();
    for raw in values {
        let aaguid = parse_strict_aaguid(raw)?;
        if !set.insert(aaguid) {
            return Err(format!("{field} contains duplicate AAGUID `{raw}`"));
        }
    }
    Ok(set)
}

pub fn validate_sha256_hex_digest(value: &str, field: &str) -> Result<(), String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "{field} must be a 64-character lowercase SHA-256 hex digest"
        ));
    }
    Ok(())
}

fn validate_digest_list(values: &[String], field: &str) -> Result<(), String> {
    if values.len() > 64 {
        return Err(format!("{field} exceeds maximum 64 digests"));
    }
    let mut seen = BTreeSet::new();
    for digest in values {
        validate_sha256_hex_digest(digest, field)?;
        if !seen.insert(digest.as_str()) {
            return Err(format!("{field} contains duplicate digest `{digest}`"));
        }
    }
    Ok(())
}

pub fn validate_pub_key_cred_params(params: &[i32]) -> Result<Vec<Algorithm>, String> {
    if params.is_empty() {
        return Err("localAuthentication.pubKeyCredParams must not be empty".to_string());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(params.len());
    for &cose_alg in params {
        let alg = match cose_alg {
            -7 => Algorithm::Es256,
            -35 => Algorithm::Es384,
            -8 => Algorithm::Ed25519,
            _ => return Err(format!(
                "localAuthentication.pubKeyCredParams rejects unsupported COSE algorithm `{cose_alg}`; only -7 (ES256), -35 (ES384), and -8 (EdDSA) are permitted"
            )),
        };
        if !seen.insert(cose_alg) {
            return Err(format!(
                "localAuthentication.pubKeyCredParams contains duplicate COSE algorithm `{cose_alg}`"
            ));
        }
        out.push(alg);
    }
    Ok(out)
}

fn validate_role_overrides(roles: &[String]) -> Result<(), String> {
    if roles.len() > 128 {
        return Err(
            "localAuthentication.passkey.roleDisallowBackupEligible exceeds maximum 128 roles"
                .to_string(),
        );
    }
    let mut seen = BTreeSet::new();
    for role in roles {
        if role.is_empty()
            || role.len() > 128
            || role.trim() != role
            || role.chars().any(char::is_control)
        {
            return Err(
                "localAuthentication.passkey.roleDisallowBackupEligible entries must be trimmed non-empty role names without control characters".to_string(),
            );
        }
        if !seen.insert(role.as_str()) {
            return Err(format!(
                "localAuthentication.passkey.roleDisallowBackupEligible contains duplicate role `{role}`"
            ));
        }
    }
    Ok(())
}

fn validate_recovery_bounds(recovery: &LocalAuthenticationRecoveryPolicy) -> Result<(), String> {
    let session_ttl = u64::from(recovery.recovery_session_ttl_seconds);
    let permit_ttl = u64::from(recovery.recovery_permit_ttl_seconds);
    if !(MIN_RECOVERY_SESSION_TTL_SECS..=MAX_RECOVERY_SESSION_TTL_SECS).contains(&session_ttl) {
        return Err(format!(
            "localAuthentication.recovery.recoverySessionTtlSeconds must be between {MIN_RECOVERY_SESSION_TTL_SECS} and {MAX_RECOVERY_SESSION_TTL_SECS}"
        ));
    }
    if permit_ttl < MIN_RECOVERY_PERMIT_TTL_SECS || permit_ttl > session_ttl {
        return Err(format!(
            "localAuthentication.recovery.recoveryPermitTtlSeconds must be between {MIN_RECOVERY_PERMIT_TTL_SECS} and recoverySessionTtlSeconds ({session_ttl})"
        ));
    }
    if !(1..=20).contains(&recovery.max_failed_attempts) {
        return Err("localAuthentication.recovery.maxFailedAttempts must be in 1..=20".to_string());
    }
    if !(60..=86_400).contains(&recovery.lockout_duration_seconds) {
        return Err(
            "localAuthentication.recovery.lockoutDurationSeconds must be in 60..=86400".to_string(),
        );
    }
    if !(1..=10).contains(&recovery.max_pending_password_verified_per_account)
        || !(1..=10).contains(&recovery.max_pending_unauthenticated_per_account)
    {
        return Err(
            "localAuthentication.recovery per-account pending request caps must be in 1..=10"
                .to_string(),
        );
    }
    if !(1..=100).contains(&recovery.max_pending_per_source) {
        return Err(
            "localAuthentication.recovery.maxPendingPerSource must be in 1..=100".to_string(),
        );
    }
    let min_aggregate = recovery.max_pending_per_source.max(
        recovery
            .max_pending_password_verified_per_account
            .saturating_add(recovery.max_pending_unauthenticated_per_account),
    );
    if !(min_aggregate..=100_000).contains(&recovery.max_pending_aggregate) {
        return Err(
            "localAuthentication.recovery.maxPendingAggregate must be in max(perSource, perAccountSum)..=100000"
                .to_string(),
        );
    }
    Ok(())
}

fn format_pure_validation_error(err: &LocalPolicyValidationError) -> String {
    match err {
        LocalPolicyValidationError::NoEnabledProfile => {
            "localAuthentication must enable at least one local profile".to_string()
        }
        LocalPolicyValidationError::InvalidTotpParameters => {
            "localAuthentication.totp parameters are invalid".to_string()
        }
        LocalPolicyValidationError::InvalidRecoveryLockoutBounds => {
            "localAuthentication.recovery bounds are invalid".to_string()
        }
        LocalPolicyValidationError::HardwareMustDisallowBackupEligible => {
            "localAuthentication.hardware.disallowBackupEligible must be true".to_string()
        }
        LocalPolicyValidationError::PhishingResistantPolicyAllowsPhishableProfile(profile) => {
            format!(
                "localAuthentication.requirePhishingResistant rejects enabled phishable profile `{profile:?}`"
            )
        }
        LocalPolicyValidationError::MinimumProfileUnsatisfiable(profile) => {
            format!(
                "localAuthentication.minimumProfile `{profile:?}` is not satisfied by any enabled profile"
            )
        }
        LocalPolicyValidationError::MissingProfileAcr(profile) => {
            format!(
                "enabled localAuthentication profile `{profile:?}` must configure a non-empty ACR"
            )
        }
        LocalPolicyValidationError::InvalidProfileAcr { profile, acr } => {
            format!("localAuthentication profile `{profile:?}` has invalid ACR `{acr}`")
        }
        LocalPolicyValidationError::DuplicateProfileAcr { first, second, acr } => {
            format!(
                "localAuthentication profiles `{first:?}` and `{second:?}` cannot share ACR `{acr}`"
            )
        }
        LocalPolicyValidationError::UnadvertisedProfileAcr { profile, acr } => {
            format!(
                "localAuthentication profile `{profile:?}` ACR `{acr}` must appear in policy.acrValuesSupported"
            )
        }
    }
}

impl LocalAuthenticationPolicy {
    pub fn to_pure_policy(
        &self,
        fallback_password_acr: Option<&str>,
    ) -> Result<LocalAuthPolicy, String> {
        let allowed_aaguids =
            validate_aaguid_list(&self.hardware.allowed_aaguids, "hardware.allowedAaguids")?;
        let denied_aaguids =
            validate_aaguid_list(&self.hardware.denied_aaguids, "hardware.deniedAaguids")?;
        let password_acr = self
            .profiles
            .password_only
            .acr
            .clone()
            .or_else(|| fallback_password_acr.map(str::to_string));

        Ok(LocalAuthPolicy {
            password_only: ProfileConfig {
                enabled: self.profiles.password_only.enabled,
                acr: password_acr,
            },
            password_plus_totp: ProfileConfig {
                enabled: self.profiles.password_plus_totp.enabled,
                acr: self.profiles.password_plus_totp.acr.clone(),
            },
            password_plus_security_key: ProfileConfig {
                enabled: self.profiles.password_plus_security_key.enabled,
                acr: self.profiles.password_plus_security_key.acr.clone(),
            },
            passkey_uv: ProfileConfig {
                enabled: self.profiles.passkey_uv.enabled,
                acr: self.profiles.passkey_uv.acr.clone(),
            },
            attested_hardware_key: ProfileConfig {
                enabled: self.profiles.attested_hardware_key.enabled,
                acr: self.profiles.attested_hardware_key.acr.clone(),
            },
            minimum_profile: self.minimum_profile.map(LocalAuthProfile::from),
            require_phishing_resistant: self.require_phishing_resistant,
            totp: TotpPolicy {
                allow_sha1_compatibility: self.totp.allow_sha1_compatibility,
                ..TotpPolicy::default()
            },
            passkey: PasskeyPolicy {
                multifactor_eligible: self.passkey.multifactor_eligible,
                disallow_backup_eligible: self.passkey.disallow_backup_eligible,
            },
            hardware: HardwareKeyPolicy {
                allowed_aaguids,
                denied_aaguids,
                disallow_backup_eligible: self.hardware.disallow_backup_eligible,
            },
            recovery_lockout: RecoveryLockoutPolicy {
                max_failed_attempts: self.recovery.max_failed_attempts,
                lockout_duration_secs: u64::from(self.recovery.lockout_duration_seconds),
                recovery_permit_ttl_secs: u64::from(self.recovery.recovery_permit_ttl_seconds),
                recovery_session_ttl_secs: u64::from(self.recovery.recovery_session_ttl_seconds),
                acknowledge_no_recovery_path: self.recovery.acknowledge_no_recovery_path,
            },
        })
    }

    pub fn validate(
        &self,
        acr_values_supported: &[String],
        local_password_acr: Option<&str>,
    ) -> Result<LocalAuthPolicy, String> {
        // PostgreSQL renders jsonb::text with spaces after separators.
        // Counting punctuation inside strings as well gives a conservative
        // upper bound for this closed schema (strings, booleans and integers).
        let encoded = serde_json::to_vec(self).map_err(|_| "Invalid localAuthentication")?;
        let spacing = encoded
            .iter()
            .filter(|&&b| matches!(b, b',' | b':'))
            .count();
        if encoded.len().saturating_add(spacing) > 65_536 {
            return Err("localAuthentication exceeds the 64 KiB storage budget".into());
        }
        let _ = validate_pub_key_cred_params(&self.pub_key_cred_params)?;
        validate_role_overrides(&self.passkey.role_disallow_backup_eligible)?;
        validate_recovery_bounds(&self.recovery)?;
        validate_digest_list(
            &self.hardware.mds_trust_anchor_digests,
            "localAuthentication.hardware.mdsTrustAnchorDigests",
        )?;
        validate_digest_list(
            &self.hardware.attestation_trust_anchor_digests,
            "localAuthentication.hardware.attestationTrustAnchorDigests",
        )?;
        validate_digest_list(
            &self.hardware.crl_digests,
            "localAuthentication.hardware.crlDigests",
        )?;
        if let Some(digest) = &self.hardware.mds_snapshot_digest {
            validate_sha256_hex_digest(digest, "localAuthentication.hardware.mdsSnapshotDigest")?;
        }
        if self.hardware.minimum_mds_serial == Some(0) {
            return Err(
                "localAuthentication.hardware.minimumMdsSerial must be >= 1 when set".to_string(),
            );
        }
        if self.profiles.password_only.enabled {
            if let (Some(explicit), Some(legacy)) = (
                self.profiles
                    .password_only
                    .acr
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                local_password_acr.map(str::trim).filter(|s| !s.is_empty()),
            ) {
                if explicit != legacy {
                    return Err(
                        "localAuthentication.profiles.passwordOnly.acr must match policy.localPasswordAcr when both are set".to_string(),
                    );
                }
            }
        }

        let normalized_legacy = local_password_acr.map(str::trim).filter(|s| !s.is_empty());
        let pure = self.to_pure_policy(normalized_legacy)?;
        if pure.attested_hardware_key.enabled
            && pure
                .hardware
                .allowed_aaguids
                .difference(&pure.hardware.denied_aaguids)
                .next()
                .is_none()
        {
            return Err(
                "localAuthentication.hardware.allowedAaguids must retain at least one non-denied AAGUID when attestedHardwareKey is enabled".to_string(),
            );
        }
        let normalized_supported: Vec<String> = acr_values_supported
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        pure.validate(&normalized_supported)
            .map_err(|err| format_pure_validation_error(&err))?;
        Ok(pure)
    }
}

/// Installation-sensitive constraints shared by API activation and serving
/// startup/restart. No environment-name-dependent behavior is permitted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocalAuthInstallationError {
    #[error("{0}")]
    RpBoundary(String),
    #[error(
        "totp.allowSha1Compatibility requires the installation RC-8 HMAC-SHA-1 provider contract"
    )]
    Rc8Unconfirmed,
}

pub fn validate_local_auth_installation(
    policy: &LocalAuthPolicy,
    local_auth_document_present: bool,
    issuer_host: &str,
    issuer_url: &str,
    management_rp_id: Option<&str>,
    rc8_totp_sha1_contract_confirmed: bool,
) -> Result<(), LocalAuthInstallationError> {
    if local_auth_document_present || management_rp_id.is_some() {
        crate::runtime_configuration::validate_end_user_rp_host_and_origin(
            issuer_host,
            issuer_url,
            management_rp_id,
        )
        .map_err(|message| LocalAuthInstallationError::RpBoundary(message.to_string()))?;
    }
    if policy.totp.allow_sha1_compatibility && !rc8_totp_sha1_contract_confirmed {
        return Err(LocalAuthInstallationError::Rc8Unconfirmed);
    }
    Ok(())
}

/// Evaluates whether transitioning from `old` to `new` relaxes local authentication
/// assurance (requiring `#315` strong management step-up; never bypassable via
/// password-only `allowSecurityDowngrade`).
#[must_use]
pub fn is_local_authentication_relaxation(
    old_pure: &LocalAuthPolicy,
    old_ext: Option<&LocalAuthenticationPolicy>,
    new_pure: &LocalAuthPolicy,
    new_ext: Option<&LocalAuthenticationPolicy>,
) -> bool {
    if aegaeon_pure::local_auth::policy::is_policy_relaxation(old_pure, new_pure) {
        return true;
    }
    {
        // Preserve these declared extension constraints even while a profile is dormant.
        let old_min_two = old_ext.is_some_and(|ext| ext.passkey.require_minimum_two_authenticators);
        let new_min_two = new_ext.is_some_and(|ext| ext.passkey.require_minimum_two_authenticators);
        if old_min_two && !new_min_two {
            return true;
        }
        if !new_pure.passkey.disallow_backup_eligible {
            let old_roles: BTreeSet<&str> = old_ext.map_or_else(BTreeSet::new, |ext| {
                ext.passkey
                    .role_disallow_backup_eligible
                    .iter()
                    .map(String::as_str)
                    .collect()
            });
            let new_roles: BTreeSet<&str> = new_ext.map_or_else(BTreeSet::new, |ext| {
                ext.passkey
                    .role_disallow_backup_eligible
                    .iter()
                    .map(String::as_str)
                    .collect()
            });
            if old_roles.difference(&new_roles).next().is_some() {
                return true;
            }
        }
    }
    // The pure kernel covers authentication assurance. These installation/API
    // limits and trust requirements do not survive that projection and must be
    // checked separately, including a transition back to an absent document.
    let default = LocalAuthenticationPolicy::default();
    let old = old_ext.unwrap_or(&default);
    let new = new_ext.unwrap_or(&default);
    let loses_required_pin =
        |old: &[String], new: &[String]| old.iter().any(|digest| !new.contains(digest));
    let webauthn_active = new_pure.passkey_uv.enabled
        || new_pure.password_plus_security_key.enabled
        || new_pure.attested_hardware_key.enabled;
    if (webauthn_active
        && new
            .pub_key_cred_params
            .iter()
            .any(|alg| !old.pub_key_cred_params.contains(alg)))
        || loses_required_pin(
            &old.hardware.mds_trust_anchor_digests,
            &new.hardware.mds_trust_anchor_digests,
        )
        || loses_required_pin(
            &old.hardware.attestation_trust_anchor_digests,
            &new.hardware.attestation_trust_anchor_digests,
        )
        || loses_required_pin(&old.hardware.crl_digests, &new.hardware.crl_digests)
        || old
            .hardware
            .mds_snapshot_digest
            .as_ref()
            .is_some_and(|pin| new.hardware.mds_snapshot_digest.as_ref() != Some(pin))
        || old.hardware.minimum_mds_serial.is_some_and(|minimum| {
            new.hardware
                .minimum_mds_serial
                .is_none_or(|next| next < minimum)
        })
        || new.recovery.max_pending_password_verified_per_account
            > old.recovery.max_pending_password_verified_per_account
        || new.recovery.max_pending_unauthenticated_per_account
            > old.recovery.max_pending_unauthenticated_per_account
        || new.recovery.max_pending_per_source > old.recovery.max_pending_per_source
        || new.recovery.max_pending_aggregate > old.recovery.max_pending_aggregate
    {
        return true;
    }
    false
}

/// True when `pure_policy` enables any of the four extended WebAuthn/TOTP
/// profiles or enforces mandatory MFA / phishing resistance / disables password-only,
/// triggering the environment-agnostic `#315` recovery-availability gate.
#[must_use]
pub const fn requires_recovery_availability_gate(pure_policy: &LocalAuthPolicy) -> bool {
    pure_policy.has_extended_profiles_enabled()
        || !pure_policy.password_only.enabled
        || pure_policy.minimum_profile.is_some()
        || pure_policy.require_phishing_resistant
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relaxation(old: &LocalAuthenticationPolicy, new: &LocalAuthenticationPolicy) -> bool {
        is_local_authentication_relaxation(
            &old.to_pure_policy(None).unwrap(),
            Some(old),
            &new.to_pure_policy(None).unwrap(),
            Some(new),
        )
    }

    #[test]
    fn extension_relaxation_covers_removed_and_replaced_pins() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        for pins in 0..3 {
            let mut old = LocalAuthenticationPolicy::default();
            fn select(p: &mut LocalAuthenticationPolicy, pins: usize) -> &mut Vec<String> {
                match pins {
                    0 => &mut p.hardware.mds_trust_anchor_digests,
                    1 => &mut p.hardware.attestation_trust_anchor_digests,
                    _ => &mut p.hardware.crl_digests,
                }
            }
            select(&mut old, pins).push(a.clone());
            let mut new = old.clone();
            select(&mut new, pins).clear();
            assert!(relaxation(&old, &new));
            select(&mut new, pins).push(b.clone());
            assert!(relaxation(&old, &new));
            select(&mut new, pins).push(a.clone());
            assert!(!relaxation(&old, &new));
        }
        let mut old = LocalAuthenticationPolicy::default();
        old.hardware.mds_snapshot_digest = Some(a);
        let mut new = old.clone();
        new.hardware.mds_snapshot_digest = None;
        assert!(relaxation(&old, &new));
        new.hardware.mds_snapshot_digest = Some(b);
        assert!(relaxation(&old, &new));
        assert!(is_local_authentication_relaxation(
            &old.to_pure_policy(None).unwrap(),
            Some(&old),
            &LocalAuthPolicy::legacy_password_only(None),
            None
        ));
    }

    #[test]
    fn aggregate_aaguid_storage_is_bounded() {
        let mut policy = LocalAuthenticationPolicy::default();
        let ids = |first| {
            (first..first + 1024u128)
                .map(|n| Uuid::from_u128(n).to_string())
                .collect()
        };
        policy.hardware.allowed_aaguids = ids(1);
        policy.hardware.denied_aaguids = ids(1025);
        assert!(policy.validate(&[], None).unwrap_err().contains("64 KiB"));
    }

    #[test]
    fn extension_relaxation_covers_algorithms_caps_and_serial_floor() {
        let mut old = LocalAuthenticationPolicy::default();
        old.pub_key_cred_params = vec![-7];
        let mut new = old.clone();
        new.pub_key_cred_params.push(-35);
        assert!(!relaxation(&old, &new));
        old.profiles.passkey_uv.enabled = true;
        new.profiles.passkey_uv.enabled = true;
        assert!(relaxation(&old, &new));
        assert!(!relaxation(&new, &old));
        for cap in 0..4 {
            let old = LocalAuthenticationPolicy::default();
            let mut new = old.clone();
            match cap {
                0 => new.recovery.max_pending_password_verified_per_account += 1,
                1 => new.recovery.max_pending_unauthenticated_per_account += 1,
                2 => new.recovery.max_pending_per_source += 1,
                _ => new.recovery.max_pending_aggregate += 1,
            }
            assert!(relaxation(&old, &new));
            assert!(!relaxation(&new, &old));
        }
        old.hardware.minimum_mds_serial = Some(100);
        new = old.clone();
        new.hardware.minimum_mds_serial = Some(99);
        assert!(relaxation(&old, &new));
        new.hardware.minimum_mds_serial = Some(101);
        assert!(!relaxation(&old, &new));
        new.hardware.minimum_mds_serial = None;
        assert!(relaxation(&old, &new));
    }

    #[test]
    fn installation_gate_rechecks_rp_overlap_and_rc8() {
        let mut policy = LocalAuthPolicy::legacy_password_only(None);
        assert!(validate_local_auth_installation(
            &policy,
            true,
            "login.example.test",
            "https://login.example.test",
            Some("example.test"),
            false
        )
        .is_err());
        assert!(validate_local_auth_installation(
            &policy,
            true,
            "login.example.test",
            "https://login.example.test",
            Some("management.other.test"),
            false
        )
        .is_ok());
        policy.totp.allow_sha1_compatibility = true;
        assert_eq!(
            validate_local_auth_installation(
                &policy,
                true,
                "login.example.test",
                "https://login.example.test",
                None,
                false
            ),
            Err(LocalAuthInstallationError::Rc8Unconfirmed)
        );
        assert!(validate_local_auth_installation(
            &policy,
            true,
            "login.example.test",
            "https://login.example.test",
            None,
            true
        )
        .is_ok());
    }

    #[test]
    fn pub_key_cred_params_accepts_only_non_empty_unique_v1_subset() {
        assert!(validate_pub_key_cred_params(&[-7, -35, -8]).is_ok());
        assert!(validate_pub_key_cred_params(&[-7]).is_ok());
        assert!(validate_pub_key_cred_params(&[]).is_err());
        assert!(validate_pub_key_cred_params(&[-7, -7]).is_err());
        assert!(validate_pub_key_cred_params(&[-257]).is_err());
        assert!(validate_pub_key_cred_params(&[-9]).is_err());
        assert!(validate_pub_key_cred_params(&[-50]).is_err());
    }

    #[test]
    fn hardware_profile_requires_non_denied_aaguid_and_disallow_backup_eligible() {
        let mut policy = LocalAuthenticationPolicy::default();
        policy.profiles.attested_hardware_key = LocalAuthenticationProfileRule {
            enabled: true,
            acr: Some("urn:aegaeon:acr:hwk".to_string()),
        };
        policy.profiles.password_only.acr = Some("urn:aegaeon:acr:pwd".to_string());
        let supported = vec![
            "urn:aegaeon:acr:pwd".to_string(),
            "urn:aegaeon:acr:hwk".to_string(),
        ];
        assert!(policy.validate(&supported, None).is_err());

        let aaguid = "11111111-2222-3333-4444-555555555555".to_string();
        policy.hardware.allowed_aaguids = vec![aaguid.clone()];
        assert!(policy.validate(&supported, None).is_ok());

        policy.hardware.denied_aaguids = vec![aaguid];
        assert!(policy.validate(&supported, None).is_err());
    }
}
