use crate::config::{try_env_optional_string, ConfigError};

use super::super::super::hash_support::sha256_array;
use super::super::control_plane_policy::{DEFAULT_MAX_SESSIONS, DEFAULT_SESSION_TTL_SECS};
use super::ManagementConfig;

pub(super) fn try_from_system_bootstrap_env() -> Result<ManagementConfig, ConfigError> {
    if let Some(value) = try_env_optional_string("AEGAEON_MANAGEMENT_COOKIE_SECURE")? {
        return Err(ConfigError::InvalidValue {
            key: "AEGAEON_MANAGEMENT_COOKIE_SECURE".to_string(),
            value,
            reason: "management session cookies are always Secure; remove this legacy bootstrap environment variable".to_string(),
        });
    }

    let bootstrap_token_sha256 = try_env_optional_string("AEGAEON_MANAGEMENT_BOOTSTRAP_TOKEN")?
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(|token| sha256_array(token.as_bytes()));

    let management_rp_id = try_env_optional_string("AEGAEON_MANAGEMENT_WEBAUTHN_RP_ID")?
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    let rc8_totp_sha1_contract_confirmed =
        match try_env_optional_string("AEGAEON_RC8_TOTP_SHA1_CONTRACT_CONFIRMED")? {
            Some(raw) => match raw.trim() {
                "true" => true,
                "false" | "" => false,
                other => {
                    return Err(ConfigError::InvalidValue {
                        key: "AEGAEON_RC8_TOTP_SHA1_CONTRACT_CONFIRMED".to_string(),
                        value: other.to_string(),
                        reason: "must be `true` or `false`".to_string(),
                    });
                }
            },
            None => false,
        };

    let local_auth_replica_id = try_env_optional_string("AEGAEON_LOCAL_AUTH_REPLICA_ID")?;
    let expected_raw = try_env_optional_string("AEGAEON_LOCAL_AUTH_EXPECTED_REPLICA_IDS")?;
    let local_auth_expected_replica_ids: Vec<String> = expected_raw.as_deref().map_or_else(
        || Ok(Vec::new()),
        |raw| {
            serde_json::from_str(raw).map_err(|_| ConfigError::InvalidValue {
                key: "AEGAEON_LOCAL_AUTH_EXPECTED_REPLICA_IDS".to_string(),
                value: "<invalid inventory>".to_string(),
                reason: "must be a JSON array of unique stable replica identifiers".to_string(),
            })
        },
    )?;
    let local_auth_trust_receipt =
        try_env_optional_string("AEGAEON_LOCAL_AUTH_TRUST_RECEIPT")?.map(std::path::PathBuf::from);
    super::validate_local_auth_replica_configuration(
        local_auth_replica_id.as_deref(),
        &local_auth_expected_replica_ids,
        local_auth_trust_receipt.as_deref(),
    )
    .map_err(|reason| ConfigError::InvalidValue {
        key: "AEGAEON_LOCAL_AUTH_REPLICA_ID/EXPECTED_REPLICA_IDS/TRUST_RECEIPT".to_string(),
        value: "<installation data>".to_string(),
        reason,
    })?;

    Ok(ManagementConfig {
        allowed_origins: Vec::new(),
        issuer_base_domain: "aegaeon.cloud".to_string(),
        cookie_secure: true,
        session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
        max_sessions: DEFAULT_MAX_SESSIONS,
        management_rp_id,
        rc8_totp_sha1_contract_confirmed,
        local_auth_replica_id,
        local_auth_expected_replica_ids,
        local_auth_trust_receipt,
        bootstrap_token_sha256,
    })
}
