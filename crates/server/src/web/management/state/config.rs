mod bootstrap_env;
mod construction;
mod origin;

pub(in crate::web::management) use origin::normalize_management_allowed_origin;

#[derive(Clone, Debug)]
pub struct ManagementConfig {
    pub allowed_origins: Vec<String>,
    pub issuer_base_domain: String,
    pub cookie_secure: bool,
    pub session_ttl_secs: u64,
    pub max_sessions: usize,
    pub management_rp_id: Option<String>,
    pub rc8_totp_sha1_contract_confirmed: bool,
    pub local_auth_replica_id: Option<String>,
    pub local_auth_expected_replica_ids: Vec<String>,
    pub local_auth_trust_receipt: Option<std::path::PathBuf>,
    pub(in crate::web::management) bootstrap_token_sha256: Option<[u8; 32]>,
}

impl ManagementConfig {
    pub(in crate::web::management) fn bootstrap_token_sha256(&self) -> Option<&[u8; 32]> {
        self.bootstrap_token_sha256.as_ref()
    }
}

pub(crate) fn validate_local_auth_replica_configuration(
    replica_id: Option<&str>,
    expected: &[String],
    receipt: Option<&std::path::Path>,
) -> Result<(), String> {
    let valid_id = |id: &str| {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let unique: std::collections::BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    if expected.len() > 256
        || unique.len() != expected.len()
        || expected.iter().any(|id| !valid_id(id))
    {
        return Err(
            "expected replica inventory requires at most 256 unique ASCII identifiers".to_string(),
        );
    }
    match (replica_id, receipt) {
        (None, None) => Ok(()),
        (Some(id), Some(path)) if valid_id(id) && expected.iter().any(|entry| entry == id) && path.is_absolute() => Ok(()),
        _ => Err("serving trust requires a stable replica ID in the expected inventory and an absolute pre-provisioned durable receipt path".to_string()),
    }
}
