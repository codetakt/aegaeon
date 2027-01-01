use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub enum LocalAuthTrustPurpose {
    Mds,
    Attestation,
}

impl LocalAuthTrustPurpose {
    #[must_use]
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Mds => "mds",
            Self::Attestation => "attestation",
        }
    }

    #[must_use]
    pub fn from_db_str(value: &str) -> Option<Self> {
        match value {
            "mds" => Some(Self::Mds),
            "attestation" => Some(Self::Attestation),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateLocalAuthTrustAnchorRequest {
    pub purpose: LocalAuthTrustPurpose,
    pub label: String,
    /// Standard Base64-encoded X.509 v3 DER CA certificate.
    pub certificate_der_base64: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RetireLocalAuthTrustAnchorRequest {
    pub reason: String,
    /// Supersede orphaned CRLs of either purpose atomically. Preserve issuer floors and signing dependencies.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(default = false))]
    pub retire_dependent_crls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct LocalAuthTrustAnchor {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub id: String,
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub environment_id: String,
    pub purpose: LocalAuthTrustPurpose,
    pub label: String,
    pub sha256_digest: String,
    pub subject_der_sha256: String,
    pub spki_der_sha256: String,
    pub not_before_epoch_secs: i64,
    pub not_after_epoch_secs: i64,
    pub status: String,
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub retired_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct ListLocalAuthTrustAnchorsResponse {
    pub trust_anchors: Vec<LocalAuthTrustAnchor>,
    pub trust_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UploadLocalAuthMdsSnapshotRequest {
    /// Operator-supplied offline FIDO MDS v3.1 compact JWS string.
    pub compact_jws: String,
    #[serde(default = "default_activate_true")]
    pub activate: bool,
    pub reason: String,
}

const fn default_activate_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActivateLocalAuthMdsSnapshotRequest {
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct LocalAuthMdsSnapshotStatus {
    pub serial: u64,
    pub digest: String,
    pub next_update_epoch_secs: i64,
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub next_update: String,
    pub seconds_until_stale: i64,
    pub warning_threshold_reached: bool,
    pub stale: bool,
    pub signer_valid: bool,
    pub model_count: u32,
    pub active: bool,
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub staged_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub activated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UploadLocalAuthCrlRequest {
    pub purpose: LocalAuthTrustPurpose,
    /// Standard Base64-encoded X.509 v2 complete DER CRL.
    pub crl_der_base64: String,
    /// Optional standard Base64-encoded intermediate CA certificates chaining
    /// the CRL issuer to a pinned trust anchor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issuer_chain_der_base64: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct LocalAuthCrlStatus {
    /// Exact nonnegative CRLNumber as a decimal string (up to 20 DER octets).
    pub crl_number: String,
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub id: String,
    pub purpose: LocalAuthTrustPurpose,
    pub issuer: String,
    pub issuer_der_sha256: String,
    pub digest: String,
    pub this_update_epoch_secs: i64,
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub this_update: String,
    pub next_update_epoch_secs: i64,
    #[cfg_attr(feature = "openapi", schema(format = "date-time"))]
    pub next_update: String,
    pub seconds_until_expired: i64,
    pub warning_threshold_reached: bool,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct ReplicaDigestAgreementStatus {
    pub expected_trust_fingerprint: String,
    pub expected_mds_serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_mds_digest: Option<String>,
    pub expected_crl_set_digest: String,
    pub observed_replica_count: u32,
    pub agreeing_replica_count: u32,
    pub all_replicas_agree: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct LocalAuthTrustStatusResponse {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub environment_id: String,
    pub revision: i64,
    pub trust_fingerprint: String,
    pub mds_max_serial: u64,
    pub management_step_up_active: bool,
    pub acknowledge_no_recovery_path_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_mds_snapshot: Option<LocalAuthMdsSnapshotStatus>,
    pub active_crls: Vec<LocalAuthCrlStatus>,
    pub replica_digest_agreement: ReplicaDigestAgreementStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hygiene_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndUserWebAuthnFactorMetadata {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub id: String,
    pub credential_id_sha256: String,
    pub cose_algorithm: i32,
    pub sign_count: i64,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub aaguid: String,
    pub requested_conveyance: String,
    pub registered_at_epoch_secs: i64,
    pub security_revision: i64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_epoch_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndUserTotpFactorMetadata {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub id: String,
    pub algorithm: String,
    pub envelope_version: i16,
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub wrapping_key_id: String,
    pub security_revision: i64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_epoch_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndUserRecoveryCodeInventorySummary {
    pub active_count: u32,
    pub redeemed_count: u32,
    pub revoked_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct UserLocalFactorsResponse {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub user_id: String,
    pub webauthn_credentials: Vec<EndUserWebAuthnFactorMetadata>,
    pub totp_factors: Vec<EndUserTotpFactorMetadata>,
    pub recovery_codes: EndUserRecoveryCodeInventorySummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RevokeEndUserFactorRequest {
    pub expected_security_revision: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RevokeAllEndUserFactorsRequest {
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub enum RecoveryPermitPurpose {
    Webauthn,
    Totp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct RecoveryRequestInspectionResponse {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub environment_id: String,
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub end_user_id: String,
    pub subject: String,
    pub issued_at_epoch_secs: i64,
    pub recovery_session_expires_at_epoch_secs: i64,
    pub password_verified: bool,
    pub recovery_code_verified: bool,
    pub notification_state: String,
    pub permit_issued: bool,
    pub identity_verification_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IssueRecoveryPermitRequest {
    pub purpose: RecoveryPermitPurpose,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_ttl_seconds: Option<u32>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct IssueRecoveryPermitResponse {
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub environment_id: String,
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub end_user_id: String,
    pub purpose: RecoveryPermitPurpose,
    pub approved_at_epoch_secs: i64,
    pub expires_at_epoch_secs: i64,
    #[cfg_attr(feature = "openapi", schema(format = "uuid"))]
    pub approval_evidence_id: String,
}
