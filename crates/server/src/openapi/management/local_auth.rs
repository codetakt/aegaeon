#![allow(dead_code)] // utoipa path marker functions are referenced by OpenAPI derive metadata.
#![allow(clippy::wildcard_imports)] // OpenAPI DTO modules intentionally import the shared schema prelude.
use crate::openapi::types::*;

#[utoipa::path(
    get,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthTrustStatus",
    tag = "localAuthentication",
    params(
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)")
    ),
    responses(
        (status = 200, description = "Offline FIDO MDS v3.1, CRL expiry, replica digest agreement, and #315 hygiene status", body = LocalAuthTrustStatusResponse, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Environment not found", body = ErrorResponse)
    )
)]
pub(super) fn get_local_auth_trust_status() {}

#[utoipa::path(
    get,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthTrustAnchors",
    tag = "localAuthentication",
    params(
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)")
    ),
    responses(
        (status = 200, description = "Pinned MDS and attestation trust anchors", body = ListLocalAuthTrustAnchorsResponse, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Environment not found", body = ErrorResponse)
    )
)]
pub(super) fn list_local_auth_trust_anchors() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthTrustAnchors",
    tag = "localAuthentication",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("If-Match" = String, Header, description = "Exact strong trust ETag from localAuthTrustStatus or localAuthTrustAnchors"),
        ("X-Aegaeon-Management-Step-Up" = String, Header, description = "Verified #315 phishing-resistant management step-up evidence token"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)")
    ),
    request_body = CreateLocalAuthTrustAnchorRequest,
    responses(
        (status = 201, description = "Pinned trust anchor registered", body = LocalAuthTrustAnchor, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 400, description = "Invalid certificate or request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden or #315 management step-up unavailable/missing", body = ErrorResponse),
        (status = 404, description = "Environment not found", body = ErrorResponse),
        (status = 409, description = "Duplicate trust anchor", body = ErrorResponse),
        (status = 412, description = "Stale If-Match ETag", body = ErrorResponse),
        (status = 428, description = "Missing If-Match header", body = ErrorResponse)
    )
)]
pub(super) fn create_local_auth_trust_anchor() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthTrustAnchors/{anchorId}/retire",
    tag = "localAuthentication",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("If-Match" = String, Header, description = "Exact strong trust ETag"),
        ("X-Aegaeon-Management-Step-Up" = String, Header, description = "Verified #315 phishing-resistant management step-up evidence token"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("anchorId" = String, Path, format = "uuid", description = "Trust anchor identifier (UUIDv4)")
    ),
    request_body = RetireLocalAuthTrustAnchorRequest,
    responses(
        (status = 200, description = "Pinned trust anchor retired", body = LocalAuthTrustAnchor, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden or #315 management step-up unavailable/missing", body = ErrorResponse),
        (status = 404, description = "Trust anchor not found", body = ErrorResponse),
        (status = 409, description = "Trust anchor required by active MDS snapshot", body = ErrorResponse),
        (status = 412, description = "Stale If-Match ETag", body = ErrorResponse),
        (status = 428, description = "Missing If-Match header", body = ErrorResponse)
    )
)]
pub(super) fn retire_local_auth_trust_anchor() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthMdsSnapshots",
    tag = "localAuthentication",
    params(
        ("If-Match" = String, Header, description = "Exact strong trust ETag"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)")
    ),
    request_body = UploadLocalAuthMdsSnapshotRequest,
    responses(
        (status = 201, description = "Offline FIDO MDS v3.1 snapshot verified, staged, and optionally activated", body = LocalAuthMdsSnapshotStatus, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 400, description = "Invalid, stale, revoked, or rolled-back MDS snapshot", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Environment not found", body = ErrorResponse),
        (status = 409, description = "Missing pinned MDS trust anchors or CRLs", body = ErrorResponse),
        (status = 412, description = "Stale If-Match ETag", body = ErrorResponse),
        (status = 428, description = "Missing If-Match header", body = ErrorResponse)
    )
)]
pub(super) fn upload_local_auth_mds_snapshot() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthMdsSnapshots/{digest}/activate",
    tag = "localAuthentication",
    params(
        ("If-Match" = String, Header, description = "Exact strong trust ETag"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("digest" = String, Path, description = "64-character lowercase SHA-256 hex digest of staged MDS compact JWS")
    ),
    request_body = ActivateLocalAuthMdsSnapshotRequest,
    responses(
        (status = 200, description = "Staged offline FIDO MDS v3.1 snapshot activated", body = LocalAuthMdsSnapshotStatus, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 400, description = "Invalid, stale, or rolled-back MDS snapshot", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Staged MDS snapshot not found", body = ErrorResponse),
        (status = 412, description = "Stale If-Match ETag", body = ErrorResponse),
        (status = 428, description = "Missing If-Match header", body = ErrorResponse)
    )
)]
pub(super) fn activate_local_auth_mds_snapshot() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/localAuthCrls",
    tag = "localAuthentication",
    params(
        ("If-Match" = String, Header, description = "Exact strong trust ETag"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)")
    ),
    request_body = UploadLocalAuthCrlRequest,
    responses(
        (status = 201, description = "Offline DER v2 CRL verified and activated for issuer", body = LocalAuthCrlStatus, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 400, description = "Invalid, expired, future, partial, or unauthenticated CRL", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Environment not found", body = ErrorResponse),
        (status = 409, description = "Missing pinned trust anchors", body = ErrorResponse),
        (status = 412, description = "Stale If-Match ETag", body = ErrorResponse),
        (status = 428, description = "Missing If-Match header", body = ErrorResponse)
    )
)]
pub(super) fn upload_local_auth_crl() {}

#[utoipa::path(
    get,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/users/{userId}/factors",
    tag = "users",
    params(
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("userId" = String, Path, format = "uuid", description = "User identifier (UUIDv4)")
    ),
    responses(
        (status = 200, description = "End-user WebAuthn, TOTP, and recovery-code metadata (no secrets or verifiers)", body = UserLocalFactorsResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "User not found", body = ErrorResponse)
    )
)]
pub(super) fn get_user_local_factors() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/users/{userId}/factors/webauthn/{factorId}/revoke",
    tag = "users",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("userId" = String, Path, format = "uuid", description = "User identifier (UUIDv4)"),
        ("factorId" = String, Path, format = "uuid", description = "WebAuthn factor identifier (UUIDv4)")
    ),
    request_body = RevokeEndUserFactorRequest,
    responses(
        (status = 200, description = "WebAuthn factor revoked under two-axis security_revision", body = UserLocalFactorsResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "User not found", body = ErrorResponse),
        (status = 409, description = "Factor already revoked or expectedSecurityRevision mismatch", body = ErrorResponse)
    )
)]
pub(super) fn revoke_user_webauthn_factor() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/users/{userId}/factors/totp/{factorId}/revoke",
    tag = "users",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("userId" = String, Path, format = "uuid", description = "User identifier (UUIDv4)"),
        ("factorId" = String, Path, format = "uuid", description = "TOTP factor identifier (UUIDv4)")
    ),
    request_body = RevokeEndUserFactorRequest,
    responses(
        (status = 200, description = "TOTP factor revoked while preserving account TOTP replay/lockout state", body = UserLocalFactorsResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "User not found", body = ErrorResponse),
        (status = 409, description = "Factor already revoked or expectedSecurityRevision mismatch", body = ErrorResponse)
    )
)]
pub(super) fn revoke_user_totp_factor() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/users/{userId}/factors/revokeAll",
    tag = "users",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("userId" = String, Path, format = "uuid", description = "User identifier (UUIDv4)")
    ),
    request_body = RevokeAllEndUserFactorsRequest,
    responses(
        (status = 200, description = "All active local factors retired and organization_identity_revision advanced while preserving TOTP replay floor", body = UserLocalFactorsResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "User not found", body = ErrorResponse)
    )
)]
pub(super) fn revoke_all_user_local_factors() {}

#[utoipa::path(
    get,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/recovery-requests/{requestId}",
    tag = "localAuthentication",
    params(
        ("X-Aegaeon-Management-Step-Up" = String, Header, description = "Verified #315 phishing-resistant management step-up evidence token"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("requestId" = String, Path, format = "uuid", description = "Exact pending recovery request identifier (UUIDv4)")
    ),
    responses(
        (status = 200, description = "Exact pending recovery request details (never exposes recovery_session_id)", body = RecoveryRequestInspectionResponse, headers(("ETag" = String, description = "Strong entity tag for optimistic concurrency"))),
        (status = 400, description = "Invalid requestId", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden or #315 management step-up unavailable/missing", body = ErrorResponse),
        (status = 404, description = "Pending recovery request not found", body = ErrorResponse),
        (status = 429, description = "Lookup rate limit exceeded", body = ErrorResponse)
    )
)]
pub(super) fn get_recovery_request_by_exact_id() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/recovery-requests/{requestId}/permit",
    tag = "localAuthentication",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("If-Match" = String, Header, description = "Exact strong ETag from recovery-request inspection"),
        ("X-Aegaeon-Management-Step-Up" = String, Header, description = "Verified #315 phishing-resistant management step-up evidence token"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("requestId" = String, Path, format = "uuid", description = "Exact pending recovery request identifier (UUIDv4)")
    ),
    request_body = IssueRecoveryPermitRequest,
    responses(
        (status = 201, description = "Single-use factor-enrollment recovery permit issued with expiry min(approved_at + permit_ttl, recovery_session_expires_at)", body = IssueRecoveryPermitResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden or #315 management step-up unavailable/missing", body = ErrorResponse),
        (status = 404, description = "Pending recovery request not found", body = ErrorResponse),
        (status = 409, description = "Permit already issued or request not approvable", body = ErrorResponse),
        (status = 412, description = "Stale If-Match ETag", body = ErrorResponse),
        (status = 428, description = "Missing If-Match header", body = ErrorResponse),
        (status = 429, description = "Lookup rate limit exceeded", body = ErrorResponse)
    )
)]
pub(super) fn issue_recovery_permit() {}
