#![allow(dead_code)] // utoipa path marker functions are referenced by OpenAPI derive metadata.
#![allow(clippy::wildcard_imports)] // OpenAPI DTO modules intentionally import the shared schema prelude.
use crate::openapi::types::*;

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/brandAssets",
    tag = "configurationVersions",
    params(
        ("Origin" = String, Header, description = "Approved management console origin"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier")
    ),
    request_body = UploadBrandAssetRequest,
    responses(
        (status = 201, description = "Canonical PNG staged for this Environment", body = StagedBrandAsset),
        (status = 200, description = "The canonical PNG already exists in this Environment", body = StagedBrandAsset),
        (status = 400, description = "Invalid image or request", body = ErrorResponse),
        (status = 401, description = "Current human management session required", body = ErrorResponse),
        (status = 403, description = "Insufficient authority", body = ErrorResponse),
        (status = 409, description = "Environment asset quota reached", body = ErrorResponse),
        (status = 413, description = "Management request body limit exceeded"),
        (status = 429, description = "Image processing capacity is busy", body = ErrorResponse)
    )
)]
pub(in crate::openapi::management) fn upload_brand_asset() {}

#[utoipa::path(
    get,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/configurationVersions",
    tag = "configurationVersions",
    params(
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("pageSize" = Option<u32>, Query, description = "Page size (max 200)"),
        ("pageToken" = Option<String>, Query, description = "Opaque pagination token"),
        ("upstreamIssuer" = Option<String>, Query, description = "Substring filter for upstream issuer"),
        ("endUserSubject" = Option<String>, Query, description = "Substring filter for end-user subject"),
        ("endUserEmail" = Option<String>, Query, description = "Substring filter for end-user email"),
        ("connectionIdentifier" = Option<String>, Query, description = "Substring filter for connection identifier")
    ),
    responses(
        (status = 200, description = "Configuration versions list", body = ListConfigurationVersionsResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse)
    )
)]
pub(in crate::openapi::management) fn list_configuration_versions() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/configurationVersions",
    tag = "configurationVersions",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)")
    ),
    request_body = CreateConfigurationVersionRequest,
    responses(
        (status = 201, description = "Configuration version created", body = ConfigurationVersion),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden (CSRF/origin check failed)", body = ErrorResponse),
        (status = 409, description = "Conflict (base version mismatch)", body = ErrorResponse)
    )
)]
pub(in crate::openapi::management) fn create_configuration_version() {}

#[utoipa::path(
    get,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/configurationVersions/{configurationVersionId}",
    tag = "configurationVersions",
    params(
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("configurationVersionId" = String, Path, format = "uuid", description = "Configuration version identifier (UUIDv4)")
    ),
    responses(
        (status = 200, description = "Configuration version", body = ConfigurationVersion, headers(("ETag" = String, description = "Strong validator for this revision and palette preview"))),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse)
    )
)]
pub(in crate::openapi::management) fn get_configuration_version() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/configurationVersions/{configurationVersionId}/activate",
    tag = "configurationVersions",
    params(
        ("If-Match" = Option<String>, Header, description = "Exact ETag of the reviewed version, required when accepting palette warnings"),
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("configurationVersionId" = String, Path, format = "uuid", description = "Configuration version identifier (UUIDv4)")
    ),
    request_body = ActivateConfigurationVersionRequest,
    responses(
        (status = 412, description = "Palette preview has changed", body = ErrorResponse),
        (status = 428, description = "Palette acknowledgment requires If-Match", body = ErrorResponse),
        (status = 200, description = "Configuration version activated", body = EnvironmentMutationResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden (CSRF/origin check failed)", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
        (status = 409, description = "Conflict (`SECURITY_LEDGER_CONFLICT` or downgrade gate)", body = ErrorResponse)
    )
)]
pub(in crate::openapi::management) fn activate_configuration_version() {}

#[utoipa::path(
    post,
    path = "/api/v1/teams/{teamId}/environments/{environmentId}/configurationVersions/{configurationVersionId}/archive",
    tag = "configurationVersions",
    params(
        ("Origin" = String, Header, description = "Origin header (must match admin console origin)"),
        ("teamId" = String, Path, format = "uuid", description = "Team identifier (UUIDv4)"),
        ("environmentId" = String, Path, format = "uuid", description = "Environment identifier (UUIDv4)"),
        ("configurationVersionId" = String, Path, format = "uuid", description = "Configuration version identifier (UUIDv4)")
    ),
    responses(
        (status = 204, description = "Configuration version archived"),
        (status = 401, description = "Unauthenticated", body = ErrorResponse),
        (status = 403, description = "Forbidden (CSRF/origin check failed)", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse)
    )
)]
pub(in crate::openapi::management) fn archive_configuration_version() {}
