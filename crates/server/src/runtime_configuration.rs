mod authorization;
pub(crate) use authorization::AuthorizationObservation;
pub use authorization::AuthorizationRuntime;

mod document;
mod revision;

pub(crate) use self::document::{
    parse_configuration_document_v1, parse_federation_document_value,
    parse_reviewed_configuration_document, serialize_canonical_configuration_document_v1,
    validate_end_user_rp_host_and_origin, validate_identity_policy_owners, ConfigurationDocumentV1,
    PresentationDocument,
};
pub use self::document::{
    parse_runtime_configuration_document, RuntimeConfigurationState, RuntimeKeyStoreConfiguration,
};
pub use self::revision::{RuntimeAuthorityRevision, RuntimeFingerprintError};

use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use thiserror::Error;
use uuid::Uuid;

use crate::runtime_clients::{
    load_active_runtime_client_fingerprint_for_issuer_host_in_tx, RuntimeClientSnapshotError,
};
use crate::runtime_keys::{
    load_runtime_key_set_for_issuer_host_in_tx, RuntimeKeySet, RuntimeKeySetError,
};

const ACTIVE_RUNTIME_CONFIGURATION_FOR_ISSUER_HOST: &str = r"
SELECT
  rt.environment_id,
  rt.issuer_host,
  rt.issuer_url,
  rt.configuration_version_id AS active_configuration_version_id,
  rt.configuration_document,
  rt.accepted_palette_fingerprint
FROM aegaeon.active_runtime_environments rt
WHERE rt.issuer_host = $1
ORDER BY rt.environment_id
LIMIT 2
";

#[derive(Clone, Debug)]
pub struct DatabaseRuntimeConfiguration {
    authorization_source: std::sync::Arc<authorization::AuthorizationSource>,
    pub environment_id: Uuid,
    pub issuer_host: String,
    pub issuer_url: String,
    pub active_configuration_version_id: Uuid,
    pub active_configuration_document_fingerprint: String,
    pub active_runtime_key_set_fingerprint: String,
    pub active_runtime_client_fingerprint: String,
    pub active_dcr_bearer_token_fingerprint: String,
    pub state: RuntimeConfigurationState,
    pub runtime_keys: RuntimeKeySet,
}

impl DatabaseRuntimeConfiguration {
    /// Rebuild the typed authority revision from the validated database snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeFingerprintError`] if a caller changed the exposed fingerprint
    /// copies to non-canonical values after loading the database snapshot.
    pub fn authority_revision(&self) -> Result<RuntimeAuthorityRevision, RuntimeFingerprintError> {
        RuntimeAuthorityRevision::try_new(
            self.active_configuration_version_id,
            self.active_configuration_document_fingerprint.clone(),
            self.active_runtime_key_set_fingerprint.clone(),
            self.active_runtime_client_fingerprint.clone(),
            self.active_dcr_bearer_token_fingerprint.clone(),
        )
    }
}

#[derive(Debug, Error)]
pub enum RuntimeConfigurationError {
    #[error("runtime issuer host selector is not a valid issuer host")]
    InvalidIssuerHostSelector,

    #[error("issuer host for database runtime configuration must not be empty")]
    EmptyIssuerHost,

    #[error("no ACTIVE management environment/configuration version matched issuer host `{0}`")]
    NotFound(String),

    #[error("multiple ACTIVE management environments matched issuer host `{0}`")]
    AmbiguousIssuerHost(String),

    #[error("failed to query database runtime configuration: {0}")]
    DatabaseQuery(sqlx::Error),

    #[error("admitted owner update database read exceeded its statement budget")]
    RequestAdmissionTimedOut,

    #[error("failed to decode database runtime configuration column `{0}`")]
    RowDecode(&'static str),

    #[error("invalid active runtime configuration document: {0}")]
    InvalidDocument(&'static str),

    #[error("invalid active runtime configuration document shape: {0}")]
    InvalidDocumentShape(serde_json::Error),

    #[error("invalid active runtime key set: {0}")]
    RuntimeKeys(#[from] RuntimeKeySetError),

    #[error("invalid active runtime client projection: {0}")]
    RuntimeClients(#[from] RuntimeClientSnapshotError),

    #[error("invalid active runtime authority fingerprint: {0}")]
    InvalidRuntimeFingerprint(#[from] RuntimeFingerprintError),

    #[error("database runtime configuration changed while loading issuer host `{0}`")]
    ConcurrentModification(String),
}

impl RuntimeConfigurationError {
    pub(crate) fn is_temporarily_unavailable(&self) -> bool {
        match self {
            Self::RequestAdmissionTimedOut => true,
            Self::DatabaseQuery(error)
            | Self::RuntimeClients(RuntimeClientSnapshotError::DatabaseQuery(error))
            | Self::RuntimeKeys(RuntimeKeySetError::DatabaseQuery(error)) => {
                crate::db::is_temporarily_unavailable(error)
            }
            Self::RuntimeClients(RuntimeClientSnapshotError::RequestAdmissionTimedOut) => true,
            _ => false,
        }
    }
}

pub async fn load_database_runtime_configuration(
    pool: &PgPool,
    issuer_host_selector: &str,
) -> Result<DatabaseRuntimeConfiguration, RuntimeConfigurationError> {
    let issuer_host = normalize_runtime_issuer_host_selector(issuer_host_selector)
        .ok_or(RuntimeConfigurationError::InvalidIssuerHostSelector)?;
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool)
            .await
            .map_err(RuntimeConfigurationError::DatabaseQuery)?;
    let result =
        load_database_runtime_configuration_on_connection(&mut connection, issuer_host).await;
    connection.release().await;
    result
}

async fn load_database_runtime_configuration_on_connection(
    connection: &mut crate::dcr_persistence::admitted_connection::AdmittedConnection,
    issuer_host: String,
) -> Result<DatabaseRuntimeConfiguration, RuntimeConfigurationError> {
    let mut tx = begin_runtime_configuration_snapshot_on_connection(connection).await?;
    let rows = sqlx::query(ACTIVE_RUNTIME_CONFIGURATION_FOR_ISSUER_HOST)
        .bind(&issuer_host)
        .fetch_all(&mut *tx)
        .await
        .map_err(RuntimeConfigurationError::DatabaseQuery)?;

    let [row] = rows.as_slice() else {
        return if rows.is_empty() {
            Err(RuntimeConfigurationError::NotFound(issuer_host))
        } else {
            Err(RuntimeConfigurationError::AmbiguousIssuerHost(issuer_host))
        };
    };

    let environment_id: Uuid = row
        .try_get("environment_id")
        .map_err(|_| RuntimeConfigurationError::RowDecode("environment_id"))?;
    crate::organizations::request_work::async_store::ensure_environment_if_scoped(environment_id)
        .map_err(RuntimeConfigurationError::DatabaseQuery)?;
    let issuer_host: String = row
        .try_get("issuer_host")
        .map_err(|_| RuntimeConfigurationError::RowDecode("issuer_host"))?;
    let issuer_url: String = row
        .try_get("issuer_url")
        .map_err(|_| RuntimeConfigurationError::RowDecode("issuer_url"))?;
    let active_configuration_version_id: Uuid = row
        .try_get("active_configuration_version_id")
        .map_err(|_| RuntimeConfigurationError::RowDecode("active_configuration_version_id"))?;
    let configuration_document: Value = row
        .try_get("configuration_document")
        .map_err(|_| RuntimeConfigurationError::RowDecode("configuration_document"))?;
    let accepted_palette: Option<String> = row
        .try_get("accepted_palette_fingerprint")
        .map_err(|_| RuntimeConfigurationError::RowDecode("accepted_palette_fingerprint"))?;
    let state = document::parse_reviewed_configuration_document(
        &configuration_document,
        &issuer_host,
        &issuer_url,
        accepted_palette.as_deref(),
    )?;
    if state
        .environment_notification_delivery
        .as_ref()
        .is_some_and(|route| route.environment_id != environment_id)
    {
        return Err(RuntimeConfigurationError::InvalidDocument(
            "environmentNotificationDelivery belongs to another Environment",
        ));
    }
    validate_identity_policy_owners(&configuration_document, environment_id)
        .map_err(RuntimeConfigurationError::InvalidDocument)?;
    let revision =
        load_active_runtime_configuration_revision_for_issuer_host_in_tx(&mut tx, &issuer_host)
            .await?;
    if revision.active_configuration_version_id() != active_configuration_version_id {
        return Err(RuntimeConfigurationError::ConcurrentModification(
            issuer_host,
        ));
    }
    let runtime_keys = load_runtime_key_set_for_issuer_host_in_tx(&mut tx, &issuer_host).await?;
    runtime_keys.validate_allowed_signing_algorithms(&state.policy.allowed_signing_algorithms)?;
    let stable_facts = authorization::load_stable_facts(&mut tx, &issuer_host).await?;
    tx.commit()
        .await
        .map_err(RuntimeConfigurationError::DatabaseQuery)?;

    let authorization_source = std::sync::Arc::new(authorization::AuthorizationSource {
        environment_id,
        issuer_host: issuer_host.clone(),
        issuer_url: issuer_url.clone(),
        document: configuration_document,
        revision: revision.clone(),
        state: state.clone(),
        keys: runtime_keys.clone(),
        stable_facts,
    });
    Ok(DatabaseRuntimeConfiguration {
        authorization_source,
        environment_id,
        issuer_host,
        issuer_url,
        active_configuration_version_id,
        active_configuration_document_fingerprint: revision
            .active_configuration_document_fingerprint()
            .to_string(),
        active_runtime_key_set_fingerprint: revision
            .active_runtime_key_set_fingerprint()
            .to_string(),
        active_runtime_client_fingerprint: revision.active_runtime_client_fingerprint().to_string(),
        active_dcr_bearer_token_fingerprint: revision
            .active_dcr_bearer_token_fingerprint()
            .to_string(),
        state,
        runtime_keys,
    })
}

async fn begin_runtime_configuration_snapshot_on_connection(
    connection: &mut crate::dcr_persistence::admitted_connection::AdmittedConnection,
) -> Result<Transaction<'_, Postgres>, RuntimeConfigurationError> {
    let mut tx = connection
        .begin()
        .await
        .map_err(RuntimeConfigurationError::DatabaseQuery)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(RuntimeConfigurationError::DatabaseQuery)?;
    Ok(tx)
}

pub async fn load_active_runtime_configuration_revision_for_issuer_host(
    pool: &PgPool,
    issuer_host: &str,
) -> Result<RuntimeAuthorityRevision, RuntimeConfigurationError> {
    let issuer_host = issuer_host.trim();
    if issuer_host.is_empty() {
        return Err(RuntimeConfigurationError::EmptyIssuerHost);
    }

    let admitted = crate::dcr_persistence::admitted_connection::request_admission_active();
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool)
            .await
            .map_err(|error| {
                owner_read_error(RuntimeConfigurationError::DatabaseQuery(error), admitted)
            })?;
    let result = async {
        let mut tx = begin_runtime_configuration_snapshot_on_connection(&mut connection).await?;
        let revision =
            load_active_runtime_configuration_revision_for_issuer_host_in_tx(&mut tx, issuer_host)
                .await?;
        tx.commit()
            .await
            .map_err(RuntimeConfigurationError::DatabaseQuery)?;
        Ok(revision)
    }
    .await;
    connection.release().await;
    result.map_err(|error| owner_read_error(error, admitted))
}

// Classify only cancelled statements inside the finite owner-update admission.
// All callers still refuse this request. Other authority failures and calls
// outside this scope retain the existing restart policy.
fn owner_read_error(error: RuntimeConfigurationError, admitted: bool) -> RuntimeConfigurationError {
    let database = match &error {
        RuntimeConfigurationError::DatabaseQuery(database)
        | RuntimeConfigurationError::RuntimeClients(RuntimeClientSnapshotError::DatabaseQuery(
            database,
        ))
        | RuntimeConfigurationError::RuntimeKeys(RuntimeKeySetError::DatabaseQuery(database)) => {
            Some(database)
        }
        _ => None,
    };
    if admitted
        && database
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(|database| database.code().as_deref() == Some("57014"))
    {
        RuntimeConfigurationError::RequestAdmissionTimedOut
    } else {
        error
    }
}

pub(crate) async fn load_active_runtime_configuration_revision_for_issuer_host_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    issuer_host: &str,
) -> Result<RuntimeAuthorityRevision, RuntimeConfigurationError> {
    let issuer_host = issuer_host.trim();
    if issuer_host.is_empty() {
        return Err(RuntimeConfigurationError::EmptyIssuerHost);
    }

    let rows = sqlx::query(
        crate::runtime_authority_queries::ACTIVE_RUNTIME_AUTHORITY_REVISION_FOR_ISSUER_HOST,
    )
    .bind(issuer_host)
    .fetch_all(&mut **tx)
    .await
    .map_err(RuntimeConfigurationError::DatabaseQuery)?;

    let [row] = rows.as_slice() else {
        return if rows.is_empty() {
            Err(RuntimeConfigurationError::NotFound(issuer_host.to_string()))
        } else {
            Err(RuntimeConfigurationError::AmbiguousIssuerHost(
                issuer_host.to_string(),
            ))
        };
    };

    let active_configuration_version_id = row
        .try_get("active_configuration_version_id")
        .map_err(|_| RuntimeConfigurationError::RowDecode("active_configuration_version_id"))?;
    let active_configuration_document_fingerprint = row
        .try_get("active_configuration_document_fingerprint")
        .map_err(|_| {
            RuntimeConfigurationError::RowDecode("active_configuration_document_fingerprint")
        })?;
    let active_runtime_key_set_fingerprint = row
        .try_get("active_runtime_key_set_fingerprint")
        .map_err(|_| RuntimeConfigurationError::RowDecode("active_runtime_key_set_fingerprint"))?;
    let active_dcr_bearer_token_fingerprint = row
        .try_get("active_dcr_bearer_token_fingerprint")
        .map_err(|_| RuntimeConfigurationError::RowDecode("active_dcr_bearer_token_fingerprint"))?;
    let active_runtime_client_fingerprint =
        load_active_runtime_client_fingerprint_for_issuer_host_in_tx(tx, issuer_host).await?;

    Ok(RuntimeAuthorityRevision::try_new(
        active_configuration_version_id,
        active_configuration_document_fingerprint,
        active_runtime_key_set_fingerprint,
        active_runtime_client_fingerprint,
        active_dcr_bearer_token_fingerprint,
    )?)
}

pub async fn load_active_runtime_configuration_version_id_for_issuer_host(
    pool: &PgPool,
    issuer_host: &str,
) -> Result<Uuid, RuntimeConfigurationError> {
    load_active_runtime_configuration_revision_for_issuer_host(pool, issuer_host)
        .await
        .map(|revision| revision.active_configuration_version_id())
}

pub fn normalize_runtime_issuer_host_selector(issuer_host: &str) -> Option<String> {
    let trimmed = issuer_host.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return None;
    }

    let url = url::Url::parse(&format!("https://{trimmed}")).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return None;
    }
    crate::util::canonical_url_host_port(&url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_issuer_host_selector_normalizes_case_and_non_default_port() {
        assert_eq!(
            normalize_runtime_issuer_host_selector("Auth.Example.com:8443"),
            Some("auth.example.com:8443".to_string())
        );
        assert_eq!(
            normalize_runtime_issuer_host_selector("auth.example.com:443"),
            Some("auth.example.com".to_string())
        );
        assert_eq!(
            normalize_runtime_issuer_host_selector("LOCALHOST:80"),
            Some("localhost:80".to_string())
        );
        assert_eq!(
            normalize_runtime_issuer_host_selector("[::1]:8443"),
            Some("[::1]:8443".to_string())
        );
        assert_eq!(
            normalize_runtime_issuer_host_selector("[::1]:443"),
            Some("[::1]".to_string())
        );
    }

    #[test]
    fn runtime_issuer_host_selector_rejects_url_forms() {
        for value in [
            "",
            "   ",
            "https://auth.example.com",
            "auth.example.com/path",
            "auth.example.com?tenant=a",
            "auth.example.com#fragment",
            "user:pass@auth.example.com",
        ] {
            assert_eq!(normalize_runtime_issuer_host_selector(value), None);
        }
    }
}
