use super::{AppState, AssetRead, Serving};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::organizations::{lifecycle::Selection, request_work::async_store};
use sqlx::PgConnection;
use std::sync::{Arc, LazyLock};
use uuid::Uuid;

/// The standard runtime pins the selected primary at startup. An empty
/// lifecycle table is a valid selection and must remain empty on each read.
#[derive(Clone, Copy, Default)]
pub(crate) enum PrimaryEpoch {
    #[default]
    Unavailable,
    Ready(Option<Selection>),
}

impl AppState {
    pub(crate) async fn capture_brand_asset_primary(&mut self) {
        let result = sqlx::query_as::<_, (Option<Uuid>, Option<Uuid>)>(
            "SELECT g.deployment_id,g.generation FROM (VALUES (true)) AS origin(singleton)
             LEFT JOIN aegaeon_lifecycle.current g USING (singleton) WHERE NOT pg_is_in_recovery()",
        )
        .fetch_one(&self.db_pool)
        .await
        .and_then(|epoch| match epoch {
            (None, None) => Ok(None),
            (Some(deployment), Some(generation)) => {
                Selection::new(deployment, generation).map(Some)
            }
            _ => Err(unavailable()),
        });
        self.brand_asset_primary = match result {
            Ok(epoch) => PrimaryEpoch::Ready(epoch),
            Err(error) => {
                tracing::warn!(%error, "could not bind branding reads to the startup primary");
                PrimaryEpoch::Unavailable
            }
        };
    }
}

fn unavailable() -> sqlx::Error {
    sqlx::Error::Protocol("asset authority unavailable".into())
}

// The ordinary restart guard allows client projections to refresh independently.
// An image read can tolerate a presentation-only configuration change, while
// the issuer's key and credential revision must still match the loaded server.
static LOOKUP: LazyLock<String> = LazyLock::new(|| {
    format!(
    "WITH authority AS ({})
     SELECT (SELECT b.png
               FROM aegaeon.hosted_brand_assets b
               JOIN aegaeon.hosted_brand_web_pins p USING (environment_id, digest)
              WHERE b.environment_id=a.environment_id AND b.digest=$2
                AND (p.active OR p.rollback OR p.render_until>clock_timestamp()
                     OR (p.drained_deployment,p.drained_generation)
                        IS DISTINCT FROM (g.deployment_id,g.generation)))
       FROM authority r
       JOIN aegaeon.active_runtime_environments a ON a.configuration_version_id=r.active_configuration_version_id
       JOIN aegaeon.configuration_versions old ON old.id=$5 AND old.environment_id=a.environment_id
       LEFT JOIN aegaeon_lifecycle.current g ON g.singleton
      WHERE a.environment_id=$3 AND a.issuer_url=$4 AND NOT pg_is_in_recovery()
        AND g.deployment_id IS NOT DISTINCT FROM $6 AND g.generation IS NOT DISTINCT FROM $7
        AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
            old.configuration_document::text, pg_catalog.getdatabaseencoding())), 'hex')=$8
        AND old.configuration_document-'presentation'=a.configuration_document-'presentation'
        AND r.active_runtime_key_set_fingerprint=$9 AND r.active_dcr_bearer_token_fingerprint=$10",
    crate::runtime_authority_queries::ACTIVE_RUNTIME_AUTHORITY_REVISION_FOR_ISSUER_HOST
)
});

pub(super) async fn read(
    state: &AppState,
    read: &AssetRead,
    serving: Serving,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    match serving {
        Serving::Observed => {
            let owner = async_store::current_epoch_owner(state.environment_id)?;
            let epoch = owner
                .epoch_binding()?
                .runtime_selection()
                .map_err(|_| unavailable())?;
            let mut connection = owner
                .connection_retaining(&state.db_pool, Some(Arc::clone(&read.permit)))
                .await?;
            let result = png(state, read, Some(epoch), connection.as_mut()?).await;
            connection.release().await;
            result
        }
        Serving::Standard => {
            let PrimaryEpoch::Ready(epoch) = state.brand_asset_primary else {
                return Err(unavailable());
            };
            let mut connection = AdmittedConnection::acquire_unobserved_retaining(
                &state.db_pool,
                Arc::clone(&read.permit),
            )
            .await?;
            let result = png(state, read, epoch, connection.as_mut()?).await;
            connection.release().await;
            result
        }
    }
}

async fn png(
    state: &AppState,
    read: &AssetRead,
    epoch: Option<Selection>,
    connection: &mut PgConnection,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let loaded = state
        .runtime_authority
        .revision()
        .map_err(|_| unavailable())?;
    // A missing authority row must fail closed even if the digest is unknown.
    // A present authority with no live web pin returns one NULL result.
    sqlx::query_scalar(&LOOKUP)
        .bind(state.runtime_authority.issuer_host())
        .bind(&read.digest)
        .bind(state.environment_id)
        .bind(state.issuer.as_str())
        .bind(loaded.active_configuration_version_id())
        .bind(epoch.map(Selection::deployment_id))
        .bind(epoch.map(Selection::generation))
        .bind(loaded.active_configuration_document_fingerprint())
        .bind(loaded.active_runtime_key_set_fingerprint())
        .bind(loaded.active_dcr_bearer_token_fingerprint())
        .fetch_one(connection)
        .await
}
