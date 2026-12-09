use super::{test_admin_pool, TestEnvironment, TestResult};
use crate::organizations::lifecycle::{Limits, Runtime, Selection};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::sync::Arc;
use uuid::Uuid;

/// Mount the product dispatcher on the isolated primary using its runtime login.
pub(crate) async fn observed_primary(
    primary: &PgPool,
    env: &TestEnvironment,
) -> TestResult<Arc<Runtime>> {
    let admin = test_admin_pool(primary).await?;
    let mut tx = admin.begin().await?;
    sqlx::query("LOCK TABLE aegaeon_lifecycle.current IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let selected: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT deployment_id, generation FROM aegaeon_lifecycle.current")
            .fetch_optional(&mut *tx)
            .await?;
    let (deployment, generation) = match selected {
        Some(pair) => pair,
        None => {
            let deployment = Uuid::new_v4();
            let generation = Uuid::new_v4();
            sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,NULL,$2,$3)")
                .bind(deployment)
                .bind(generation)
                .bind(Uuid::new_v4())
                .execute(&mut *tx)
                .await?;
            (deployment, generation)
        }
    };
    tx.commit().await?;
    admin.close().await;
    Ok(Runtime::checked(
        Selection::new(deployment, generation)?,
        PgPoolOptions::new().max_connections(4),
        primary.connect_options().as_ref().clone(),
        vec![(env.environment_id, env.issuer_url.clone())],
        Limits {
            ordinary: 4,
            revocation: 1,
            snapshot: 1,
        },
    )
    .await?)
}
