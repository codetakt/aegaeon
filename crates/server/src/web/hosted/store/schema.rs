//! The hosted store has its own owner and migration history, separate from Atlas.
use aegaeon_crypto::hash::sha256_digest;
use anyhow::{ensure, Context};
use sqlx::PgPool;

const CATALOG: &str = include_str!("../../../../../../db/hosted-invitations/verify-catalog.sql");
pub(super) const REVISIONS: [&[u8]; 4] = [
    include_bytes!("../../../../../../db/hosted-invitations/migrations/001_flows.sql"),
    include_bytes!("../../../../../../db/hosted-invitations/migrations/002_version_ledger.sql"),
    include_bytes!("../../../../../../db/hosted-invitations/migrations/003_landing_imports.sql"),
    include_bytes!("../../../../../../db/hosted-invitations/migrations/004_cleanup_scope.sql"),
];

pub(super) async fn verify(pool: &PgPool) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT set_config('search_path','pg_catalog',true), set_config('statement_timeout','5s',true)")
        .execute(&mut *tx).await?;
    sqlx::query(CATALOG)
        .execute(&mut *tx)
        .await
        .context("unsupported hosted invitation catalog")?;
    let revisions: Vec<(i32, Vec<u8>)> = sqlx::query_as(
        "SELECT version, checksum FROM hosted_invitation.schema_migrations ORDER BY version LIMIT $1",
    )
    .bind(i64::try_from(REVISIONS.len() + 1)?)
    .fetch_all(&mut *tx)
    .await
    .context("hosted invitation store requires its versioned migrations")?;
    ensure!(
        revisions.len() == REVISIONS.len()
            && revisions.iter().zip((1..).zip(REVISIONS)).all(
                |((version, checksum), (expected, source))| {
                    *version == expected && checksum.as_slice() == sha256_digest(source)
                }
            ),
        "unsupported hosted invitation migration history"
    );
    let writable_history: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT FROM pg_roles r WHERE pg_has_role(session_user, r.oid, 'SET')
             AND (has_schema_privilege(r.oid, 'hosted_invitation', 'CREATE')
                 OR has_table_privilege(r.oid, 'hosted_invitation.schema_migrations',
                                        'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
                 OR has_any_column_privilege(r.oid, 'hosted_invitation.schema_migrations',
                                             'INSERT,UPDATE'))
         )",
    )
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        !writable_history,
        "hosted serving login can alter migration history"
    );
    sqlx::query(super::LANDING_CLOCK).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
