use super::*;
use crate::authcode::{
    store::TokenStore,
    token::AccessTokenAudiencePolicy,
    types::{AccessToken, BearerTokenMeta, BearerTokenMetaInput},
};
use crate::device_authz::{DeviceCodeStore, DevicePollResult};
use anyhow::Context;
use sqlx::{postgres::PgPoolOptions, Executor, PgPool};
use uuid::Uuid;
#[path = "tests/cleanup.rs"]
mod cleanup;
#[path = "tests/expiry.rs"]
mod expiry;
#[path = "tests/transactions.rs"]
mod transactions;
struct Fixture {
    admin: PgPool,
    pool: PgPool,
    database: PostgresGrantDatabase,
    name: String,
}

// SQLx 0.8.6 can return a connection to the idle queue after close() has
// inspected that queue but before its final permit becomes available. Keep
// draining this owned pool until its connections are gone. Callers retain the
// existing cleanup deadline; server backend disappearance is checked separately.
async fn close_fixture_pool(pool: &PgPool) {
    loop {
        pool.close().await;
        if pool.size() == 0 {
            return;
        }
        tokio::task::yield_now().await;
    }
}

impl Fixture {
    async fn new() -> anyhow::Result<Self> {
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&std::env::var("AEGAEON_TEST_ADMIN_DATABASE_URL")?)
            .await?;
        let name = format!("device_state_{}", Uuid::new_v4().simple());
        admin
            .execute(format!("CREATE DATABASE {name}").as_str())
            .await?;
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect_with(admin.connect_options().as_ref().clone().database(&name))
            .await?;
        pool.execute("CREATE SCHEMA aegaeon").await?;
        for sql in [
            crate::organization_schema::component!("runtime_token_grants"),
            crate::organization_schema::component!("runtime_device_codes"),
            crate::organization_schema::component!("runtime_device_credential_authority"),
        ] {
            sqlx::raw_sql(sql).execute(&pool).await?;
        }
        let database = PostgresGrantDatabase::new(
            pool.clone(),
            &crate::config::RuntimeStateNamespace::from_environment_id(Uuid::new_v4()),
        );
        Ok(Self {
            admin,
            pool,
            database,
            name,
        })
    }
    fn devices(&self, ttl: u64) -> anyhow::Result<DeviceCodeStore> {
        Ok(DeviceCodeStore::from_postgres(
            self.database.clone(),
            ttl,
            5,
        )?)
    }
    fn tokens(&self) -> TokenStore {
        TokenStore::from_postgres(self.database.clone())
    }
    async fn create(
        &self,
        ttl: u64,
        resource: Option<&str>,
    ) -> anyhow::Result<(
        DeviceCodeStore,
        crate::device_authz::DeviceAuthorizationResponse,
    )> {
        let store = self.devices(ttl)?;
        let code = store
            .try_create_with_resource_async(
                "client".into(),
                Some("read".into()),
                resource.map(str::to_string),
                None,
                "https://issuer.example/device".into(),
            )
            .await
            .ok_or_else(|| anyhow::anyhow!("code missing"))?;
        Ok((store, code))
    }
    async fn prepare(
        &self,
        store: &DeviceCodeStore,
        code: &crate::device_authz::DeviceAuthorizationResponse,
    ) -> anyhow::Result<PostgresDeviceGrantCommit> {
        anyhow::ensure!(store
            .try_approve_async(code.user_code.clone(), "subject".into(), None)
            .await
            .map_err(anyhow::Error::msg)?);
        let (result, commit) = store
            .prepare_token_grant_async(
                code.device_code.clone(),
                "client".into(),
                None,
                None,
                AccessTokenAudiencePolicy::new(false, None),
            )
            .await
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(matches!(result, DevicePollResult::Approved { .. }));
        commit.ok_or_else(|| anyhow::anyhow!("commit missing"))
    }
    async fn count(&self) -> anyhow::Result<(i64, i64)> {
        Ok(sqlx::query_as("SELECT (SELECT count(*) FROM aegaeon.runtime_device_codes),(SELECT count(*) FROM aegaeon.runtime_token_capabilities)").fetch_one(&self.pool).await?)
    }
    async fn finish(self) -> anyhow::Result<()> {
        let mut phase = "closing the client pool";
        let mut remaining = Vec::<(i32, Option<String>, Option<String>)>::new();
        let cleanup = tokio::time::timeout(Duration::from_secs(3), async {
            close_fixture_pool(&self.pool).await;
            phase = "waiting for database backends";
            loop {
                // SQLx sends Terminate and closes the client socket; the server
                // may not have removed its backend when pool.close() returns.
                // This UUID-named database belongs only to this fixture. Do not
                // terminate sessions, force DROP, or inspect their query text.
                remaining = sqlx::query_as(
                    "SELECT pid, backend_start::text, state FROM pg_stat_activity \
                     WHERE datname=$1 ORDER BY pid LIMIT 33",
                )
                .bind(&self.name)
                .fetch_all(&self.admin)
                .await?;
                if remaining.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            phase = "dropping the database";
            self.admin
                .execute(format!("DROP DATABASE {}", self.name).as_str())
                .await?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| {
            format!(
                "device fixture {} timed out {phase}; last observed backends (at most 33): {remaining:?}",
                self.name
            )
        })
        .and_then(|result| result);
        // A failed drain or DROP must not skip closing the admin pool.
        let admin_cleanup =
            tokio::time::timeout(Duration::from_secs(3), close_fixture_pool(&self.admin))
                .await
                .context("device fixture admin pool did not close");
        combine_result(cleanup, admin_cleanup)
    }
    async fn cleanup(self, result: anyhow::Result<()>) -> anyhow::Result<()> {
        combine_result(result, self.finish().await)
    }
}

fn combine_result(result: anyhow::Result<()>, cleanup: anyhow::Result<()>) -> anyhow::Result<()> {
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => Err(error.context(format!(
            "additional device fixture cleanup failure: {cleanup:#}"
        ))),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), cleanup) => cleanup,
    }
}
fn grant() -> (AccessToken, BearerTokenMeta) {
    let a = AccessToken::new("client".into(), "subject".into(), Some("read".into()), 300);
    let m = BearerTokenMeta::new(BearerTokenMetaInput {
        token_id: a.token.clone(),
        client_id: a.client_id.clone(),
        user_id: a.user_id.clone(),
        granted_scopes: vec!["read".into()],
        audience: "client".into(),
        sender_binding: None,
        authorization_details: None,
        auth_time_epoch_secs: None,
        acr: None,
        issued_at: a.created_at,
        expires_at: a.created_at + Duration::from_secs(300),
        refresh_parent: None,
    });
    (a, m)
}
