//! Record an import together with its flow. Scanner GETs create no database state.
use super::{Error, PgTransaction, Result, Store};
use crate::web::hosted::cookies::LandingNonce;

const MAX_IMPORT_RECEIPTS: i64 = 10_000;
const PRUNE: &str = "DELETE FROM hosted_invitation.landing_import WHERE environment=$1 AND nonce IN
    (SELECT nonce FROM hosted_invitation.landing_import WHERE environment=$1
     AND expires_at <= floor(extract(epoch FROM statement_timestamp()))::bigint
     ORDER BY expires_at,nonce LIMIT 128)";

impl LandingNonce {
    pub(in crate::web::hosted) fn valid_at(&self, time: i64) -> bool {
        (self.issued_at..self.expires_at).contains(&time)
    }

    pub(in crate::web::hosted) async fn check_at_store(
        &self,
        tx: &mut PgTransaction<'_>,
    ) -> Result<()> {
        let time =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut **tx)
                .await?;
        if !self.valid_at(time) {
            return Err(Error::Refused);
        }
        Ok(())
    }
}

impl Store {
    fn import_capacity_key(&self) -> String {
        format!("hosted-import-receipts:{}", self.environment)
    }

    pub(in crate::web::hosted) async fn reserve_landing_import(
        &self,
        tx: &mut PgTransaction<'_>,
        nonce: &LandingNonce,
    ) -> Result<()> {
        let inserted = sqlx::query("INSERT INTO hosted_invitation.landing_import(environment,nonce,expires_at)
            SELECT $1,$2,$3 WHERE floor(extract(epoch FROM clock_timestamp()))::bigint BETWEEN $4 AND $3-1
            ON CONFLICT (environment,nonce) DO NOTHING")
            .bind(self.environment).bind(nonce.id).bind(nonce.expires_at).bind(nonce.issued_at)
            .execute(&mut **tx).await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::Refused);
        }
        Ok(())
    }

    pub(in crate::web::hosted) async fn finish_landing_import(
        &self,
        tx: &mut PgTransaction<'_>,
        nonce: &LandingNonce,
        link_deadline: i64,
    ) -> Result<()> {
        // Only a validated import takes the capacity lock. No issuer calls follow it.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(self.import_capacity_key())
            .execute(&mut **tx)
            .await?;
        sqlx::query(PRUNE)
            .bind(self.environment)
            .execute(&mut **tx)
            .await?;
        let (count, now): (i64, i64) = sqlx::query_as(
            "SELECT count(*),floor(extract(epoch FROM clock_timestamp()))::bigint
            FROM hosted_invitation.landing_import WHERE environment=$1",
        )
        .bind(self.environment)
        .fetch_one(&mut **tx)
        .await?;
        if !nonce.valid_at(now) || now >= link_deadline {
            return Err(Error::Refused);
        }
        if count > MAX_IMPORT_RECEIPTS {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    pub(super) async fn prune_landing_imports(&self, tx: &mut PgTransaction<'_>) -> Result<()> {
        let allowed: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))")
                .bind(self.import_capacity_key())
                .fetch_one(&mut **tx)
                .await?;
        if allowed {
            sqlx::query(PRUNE)
                .bind(self.environment)
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }
}
