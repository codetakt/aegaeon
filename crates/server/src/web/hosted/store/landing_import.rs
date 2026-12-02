//! Record an import together with its flow. Scanner GETs create no database state.
use super::{Error, PgTransaction, Result, Store};
use crate::web::hosted::cookies::LandingNonce;
use crate::web::hosted_page::MailLink;

const MAX_IMPORT_RECEIPTS: i64 = 10_000;
const MAX_ORIGINAL_IMPORTS: i64 = 8_000;
const MAX_INVITATION_IMPORTS: i64 = 128;
const MAX_INVITATION_ORIGINAL_IMPORTS: i64 = 64;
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
        link: &MailLink,
    ) -> Result<()> {
        let inserted = sqlx::query("INSERT INTO hosted_invitation.landing_import(environment,nonce,expires_at,domain_id,invitation,original_invitation)
            SELECT $1,$2,$3,$5,$6,$7 WHERE floor(extract(epoch FROM clock_timestamp()))::bigint BETWEEN $4 AND $3-1
            ON CONFLICT (environment,nonce) DO NOTHING")
            .bind(self.environment).bind(nonce.id).bind(nonce.expires_at).bind(nonce.issued_at)
            .bind(link.domain_id).bind(link.invitation_id).bind(link.template == "organization_invitation")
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
        let (within_limits, now): (bool, i64) = sqlx::query_as(
            "SELECT count(*) <= $3
                AND count(*) FILTER (WHERE n.original_invitation AND r.original_invitation IS NOT FALSE) <= $4
                AND count(*) FILTER (WHERE (r.domain_id,r.invitation)=(n.domain_id,n.invitation)) <= $5
                AND count(*) FILTER (WHERE n.original_invitation AND r.original_invitation
                    AND (r.domain_id,r.invitation)=(n.domain_id,n.invitation)) <= $6,
                floor(extract(epoch FROM clock_timestamp()))::bigint
             FROM hosted_invitation.landing_import n JOIN hosted_invitation.landing_import r
                ON r.environment=n.environment
             WHERE n.environment=$1 AND n.nonce=$2
             GROUP BY n.domain_id,n.invitation,n.original_invitation",
        )
        .bind(self.environment)
        .bind(nonce.id)
        .bind(MAX_IMPORT_RECEIPTS)
        .bind(MAX_ORIGINAL_IMPORTS)
        .bind(MAX_INVITATION_IMPORTS)
        .bind(MAX_INVITATION_ORIGINAL_IMPORTS)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::Refused)?;
        if !nonce.valid_at(now) || now >= link_deadline {
            return Err(Error::Refused);
        }
        if !within_limits {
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
