use super::{oauth, Error, Flow, PgTransaction, Result, Store, Uuid};

const ENVIRONMENT_FLOW_LIMIT: i64 = 10_000;
const INVITATION_FLOW_LIMIT: i64 = 16;

impl Store {
    pub(in crate::web::hosted) async fn reserve(
        &self,
        tx: &mut PgTransaction<'_>,
        domain: Uuid,
        invitation: Uuid,
    ) -> Result<()> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind(format!("hosted-flow:{}", self.environment))
            .execute(&mut **tx)
            .await?;
        // One identity remains charged while either its flow or its cleanup
        // exists. Pre-upgrade cleanup carries no invitation identity.
        let (environment_count, invitation_count): (i64, i64) = sqlx::query_as(
            "WITH residents(domain_id, invitation, flow_id) AS (
                SELECT domain_id, invitation, id FROM hosted_invitation.flow WHERE environment=$1
                UNION
                SELECT s.domain_id, s.invitation, COALESCE(s.flow_id, c.id)
                FROM hosted_invitation.cleanup c LEFT JOIN hosted_invitation.cleanup_scope s
                    ON s.cleanup_id=c.id WHERE c.environment=$1
             )
             SELECT count(*), count(*) FILTER (WHERE domain_id=$2 AND invitation=$3) FROM residents",
        )
        .bind(self.environment)
        .bind(domain)
        .bind(invitation)
        .fetch_one(&mut **tx)
        .await?;
        if environment_count >= ENVIRONMENT_FLOW_LIMIT || invitation_count >= INVITATION_FLOW_LIMIT
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    pub(in crate::web::hosted) async fn next_cleanup_slot(
        &self,
        tx: &mut PgTransaction<'_>,
        flow: Uuid,
    ) -> Result<i16> {
        // Issuance and retirement own the same flow row. Acknowledgement or
        // expiry can free a slot concurrently, but cannot take one away.
        sqlx::query_scalar(
            "SELECT slot FROM (VALUES (1::smallint), (2::smallint)) AS slots(slot)
             WHERE NOT EXISTS (SELECT 1 FROM hosted_invitation.cleanup_scope s
                               WHERE s.flow_id=$1 AND s.slot=slots.slot)
             ORDER BY slot LIMIT 1",
        )
        .bind(flow)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::Unavailable)
    }

    pub(in crate::web::hosted) async fn cleanup(
        &self,
        tx: &mut PgTransaction<'_>,
        flow: &Flow,
        cleanup: &oauth::Cleanup,
    ) -> Result<()> {
        let slot = self.next_cleanup_slot(tx, flow.id).await?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO hosted_invitation.cleanup(id,environment,deadline,sealed) VALUES($1,$2,$3,$4)")
            .bind(id).bind(self.environment).bind(cleanup.deadline)
            .bind(self.seal("cleanup", id, &(flow.domain, cleanup))?)
            .execute(&mut **tx).await?;
        sqlx::query("INSERT INTO hosted_invitation.cleanup_scope(cleanup_id,flow_id,slot,domain_id,invitation) VALUES($1,$2,$3,$4,$5)")
            .bind(id).bind(flow.id).bind(slot).bind(flow.domain).bind(flow.invitation)
            .execute(&mut **tx).await?;
        Ok(())
    }
}
