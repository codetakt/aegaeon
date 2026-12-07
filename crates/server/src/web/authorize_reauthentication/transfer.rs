//! Transfer a single browser interaction while retaining the original expiry.
use super::*;

pub(in crate::web) struct CompletedLogin {
    pub(super) pending: storage::Pending,
    pub(super) token: String,
    pub(super) browser: String,
}

impl CompletedLogin {
    pub(in crate::web) async fn consume(
        &self,
        state: &AppState,
        session: Option<&Value>,
    ) -> Result<(), Response> {
        storage::consume(
            state,
            &self.pending,
            &self.token,
            &self.browser,
            session.ok_or_else(invalid)?,
        )
        .await
    }

    async fn rotate(
        &self,
        state: &AppState,
        session: &Value,
        token: &str,
        browser: &str,
    ) -> Result<(), Response> {
        let mut connection =
            crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(
                &state.db_pool,
            )
            .await
            .map_err(|_| unavailable())?;
        crate::organizations::request_work::async_store::admit_current_commit()
            .map_err(|_| unavailable())?;
        // The same live slot changes hands in one primary write. Compare the
        // old handles too, so a late replay can never rotate the new receipt.
        let count = sqlx::query("UPDATE aegaeon.authorization_logins
            SET token_sha256=$1,browser_sha256=$2,csrf_sha256=NULL,session_snapshot=NULL,completed_at=NULL
            WHERE id=$3 AND environment_id=$4 AND issuer=$5 AND client_id=$6
            AND authorize_uri='/authorize' AND request_snapshot=$7 AND session_snapshot=$8
            AND token_sha256=$9 AND browser_sha256=$10 AND completed_at IS NOT NULL
            AND consumed_at IS NULL AND expires_at>clock_timestamp()")
            .bind(digest(token)).bind(digest(browser)).bind(self.pending.id)
            .bind(state.environment_id).bind(state.issuer.as_str()).bind(&self.pending.client_id)
            .bind(&self.pending.snapshot).bind(session).bind(digest(&self.token)).bind(digest(&self.browser))
            .execute(connection.as_mut().map_err(|_| unavailable())?).await.map_err(|_| unavailable())?
            .rows_affected();
        connection.release().await;
        if count == 1 {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

pub(in crate::web) struct PreviousConsent<'a> {
    pub(in crate::web) id: uuid::Uuid,
    pub(in crate::web) subject: &'a str,
    pub(in crate::web) sid: &'a str,
    pub(in crate::web) snapshot: &'a Value,
    pub(in crate::web) token_digest: &'a str,
}

impl PreviousConsent<'_> {
    pub(super) async fn retire(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        state: &AppState,
    ) -> Result<(), Response> {
        let count = sqlx::query(
            "UPDATE aegaeon.authorization_consents SET decision='deny',decided_at=now()
            WHERE id=$1 AND environment_id=$2 AND issuer=$3 AND subject=$4 AND session_sha256=$5
            AND request_snapshot=$6 AND token_sha256=$7 AND decision IS NULL AND expires_at>clock_timestamp()",
        )
        .bind(self.id)
        .bind(state.environment_id)
        .bind(state.issuer.as_str())
        .bind(self.subject)
        .bind(digest(self.sid))
        .bind(self.snapshot)
        .bind(self.token_digest)
        .execute(&mut **tx)
        .await
        .map_err(|_| unavailable())?
        .rows_affected();
        if count == 1 {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

pub(in crate::web) async fn start(
    state: &AppState,
    ctx: &AuthorizeRequestContext,
    consent: Option<&PreviousConsent<'_>>,
    upstream: Option<&crate::organizations::authentication::OriginalAuthentication>,
) -> Result<(String, String), Response> {
    let token = random_token()?;
    let browser = random_token()?;
    if let Some(login) = &ctx.pending_organization_login {
        login
            .rotate(
                state,
                ctx.reauthentication_session.as_ref().ok_or_else(invalid)?,
                &token,
                &browser,
            )
            .await?;
    } else {
        storage::create(state, ctx, &token, &browser, consent, upstream).await?;
    }
    Ok(login_handles(&token, &browser))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::organizations::repository_tests::Fixture;
    use crate::web::test_support::{test_app_state, TestResult};

    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL"]
    async fn pg_retiring_consent_requires_the_current_form_token() -> TestResult {
        let fixture = Fixture::new().await?;
        let state = test_app_state(fixture.pool.clone(), &fixture.env).await?;
        let result = async {
            let mut tx = fixture.pool.begin().await?;
            let snapshot = serde_json::json!({"form": "repeated"});
            let old = digest("old-form");
            let current = digest("replacement-form");
            let sid = "test-session";
            let id = sqlx::query_scalar("INSERT INTO aegaeon.authorization_consents
                (environment_id,issuer,subject,session_sha256,token_sha256,authorize_uri,request_snapshot,created_at,expires_at)
                VALUES ($1,$2,'subject',$3,$4,'/authorize',$5,now(),now()+interval '5 minutes') RETURNING id")
                .bind(state.environment_id).bind(state.issuer.as_str()).bind(digest(sid)).bind(&current)
                .bind(&snapshot).fetch_one(&mut *tx).await?;
            let previous = PreviousConsent { id, subject: "subject", sid, snapshot: &snapshot, token_digest: &old };
            assert!(previous.retire(&mut tx, &state).await.is_err());
            let decision: Option<String> = sqlx::query_scalar("SELECT decision FROM aegaeon.authorization_consents WHERE id=$1")
                .bind(id).fetch_one(&mut *tx).await?;
            assert!(decision.is_none());
            let replacement = PreviousConsent { token_digest: &current, ..previous };
            replacement.retire(&mut tx, &state).await.map_err(|_| "current form could not retire")?;
            let decision: String = sqlx::query_scalar("SELECT decision FROM aegaeon.authorization_consents WHERE id=$1")
                .bind(id).fetch_one(&mut *tx).await?;
            assert_eq!(decision, "deny");
            tx.rollback().await?;
            Ok(())
        }.await;
        fixture.cleanup(result).await
    }
}
