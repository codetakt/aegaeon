//! Durable state for one end-user account. No session or authorization is
//! issued here. The caller supplies authenticated scope, time and policy.
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::organizations::request_work::async_store;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use std::time::Duration;
use uuid::Uuid;

mod recovery;
mod totp;
pub(crate) use recovery::retire_account_factors;
pub use recovery::{
    EnrollmentPermit, FactorKind, Quota, RecoveryApproval, RecoveryCode, RecoverySession,
};
pub use totp::{SeedAlgorithm, TotpAttempt, TotpPolicy, WrappingKey, WrappingKeys};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FactorError {
    #[error("invalid or stale factor")]
    Invalid,
    #[error("retirement would remove a required sign-in method")]
    RetirementDenied,
    #[error("factor store unavailable")]
    Unavailable,
    #[error("signature counter exhausted")]
    Exhausted,
    #[error("signature counter did not advance")]
    SuspectedClone,
}

impl From<sqlx::Error> for FactorError {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Incarnation {
    pub id: Uuid,
    pub revision: i64,
}

#[derive(Clone)]
pub struct AccountFactors {
    pool: PgPool,
    pub(crate) environment: Uuid,
    pub(crate) user: Uuid,
}

impl AccountFactors {
    #[cfg(test)]
    pub(crate) fn pool_for_test(&self) -> PgPool {
        self.pool.clone()
    }

    pub fn new(pool: PgPool, environment: Uuid, user: Uuid) -> Self {
        Self {
            pool,
            environment,
            user,
        }
    }

    // All writers lock the same account before reading factors, checking
    // quotas or spending permits. A returned result always follows COMMIT.
    pub(crate) async fn write<T>(
        &self,
        action: impl AsyncFnOnce(&mut PgConnection) -> Result<T, FactorError>,
    ) -> Result<T, FactorError> {
        async_store::ensure_environment_if_scoped(self.environment)?;
        let mut connection = AdmittedConnection::acquire(&self.pool).await?;
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut tx = connection.begin().await?;
            self.lock_account_on(&mut tx).await?;
            let value = action(&mut tx).await?;
            async_store::admit_current_commit()?;
            tx.commit().await?;
            Ok(value)
        })
        .await;
        connection.release().await;
        result.map_err(|_| FactorError::Unavailable)?
    }

    pub(crate) async fn lock_account_on(&self, db: &mut PgConnection) -> Result<(), FactorError> {
        async_store::ensure_environment_if_scoped(self.environment)?;
        sqlx::query(
            "SELECT id FROM aegaeon.end_users
             WHERE environment_id=$1 AND id=$2 AND status='ACTIVE' FOR UPDATE",
        )
        .bind(self.environment)
        .bind(self.user)
        .fetch_optional(db)
        .await?
        .ok_or(FactorError::Invalid)?;
        Ok(())
    }

    /// Revoke exactly the observed incarnation. Preserve its tombstone and
    /// the independent account-wide TOTP floor and failure budget.
    pub async fn revoke(
        &self,
        kind: FactorKind,
        factor: Incarnation,
        now: i64,
    ) -> Result<(), FactorError> {
        if now < 0 {
            return Err(FactorError::Invalid);
        }
        self.write(async |db| self.revoke_on(db, kind, factor, now).await)
            .await
    }

    /// The caller owns the transaction, management authorization and audit.
    /// No result from this method implies that the outer transaction committed.
    pub(crate) async fn revoke_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        kind: FactorKind,
        factor: Incarnation,
        now: i64,
    ) -> Result<(), FactorError> {
        self.lock_account_on(tx).await?;
        self.revoke_on(tx, kind, factor, now).await
    }

    pub(crate) async fn revoke_on(
        &self,
        db: &mut PgConnection,
        kind: FactorKind,
        factor: Incarnation,
        now: i64,
    ) -> Result<(), FactorError> {
        if now < 0 {
            return Err(FactorError::Invalid);
        }
        let query = match kind {
            FactorKind::WebAuthn => "UPDATE aegaeon.end_user_webauthn_credentials
                SET revoked_at=GREATEST($5,registered_at),security_revision=CASE WHEN security_revision<9223372036854775807 THEN security_revision+1 ELSE security_revision END
                WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND security_revision=$4 AND revoked_at IS NULL",
            FactorKind::Totp => "UPDATE aegaeon.end_user_totp_factors
                SET revoked_at=$5,security_revision=CASE WHEN security_revision<9223372036854775807 THEN security_revision+1 ELSE security_revision END
                WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND security_revision=$4 AND revoked_at IS NULL",
        };
        let result = sqlx::query(query)
            .bind(self.environment)
            .bind(self.user)
            .bind(factor.id)
            .bind(factor.revision)
            .bind(now)
            .execute(db)
            .await?;
        exactly_one(result.rows_affected())
    }
}

pub(crate) fn exactly_one(n: u64) -> Result<(), FactorError> {
    if n == 1 {
        Ok(())
    } else {
        Err(FactorError::Invalid)
    }
}

#[cfg(test)]
pub(crate) mod tests;
