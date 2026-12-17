//! Single-use, end-user WebAuthn reservations. Callers obtain the transaction
//! from authenticated browser state and a fresh identifier for each issuance.
//! This store never authenticates a credential or issues a session.

use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::organizations::lifecycle::Selection;
use crate::organizations::request_work::async_store;
use aegaeon_pure::local_auth::challenge::{Binding, Challenge, Claimed, Purpose, Transaction};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::{PgPool, Postgres, Row};
use std::num::NonZeroU128;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Clone)]
pub struct PostgresChallenges {
    pool: PgPool,
    environment: Uuid,
    namespace: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ChallengeError {
    #[error("invalid WebAuthn reservation")]
    Invalid,
    #[error("WebAuthn reservation unavailable")]
    Unavailable,
}

impl From<sqlx::Error> for ChallengeError {
    fn from(_: sqlx::Error) -> Self {
        // Database diagnostics can contain identifiers and challenge bytes.
        Self::Unavailable
    }
}

fn now() -> Result<i64, ChallengeError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ChallengeError::Unavailable)?;
    i64::try_from(duration.as_secs()).map_err(|_| ChallengeError::Unavailable)
}

fn uuid(value: NonZeroU128) -> Uuid {
    Uuid::from_u128(value.get())
}

fn columns(purpose: Purpose) -> (&'static str, Option<Uuid>, Option<Uuid>) {
    match purpose {
        Purpose::DiscoverableSignIn => ("discoverable", None, None),
        Purpose::AccountSignIn { account } => ("account", Some(uuid(account)), None),
        Purpose::Enrollment { account, session } => {
            ("enrollment", Some(uuid(account)), Some(uuid(session)))
        }
        Purpose::SecondFactor { account, primary } => {
            ("second_factor", Some(uuid(account)), Some(uuid(primary)))
        }
        Purpose::StepUp { account, challenge } => {
            ("step_up", Some(uuid(account)), Some(uuid(challenge)))
        }
        Purpose::RecoveryEnrollment { account, permit } => (
            "recovery_enrollment",
            Some(uuid(account)),
            Some(uuid(permit)),
        ),
    }
}

fn restored_purpose(row: &PgRow) -> Result<Purpose, ChallengeError> {
    let id = |value: Uuid| NonZeroU128::new(value.as_u128()).ok_or(ChallengeError::Invalid);
    let name: &str = row.try_get("purpose")?;
    let account: Option<Uuid> = row.try_get("account_id")?;
    let other: Option<Uuid> = row.try_get("continuation_id")?;
    Ok(match (name, account, other) {
        ("discoverable", None, None) => Purpose::DiscoverableSignIn,
        ("account", Some(a), None) => Purpose::AccountSignIn { account: id(a)? },
        ("enrollment", Some(a), Some(s)) => Purpose::Enrollment {
            account: id(a)?,
            session: id(s)?,
        },
        ("second_factor", Some(a), Some(p)) => Purpose::SecondFactor {
            account: id(a)?,
            primary: id(p)?,
        },
        ("step_up", Some(a), Some(c)) => Purpose::StepUp {
            account: id(a)?,
            challenge: id(c)?,
        },
        ("recovery_enrollment", Some(a), Some(p)) => Purpose::RecoveryEnrollment {
            account: id(a)?,
            permit: id(p)?,
        },
        _ => return Err(ChallengeError::Invalid),
    })
}

impl PostgresChallenges {
    /// Use the serving pool for the checked lifecycle selection. Always
    /// separate restored generations, even in the same Environment.
    pub fn new(
        pool: PgPool,
        selection: Selection,
        environment: Uuid,
    ) -> Result<Self, ChallengeError> {
        let scope = selection
            .namespace(environment)
            .map_err(|_| ChallengeError::Invalid)?;
        Ok(Self {
            pool,
            environment,
            namespace: scope.replay_namespace("end_user_webauthn"),
        })
    }

    // A RETURNING row is provisional until COMMIT returns successfully. Use
    // raw rows so that even a decode failure cannot undo a claimed attempt.
    async fn committed(
        &self,
        query: sqlx::query::Query<'_, Postgres, PgArguments>,
    ) -> Result<Option<PgRow>, ChallengeError> {
        async_store::ensure_environment_if_scoped(self.environment)?;
        let mut connection = AdmittedConnection::acquire(&self.pool).await?;
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut tx = connection.begin().await?;
            let row = query.fetch_optional(&mut *tx).await?;
            async_store::admit_current_commit()?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(row)
        })
        .await;
        connection.release().await;
        Ok(result.map_err(|_| ChallengeError::Unavailable)??)
    }

    /// Return fresh bytes only after durable insertion. A duplicate live
    /// transaction must never silently replace an outstanding challenge.
    pub async fn issue(
        &self,
        transaction: Transaction,
        binding: Binding<'_>,
        ttl: i64,
    ) -> Result<[u8; 32], ChallengeError> {
        if uuid(transaction.environment) != self.environment {
            return Err(ChallengeError::Invalid);
        }
        let mut bytes = [0; 32];
        aegaeon_crypto::rand::fill_random(&mut bytes).map_err(|_| ChallengeError::Unavailable)?;
        let challenge = Challenge::issue(transaction, binding, bytes, now()?, ttl)
            .ok_or(ChallengeError::Invalid)?;
        let (purpose, account, other) = columns(binding.purpose);
        let insert = sqlx::query(
            "INSERT INTO aegaeon.runtime_webauthn_challenges
             (namespace,environment_id,browser_transaction_id,purpose,account_id,continuation_id,
              rp_id,origin,challenge,issued_at_epoch_secs,expires_at_epoch_secs,expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,to_timestamp($11::bigint))
             RETURNING 1",
        )
        .bind(&self.namespace)
        .bind(self.environment)
        .bind(uuid(transaction.browser))
        .bind(purpose)
        .bind(account)
        .bind(other)
        .bind(binding.rp_id)
        .bind(binding.origin)
        .bind(bytes.as_slice())
        .bind(challenge.issued_at)
        .bind(challenge.expires_at);
        self.committed(insert)
            .await?
            .ok_or(ChallengeError::Unavailable)?;
        Ok(bytes)
    }

    /// Only trusted transaction identity selects a row. Run response parsing,
    /// live binding checks and verification inside `finish`. An invalid response
    /// burns the attempt. On a failed or uncertain commit never call `finish`.
    pub async fn consume<T>(
        &self,
        transaction: Transaction,
        finish: impl FnOnce(Claimed<'_>) -> Option<T>,
    ) -> Result<Option<T>, ChallengeError> {
        if uuid(transaction.environment) != self.environment {
            return Ok(None);
        }
        let delete = sqlx::query(
            "DELETE FROM aegaeon.runtime_webauthn_challenges
             WHERE namespace=$1 AND environment_id=$2 AND browser_transaction_id=$3
             RETURNING purpose,account_id,continuation_id,rp_id,origin,challenge,
                       issued_at_epoch_secs,expires_at_epoch_secs,
                       clock_timestamp() >= to_timestamp(issued_at_epoch_secs)
                       AND clock_timestamp() < expires_at AS live",
        )
        .bind(&self.namespace)
        .bind(self.environment)
        .bind(uuid(transaction.browser));
        let Some(row) = self.committed(delete).await? else {
            return Ok(None);
        };
        if !row.try_get::<bool, _>("live")? {
            return Ok(None);
        }
        let mut challenge = Challenge {
            transaction,
            binding: Binding {
                rp_id: row.try_get("rp_id")?,
                origin: row.try_get("origin")?,
                purpose: restored_purpose(&row)?,
            },
            bytes: row
                .try_get::<&[u8], _>("challenge")?
                .try_into()
                .map_err(|_| ChallengeError::Invalid)?,
            issued_at: row.try_get("issued_at_epoch_secs")?,
            expires_at: row.try_get("expires_at_epoch_secs")?,
            consumed: false,
        };
        Ok(challenge.claim(transaction, now()?).ok().and_then(finish))
    }

    /// Delete at most one bounded batch. The writer cannot use SELECT FOR
    /// UPDATE, which requires a privilege to rewrite the reservation.
    pub async fn cleanup_expired(&self) -> Result<(), ChallengeError> {
        let cleanup = sqlx::query(
            "DELETE FROM aegaeon.runtime_webauthn_challenges
             WHERE namespace=$1 AND environment_id=$2 AND expires_at <= statement_timestamp()
               AND browser_transaction_id IN (
                 SELECT browser_transaction_id FROM aegaeon.runtime_webauthn_challenges
                 WHERE namespace=$1 AND environment_id=$2 AND expires_at <= statement_timestamp()
                 ORDER BY expires_at LIMIT $3)",
        )
        .bind(&self.namespace)
        .bind(self.environment)
        .bind(i64::from(crate::runtime_security_cleanup::BATCH_ROWS));
        self.committed(cleanup).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
