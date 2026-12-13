//! Bounded durable admission. Callers must not expose these outcomes as an
//! account-existence response. Public requests perform no account lookup here.
use crate::local_credentials::LocalCredentialAuthority;
use crate::organizations::{repository::RepositoryError, AuthorityError};
use sqlx::{PgPool, Postgres, Transaction};
use std::{net::IpAddr, time::Duration};
use uuid::Uuid;

mod context;
mod key;
pub use key::BudgetKey;

#[cfg(test)]
pub(super) fn test_address_bucket(
    key: &BudgetKey,
    environment: Uuid,
    normalized: &str,
) -> [u8; 32] {
    key.slot(environment, b"address", normalized.as_bytes())
}

const SLOTS: u16 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Request,
    Delivery,
    Verification,
}

impl Stage {
    const fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Delivery => "delivery",
            Self::Verification => "verification",
        }
    }

    const fn limits(self) -> Limits {
        match self {
            Self::Request => Limits {
                aggregate: 1000,
                source: 30,
                address: 10,
                account: 0,
                seconds: 60,
            },
            Self::Delivery => Limits {
                aggregate: 200,
                source: 10,
                address: 5,
                account: 3,
                seconds: 3600,
            },
            Self::Verification => Limits {
                aggregate: 1000,
                source: 30,
                address: 10,
                account: 10,
                seconds: 600,
            },
        }
    }
}

struct Limits {
    aggregate: i64,
    source: i64,
    address: i64,
    account: i64,
    seconds: i64,
}

/// No Debug/Serialize: addresses and account identifiers are private inputs.
pub struct Attempt<'a> {
    pub environment: Uuid,
    pub stage: Stage,
    pub address: &'a str,
    /// The actual peer address from trusted ingress, never an unchecked header.
    pub source: IpAddr,
    /// Required for delivery, absent at public request admission. A current
    /// account fact is not proof authority to reset that account's password.
    pub account: Option<&'a LocalCredentialAuthority>,
}

fn require(value: bool) -> Result<(), RepositoryError> {
    value
        .then_some(())
        .ok_or_else(|| AuthorityError::Forbidden.into())
}

/// Consume all relevant budgets atomically on the selected PostgreSQL runtime.
/// Returns false for saturation without partial charges or account mutation.
/// A new call is a new attempt; errors and lost replies must never auto-retry.
///
/// # Errors
/// Refuses missing/changed policy or key, foreign/stale authority, malformed
/// input, storage failure and deadline expiry. The caller must use the same
/// bounded asynchronous public response for every internal outcome.
pub async fn consume(
    pool: &PgPool,
    key: &BudgetKey,
    attempt: Attempt<'_>,
) -> Result<bool, RepositoryError> {
    let comparison_key = crate::contact_primitives::comparison_key(attempt.address)
        .map_err(|_| AuthorityError::Invalid)?;
    require(!attempt.environment.is_nil())?;
    require(match attempt.stage {
        Stage::Request => attempt.account.is_none(),
        Stage::Delivery => attempt.account.is_some(),
        Stage::Verification => true,
    })?;
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let outcome = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tx = connection.begin().await?;
        context::validate(&mut tx, key, &attempt).await?;
        let allowed = charge(&mut tx, key, &attempt, &comparison_key).await?;
        if allowed {
            crate::organizations::request_work::async_store::admit_current_commit()?;
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(allowed)
    })
    .await;
    connection.release().await;
    outcome.map_err(|_| sqlx::Error::Protocol("recovery budget deadline".into()))?
}

async fn charge(
    tx: &mut Transaction<'_, Postgres>,
    key: &BudgetKey,
    attempt: &Attempt<'_>,
    comparison_key: &str,
) -> Result<bool, RepositoryError> {
    let limits = attempt.stage.limits();
    let source = match attempt.source {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
    .to_string();
    let mut charges = vec![
        ("aggregate", [0; 32], limits.aggregate),
        (
            "source",
            key.slot(attempt.environment, b"source", source.as_bytes()),
            limits.source,
        ),
        (
            "address",
            key.slot(attempt.environment, b"address", comparison_key.as_bytes()),
            limits.address,
        ),
    ];
    if let Some(account) = attempt.account {
        charges.push((
            "account",
            key.account(attempt.environment, account.end_user_id()),
            limits.account,
        ));
    }
    // Fixed ordering also bounds contention and avoids multi-budget deadlocks.
    for (kind, bucket, limit) in charges {
        let namespace = format!(
            "password-recovery:v1:{}:{}:{kind}",
            attempt.environment,
            attempt.stage.name()
        );
        let allowed: bool =
            sqlx::query_scalar("SELECT aegaeon.consume_runtime_security_budget($1,$2,$3,$4)")
                .bind(namespace)
                .bind(vec![bucket.to_vec()])
                .bind(limit)
                .bind(limits.seconds * 1000)
                .fetch_one(&mut **tx)
                .await?;
        if !allowed {
            return Ok(false);
        }
    }
    Ok(true)
}
