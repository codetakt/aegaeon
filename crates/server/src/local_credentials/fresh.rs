//! A new password check, distinct from a still-current historical session.
use super::{verify_password_or_dummy, LocalCredentialAuthority};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use sqlx::{PgConnection, PgPool};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const LIFETIME: Duration = Duration::from_secs(60);

/// Short-lived, process-local evidence of an exact credential recheck. This is
/// not proof of address ownership or satisfaction of a stronger-factor policy.
/// It cannot be reconstructed from session timestamps, ACR labels or JSON.
pub struct FreshLocalAuthentication {
    authority: LocalCredentialAuthority,
    started: Instant,
}

impl std::fmt::Debug for FreshLocalAuthentication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreshLocalAuthentication")
            .finish_non_exhaustive()
    }
}

impl FreshLocalAuthentication {
    pub(crate) fn authority(&self) -> &LocalCredentialAuthority {
        &self.authority
    }
    /// Recheck the credential captured by the authenticated session. In
    /// particular, a subject containing `@` is never reinterpreted as an email.
    /// The lifetime starts before KDF work, not after an unbounded delay.
    ///
    /// # Errors
    /// Returns unavailable storage/admission errors without embedding secrets.
    pub async fn verify(
        pool: &PgPool,
        authority: &LocalCredentialAuthority,
        password: &str,
    ) -> Result<Option<Self>, sqlx::Error> {
        let started = Instant::now();
        let mut connection = AdmittedConnection::acquire(pool).await?;
        let result = async {
            let Some((credential_id, expected_revision)) = authority.password_factor() else {
                let _ = verify_password_or_dummy(password, None);
                return Ok(None);
            };
            if !authority
                .current_on(connection.as_mut()?, authority.subject(), false)
                .await?
            {
                let _ = verify_password_or_dummy(password, None);
                return Ok(None);
            }
            let hash: Option<String> = sqlx::query_scalar(
                "SELECT password_hash FROM aegaeon.end_user_password_credentials
                 WHERE id=$1 AND end_user_id=$2 AND status='ACTIVE'
                   AND ($3::bigint IS NULL OR security_revision=$3)",
            )
            .bind(credential_id)
            .bind(authority.end_user_id())
            .bind(expected_revision)
            .fetch_optional(connection.as_mut()?)
            .await?;
            let hash = hash.map(Zeroizing::new);
            if !verify_password_or_dummy(password, hash.as_ref().map(|v| v.as_str()))
                || started.elapsed() >= LIFETIME
                || !authority
                    .current_on(connection.as_mut()?, authority.subject(), false)
                    .await?
            {
                return Ok(None);
            }
            Ok(Some(Self {
                authority: authority.clone(),
                started,
            }))
        }
        .await;
        connection.release().await;
        crate::organizations::request_work::async_store::task_owner()?;
        result
    }

    /// Recheck immediately before the protected operation. The caller retains
    /// these credential/identity locks in its transaction through commit.
    /// This check alone does not authorize a contact or password mutation.
    ///
    /// # Errors
    /// Refuses stale, suspended, expired or unavailable credential authority.
    pub async fn current_on(&self, connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
        if self.started.elapsed() >= LIFETIME {
            return Ok(false);
        }
        let current = self
            .authority
            .current_on(connection, self.authority.subject(), true)
            .await?;
        Ok(current && self.started.elapsed() < LIFETIME)
    }
}

#[cfg(test)]
mod tests;
