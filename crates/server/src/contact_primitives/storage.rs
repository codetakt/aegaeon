//! Shared verified-contact observations; no profile-email fallback or writer.
//!
//! Verification producers must commit proof consumption, contact revision,
//! audit and notification effects together. This read API does not authorize
//! enrollment, registration, delivery or recovery, and does not commit a caller's
//! transaction. A consumer must recheck its complete purpose authority at use.
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use sqlx::{postgres::PgRow, PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub enum Purpose {
    PasswordRecovery,
    SecurityNotification,
}

impl Purpose {
    const fn column(self) -> &'static str {
        match self {
            Self::PasswordRecovery => "recovery_eligible",
            Self::SecurityNotification => "notification_eligible",
        }
    }
}

/// An observation of exact current contact state, never a bearer capability.
/// Addresses and subjects are deliberately absent from Debug and Serialize.
pub struct VerifiedContact {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub end_user_id: Uuid,
    pub revision: i64,
    pub verified_at: i64,
    address: String,
    subject: String,
}

impl std::fmt::Debug for VerifiedContact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedContact").finish_non_exhaustive()
    }
}

impl VerifiedContact {
    pub fn address(&self) -> &str {
        &self.address
    }
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

/// Observe an eligible contact for this exact immutable subject. A legacy email
/// or an `email_verified` profile claim is never promoted to contact authority.
///
/// # Errors
/// Returns storage/admission errors; malformed identifiers return no contact.
pub async fn for_subject(
    pool: &PgPool,
    issuer: &str,
    subject: &str,
    purpose: Purpose,
) -> Result<Option<VerifiedContact>, sqlx::Error> {
    if subject.is_empty() || subject.len() > 2048 || subject.chars().any(char::is_control) {
        return Ok(None);
    }
    lookup(pool, issuer, "s.subject=$3 COLLATE \"C\"", subject, purpose).await
}

macro_rules! no_other_legacy_owner {
    () => {
        r#"NOT EXISTS (
    SELECT 1
    FROM aegaeon.end_users other
    LEFT JOIN aegaeon.end_user_profiles p ON p.end_user_id=other.id
    CROSS JOIN LATERAL (VALUES (other.email), (p.verified_delivery_address)) AS candidate(address)
    WHERE other.environment_id=c.environment_id AND other.id<>c.end_user_id
      -- Legacy identifiers may contain surrounding whitespace trimmed by local login.
      AND lower(btrim(candidate.address, U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000') COLLATE "C")=c.comparison_key
)
"#
    };
}

/// Observe the current eligible owner by login comparison key. Equal inputs
/// resolve to the same stored spelling. Another reserved login or verified
/// delivery address makes the owner ambiguous.
/// This result must not be exposed by a public account-existence response.
///
/// # Errors
/// Returns unavailable storage/admission errors, never an arbitrary first match.
pub async fn find_unique(
    pool: &PgPool,
    issuer: &str,
    address: &str,
    purpose: Purpose,
) -> Result<Option<VerifiedContact>, sqlx::Error> {
    let Ok(key) = super::comparison_key(address) else {
        return Ok(None);
    };
    lookup(
        pool,
        issuer,
        concat!(
            "c.comparison_key=$3 COLLATE \"C\" AND ",
            no_other_legacy_owner!()
        ),
        &key,
        purpose,
    )
    .await
}

pub(crate) async fn available_to_owner(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    environment: Uuid,
    owner: Uuid,
    key: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT NOT EXISTS (SELECT 1 FROM aegaeon.verified_contacts held
            WHERE held.environment_id=c.environment_id AND held.end_user_id<>c.end_user_id
              AND held.comparison_key=c.comparison_key AND held.revoked_at IS NULL) AND ",
        no_other_legacy_owner!(),
        " FROM (VALUES ($1::uuid,$2::uuid,$3::text COLLATE \"C\")) AS c(environment_id,end_user_id,comparison_key)"
    )).bind(environment).bind(owner).bind(key).fetch_one(&mut **tx).await
}

async fn lookup(
    pool: &PgPool,
    issuer: &str,
    predicate: &str,
    value: &str,
    purpose: Purpose,
) -> Result<Option<VerifiedContact>, sqlx::Error> {
    if issuer.is_empty() || issuer.len() > 2048 {
        return Ok(None);
    }
    let Some(environment) =
        crate::local_credentials::load_runtime_environment_context(pool, issuer).await?
    else {
        return Ok(None);
    };
    let mut connection = AdmittedConnection::acquire(pool).await?;
    let result = async {
        // Both predicates are static SQL. Values are always bound separately.
        // Separate state and record revisions make revocation/replacement visible
        // even if an older record still exists for security history.
        let query = format!(
            "SELECT c.id,c.environment_id,c.end_user_id,c.contact_revision,c.verified_at,c.address,s.subject
             FROM aegaeon.verified_contact_states s
             JOIN aegaeon.verified_contacts c ON c.environment_id=s.environment_id
               AND c.end_user_id=s.end_user_id AND c.contact_revision=s.revision
             JOIN aegaeon.end_users u ON u.environment_id=s.environment_id AND u.id=s.end_user_id
             JOIN aegaeon.active_runtime_environments e ON e.environment_id=s.environment_id
             WHERE s.environment_id=$1 AND s.issuer=$2 COLLATE \"C\"
               AND e.issuer_url=$2 COLLATE \"C\" AND {predicate}
               AND u.subject=s.subject AND u.status='ACTIVE' AND c.revoked_at IS NULL
               AND c.{} LIMIT 2", purpose.column()
        );
        let rows = sqlx::query(&query).bind(environment.environment_id).bind(issuer).bind(value)
            .fetch_all(connection.as_mut()?).await?;
        if rows.len() != 1 {
            return Ok(None);
        }
        contact(&rows[0]).map(Some)
    }.await;
    connection.release().await;
    crate::organizations::request_work::async_store::task_owner()?;
    result
}

fn contact(row: &PgRow) -> Result<VerifiedContact, sqlx::Error> {
    let address: String = row.try_get("address")?;
    // Corrupt or unsupported stored syntax is not usable delivery authority.
    if super::delivery_address(&address).as_ref() != Ok(&address) {
        return Err(sqlx::Error::Protocol(
            "verified contact storage refused".into(),
        ));
    }
    Ok(VerifiedContact {
        id: row.try_get("id")?,
        environment_id: row.try_get("environment_id")?,
        end_user_id: row.try_get("end_user_id")?,
        revision: row.try_get("contact_revision")?,
        verified_at: row.try_get("verified_at")?,
        address,
        subject: row.try_get("subject")?,
    })
}

#[cfg(test)]
mod tests;
