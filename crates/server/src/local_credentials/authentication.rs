use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::environment::load_runtime_environment_context;
use super::identity::{normalize_login_identifier, LoginIdentifier};
use super::password::verify_password_or_dummy;
use super::types::AuthenticatedLocalUser;

/// # Errors
///
/// Returns any `SQLx` error produced while loading credentials for the user.
pub async fn authenticate_local_user(
    pool: &PgPool,
    issuer: &str,
    raw_identifier: &str,
    password: &str,
) -> Result<Option<AuthenticatedLocalUser>, sqlx::Error> {
    let Some(environment) = load_runtime_environment_context(pool, issuer).await? else {
        return Ok(None);
    };
    let Some(identifier) = normalize_login_identifier(raw_identifier) else {
        return Ok(None);
    };

    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let result = async {
        let rows =
            credential_rows(connection.as_mut()?, environment.environment_id, identifier).await?;

        if rows.len() != 1 {
            let _ = verify_password_or_dummy(password, None);
            return Ok(None);
        }

        let row = &rows[0];
        let password_hash: String = row.try_get("password_hash")?;
        if !verify_password_or_dummy(password, Some(&password_hash)) {
            return Ok(None);
        }

        let credential_id: Uuid = row.try_get("credential_id")?;
        let security_revision: i64 = row.try_get("security_revision")?;
        let identity_revision: i64 = row.try_get("organization_identity_revision")?;
        crate::organizations::request_work::async_store::admit_current_commit()?;
        let confirmed = sqlx::query(
            r"
UPDATE aegaeon.end_user_password_credentials pc
SET last_used_at = now(), updated_at = now()
FROM aegaeon.end_users u
WHERE pc.id = $1
  AND pc.password_hash = $2
  AND pc.security_revision = $5
  AND pc.status = 'ACTIVE'
  AND u.id = pc.end_user_id
  AND u.environment_id = $3
  AND u.organization_identity_revision = $4
  AND u.organization_identity_revision > 0
  AND u.organization_identity_revision < 9223372036854775807
  AND u.status = 'ACTIVE'
RETURNING pc.id
        ",
        )
        .bind(credential_id)
        .bind(&password_hash)
        .bind(environment.environment_id)
        .bind(identity_revision)
        .bind(security_revision)
        .fetch_optional(connection.as_mut()?)
        .await?
        .is_some();

        if !confirmed {
            return Ok(None);
        }

        let end_user_id: Uuid = row.try_get("end_user_id")?;
        let subject: String = row.try_get("subject")?;
        let Ok(authority) = super::LocalCredentialAuthority::new_v2_password_only(
            issuer.to_owned(),
            environment.environment_id,
            end_user_id,
            subject.clone(),
            identity_revision,
            credential_id,
            security_revision,
        ) else {
            return Ok(None);
        };

        Ok(Some(AuthenticatedLocalUser {
            authority,
            end_user_id,
            subject,
            email: row.try_get("email")?,
            environment,
        }))
    }
    .await;
    connection.release().await;
    crate::organizations::request_work::async_store::task_owner()?;
    result
}

async fn credential_rows(
    connection: &mut sqlx::PgConnection,
    environment_id: Uuid,
    identifier: LoginIdentifier,
) -> Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> {
    match identifier {
        LoginIdentifier::Subject(subject) => {
            sqlx::query(
                r"
SELECT
  u.id AS end_user_id,
  u.subject,
  u.email,
  u.organization_identity_revision,
  pc.id AS credential_id,
  pc.security_revision,
  pc.password_hash
FROM aegaeon.end_users u
JOIN aegaeon.end_user_password_credentials pc
  ON pc.end_user_id = u.id
 AND pc.status = 'ACTIVE'
WHERE u.environment_id = $1
  AND u.status = 'ACTIVE'
  AND u.subject = $2
LIMIT 2
                ",
            )
            .bind(environment_id)
            .bind(subject)
            .fetch_all(&mut *connection)
            .await
        }
        LoginIdentifier::Email(email) => {
            sqlx::query(
                r#"
SELECT
  u.id AS end_user_id,
  u.subject,
  u.email,
  u.organization_identity_revision,
  pc.id AS credential_id,
  pc.security_revision,
  pc.password_hash
FROM aegaeon.end_users u
JOIN aegaeon.end_user_password_credentials pc
  ON pc.end_user_id = u.id
 AND pc.status = 'ACTIVE'
WHERE u.environment_id = $1
  AND u.status = 'ACTIVE'
  AND lower(u.email COLLATE "C") = $2
ORDER BY u.created_at ASC, u.id ASC
LIMIT 2
                "#,
            )
            .bind(environment_id)
            .bind(email)
            .fetch_all(&mut *connection)
            .await
        }
    }
}
