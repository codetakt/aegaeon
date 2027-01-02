//! Caller-authenticated TOTP ceremonies. The HTTP owner binds expected
//! incarnations and fresh old-factor proofs to its encrypted browser state.
use super::*;
use crate::local_credentials::LocalCredentialAuthority;
use aegaeon_pure::local_auth::policy::LocalAuthProfile;

#[derive(Clone, Copy)]
pub(super) struct PasswordAuthorization<'a> {
    pub(super) password: &'a LocalCredentialAuthority,
    pub(super) primary_time: u64,
    pub(super) expected: Option<Incarnation>,
}

impl AccountFactors {
    /// A proof is returned only after the account-wide floor and failure budget
    /// commit with the still-current primary password and exact TOTP dependency.
    pub(crate) async fn verify_totp_authorized(
        &self,
        attempt: TotpAttempt<'_>,
        password: &LocalCredentialAuthority,
        primary_time: u64,
        expected: Incarnation,
    ) -> Result<Incarnation, FactorError> {
        self.verify_totp_inner(
            attempt,
            Some(PasswordAuthorization {
                password,
                primary_time,
                expected: Some(expected),
            }),
            false,
        )
        .await
    }

    /// Rotation confirmation proves the old factor without clearing the account
    /// failure budget; the subsequent new-seed confirmation preserves it too.
    pub(crate) async fn verify_totp_for_rotation_authorized(
        &self,
        attempt: TotpAttempt<'_>,
        password: &LocalCredentialAuthority,
        primary_time: u64,
        expected: Incarnation,
    ) -> Result<Incarnation, FactorError> {
        self.verify_totp_inner(
            attempt,
            Some(PasswordAuthorization {
                password,
                primary_time,
                expected: Some(expected),
            }),
            true,
        )
        .await
    }

    /// `Some(expected)` is a rotation authorized by the HTTP owner's fresh
    /// old-factor proof. `None` is first enrollment, never password-only recovery
    /// of an account that has any TOTP history, including retirement tombstones.
    pub(crate) async fn enroll_totp_authorized(
        &self,
        attempt: TotpAttempt<'_>,
        algorithm: SeedAlgorithm,
        seed: Zeroizing<Vec<u8>>,
        password: &LocalCredentialAuthority,
        primary_time: u64,
        expected: Option<Incarnation>,
    ) -> Result<Incarnation, FactorError> {
        self.enroll_totp_inner(
            attempt,
            algorithm,
            seed,
            None,
            Some(PasswordAuthorization {
                password,
                primary_time,
                expected,
            }),
        )
        .await
    }

    /// Verify the current code and retire only its exact incarnation in one
    /// transaction. A failed code commits its budget but never a revocation.
    pub(crate) async fn revoke_totp_authorized(
        &self,
        attempt: TotpAttempt<'_>,
        password: &LocalCredentialAuthority,
        primary_time: u64,
        expected: Incarnation,
        after_retirement: impl AsyncFnOnce(&mut PgConnection) -> Result<(), FactorError>,
    ) -> Result<(), FactorError> {
        let revoked = self
            .write(async |db| {
                self.require_totp_password(db, password, primary_time)
                    .await?;
                let (factor, key) = self.load_totp_key(db, attempt.policy).await?;
                if factor != expected {
                    return Err(FactorError::Invalid);
                }
                if !self.accept_step(db, &key, &attempt, true).await? {
                    return Ok(false);
                }
                super::super::exactly_one(
                    sqlx::query(
                        "UPDATE aegaeon.end_user_totp_factors
                 SET revoked_at=$5,security_revision=CASE WHEN security_revision<9223372036854775807
                        THEN security_revision+1 ELSE security_revision END
                 WHERE environment_id=$1 AND end_user_id=$2 AND id=$3
                   AND security_revision=$4 AND revoked_at IS NULL",
                    )
                    .bind(self.environment)
                    .bind(self.user)
                    .bind(expected.id)
                    .bind(expected.revision)
                    .bind(attempt.now)
                    .execute(&mut *db)
                    .await?
                    .rows_affected(),
                )?;
                // Evaluate the resulting account while the writer lock is held.
                // Failure rolls back the code consumption and retirement together.
                after_retirement(db).await?;
                self.totp_lifecycle_audit(
                    db,
                    password,
                    "auth.local.totp.revoked.v1",
                    Some(expected),
                    None,
                )
                .await?;
                Ok(true)
            })
            .await?;
        if revoked {
            Ok(())
        } else {
            Err(FactorError::Invalid)
        }
    }

    pub(super) async fn require_totp_password(
        &self,
        db: &mut PgConnection,
        password: &LocalCredentialAuthority,
        primary_time: u64,
    ) -> Result<(), FactorError> {
        if password.version() != 2
            || password.achieved_profile() != LocalAuthProfile::PasswordOnly
            || password.environment_id() != self.environment
            || password.end_user_id() != self.user
            || !matches!(password.password_factor(), Some((_, Some(_))))
        {
            return Err(FactorError::Invalid);
        }
        let issuer_matches: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM aegaeon.active_runtime_environments
             WHERE environment_id=$1 AND issuer_url=$2 COLLATE \"C\")",
        )
        .bind(self.environment)
        .bind(password.issuer())
        .fetch_one(&mut *db)
        .await?;
        // The password is only the first factor here. Check its original
        // proof time under the account lock, even for an MFA-only policy.
        let at = i64::try_from(primary_time).map_err(|_| FactorError::Invalid)?;
        if !issuer_matches
            || !password
                .current_under_policy_on(db, password.subject(), None, Some(at), true)
                .await?
        {
            return Err(FactorError::Invalid);
        }
        Ok(())
    }

    pub(super) async fn require_totp_enrollment_incarnation(
        &self,
        db: &mut PgConnection,
        expected: Option<Incarnation>,
    ) -> Result<(), FactorError> {
        if let Some(expected) = expected {
            let active: Option<(Uuid, i64)> = sqlx::query_as(
                "SELECT id,security_revision FROM aegaeon.end_user_totp_factors
                 WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL FOR UPDATE",
            )
            .bind(self.environment)
            .bind(self.user)
            .fetch_optional(db)
            .await?;
            if active != Some((expected.id, expected.revision)) {
                return Err(FactorError::Invalid);
            }
        } else {
            let has_history: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM aegaeon.end_user_totp_factors
                    WHERE environment_id=$1 AND end_user_id=$2)
                 OR EXISTS (SELECT FROM aegaeon.end_user_retired_factor_ids
                    WHERE end_user_id=$2 AND factor_kind='totp')",
            )
            .bind(self.environment)
            .bind(self.user)
            .fetch_one(db)
            .await?;
            if has_history {
                return Err(FactorError::Invalid);
            }
        }
        Ok(())
    }
}

impl AccountFactors {
    pub(super) async fn totp_lifecycle_audit(
        &self,
        db: &mut PgConnection,
        password: &LocalCredentialAuthority,
        event: &str,
        previous: Option<Incarnation>,
        current: Option<Incarnation>,
    ) -> Result<(), FactorError> {
        // The audit and factor/replay changes share the same commit. Its
        // correlation ID is independent of browser, recovery and CSRF tokens.
        super::super::exactly_one(sqlx::query(
            "INSERT INTO aegaeon.audit_events
             (team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
              actor_type,actor_id,target_type,target_id,request_id,data)
             SELECT team_id,tenant_id,environment_id,$2,'authentication','success','info',clock_timestamp(),
                    'end_user',$3,'end_user',$4,$5,$6
             FROM aegaeon.active_runtime_environments WHERE environment_id=$1")
            .bind(self.environment).bind(event).bind(password.subject()).bind(self.user.to_string())
            .bind(Uuid::new_v4().to_string())
            .bind(serde_json::json!({"factor":"totp",
                "previous":previous.map(|f| serde_json::json!({"id":f.id,"revision":f.revision})),
                "current":current.map(|f| serde_json::json!({"id":f.id,"revision":f.revision}))}))
            .execute(db).await?.rows_affected())
    }
}
