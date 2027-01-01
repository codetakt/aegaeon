//! No application session or recovery shortcuts. The caller independently
//! authorizes approval and supplies only references to its verified evidence.
use super::{
    async_store, exactly_one, AccountFactors, FactorError, PgConnection, Postgres, Row,
    Transaction, Uuid,
};
use crate::dcr_persistence::admitted_connection::AdmittedConnection;
use crate::local_credentials::{hash_password, verify_password_or_dummy};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

// The surrounding write holds the account row. Use the invitation/contact
// precedence for the current subject and issuer, with SecurityNotification's
// eligibility at the exact contact revision. A legacy verified delivery address
// is independent of the normalized email_verified claim.
macro_rules! no_notification_contact {
    () => {
        r#"EXISTS (SELECT FROM aegaeon.end_users u
            JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
            LEFT JOIN aegaeon.verified_contact_states s
              ON s.environment_id=u.environment_id AND s.end_user_id=u.id
            WHERE u.environment_id=$1 AND u.id=$2 AND u.status='ACTIVE'
              AND CASE
                WHEN s.end_user_id IS NULL OR
                  (s.revision=0 AND s.issuer=e.issuer_url COLLATE "C" AND s.subject=u.subject COLLATE "C")
                THEN NOT EXISTS (SELECT FROM aegaeon.end_user_profiles p
                  WHERE p.end_user_id=u.id AND p.verified_delivery_address IS NOT NULL)
                WHEN s.issuer=e.issuer_url COLLATE "C" AND s.subject=u.subject COLLATE "C"
                THEN NOT EXISTS (SELECT FROM aegaeon.verified_contacts c
                  WHERE c.environment_id=s.environment_id AND c.end_user_id=s.end_user_id
                    AND c.contact_revision=s.revision AND c.revoked_at IS NULL AND c.notification_eligible)
                ELSE TRUE
              END)"#
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FactorKind {
    WebAuthn,
    Totp,
}
impl FactorKind {
    fn purpose(self) -> &'static str {
        match self {
            Self::WebAuthn => "webauthn",
            Self::Totp => "totp",
        }
    }
}

pub struct RecoveryCode {
    pub lookup_id: Uuid,
    pub secret: Zeroizing<String>,
}
pub enum Quota {
    PasswordVerified(NonZeroU32),
    Unauthenticated(NonZeroU32),
}

#[derive(Clone, Copy)]
pub struct RecoverySession {
    pub request_id: Uuid,
    pub session_id: Uuid,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct EnrollmentPermit {
    pub session: RecoverySession,
    pub kind: FactorKind,
    pub expires_at: i64,
}

/// References to the authenticated operator and verified management step-up.
/// These are identifiers, never a raw token, challenge or recovery-session ID.
#[derive(Clone, Copy)]
pub struct RecoveryApproval {
    pub administrator_id: Uuid,
    pub evidence_id: Uuid,
}

pub(super) struct PreparedCode {
    lookup: Uuid,
    verifier: String,
}

impl AccountFactors {
    /// Return the secret once. Each verifier has its own salt.
    pub async fn issue_code(&self) -> Result<RecoveryCode, FactorError> {
        let (code, verifier) = async_store::blocking(|| {
            let mut random = Zeroizing::new([0; 32]);
            aegaeon_crypto::rand::fill_random(&mut random[..])
                .map_err(|_| FactorError::Unavailable)?;
            let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(&random[..]));
            let verifier = hash_password(&secret).map_err(|_| FactorError::Unavailable)?;
            Ok::<_, FactorError>((
                RecoveryCode {
                    lookup_id: Uuid::new_v4(),
                    secret,
                },
                verifier,
            ))
        })
        .await
        .map_err(|_| FactorError::Unavailable)??;
        self.write(async |db| {
            sqlx::query(
                "INSERT INTO aegaeon.end_user_recovery_codes
                (environment_id,end_user_id,lookup_id,verifier) VALUES ($1,$2,$3,$4)",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(code.lookup_id)
            .bind(verifier)
            .execute(db)
            .await?;
            Ok(code)
        })
        .await
    }

    // Select at most one verifier, release the connection, and perform one
    // verification (real or dummy) before acquiring any account or code lock.
    pub(super) async fn prepare_code(
        &self,
        code: RecoveryCode,
    ) -> Result<PreparedCode, FactorError> {
        if code.secret.len() != 43 {
            return Err(FactorError::Invalid);
        }
        async_store::ensure_environment_if_scoped(self.environment)?;
        let mut connection = AdmittedConnection::acquire(&self.pool).await?;
        let result = sqlx::query_scalar::<_, String>(
            "SELECT verifier FROM aegaeon.end_user_recovery_codes
            WHERE environment_id=$1 AND end_user_id=$2 AND lookup_id=$3
              AND redeemed_at IS NULL AND revoked_at IS NULL",
        )
        .bind(self.environment)
        .bind(self.user)
        .bind(code.lookup_id)
        .fetch_optional(connection.as_mut()?)
        .await;
        connection.release().await;
        let verifier = result?;
        async_store::blocking(move || {
            if !verify_password_or_dummy(&code.secret, verifier.as_deref()) {
                return Err(FactorError::Invalid);
            }
            Ok(PreparedCode {
                lookup: code.lookup_id,
                verifier: verifier.ok_or(FactorError::Invalid)?,
            })
        })
        .await
        .map_err(|_| FactorError::Unavailable)?
    }

    /// A code's atomic consumption and request creation commit together.
    /// The caller applies the public form's shared rate limits before calling.
    pub async fn request_recovery(
        &self,
        now: i64,
        ttl: NonZeroU32,
        quota: Quota,
        code: Option<RecoveryCode>,
    ) -> Result<RecoverySession, FactorError> {
        if now < 0 || !(900..=259200).contains(&ttl.get()) {
            return Err(FactorError::Invalid);
        }
        let prepared = match code {
            Some(code) => Some(self.prepare_code(code).await?),
            None => None,
        };
        let (verified, limit) = match quota {
            Quota::PasswordVerified(n) => (true, n),
            Quota::Unauthenticated(n) => (false, n),
        };
        let session = RecoverySession {
            request_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            expires_at: now
                .checked_add(i64::from(ttl.get()))
                .ok_or(FactorError::Invalid)?,
        };
        self.write(async |db| {
            let active: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM aegaeon.end_user_recovery_requests
                WHERE environment_id=$1 AND end_user_id=$2 AND password_verified=$3
                  AND closed_at IS NULL AND recovery_session_expires_at>$4",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(verified)
            .bind(now)
            .fetch_one(&mut *db)
            .await?;
            if active >= i64::from(limit.get()) {
                return Err(FactorError::Invalid);
            }
            let has_code = prepared.is_some();
            if let Some(code) = prepared {
                exactly_one(
                    sqlx::query(
                        "UPDATE aegaeon.end_user_recovery_codes SET redeemed_at=$4
                    WHERE environment_id=$1 AND end_user_id=$2 AND lookup_id=$3 AND verifier=$5
                      AND redeemed_at IS NULL AND revoked_at IS NULL",
                    )
                    .bind(self.environment)
                    .bind(self.user)
                    .bind(code.lookup)
                    .bind(now)
                    .bind(code.verifier)
                    .execute(&mut *db)
                    .await?
                    .rows_affected(),
                )?;
            }
            sqlx::query(
                "INSERT INTO aegaeon.end_user_recovery_requests
                (environment_id,end_user_id,request_id,recovery_session_id,issued_at,
                 recovery_session_expires_at,password_verified,recovery_code_verified)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(session.request_id)
            .bind(session.session_id)
            .bind(now)
            .bind(session.expires_at)
            .bind(verified)
            .bind(has_code)
            .execute(db)
            .await?;
            Ok(session)
        })
        .await
    }

    /// Record successful notification via a verified contact.
    pub async fn notified(&self, session: RecoverySession, now: i64) -> Result<(), FactorError> {
        self.finish_notification(session, now, true).await
    }

    /// Record that this account has no verified delivery contact, without
    /// inventing a successful delivery. Approval checks the absence again.
    pub async fn notification_not_applicable(
        &self,
        session: RecoverySession,
        now: i64,
    ) -> Result<(), FactorError> {
        self.finish_notification(session, now, false).await
    }

    async fn finish_notification(
        &self,
        session: RecoverySession,
        now: i64,
        delivered: bool,
    ) -> Result<(), FactorError> {
        if now < 0 {
            return Err(FactorError::Invalid);
        }
        self.write(async |db| {
            exactly_one(sqlx::query(concat!("UPDATE aegaeon.end_user_recovery_requests
                SET notification_state=CASE WHEN $7 THEN 'delivered' ELSE 'not_applicable' END,
                    notified_at=CASE WHEN $7 THEN GREATEST(issued_at,$6) ELSE NULL END
                WHERE environment_id=$1 AND end_user_id=$2 AND request_id=$3 AND recovery_session_id=$4
                  AND recovery_session_expires_at=$5 AND $6<$5 AND notification_state='pending' AND closed_at IS NULL
                  AND ($7 OR ", no_notification_contact!(), ")"))
                .bind(self.environment).bind(self.user).bind(session.request_id).bind(session.session_id)
                .bind(session.expires_at).bind(now).bind(delivered).execute(db).await?.rows_affected())
        }).await
    }

    /// Resolve exactly one request without exposing its browser session.
    pub async fn recovery_account(
        pool: sqlx::PgPool,
        environment: Uuid,
        request_id: Uuid,
    ) -> Result<Self, FactorError> {
        async_store::ensure_environment_if_scoped(environment)?;
        let mut connection = AdmittedConnection::acquire(&pool).await?;
        let result=sqlx::query_scalar("SELECT r.end_user_id FROM aegaeon.end_user_recovery_requests r
            JOIN aegaeon.end_users u ON u.id=r.end_user_id AND u.environment_id=r.environment_id
            WHERE r.environment_id=$1 AND r.request_id=$2 AND r.closed_at IS NULL AND u.status='ACTIVE'")
            .bind(environment).bind(request_id).fetch_optional(connection.as_mut()?).await;
        connection.release().await;
        Ok(Self::new(
            pool,
            environment,
            result?.ok_or(FactorError::Invalid)?,
        ))
    }

    /// Persist an already authorized, exact-request decision and its audit.
    /// Management handlers return no recovery-session identifiers to operators.
    pub async fn approve(
        &self,
        request_id: Uuid,
        kind: FactorKind,
        now: i64,
        ttl: NonZeroU32,
        approval: RecoveryApproval,
    ) -> Result<(), FactorError> {
        if approval.administrator_id.is_nil() || approval.evidence_id.is_nil() {
            return Err(FactorError::Invalid);
        }
        self.write(async |db| {
            self.approve_on(db, request_id, kind, now, ttl, approval)
                .await
                .map(|_| ())
        })
        .await
    }

    /// Enroll a verified management decision in its caller-owned transaction.
    /// The executor copies the browser-session secret only inside PostgreSQL;
    /// neither this API nor a management role needs to select that secret.
    pub(crate) async fn approve_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request_id: Uuid,
        kind: FactorKind,
        now: i64,
        ttl: NonZeroU32,
        approval: RecoveryApproval,
    ) -> Result<(i64, i64), FactorError> {
        self.lock_account_on(tx).await?;
        self.approve_on(tx, request_id, kind, now, ttl, approval)
            .await
    }

    async fn approve_on(
        &self,
        db: &mut PgConnection,
        request_id: Uuid,
        kind: FactorKind,
        now: i64,
        ttl: NonZeroU32,
        approval: RecoveryApproval,
    ) -> Result<(i64, i64), FactorError> {
        if now < 0
            || request_id.is_nil()
            || approval.administrator_id.is_nil()
            || approval.evidence_id.is_nil()
        {
            return Err(FactorError::Invalid);
        }
        let times = sqlx::query_as(
            "SELECT approved_at,expires_at FROM aegaeon.issue_local_factor_recovery_permit(
                $1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(self.environment)
        .bind(self.user)
        .bind(request_id)
        .bind(kind.purpose())
        .bind(now)
        .bind(i64::from(ttl.get()))
        .bind(approval.administrator_id)
        .bind(approval.evidence_id)
        .fetch_optional(&mut *db)
        .await?
        .ok_or(FactorError::Invalid)?;
        self.recovery_audit(db, "auth.local.factorRecovery.approved.v1", approval)
            .await?;
        Ok(times)
    }

    /// Obtain a stored permit only through its authenticated recovery session.
    pub async fn enrollment_permit(
        &self,
        session: RecoverySession,
        kind: FactorKind,
        now: i64,
    ) -> Result<EnrollmentPermit, FactorError> {
        self.write(async |db| {
            let expires_at = sqlx::query_scalar(
                "SELECT expires_at FROM aegaeon.end_user_recovery_permits
                WHERE environment_id=$1 AND end_user_id=$2 AND request_id=$3",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(session.request_id)
            .fetch_optional(&mut *db)
            .await?
            .ok_or(FactorError::Invalid)?;
            let permit = EnrollmentPermit {
                session,
                kind,
                expires_at,
            };
            self.check_permit(db, permit, kind, now).await?;
            Ok(permit)
        })
        .await
    }

    pub(crate) async fn check_permit(
        &self,
        db: &mut PgConnection,
        permit: EnrollmentPermit,
        kind: FactorKind,
        now: i64,
    ) -> Result<(), FactorError> {
        if permit.kind != kind {
            return Err(FactorError::Invalid);
        }
        let session = permit.session;
        sqlx::query("SELECT p.request_id FROM aegaeon.end_user_recovery_permits p
            JOIN aegaeon.end_user_recovery_requests r
              USING(environment_id,end_user_id,request_id,recovery_session_id,recovery_session_expires_at)
            WHERE p.environment_id=$1 AND p.end_user_id=$2 AND p.request_id=$3
              AND p.recovery_session_id=$4 AND p.recovery_session_expires_at=$5 AND p.purpose=$6
              AND p.expires_at=$7 AND p.approved_at<=$8 AND $8<p.expires_at
              AND p.consumed_at IS NULL AND r.closed_at IS NULL FOR UPDATE OF p,r")
            .bind(self.environment).bind(self.user).bind(session.request_id).bind(session.session_id)
            .bind(session.expires_at).bind(kind.purpose()).bind(permit.expires_at).bind(now)
            .fetch_optional(db).await?.ok_or(FactorError::Invalid)?;
        Ok(())
    }

    async fn recovery_audit(
        &self,
        db: &mut PgConnection,
        event: &str,
        approval: RecoveryApproval,
    ) -> Result<(), FactorError> {
        // An independent audit correlation ID cannot be used as a live
        // recovery request, browser session, permit or step-up token.
        exactly_one(sqlx::query("INSERT INTO aegaeon.audit_events
            (team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
             actor_type,actor_id,target_type,target_id,request_id,data)
            SELECT t.team_id,e.tenant_id,e.id,$2,'authentication','success','info',clock_timestamp(),
                   'administrator',$3,'end_user',$4,$5,$6
            FROM aegaeon.environments e JOIN aegaeon.tenants t ON t.id=e.tenant_id WHERE e.id=$1")
            .bind(self.environment).bind(event).bind(approval.administrator_id.to_string())
            .bind(self.user.to_string()).bind(Uuid::new_v4().to_string())
            .bind(serde_json::json!({"approvalEvidenceId":approval.evidence_id.to_string()}))
            .execute(db).await?.rows_affected())
    }

    // Never commit a permit separately from its replacement factor and audit.
    pub(crate) async fn replace_lost(
        &self,
        db: &mut PgConnection,
        permit: EnrollmentPermit,
        kind: FactorKind,
        now: i64,
    ) -> Result<(), FactorError> {
        self.check_permit(db, permit, kind, now).await?;
        let row = sqlx::query(
            "UPDATE aegaeon.end_user_recovery_permits SET consumed_at=$4
            WHERE environment_id=$1 AND end_user_id=$2 AND request_id=$3 AND consumed_at IS NULL
            RETURNING approved_by,approval_evidence_id",
        )
        .bind(self.environment)
        .bind(self.user)
        .bind(permit.session.request_id)
        .bind(now)
        .fetch_optional(&mut *db)
        .await?
        .ok_or(FactorError::Invalid)?;
        retire_account_factors(db, self.environment, self.user, now).await?;
        sqlx::query("UPDATE aegaeon.end_users
            SET organization_identity_revision=CASE WHEN organization_identity_revision<9223372036854775807
                    THEN organization_identity_revision+1 ELSE organization_identity_revision END,
                organization_reauthentication_after=GREATEST(organization_reauthentication_after,$3,
                    floor(extract(epoch FROM clock_timestamp()))::bigint)
            WHERE environment_id=$1 AND id=$2")
            .bind(self.environment).bind(self.user).bind(now).execute(&mut *db).await?;
        self.recovery_audit(
            db,
            "auth.local.factorRecovery.completed.v1",
            RecoveryApproval {
                administrator_id: row.try_get("approved_by")?,
                evidence_id: row.try_get("approval_evidence_id")?,
            },
        )
        .await
    }
}

/// Caller holds the account row lock. Emergency containment and withdrawal
/// share the same writes, preserving the separate replay/lockout state.
pub(crate) async fn retire_account_factors(
    db: &mut PgConnection,
    environment: Uuid,
    user: Uuid,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let mut changed = false;
    for query in [
        "UPDATE aegaeon.end_user_recovery_requests SET closed_at=GREATEST($3,issued_at)
         WHERE environment_id=$1 AND end_user_id=$2 AND closed_at IS NULL",
        "UPDATE aegaeon.end_user_webauthn_credentials SET revoked_at=GREATEST($3,registered_at),
         security_revision=CASE WHEN security_revision<9223372036854775807 THEN security_revision+1 ELSE security_revision END
         WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL",
        "UPDATE aegaeon.end_user_totp_factors SET revoked_at=$3,
         security_revision=CASE WHEN security_revision<9223372036854775807 THEN security_revision+1 ELSE security_revision END
         WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL",
        "UPDATE aegaeon.end_user_recovery_codes SET revoked_at=$3
         WHERE environment_id=$1 AND end_user_id=$2 AND redeemed_at IS NULL AND revoked_at IS NULL",
    ] {
        changed |= sqlx::query(query).bind(environment).bind(user).bind(now)
            .execute(&mut *db).await?.rows_affected()>0;
    }
    Ok(changed)
}
