//! Rehydrate hardware evidence only from trusted storage. A caller cannot
//! construct a hardware receipt from an arbitrary certificate list.
use super::{Assertion, Context, Conveyance, Credential, HardwareProvenance, State, Stored};
use crate::local_credentials::factors::{
    exactly_one, AccountFactors, EnrollmentPermit, FactorError, FactorKind, Incarnation,
};
use aegaeon_crypto::{hash::sha256_digest, rand::fill_random};
use aegaeon_pure::local_auth::{
    attestation,
    challenge::Purpose,
    cose::{self, Algorithm},
    LocalAuthError,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

fn number(algorithm: Algorithm) -> i16 {
    match algorithm {
        Algorithm::Es256 => -7,
        Algorithm::Es384 => -35,
        Algorithm::Ed25519 => -8,
    }
}

impl AccountFactors {
    /// Locate an active account within one Environment using the returned
    /// opaque handle. This lookup alone grants no authentication authority.
    pub async fn from_webauthn_handle(
        pool: sqlx::PgPool,
        environment: Uuid,
        handle: &[u8],
    ) -> Result<Self, FactorError> {
        if handle.len() != 32 {
            return Err(FactorError::Invalid);
        }
        crate::organizations::request_work::async_store::ensure_environment_if_scoped(environment)?;
        let mut connection =
            crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(&pool).await?;
        let result = sqlx::query_scalar(
            "SELECT h.end_user_id FROM aegaeon.end_user_webauthn_handles h
            JOIN aegaeon.end_users u ON u.id=h.end_user_id AND u.environment_id=h.environment_id
            WHERE h.environment_id=$1 AND h.user_handle=$2 AND u.status='ACTIVE'",
        )
        .bind(environment)
        .bind(handle)
        .fetch_optional(connection.as_mut()?)
        .await;
        connection.release().await;
        Ok(Self::new(
            pool,
            environment,
            result?.ok_or(FactorError::Invalid)?,
        ))
    }

    /// One stable, opaque handle per account. Use this for user.id.
    pub async fn webauthn_handle(&self) -> Result<[u8; 32], FactorError> {
        self.write(async |db| {
            let mut handle = [0; 32];
            fill_random(&mut handle).map_err(|_| FactorError::Unavailable)?;
            sqlx::query(
                "INSERT INTO aegaeon.end_user_webauthn_handles
                (environment_id,end_user_id,user_handle) VALUES ($1,$2,$3)
                ON CONFLICT (environment_id,end_user_id) DO NOTHING",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(handle.as_slice())
            .execute(&mut *db)
            .await?;
            let bytes: Vec<u8> = sqlx::query_scalar(
                "SELECT user_handle FROM aegaeon.end_user_webauthn_handles
                WHERE environment_id=$1 AND end_user_id=$2",
            )
            .bind(self.environment)
            .bind(self.user)
            .fetch_one(db)
            .await?;
            bytes.try_into().map_err(|_| FactorError::Invalid)
        })
        .await
    }

    /// The caller has already consumed the registration challenge. Persist
    /// only the output of its bound verifier, never client-supplied metadata.
    pub async fn register_webauthn(
        &self,
        context: &Context<'_>,
        client: &[u8],
        object: &[u8],
        requested: Conveyance,
        permit: Option<EnrollmentPermit>,
    ) -> Result<Incarnation, FactorError> {
        let account = match (context.binding.purpose, permit) {
            (Purpose::Enrollment { account, .. }, None) => account,
            (Purpose::RecoveryEnrollment { account, permit }, Some(p))
                if permit.get() == p.session.request_id.as_u128() =>
            {
                account
            }
            _ => return Err(FactorError::Invalid),
        };
        if self.user.as_u128() != account.get() {
            return Err(FactorError::Invalid);
        }
        let registration = context
            .register(client, object, requested)
            .ok_or(FactorError::Invalid)?;
        let rp = sha256_digest(context.binding.rp_id.as_bytes());
        self.write(async |db| {
            if let Some(permit) = permit {
                self.replace_lost(db, permit, FactorKind::WebAuthn, context.now)
                    .await?;
            }
            self.register_webauthn_on(db, registration, rp, requested, context.now)
                .await
        })
        .await
    }

    /// Shared persistence boundary for verified material. The hosted caller
    /// holds the account lock through its fresh proof, mutation and audit.
    pub(crate) async fn register_webauthn_on(
        &self,
        db: &mut PgConnection,
        registration: super::Registration<'_>,
        rp: [u8; 32],
        requested: Conveyance,
        now: i64,
    ) -> Result<Incarnation, FactorError> {
        let credential = registration.credential;
        let state = registration.state;
        let chain = registration.hardware.as_ref().map(|receipt| {
            receipt
                .certificates()
                .iter()
                .map(|der| der.to_vec())
                .collect::<Vec<_>>()
        });
        let id: Uuid = sqlx::query_scalar("INSERT INTO aegaeon.end_user_webauthn_credentials
                (environment_id,end_user_id,credential_id,cose_algorithm,public_key,sign_count,
                 backup_eligible,backup_state,aaguid,rp_id_hash,x5c,requested_conveyance,registered_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
                ON CONFLICT DO NOTHING RETURNING id")
                .bind(self.environment)
                .bind(self.user)
                .bind(credential.id)
                .bind(number(credential.key.algorithm()))
                .bind(credential.key.raw())
                .bind(i64::from(state.counter))
                .bind(state.backup.eligible)
                .bind(state.backup.backed_up)
                .bind(credential.aaguid.as_slice())
                .bind(rp.as_slice())
                .bind(chain)
                .bind(match requested {Conveyance::None => "none", Conveyance::Direct => "direct"})
                .bind(now)
                .fetch_optional(db).await?.ok_or(FactorError::Invalid)?;
        Ok(Incarnation { id, revision: 1 })
    }

    /// The caller consumes the assertion challenge and supplies its RP
    /// binding, current trust inputs and the returned user handle, if any.
    pub async fn assert_webauthn(
        &self,
        context: &Context<'_>,
        assertion: &Assertion<'_>,
        handle: Option<&[u8]>,
    ) -> Result<(Incarnation, State), FactorError> {
        match context.binding.purpose {
            Purpose::DiscoverableSignIn if handle.is_some() => (),
            Purpose::AccountSignIn { account }
            | Purpose::SecondFactor { account, .. }
            | Purpose::StepUp { account, .. }
                if account.get() == self.user.as_u128() => {}
            _ => return Err(FactorError::Invalid),
        }
        self.write(async |db| {
            self.assert_webauthn_on(db, assertion, handle, |row| {
                verified_state(row, context, assertion)
            })
            .await
            .map(|(id, state, _)| (id, state))
        })
        .await
    }

    /// Keep the row locked across rehydration, live policy and counter update.
    pub(crate) async fn assert_webauthn_on(
        &self,
        db: &mut PgConnection,
        assertion: &Assertion<'_>,
        handle: Option<&[u8]>,
        check: impl FnOnce(&sqlx::postgres::PgRow) -> Result<State, FactorError>,
    ) -> Result<(Incarnation, State, i64), FactorError> {
        let row = sqlx::query("SELECT c.id,c.credential_id,c.cose_algorithm,c.public_key,c.sign_count,c.backup_eligible,
                    c.aaguid,c.rp_id_hash,c.x5c,c.requested_conveyance,c.registered_at,c.security_revision
                FROM aegaeon.end_user_webauthn_credentials c
                JOIN aegaeon.end_user_webauthn_handles h USING(environment_id,end_user_id)
                WHERE c.environment_id=$1 AND c.end_user_id=$2 AND c.credential_id=$3
                AND c.revoked_at IS NULL AND ($4::bytea IS NULL OR h.user_handle=$4)
                FOR UPDATE OF c")
                .bind(self.environment)
                .bind(self.user)
                .bind(assertion.credential_id)
                .bind(handle)
                .fetch_optional(&mut *db).await?.ok_or(FactorError::Invalid)?;
        let incarnation = Incarnation {
            id: row.try_get("id")?,
            revision: row.try_get("security_revision")?,
        };
        let state = check(&row)?;
        self.advance(db, incarnation, state).await?;
        Ok((incarnation, state, row.try_get("registered_at")?))
    }

    async fn advance(
        &self,
        db: &mut PgConnection,
        incarnation: Incarnation,
        state: State,
    ) -> Result<(), FactorError> {
        exactly_one(
            sqlx::query(
                "UPDATE aegaeon.end_user_webauthn_credentials
            SET sign_count=$5,backup_state=$6
            WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND security_revision=$4
              AND revoked_at IS NULL AND backup_eligible=$7
              AND (sign_count<$5 OR (sign_count=0 AND $5=0))",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(incarnation.id)
            .bind(incarnation.revision)
            .bind(i64::from(state.counter))
            .bind(state.backup.backed_up)
            .bind(state.backup.eligible)
            .execute(db)
            .await?
            .rows_affected(),
        )
    }
}

pub(crate) fn verified_state(
    row: &sqlx::postgres::PgRow,
    context: &Context<'_>,
    assertion: &Assertion<'_>,
) -> Result<State, FactorError> {
    with_stored(
        row,
        sha256_digest(context.binding.rp_id.as_bytes()),
        context.now,
        |stored| {
            if assertion.credential_id != stored.id {
                return Err(FactorError::Invalid);
            }
            context
                .authenticate_checked(stored, assertion)
                .ok_or(FactorError::Invalid)?
                .map_err(|err| match err {
                    LocalAuthError::CounterExhausted => FactorError::Exhausted,
                    LocalAuthError::CounterDidNotAdvance => FactorError::SuspectedClone,
                    _ => FactorError::Invalid,
                })
        },
    )
}

/// Reconstruct the receipt from the locked credential, never from an assertion.
pub(crate) fn with_stored<T>(
    row: &sqlx::postgres::PgRow,
    expected_rp: [u8; 32],
    now: i64,
    check: impl FnOnce(&Stored<'_>) -> Result<T, FactorError>,
) -> Result<T, FactorError> {
    let rp_hash: [u8; 32] = row
        .try_get::<&[u8], _>("rp_id_hash")?
        .try_into()
        .map_err(|_| FactorError::Invalid)?;
    let registered_at = row.try_get("registered_at")?;
    let key = cose::parse(row.try_get("public_key")?).ok_or(FactorError::Invalid)?;
    if rp_hash != expected_rp
        || registered_at > now
        || number(key.algorithm()) != row.try_get::<i16, _>("cose_algorithm")?
    {
        return Err(FactorError::Invalid);
    }
    let id = row.try_get("credential_id")?;
    let chain: Option<Vec<Vec<u8>>> = row.try_get("x5c")?;
    let proof = if let Some(certs) = chain.as_ref() {
        if !(1..=attestation::MAX_CERTS).contains(&certs.len())
            || certs
                .iter()
                .any(|c| c.is_empty() || c.len() > attestation::MAX_CERT_BYTES)
            || row.try_get::<&str, _>("requested_conveyance")? != "direct"
        {
            return Err(FactorError::Invalid);
        }
        let aaguid = row
            .try_get::<&[u8], _>("aaguid")?
            .try_into()
            .map_err(|_| FactorError::Invalid)?;
        Some(HardwareProvenance {
            rp_hash,
            registered_at,
            requested: Conveyance::Direct,
            credential: Credential { aaguid, id, key },
            chain: certs.iter().map(Vec::as_slice).collect(),
        })
    } else {
        None
    };
    let stored = Stored {
        id,
        key,
        eligible: row.try_get("backup_eligible")?,
        counter: u32::try_from(row.try_get::<i64, _>("sign_count")?)
            .map_err(|_| FactorError::Invalid)?,
        hardware: proof.as_ref(),
    };
    check(&stored)
}
