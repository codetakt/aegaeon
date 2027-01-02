use super::{
    AccountFactors, EnrollmentPermit, FactorError, FactorKind, Incarnation, PgConnection, Row, Uuid,
};
use aegaeon_crypto::{
    jwe,
    mac::{HmacSha1CompatKey, TotpCompatibility, TotpKey},
    rand::fill_random,
};
use aegaeon_pure::local_auth::totp::{code_matches, eligible_totp_steps, truncate_six};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum SeedAlgorithm {
    #[default]
    Sha256,
    Sha1,
}

impl SeedAlgorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha1 => "SHA1",
        }
    }
}

#[derive(Clone, Copy)]
pub struct WrappingKey<'a> {
    pub id: Uuid,
    pub key: &'a [u8; 32],
}

#[derive(Clone, Copy)]
pub struct WrappingKeys<'a> {
    pub active: WrappingKey<'a>,
    pub previous: &'a [WrappingKey<'a>],
}

impl WrappingKeys<'_> {
    fn key(&self, id: Uuid) -> Result<&[u8; 32], FactorError> {
        if self.active.id.is_nil()
            || self
                .previous
                .iter()
                .any(|key| key.id.is_nil() || key.id == self.active.id)
        {
            return Err(FactorError::Invalid);
        }
        for (index, key) in self.previous.iter().enumerate() {
            if self.previous[..index]
                .iter()
                .any(|other| other.id == key.id)
            {
                return Err(FactorError::Invalid);
            }
        }
        if id == self.active.id {
            return Ok(self.active.key);
        }
        self.previous
            .iter()
            .find(|key| key.id == id)
            .map(|key| key.key)
            .ok_or(FactorError::Invalid)
    }
}

pub struct TotpPolicy<'a> {
    /// A dedicated TOTP wrapping key, independent of signing key handles.
    pub wrapping_keys: WrappingKeys<'a>,
    pub compatibility: TotpCompatibility,
    /// Public Environment clock-skew allowance, bounded to `0..=1` steps.
    pub skew_steps: u8,
    pub max_failures: NonZeroU32,
    pub lockout_seconds: NonZeroU32,
}

pub struct TotpAttempt<'a> {
    pub now: i64,
    pub code: &'a [u8],
    pub policy: &'a TotpPolicy<'a>,
}

mod authorized;
use authorized::PasswordAuthorization;

const VERSION: i16 = 1;
const NONCE: usize = 12;
const TAG: usize = 16;

struct Envelope {
    environment: Uuid,
    user: Uuid,
    factor: Uuid,
    algorithm: SeedAlgorithm,
    version: i16,
    wrapping_key_id: Uuid,
}

impl Envelope {
    fn aad(&self) -> Result<Vec<u8>, FactorError> {
        let mut out = Vec::new();
        for field in [
            b"aegaeon/end-user/totp-seed".as_slice(),
            self.environment.as_bytes(),
            self.user.as_bytes(),
            self.factor.as_bytes(),
            self.algorithm.name().as_bytes(),
            &self.version.to_be_bytes(),
            self.wrapping_key_id.as_bytes(),
        ] {
            out.extend_from_slice(
                &u64::try_from(field.len())
                    .map_err(|_| FactorError::Invalid)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    fn seal(&self, key: &[u8; 32], seed: &[u8]) -> Result<Vec<u8>, FactorError> {
        let mut nonce = [0; NONCE];
        fill_random(&mut nonce).map_err(|_| FactorError::Unavailable)?;
        let mut out = nonce.to_vec();
        let ciphertext = jwe::encrypt_a256gcm(key, &nonce, seed, &self.aad()?)
            .map_err(|_| FactorError::Unavailable)?;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn open(&self, key: &[u8; 32], encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, FactorError> {
        if self.version != VERSION
            || !(NONCE + TAG + 20..=NONCE + TAG + 128).contains(&encrypted.len())
        {
            return Err(FactorError::Invalid);
        }
        let (nonce, data) = encrypted.split_at(NONCE);
        let (ciphertext, tag) = data.split_at(data.len() - TAG);
        let mut wrapping_key = Zeroizing::new(*key);
        let seed =
            jwe::decrypt_a256gcm(&mut wrapping_key[..], nonce, ciphertext, tag, &self.aad()?)
                .map_err(|_| FactorError::Invalid)?;
        Ok(Zeroizing::new(seed))
    }
}

enum Key {
    Default(TotpKey),
    Compatible(HmacSha1CompatKey),
}

impl Key {
    fn load(
        algorithm: SeedAlgorithm,
        seed: &[u8],
        policy: &TotpPolicy<'_>,
    ) -> Result<Self, FactorError> {
        if seed.len() > 128 || policy.skew_steps > 1 {
            return Err(FactorError::Invalid);
        }
        match algorithm {
            SeedAlgorithm::Sha256 => TotpKey::new(seed).map(Self::Default),
            SeedAlgorithm::Sha1 => {
                HmacSha1CompatKey::new(seed, &policy.compatibility).map(Self::Compatible)
            }
        }
        .ok_or(FactorError::Invalid)
    }

    fn matches(&self, step: i64, code: &[u8]) -> Result<bool, FactorError> {
        let step = u64::try_from(step).map_err(|_| FactorError::Invalid)?;
        let tag = match self {
            Self::Default(key) => key.tag(step),
            Self::Compatible(key) => key.tag(step),
        };
        Ok(code_matches(
            truncate_six(&tag).ok_or(FactorError::Unavailable)?,
            code,
        ))
    }
}

impl AccountFactors {
    fn envelope(&self, factor: Uuid, algorithm: SeedAlgorithm, wrapping_key_id: Uuid) -> Envelope {
        Envelope {
            environment: self.environment,
            user: self.user,
            factor,
            algorithm,
            version: VERSION,
            wrapping_key_id,
        }
    }

    /// A failed code must commit its failure count. A denied attempt never
    /// commits a factor, spends a permit or returns a successful proof.
    async fn accept_step(
        &self,
        db: &mut PgConnection,
        key: &Key,
        attempt: &TotpAttempt<'_>,
        preserve_budget: bool,
    ) -> Result<bool, FactorError> {
        let now = attempt.now;
        let row=sqlx::query("SELECT last_accepted_step,consecutive_failures,locked_until
            FROM aegaeon.end_user_totp_replay_state WHERE environment_id=$1 AND end_user_id=$2 FOR UPDATE")
            .bind(self.environment).bind(self.user).fetch_one(&mut *db).await?;
        let locked: Option<i64> = row.try_get("locked_until")?;
        if locked.is_some_and(|until| now < until) {
            return Ok(false);
        }
        let floor = row.try_get("last_accepted_step")?;
        let steps = eligible_totp_steps(now, floor).map_err(|_| FactorError::Invalid)?;
        let mut matched = None;
        for step in steps.into_iter().flatten() {
            if step.abs_diff(now / 30) > u64::from(attempt.policy.skew_steps) {
                continue;
            }
            if key.matches(step, attempt.code)? {
                matched = Some(step);
            }
        }
        if let Some(step) = matched {
            let rows = sqlx::query(
                "UPDATE aegaeon.end_user_totp_replay_state
                SET last_accepted_step=$3,
                    consecutive_failures=CASE WHEN $4 THEN consecutive_failures ELSE 0 END,
                    locked_until=CASE WHEN $4 THEN locked_until ELSE NULL END
                WHERE environment_id=$1 AND end_user_id=$2
                  AND (last_accepted_step IS NULL OR last_accepted_step<$3)",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(step)
            .bind(preserve_budget)
            .execute(db)
            .await?;
            super::exactly_one(rows.rows_affected())?;
            return Ok(true);
        }
        let failures: i32 = row.try_get("consecutive_failures")?;
        let failures = if locked.is_some() {
            1
        } else {
            failures.checked_add(1).ok_or(FactorError::Invalid)?
        };
        let until = if i64::from(failures) >= i64::from(attempt.policy.max_failures.get()) {
            Some(
                now.checked_add(i64::from(attempt.policy.lockout_seconds.get()))
                    .ok_or(FactorError::Invalid)?,
            )
        } else {
            None
        };
        sqlx::query(
            "UPDATE aegaeon.end_user_totp_replay_state SET consecutive_failures=$3,locked_until=$4
            WHERE environment_id=$1 AND end_user_id=$2",
        )
        .bind(self.environment)
        .bind(self.user)
        .bind(failures)
        .bind(until)
        .execute(db)
        .await?;
        Ok(false)
    }

    /// Confirm an enrollment or rotation against the existing account floor.
    pub async fn enroll_totp(
        &self,
        attempt: TotpAttempt<'_>,
        algorithm: SeedAlgorithm,
        seed: Zeroizing<Vec<u8>>,
        permit: Option<EnrollmentPermit>,
    ) -> Result<Incarnation, FactorError> {
        self.enroll_totp_inner(attempt, algorithm, seed, permit, None)
            .await
    }

    async fn enroll_totp_inner(
        &self,
        attempt: TotpAttempt<'_>,
        algorithm: SeedAlgorithm,
        seed: Zeroizing<Vec<u8>>,
        permit: Option<EnrollmentPermit>,
        authorization: Option<PasswordAuthorization<'_>>,
    ) -> Result<Incarnation, FactorError> {
        let factor = Incarnation {
            id: Uuid::new_v4(),
            revision: 1,
        };
        let key = Key::load(algorithm, &seed, attempt.policy)?;
        let encrypted = self
            .envelope(factor.id, algorithm, attempt.policy.wrapping_keys.active.id)
            .seal(
                attempt
                    .policy
                    .wrapping_keys
                    .key(attempt.policy.wrapping_keys.active.id)?,
                &seed,
            )?;
        drop(seed);
        self.write(async |db| {
            if let Some(authorization) = authorization {
                self.require_totp_password(db, authorization.password, authorization.primary_time).await?;
                self.require_totp_enrollment_incarnation(db, authorization.expected).await?;
            }
            if let Some(permit) = permit {
                self.check_permit(db, permit, FactorKind::Totp, attempt.now).await?;
            }
            sqlx::query(
                "INSERT INTO aegaeon.end_user_totp_replay_state(environment_id,end_user_id)
                    VALUES ($1,$2) ON CONFLICT DO NOTHING",
            )
            .bind(self.environment)
            .bind(self.user)
            .execute(&mut *db)
            .await?;
            if !self.accept_step(db, &key, &attempt, true).await? {
                return Ok(None);
            }
            if let Some(permit) = permit {
                self.replace_lost(db, permit, FactorKind::Totp, attempt.now)
                    .await?;
            } else {
                sqlx::query(
                    "UPDATE aegaeon.end_user_totp_factors
                        SET revoked_at=$3,security_revision=CASE WHEN security_revision<9223372036854775807 THEN security_revision+1 ELSE security_revision END
                        WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL",
                )
                .bind(self.environment)
                .bind(self.user)
                .bind(attempt.now)
                .execute(&mut *db)
                .await?;
            }
            sqlx::query(
                "INSERT INTO aegaeon.end_user_totp_factors
                (environment_id,end_user_id,id,algorithm,envelope_version,encrypted_seed,wrapping_key_id)
                VALUES ($1,$2,$3,$4,$5,$6,$7)",
            )
            .bind(self.environment)
            .bind(self.user)
            .bind(factor.id)
            .bind(algorithm.name())
            .bind(VERSION)
            .bind(encrypted)
            .bind(attempt.policy.wrapping_keys.active.id)
            .execute(&mut *db)
            .await?;
            if let Some(authorization) = authorization {
                self.totp_lifecycle_audit(db, authorization.password,
                    if authorization.expected.is_some() { "auth.local.totp.rotated.v1" } else { "auth.local.totp.enrolled.v1" },
                    authorization.expected, Some(factor)).await?;
            }
            Ok(Some(factor))
        })
        .await?
        .ok_or(FactorError::Invalid)
    }

    pub async fn verify_totp(&self, attempt: TotpAttempt<'_>) -> Result<Incarnation, FactorError> {
        self.verify_totp_inner(attempt, None, false).await
    }

    async fn verify_totp_inner(
        &self,
        attempt: TotpAttempt<'_>,
        authorization: Option<PasswordAuthorization<'_>>,
        preserve_budget: bool,
    ) -> Result<Incarnation, FactorError> {
        self.write(async |db| {
            if let Some(authorization) = authorization {
                self.require_totp_password(db, authorization.password, authorization.primary_time)
                    .await?;
            }
            let (factor, key) = self.load_totp_key(db, attempt.policy).await?;
            if authorization.is_some_and(|authorization| authorization.expected != Some(factor)) {
                return Err(FactorError::Invalid);
            }
            Ok(self
                .accept_step(db, &key, &attempt, preserve_budget)
                .await?
                .then_some(factor))
        })
        .await?
        .ok_or(FactorError::Invalid)
    }

    pub(crate) async fn has_usable_totp_on(
        &self,
        db: &mut PgConnection,
        policy: &TotpPolicy<'_>,
    ) -> Result<bool, FactorError> {
        match self.load_totp_key(db, policy).await {
            Ok(_) => Ok(true),
            Err(FactorError::Invalid) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn load_totp_key(
        &self,
        db: &mut PgConnection,
        policy: &TotpPolicy<'_>,
    ) -> Result<(Incarnation, Key), FactorError> {
        let row = sqlx::query(
            "SELECT id,algorithm,encrypted_seed,envelope_version,security_revision,wrapping_key_id
            FROM aegaeon.end_user_totp_factors
            WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL FOR UPDATE",
        )
        .bind(self.environment)
        .bind(self.user)
        .fetch_optional(db)
        .await?
        .ok_or(FactorError::Invalid)?;
        let algorithm = match row.try_get("algorithm")? {
            "SHA256" => SeedAlgorithm::Sha256,
            "SHA1" => SeedAlgorithm::Sha1,
            _ => return Err(FactorError::Invalid),
        };
        let factor = Incarnation {
            id: row.try_get("id")?,
            revision: row.try_get("security_revision")?,
        };
        let mut envelope = self.envelope(factor.id, algorithm, row.try_get("wrapping_key_id")?);
        envelope.version = row.try_get("envelope_version")?;
        let seed = envelope.open(
            policy.wrapping_keys.key(envelope.wrapping_key_id)?,
            row.try_get("encrypted_seed")?,
        )?;
        let key = Key::load(algorithm, &seed, policy)?;
        drop(seed);
        Ok((factor, key))
    }
    /// Rewrap an existing seed without replacing the factor or its revision.
    /// Old decrypting keys remain configured until every replica has migrated.
    pub async fn rewrap_totp(&self, keys: WrappingKeys<'_>) -> Result<(), FactorError> {
        let active_key = keys.key(keys.active.id)?;
        self.write(async |db| {
            let row = sqlx::query(
                "SELECT id,algorithm,envelope_version,wrapping_key_id,encrypted_seed
                FROM aegaeon.end_user_totp_factors
                WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL FOR UPDATE",
            )
            .bind(self.environment)
            .bind(self.user)
            .fetch_optional(&mut *db)
            .await?
            .ok_or(FactorError::Invalid)?;
            let id = row.try_get("id")?;
            let algorithm = match row.try_get("algorithm")? {
                "SHA256" => SeedAlgorithm::Sha256,
                "SHA1" => SeedAlgorithm::Sha1,
                _ => return Err(FactorError::Invalid),
            };
            let mut old = self.envelope(id, algorithm, row.try_get("wrapping_key_id")?);
            old.version = row.try_get("envelope_version")?;
            let seed = old.open(
                keys.key(old.wrapping_key_id)?,
                row.try_get("encrypted_seed")?,
            )?;
            if old.wrapping_key_id == keys.active.id {
                return Ok(());
            }
            let new = self.envelope(id, algorithm, keys.active.id);
            let encrypted = new.seal(active_key, &seed)?;
            super::exactly_one(
                sqlx::query(
                    "UPDATE aegaeon.end_user_totp_factors
                SET wrapping_key_id=$4,encrypted_seed=$5
                WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND revoked_at IS NULL",
                )
                .bind(self.environment)
                .bind(self.user)
                .bind(id)
                .bind(keys.active.id)
                .bind(encrypted)
                .execute(db)
                .await?
                .rows_affected(),
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_is_bound_to_all_fields_and_the_wrapping_key() {
        let envelope = Envelope {
            environment: Uuid::new_v4(),
            user: Uuid::new_v4(),
            factor: Uuid::new_v4(),
            algorithm: SeedAlgorithm::Sha256,
            version: VERSION,
            wrapping_key_id: Uuid::new_v4(),
        };
        let seal = envelope.seal(&[7; 32], &[5; 32]).unwrap();
        assert_eq!(envelope.open(&[7; 32], &seal).unwrap().as_slice(), &[5; 32]);
        assert!(envelope.open(&[9; 32], &seal).is_err());
        for altered in [
            Envelope {
                wrapping_key_id: Uuid::new_v4(),
                ..envelope
            },
            Envelope {
                environment: Uuid::new_v4(),
                ..envelope
            },
            Envelope {
                user: Uuid::new_v4(),
                ..envelope
            },
            Envelope {
                factor: Uuid::new_v4(),
                ..envelope
            },
            Envelope {
                algorithm: SeedAlgorithm::Sha1,
                ..envelope
            },
            Envelope {
                version: VERSION + 1,
                ..envelope
            },
        ] {
            assert_ne!(altered.aad().unwrap(), envelope.aad().unwrap());
            assert!(altered.open(&[7; 32], &seal).is_err());
        }
    }

    #[test]
    fn algorithms_are_pinned_and_bounded() {
        let mut policy = TotpPolicy {
            wrapping_keys: WrappingKeys {
                active: WrappingKey {
                    id: Uuid::from_u128(1),
                    key: &[7; 32],
                },
                previous: &[],
            },
            compatibility: TotpCompatibility::default(),
            skew_steps: 1,
            max_failures: NonZeroU32::MIN,
            lockout_seconds: NonZeroU32::MIN,
        };
        assert!(Key::load(SeedAlgorithm::default(), &[3; 31], &policy).is_err());
        assert!(Key::load(SeedAlgorithm::Sha1, &[3; 32], &policy).is_err());
        policy.compatibility = TotpCompatibility::from_policy(true, true);
        assert!(Key::load(SeedAlgorithm::Sha1, &[3; 19], &policy).is_err());
        assert!(Key::load(SeedAlgorithm::Sha1, &[3; 20], &policy).is_ok());
        assert!(Key::load(SeedAlgorithm::Sha256, &[3; 129], &policy).is_err());
        policy.skew_steps = 2;
        assert!(Key::load(SeedAlgorithm::Sha256, &[3; 32], &policy).is_err());
    }
}
