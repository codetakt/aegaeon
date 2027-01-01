//! Provenance of a verified local authentication ceremony (`v1` legacy password
//! compatibility and `v2` multi-factor two-axis authority).
//!
//! Account-wide events (`end_users` status/subject changes and lost-factor
//! recovery replacement) advance `end_users.organization_identity_revision` and
//! `end_users.organization_reauthentication_after`. Factor-level mutations
//! rotate or advance individual `(factor_id, security_revision)` dependencies
//! in `end_user_password_credentials`, `end_user_webauthn_credentials`, and
//! `end_user_totp_factors` without invalidating unrelated factor sessions.

use aegaeon_pure::local_auth::{
    authority::{
        authority_satisfies_active_policy, authority_session_satisfies_policy,
        factor_attributes_satisfy_policy, parse_amr_value, parse_profile, profile_as_str,
        validate_local_authority_shape, LocalFactorKind,
    },
    mds::Aaguid,
    policy::{AmrValue, LocalAuthPolicy, LocalAuthProfile},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sqlx::{PgConnection, Row};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedLocalFactor {
    pub kind: LocalFactorKind,
    pub factor_id: Uuid,
    pub security_revision: i64,
}

#[derive(Clone, PartialEq, Eq)]
enum AuthorityRepr {
    V1 {
        credential_id: Uuid,
    },
    V2 {
        achieved_profile: LocalAuthProfile,
        amr: Vec<AmrValue>,
        factors: Vec<VerifiedLocalFactor>,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct LocalCredentialAuthority {
    issuer: String,
    environment_id: Uuid,
    end_user_id: Uuid,
    subject: String,
    identity_revision: i64,
    repr: AuthorityRepr,
}

impl std::fmt::Debug for LocalCredentialAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCredentialAuthority")
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct WireFactorRef<'a> {
    kind: &'a str,
    factor_id: Uuid,
    security_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFactorOwned {
    kind: String,
    factor_id: Uuid,
    security_revision: i64,
}

#[derive(Serialize)]
struct WireV1Ref<'a> {
    version: u8,
    issuer: &'a str,
    environment_id: Uuid,
    end_user_id: Uuid,
    subject: &'a str,
    credential_id: Uuid,
    identity_revision: i64,
}

#[derive(Serialize)]
struct WireV2Ref<'a> {
    version: u8,
    issuer: &'a str,
    environment_id: Uuid,
    end_user_id: Uuid,
    subject: &'a str,
    identity_revision: i64,
    achieved_profile: &'a str,
    amr: Vec<&'a str>,
    factors: Vec<WireFactorRef<'a>>,
}

impl Serialize for LocalCredentialAuthority {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.repr {
            AuthorityRepr::V1 { credential_id } => WireV1Ref {
                version: 1,
                issuer: &self.issuer,
                environment_id: self.environment_id,
                end_user_id: self.end_user_id,
                subject: &self.subject,
                credential_id: *credential_id,
                identity_revision: self.identity_revision,
            }
            .serialize(serializer),
            AuthorityRepr::V2 {
                achieved_profile,
                amr,
                factors,
            } => WireV2Ref {
                version: 2,
                issuer: &self.issuer,
                environment_id: self.environment_id,
                end_user_id: self.end_user_id,
                subject: &self.subject,
                identity_revision: self.identity_revision,
                achieved_profile: profile_as_str(*achieved_profile),
                amr: amr.iter().map(|v| v.as_str()).collect(),
                factors: factors
                    .iter()
                    .map(|factor| WireFactorRef {
                        kind: factor.kind.as_str(),
                        factor_id: factor.factor_id,
                        security_revision: factor.security_revision,
                    })
                    .collect(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for LocalCredentialAuthority {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawAuthority {
            version: u8,
            issuer: String,
            environment_id: Uuid,
            end_user_id: Uuid,
            subject: String,
            identity_revision: i64,
            #[serde(default)]
            credential_id: Option<Uuid>,
            #[serde(default)]
            achieved_profile: Option<String>,
            #[serde(default)]
            amr: Option<Vec<String>>,
            #[serde(default)]
            factors: Option<Vec<WireFactorOwned>>,
        }

        let raw = RawAuthority::deserialize(deserializer)?;
        match raw.version {
            1 => {
                if raw.achieved_profile.is_some() || raw.amr.is_some() || raw.factors.is_some() {
                    return Err(serde::de::Error::custom(
                        "v1 local credential authority cannot carry v2 fields",
                    ));
                }
                let credential_id = raw.credential_id.ok_or_else(|| {
                    serde::de::Error::custom("v1 local credential authority missing credential_id")
                })?;
                Ok(Self {
                    issuer: raw.issuer,
                    environment_id: raw.environment_id,
                    end_user_id: raw.end_user_id,
                    subject: raw.subject,
                    identity_revision: raw.identity_revision,
                    repr: AuthorityRepr::V1 { credential_id },
                })
            }
            2 => {
                if raw.credential_id.is_some() {
                    return Err(serde::de::Error::custom(
                        "v2 local credential authority cannot carry v1 credential_id",
                    ));
                }
                let profile_str = raw.achieved_profile.ok_or_else(|| {
                    serde::de::Error::custom(
                        "v2 local credential authority missing achieved_profile",
                    )
                })?;
                let achieved_profile = parse_profile(&profile_str).ok_or_else(|| {
                    serde::de::Error::custom("unknown local authentication profile")
                })?;
                let raw_amr = raw.amr.ok_or_else(|| {
                    serde::de::Error::custom("v2 local credential authority missing amr")
                })?;
                let mut amr = Vec::with_capacity(raw_amr.len());
                for item in &raw_amr {
                    amr.push(parse_amr_value(item).ok_or_else(|| {
                        serde::de::Error::custom("unknown local authentication amr value")
                    })?);
                }
                let raw_factors = raw.factors.ok_or_else(|| {
                    serde::de::Error::custom("v2 local credential authority missing factors")
                })?;
                let mut factors = Vec::with_capacity(raw_factors.len());
                for item in raw_factors {
                    let kind = LocalFactorKind::parse(&item.kind).ok_or_else(|| {
                        serde::de::Error::custom("unknown local authentication factor kind")
                    })?;
                    factors.push(VerifiedLocalFactor {
                        kind,
                        factor_id: item.factor_id,
                        security_revision: item.security_revision,
                    });
                }
                let kinds: Vec<LocalFactorKind> = factors.iter().map(|f| f.kind).collect();
                if !validate_local_authority_shape(achieved_profile, &kinds, &amr) {
                    return Err(serde::de::Error::custom(
                        "invalid local credential authority profile/factor/amr shape",
                    ));
                }
                Ok(Self {
                    issuer: raw.issuer,
                    environment_id: raw.environment_id,
                    end_user_id: raw.end_user_id,
                    subject: raw.subject,
                    identity_revision: raw.identity_revision,
                    repr: AuthorityRepr::V2 {
                        achieved_profile,
                        amr,
                        factors,
                    },
                })
            }
            _ => Err(serde::de::Error::custom(
                "unsupported local credential authority version",
            )),
        }
    }
}

const V1_AMP: [AmrValue; 1] = [AmrValue::Pwd];

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct AccountKey {
    user: Uuid,
    environment: Uuid,
    revision: i64,
}

#[derive(Clone, Copy)]
struct WebAuthnLiveRow {
    revision: i64,
    attested_direct: bool,
    backup_eligible: bool,
    aaguid: Aaguid,
}

#[derive(Clone, Copy)]
struct TotpLiveRow {
    revision: i64,
    is_sha1: bool,
}

impl LocalCredentialAuthority {
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit v2 authority fields validated atomically"
    )]
    pub(crate) fn new_v2(
        issuer: String,
        environment_id: Uuid,
        end_user_id: Uuid,
        subject: String,
        identity_revision: i64,
        achieved_profile: LocalAuthProfile,
        amr: Vec<AmrValue>,
        factors: Vec<VerifiedLocalFactor>,
    ) -> Result<Self, &'static str> {
        let kinds: Vec<LocalFactorKind> = factors.iter().map(|f| f.kind).collect();
        if !validate_local_authority_shape(achieved_profile, &kinds, &amr) {
            return Err("invalid local credential authority shape");
        }
        let authority = Self {
            issuer,
            environment_id,
            end_user_id,
            subject,
            identity_revision,
            repr: AuthorityRepr::V2 {
                achieved_profile,
                amr,
                factors,
            },
        };
        if !authority.matches_subject(&authority.subject) {
            return Err("invalid local credential authority bounds");
        }
        Ok(authority)
    }

    pub(crate) fn new_v2_password_only(
        issuer: String,
        environment_id: Uuid,
        end_user_id: Uuid,
        subject: String,
        identity_revision: i64,
        credential_id: Uuid,
        security_revision: i64,
    ) -> Result<Self, &'static str> {
        Self::new_v2(
            issuer,
            environment_id,
            end_user_id,
            subject,
            identity_revision,
            LocalAuthProfile::PasswordOnly,
            vec![AmrValue::Pwd],
            vec![VerifiedLocalFactor {
                kind: LocalFactorKind::Password,
                factor_id: credential_id,
                security_revision,
            }],
        )
    }

    #[cfg(test)]
    pub(crate) fn new_v1_for_test(
        issuer: String,
        environment_id: Uuid,
        end_user_id: Uuid,
        subject: String,
        credential_id: Uuid,
        identity_revision: i64,
    ) -> Self {
        Self {
            issuer,
            environment_id,
            end_user_id,
            subject,
            identity_revision,
            repr: AuthorityRepr::V1 { credential_id },
        }
    }

    pub(crate) const fn version(&self) -> u8 {
        match self.repr {
            AuthorityRepr::V1 { .. } => 1,
            AuthorityRepr::V2 { .. } => 2,
        }
    }

    pub(crate) const fn is_legacy_v1(&self) -> bool {
        self.version() == 1
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) const fn environment_id(&self) -> Uuid {
        self.environment_id
    }

    pub(crate) const fn end_user_id(&self) -> Uuid {
        self.end_user_id
    }

    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    pub(crate) const fn identity_revision(&self) -> i64 {
        self.identity_revision
    }

    pub(crate) const fn achieved_profile(&self) -> LocalAuthProfile {
        match &self.repr {
            AuthorityRepr::V1 { .. } => LocalAuthProfile::PasswordOnly,
            AuthorityRepr::V2 {
                achieved_profile, ..
            } => *achieved_profile,
        }
    }

    pub(crate) fn amr(&self) -> &[AmrValue] {
        match &self.repr {
            AuthorityRepr::V1 { .. } => &V1_AMP,
            AuthorityRepr::V2 { amr, .. } => amr.as_slice(),
        }
    }

    pub(crate) fn amr_strings(&self) -> Vec<String> {
        self.amr()
            .iter()
            .map(|value| value.as_str().to_owned())
            .collect()
    }

    pub(crate) fn factor_kinds(&self) -> Vec<LocalFactorKind> {
        match &self.repr {
            AuthorityRepr::V1 { .. } => vec![LocalFactorKind::Password],
            AuthorityRepr::V2 { factors, .. } => factors.iter().map(|f| f.kind).collect(),
        }
    }

    /// Extract the password factor `(credential_id, optional_security_revision)`
    /// when a password contributed to this authority. Returns `None` for
    /// passwordless `PasskeyUv` and passwordless `AttestedHardwareKey` authorities.
    pub(crate) fn password_factor(&self) -> Option<(Uuid, Option<i64>)> {
        match &self.repr {
            AuthorityRepr::V1 { credential_id } => Some((*credential_id, None)),
            AuthorityRepr::V2 { factors, .. } => factors
                .iter()
                .find(|factor| factor.kind == LocalFactorKind::Password)
                .map(|factor| (factor.factor_id, Some(factor.security_revision))),
        }
    }

    pub(crate) fn webauthn_factor(&self) -> Option<VerifiedLocalFactor> {
        match &self.repr {
            AuthorityRepr::V1 { .. } => None,
            AuthorityRepr::V2 { factors, .. } => factors
                .iter()
                .find(|factor| factor.kind == LocalFactorKind::WebAuthn)
                .copied(),
        }
    }

    pub(crate) fn totp_factor(&self) -> Option<VerifiedLocalFactor> {
        match &self.repr {
            AuthorityRepr::V1 { .. } => None,
            AuthorityRepr::V2 { factors, .. } => factors
                .iter()
                .find(|factor| factor.kind == LocalFactorKind::Totp)
                .copied(),
        }
    }

    /// Primary contributing factor UUID (`WebAuthn` for `PasskeyUv` /
    /// `AttestedHardwareKey`, `Password` otherwise) for single-UUID legacy
    /// columns paired with full JSONB `local_authority` storage.
    pub(crate) fn primary_factor_id(&self) -> Uuid {
        match &self.repr {
            AuthorityRepr::V1 { credential_id } => *credential_id,
            AuthorityRepr::V2 {
                achieved_profile,
                factors,
                ..
            } => {
                if matches!(
                    achieved_profile,
                    LocalAuthProfile::PasskeyUv | LocalAuthProfile::AttestedHardwareKey
                ) {
                    if let Some(wa) = factors
                        .iter()
                        .find(|factor| factor.kind == LocalFactorKind::WebAuthn)
                    {
                        return wa.factor_id;
                    }
                }
                // `validate_local_authority_shape` guarantees `factors` has 1..=2
                // elements for every valid v2 authority; `Uuid::nil` is unreachable.
                factors
                    .first()
                    .map_or_else(Uuid::nil, |factor| factor.factor_id)
            }
        }
    }

    pub(crate) fn satisfies_active_policy(&self, policy: &LocalAuthPolicy) -> bool {
        let kinds = self.factor_kinds();
        authority_satisfies_active_policy(policy, self.achieved_profile(), &kinds, self.amr())
    }

    /// Pin the active configuration until the caller publishes its decision.
    pub(crate) async fn active_policy_on(
        connection: &mut PgConnection,
        environment: Uuid,
    ) -> sqlx::Result<LocalAuthPolicy> {
        let raw: serde_json::Value = sqlx::query_scalar(
            "SELECT cv.configuration_document FROM aegaeon.environments e
             JOIN aegaeon.configuration_versions cv ON cv.id=e.active_configuration_version_id AND cv.environment_id=e.id
             WHERE e.id=$1 AND e.status='ACTIVE' AND cv.status='ACTIVE' FOR SHARE OF e,cv")
            .bind(environment).fetch_one(connection).await?;
        let document = crate::runtime_configuration::parse_configuration_document_v1(&raw)
            .map_err(|_| sqlx::Error::Protocol("invalid active authentication policy".into()))?;
        Ok(document.policy.effective_local_auth_policy())
    }

    pub(crate) fn session_satisfies_policy(
        &self,
        policy: &LocalAuthPolicy,
        session_acr: Option<&str>,
        required_acr: Option<&str>,
    ) -> bool {
        let kinds = self.factor_kinds();
        authority_session_satisfies_policy(
            policy,
            self.achieved_profile(),
            &kinds,
            self.amr(),
            session_acr,
            required_acr,
        )
    }

    pub(crate) fn dependency_present(payload: &str) -> Result<bool, serde_json::Error> {
        let value: serde_json::Value = serde_json::from_str(payload)?;
        Ok(value.get("local_authentication").is_some())
    }

    /// Presence is mandatory, including an explicit null for nonlocal authority.
    /// Historical absence cannot establish that a credential was not involved.
    pub(crate) fn deserialize_dependency<'de, D>(deserializer: D) -> Result<Option<Self>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Option::<Self>::deserialize(deserializer)
    }

    pub(crate) fn matches_subject(&self, subject: &str) -> bool {
        let account_ok = self.subject == subject
            && !self.subject.is_empty()
            && self.subject.len() <= 2048
            && !self.subject.chars().any(char::is_control)
            && !self.issuer.is_empty()
            && self.issuer.len() <= 2048
            && super::identity::issuer_host_from_url(&self.issuer).is_some()
            && !self.environment_id.is_nil()
            && !self.end_user_id.is_nil()
            && (1..i64::MAX).contains(&self.identity_revision);
        if !account_ok {
            return false;
        }
        match &self.repr {
            AuthorityRepr::V1 { credential_id } => !credential_id.is_nil(),
            AuthorityRepr::V2 {
                achieved_profile,
                amr,
                factors,
            } => {
                // Note: security_revision may saturate at i64::MAX on factor rows
                // (unlike organization_identity_revision where i64::MAX is terminal),
                // so positive security_revision in `1..=i64::MAX` is valid.
                let bounds_ok = factors
                    .iter()
                    .all(|factor| !factor.factor_id.is_nil() && factor.security_revision >= 1);
                let kinds: Vec<LocalFactorKind> = factors.iter().map(|f| f.kind).collect();
                bounds_ok && validate_local_authority_shape(*achieved_profile, &kinds, amr)
            }
        }
    }

    /// A publication caller holds the returned row locks in its own transaction.
    /// Read-only admission is an observation, not a promise to recall later work.
    pub(crate) async fn current_on(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        self.current_under_policy_on(connection, subject, None, None, lock)
            .await
    }

    /// Verify live account state, every contributing factor `(id, security_revision)`,
    /// optional `organization_reauthentication_after < auth_time` cutoff, and
    /// optional active [`LocalAuthPolicy`] constraints (including live DB factor
    /// attributes such as TOTP SHA-1, WebAuthn `backup_eligible`, hardware
    /// direct `x5c` receipt, and AAGUID allow/deny lists).
    pub(crate) async fn current_under_policy_on(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        policy: Option<&LocalAuthPolicy>,
        min_auth_time: Option<i64>,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        if !self.matches_subject(subject) {
            return Ok(false);
        }
        if let Some(active_policy) = policy {
            if !self.satisfies_active_policy(active_policy) {
                return Ok(false);
            }
        }
        crate::organizations::request_work::async_store::ensure_environment_if_scoped(
            self.environment_id,
        )?;
        let Some(host) = super::identity::issuer_host_from_url(&self.issuer) else {
            return Ok(false);
        };
        match (
            self.password_factor(),
            self.webauthn_factor(),
            self.totp_factor(),
        ) {
            (Some((pw_id, pw_rev)), None, None) => {
                Box::pin(self.query_password_only(
                    connection,
                    subject,
                    &host,
                    pw_id,
                    pw_rev,
                    min_auth_time,
                    lock,
                ))
                .await
            }
            (Some((pw_id, Some(pw_rev))), None, Some(totp)) => {
                Box::pin(self.query_password_totp(
                    connection,
                    subject,
                    &host,
                    (pw_id, pw_rev),
                    totp,
                    policy,
                    min_auth_time,
                    lock,
                ))
                .await
            }
            (Some((pw_id, Some(pw_rev))), Some(wa), None) => {
                Box::pin(self.query_password_webauthn(
                    connection,
                    subject,
                    &host,
                    (pw_id, pw_rev),
                    wa,
                    policy,
                    min_auth_time,
                    lock,
                ))
                .await
            }
            (None, Some(wa), None) => {
                Box::pin(self.query_webauthn_only(
                    connection,
                    subject,
                    &host,
                    wa,
                    policy,
                    min_auth_time,
                    lock,
                ))
                .await
            }
            _ => Ok(false),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal typed SQL query dispatcher"
    )]
    async fn query_password_only(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        host: &str,
        pw_id: Uuid,
        pw_rev: Option<i64>,
        min_auth_time: Option<i64>,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        // Keep `FROM aegaeon.end_user_password_credentials pc` leading so
        // `pg_stat_activity` lock-wait assertions observe the exact lock target.
        let locking = if lock { " FOR SHARE OF u,pc" } else { "" };
        let query = format!(
            "SELECT pc.id
             FROM aegaeon.end_user_password_credentials pc
             JOIN aegaeon.end_users u ON u.id=pc.end_user_id
             JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
             WHERE pc.status='ACTIVE' AND u.status='ACTIVE'
               AND pc.id=$1 AND u.id=$2 AND u.environment_id=$3 AND u.subject=$4 COLLATE \"C\"
               AND u.organization_identity_revision=$5 AND e.issuer_host=$6 AND e.issuer_url=$9 COLLATE \"C\"
               AND ($7::bigint IS NULL OR pc.security_revision=$7)
               AND ($8::bigint IS NULL OR u.organization_reauthentication_after < $8)
               AND NOT EXISTS (
                 SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
                 WHERE rf.factor_id=pc.id AND rf.retired_at IS NOT NULL
               ){locking}"
        );
        Ok(sqlx::query_scalar::<_, Uuid>(&query)
            .bind(pw_id)
            .bind(self.end_user_id)
            .bind(self.environment_id)
            .bind(subject)
            .bind(self.identity_revision)
            .bind(host)
            .bind(pw_rev)
            .bind(min_auth_time)
            .bind(&self.issuer)
            .fetch_optional(connection)
            .await?
            .is_some())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal typed SQL query dispatcher"
    )]
    async fn query_password_totp(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        host: &str,
        (pw_id, pw_rev): (Uuid, i64),
        totp: VerifiedLocalFactor,
        policy: Option<&LocalAuthPolicy>,
        min_auth_time: Option<i64>,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        let locking = if lock { " FOR SHARE OF u,pc,tf" } else { "" };
        let query = format!(
            "SELECT tf.algorithm
             FROM aegaeon.end_user_password_credentials pc
             JOIN aegaeon.end_users u ON u.id=pc.end_user_id
             JOIN aegaeon.end_user_totp_factors tf
               ON tf.environment_id=u.environment_id AND tf.end_user_id=u.id
             JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
             WHERE pc.status='ACTIVE' AND u.status='ACTIVE' AND tf.revoked_at IS NULL
               AND pc.id=$1 AND pc.security_revision=$2
               AND tf.id=$3 AND tf.security_revision=$4
               AND u.id=$5 AND u.environment_id=$6 AND u.subject=$7 COLLATE \"C\"
               AND u.organization_identity_revision=$8 AND e.issuer_host=$9 AND e.issuer_url=$11 COLLATE \"C\"
               AND ($10::bigint IS NULL OR u.organization_reauthentication_after < $10)
               AND NOT EXISTS (
                 SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
                 WHERE rf.factor_id IN (pc.id, tf.id) AND rf.retired_at IS NOT NULL
               ){locking}"
        );
        let Some(algorithm): Option<String> = sqlx::query_scalar(&query)
            .bind(pw_id)
            .bind(pw_rev)
            .bind(totp.factor_id)
            .bind(totp.security_revision)
            .bind(self.end_user_id)
            .bind(self.environment_id)
            .bind(subject)
            .bind(self.identity_revision)
            .bind(host)
            .bind(min_auth_time)
            .bind(&self.issuer)
            .fetch_optional(connection)
            .await?
        else {
            return Ok(false);
        };
        if let Some(active_policy) = policy {
            return Ok(factor_attributes_satisfy_policy(
                active_policy,
                self.achieved_profile(),
                Some(algorithm == "SHA1"),
                None,
                None,
                None,
            ));
        }
        Ok(true)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal typed SQL query dispatcher"
    )]
    async fn query_password_webauthn(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        host: &str,
        (pw_id, pw_rev): (Uuid, i64),
        wa: VerifiedLocalFactor,
        policy: Option<&LocalAuthPolicy>,
        min_auth_time: Option<i64>,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        let locking = if lock { " FOR SHARE OF u,pc,wc" } else { "" };
        let require_hw = self.achieved_profile() == LocalAuthProfile::AttestedHardwareKey;
        let query = format!(
            "SELECT wc.backup_eligible,
                    (wc.x5c IS NOT NULL AND wc.requested_conveyance = 'direct' AND NOT wc.backup_eligible) AS attested_direct,
                    wc.aaguid
             FROM aegaeon.end_user_password_credentials pc
             JOIN aegaeon.end_users u ON u.id=pc.end_user_id
             JOIN aegaeon.end_user_webauthn_credentials wc
               ON wc.environment_id=u.environment_id AND wc.end_user_id=u.id
             JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
             WHERE pc.status='ACTIVE' AND u.status='ACTIVE' AND wc.revoked_at IS NULL
               AND pc.id=$1 AND pc.security_revision=$2
               AND wc.id=$3 AND wc.security_revision=$4
               AND (NOT $5 OR (wc.x5c IS NOT NULL AND wc.requested_conveyance = 'direct' AND NOT wc.backup_eligible))
               AND u.id=$6 AND u.environment_id=$7 AND u.subject=$8 COLLATE \"C\"
               AND u.organization_identity_revision=$9 AND e.issuer_host=$10 AND e.issuer_url=$12 COLLATE \"C\"
               AND ($11::bigint IS NULL OR u.organization_reauthentication_after < $11)
               AND NOT EXISTS (
                 SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
                 WHERE rf.factor_id IN (pc.id, wc.id) AND rf.retired_at IS NOT NULL
               ){locking}"
        );
        let Some(row) = sqlx::query(&query)
            .bind(pw_id)
            .bind(pw_rev)
            .bind(wa.factor_id)
            .bind(wa.security_revision)
            .bind(require_hw)
            .bind(self.end_user_id)
            .bind(self.environment_id)
            .bind(subject)
            .bind(self.identity_revision)
            .bind(host)
            .bind(min_auth_time)
            .bind(&self.issuer)
            .fetch_optional(connection)
            .await?
        else {
            return Ok(false);
        };
        self.check_webauthn_row(&row, policy)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal typed SQL query dispatcher"
    )]
    async fn query_webauthn_only(
        &self,
        connection: &mut PgConnection,
        subject: &str,
        host: &str,
        wa: VerifiedLocalFactor,
        policy: Option<&LocalAuthPolicy>,
        min_auth_time: Option<i64>,
        lock: bool,
    ) -> Result<bool, sqlx::Error> {
        let locking = if lock { " FOR SHARE OF u,wc" } else { "" };
        let require_hw = self.achieved_profile() == LocalAuthProfile::AttestedHardwareKey;
        let query = format!(
            "SELECT wc.backup_eligible,
                    (wc.x5c IS NOT NULL AND wc.requested_conveyance = 'direct' AND NOT wc.backup_eligible) AS attested_direct,
                    wc.aaguid
             FROM aegaeon.end_user_webauthn_credentials wc
             JOIN aegaeon.end_users u
               ON u.id=wc.end_user_id AND u.environment_id=wc.environment_id
             JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
             WHERE u.status='ACTIVE' AND wc.revoked_at IS NULL
               AND wc.id=$1 AND wc.security_revision=$2
               AND (NOT $3 OR (wc.x5c IS NOT NULL AND wc.requested_conveyance = 'direct' AND NOT wc.backup_eligible))
               AND u.id=$4 AND u.environment_id=$5 AND u.subject=$6 COLLATE \"C\"
               AND u.organization_identity_revision=$7 AND e.issuer_host=$8 AND e.issuer_url=$10 COLLATE \"C\"
               AND ($9::bigint IS NULL OR u.organization_reauthentication_after < $9)
               AND NOT EXISTS (
                 SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
                 WHERE rf.factor_id=wc.id AND rf.retired_at IS NOT NULL
               ){locking}"
        );
        let Some(row) = sqlx::query(&query)
            .bind(wa.factor_id)
            .bind(wa.security_revision)
            .bind(require_hw)
            .bind(self.end_user_id)
            .bind(self.environment_id)
            .bind(subject)
            .bind(self.identity_revision)
            .bind(host)
            .bind(min_auth_time)
            .bind(&self.issuer)
            .fetch_optional(connection)
            .await?
        else {
            return Ok(false);
        };
        self.check_webauthn_row(&row, policy)
    }

    fn check_webauthn_row(
        &self,
        row: &sqlx::postgres::PgRow,
        policy: Option<&LocalAuthPolicy>,
    ) -> Result<bool, sqlx::Error> {
        let Some(active_policy) = policy else {
            return Ok(true);
        };
        let backup_eligible: bool = row.try_get("backup_eligible")?;
        let attested_direct: bool = row.try_get("attested_direct")?;
        let raw_aaguid: Vec<u8> = row.try_get("aaguid")?;
        let Ok(aaguid): Result<Aaguid, _> = raw_aaguid.try_into() else {
            return Ok(false);
        };
        Ok(factor_attributes_satisfy_policy(
            active_policy,
            self.achieved_profile(),
            None,
            Some(backup_eligible),
            Some(attested_direct),
            Some(&aaguid),
        ))
    }

    /// Resolve all local credential dependencies of one inventory page in a
    /// bounded batch observation across active accounts and contributing factors.
    pub(crate) async fn current_inventory_rows(
        connection: &mut PgConnection,
        subject: &str,
        dependencies: &[(usize, Self)],
    ) -> Result<Vec<usize>, sqlx::Error> {
        Self::current_inventory_rows_with_policy(connection, subject, None, dependencies).await
    }

    pub(crate) async fn current_inventory_rows_with_policy(
        connection: &mut PgConnection,
        subject: &str,
        policy_by_env: Option<&HashMap<Uuid, LocalAuthPolicy>>,
        dependencies: &[(usize, Self)],
    ) -> Result<Vec<usize>, sqlx::Error> {
        let mut candidates = Vec::new();
        let mut user_ids = Vec::new();
        let mut pw_ids = Vec::new();
        let mut wa_ids = Vec::new();
        let mut totp_ids = Vec::new();

        for (index, authority) in dependencies {
            if !authority.matches_subject(subject) {
                continue;
            }
            if let Some(policies) = policy_by_env {
                let Some(policy) = policies.get(&authority.environment_id) else {
                    continue;
                };
                if !authority.satisfies_active_policy(policy) {
                    continue;
                }
            }
            crate::organizations::request_work::async_store::ensure_environment_if_scoped(
                authority.environment_id,
            )?;
            let Some(host) = super::identity::issuer_host_from_url(&authority.issuer) else {
                continue;
            };
            user_ids.push(authority.end_user_id);
            if let Some((pw_id, _)) = authority.password_factor() {
                pw_ids.push(pw_id);
            }
            if let Some(wa) = authority.webauthn_factor() {
                wa_ids.push(wa.factor_id);
            }
            if let Some(totp) = authority.totp_factor() {
                totp_ids.push(totp.factor_id);
            }
            candidates.push((*index, authority, host));
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let live_accounts = load_live_accounts(connection, subject, &user_ids).await?;
        let live_passwords = load_live_passwords(connection, &pw_ids).await?;
        let live_webauthn = load_live_webauthn(connection, &wa_ids).await?;
        let live_totp = load_live_totp(connection, &totp_ids).await?;

        let mut admitted = Vec::new();
        for (index, authority, host) in candidates {
            let key = AccountKey {
                user: authority.end_user_id,
                environment: authority.environment_id,
                revision: authority.identity_revision,
            };
            if live_accounts
                .get(&key)
                .is_none_or(|(h, issuer)| h != &host || issuer != authority.issuer())
            {
                continue;
            }
            let policy = policy_by_env.and_then(|map| map.get(&authority.environment_id));
            if authority.matches_live_maps(&live_passwords, &live_webauthn, &live_totp, policy) {
                admitted.push(index);
            }
        }
        Ok(admitted)
    }

    fn matches_live_maps(
        &self,
        passwords: &HashMap<(Uuid, Uuid), i64>,
        webauthn: &HashMap<(Uuid, Uuid, Uuid), WebAuthnLiveRow>,
        totp: &HashMap<(Uuid, Uuid, Uuid), TotpLiveRow>,
        policy: Option<&LocalAuthPolicy>,
    ) -> bool {
        if let Some((pw_id, expected_rev)) = self.password_factor() {
            let Some(&actual_rev) = passwords.get(&(pw_id, self.end_user_id)) else {
                return false;
            };
            if expected_rev.is_some_and(|rev| rev != actual_rev) {
                return false;
            }
        }
        let mut totp_is_sha1 = None;
        if let Some(tf) = self.totp_factor() {
            let Some(live) = totp.get(&(self.environment_id, self.end_user_id, tf.factor_id))
            else {
                return false;
            };
            if live.revision != tf.security_revision {
                return false;
            }
            totp_is_sha1 = Some(live.is_sha1);
        }
        let mut wa_be = None;
        let mut wa_attested = None;
        let mut wa_aaguid = None;
        if let Some(wa) = self.webauthn_factor() {
            let Some(live) = webauthn.get(&(self.environment_id, self.end_user_id, wa.factor_id))
            else {
                return false;
            };
            if live.revision != wa.security_revision {
                return false;
            }
            if self.achieved_profile() == LocalAuthProfile::AttestedHardwareKey
                && !live.attested_direct
            {
                return false;
            }
            wa_be = Some(live.backup_eligible);
            wa_attested = Some(live.attested_direct);
            wa_aaguid = Some(live.aaguid);
        }
        if let Some(active_policy) = policy {
            if !factor_attributes_satisfy_policy(
                active_policy,
                self.achieved_profile(),
                totp_is_sha1,
                wa_be,
                wa_attested,
                wa_aaguid.as_ref(),
            ) {
                return false;
            }
        }
        true
    }
}

async fn load_live_accounts(
    connection: &mut PgConnection,
    subject: &str,
    user_ids: &[Uuid],
) -> Result<HashMap<AccountKey, (String, String)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT u.id, u.environment_id, u.organization_identity_revision, e.issuer_host, e.issuer_url
         FROM aegaeon.end_users u
         JOIN aegaeon.active_runtime_environments e ON e.environment_id=u.environment_id
         WHERE u.status='ACTIVE' AND u.id=ANY($1) AND u.subject=$2 COLLATE \"C\"",
    )
    .bind(user_ids)
    .bind(subject)
    .fetch_all(connection)
    .await?;
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        map.insert(
            AccountKey {
                user: row.try_get("id")?,
                environment: row.try_get("environment_id")?,
                revision: row.try_get("organization_identity_revision")?,
            },
            (row.try_get("issuer_host")?, row.try_get("issuer_url")?),
        );
    }
    Ok(map)
}

async fn load_live_passwords(
    connection: &mut PgConnection,
    pw_ids: &[Uuid],
) -> Result<HashMap<(Uuid, Uuid), i64>, sqlx::Error> {
    if pw_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let unique: Vec<Uuid> = pw_ids
        .iter()
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let rows = sqlx::query(
        "SELECT pc.id, pc.end_user_id, pc.security_revision
         FROM aegaeon.end_user_password_credentials pc
         WHERE pc.status='ACTIVE' AND pc.id=ANY($1)
           AND NOT EXISTS (
             SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
             WHERE rf.factor_id=pc.id AND rf.retired_at IS NOT NULL
           )",
    )
    .bind(&unique)
    .fetch_all(connection)
    .await?;
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        map.insert(
            (row.try_get("id")?, row.try_get("end_user_id")?),
            row.try_get("security_revision")?,
        );
    }
    Ok(map)
}

async fn load_live_webauthn(
    connection: &mut PgConnection,
    wa_ids: &[Uuid],
) -> Result<HashMap<(Uuid, Uuid, Uuid), WebAuthnLiveRow>, sqlx::Error> {
    if wa_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let unique: Vec<Uuid> = wa_ids
        .iter()
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let rows = sqlx::query(
        "SELECT wc.environment_id, wc.end_user_id, wc.id, wc.security_revision, wc.backup_eligible,
                (wc.x5c IS NOT NULL AND wc.requested_conveyance = 'direct' AND NOT wc.backup_eligible) AS attested_direct,
                wc.aaguid
         FROM aegaeon.end_user_webauthn_credentials wc
         WHERE wc.revoked_at IS NULL AND wc.id=ANY($1)
           AND NOT EXISTS (
             SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
             WHERE rf.factor_id=wc.id AND rf.retired_at IS NOT NULL
           )",
    )
    .bind(&unique)
    .fetch_all(connection)
    .await?;
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let raw_aaguid: Vec<u8> = row.try_get("aaguid")?;
        let Ok(aaguid): Result<Aaguid, _> = raw_aaguid.try_into() else {
            continue;
        };
        map.insert(
            (
                row.try_get("environment_id")?,
                row.try_get("end_user_id")?,
                row.try_get("id")?,
            ),
            WebAuthnLiveRow {
                revision: row.try_get("security_revision")?,
                attested_direct: row.try_get("attested_direct")?,
                backup_eligible: row.try_get("backup_eligible")?,
                aaguid,
            },
        );
    }
    Ok(map)
}

async fn load_live_totp(
    connection: &mut PgConnection,
    totp_ids: &[Uuid],
) -> Result<HashMap<(Uuid, Uuid, Uuid), TotpLiveRow>, sqlx::Error> {
    if totp_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let unique: Vec<Uuid> = totp_ids
        .iter()
        .copied()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let rows = sqlx::query(
        "SELECT tf.environment_id, tf.end_user_id, tf.id, tf.security_revision, tf.algorithm
         FROM aegaeon.end_user_totp_factors tf
         WHERE tf.revoked_at IS NULL AND tf.id=ANY($1)
           AND NOT EXISTS (
             SELECT 1 FROM aegaeon.end_user_retired_factor_ids rf
             WHERE rf.factor_id=tf.id AND rf.retired_at IS NOT NULL
           )",
    )
    .bind(&unique)
    .fetch_all(connection)
    .await?;
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let algorithm: String = row.try_get("algorithm")?;
        map.insert(
            (
                row.try_get("environment_id")?,
                row.try_get("end_user_id")?,
                row.try_get("id")?,
            ),
            TotpLiveRow {
                revision: row.try_get("security_revision")?,
                is_sha1: algorithm == "SHA1",
            },
        );
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_and_v2_wire_roundtrip_preserve_exact_bytes_and_reject_hybrids() {
        let env_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let cred_id = Uuid::new_v4();
        let wa_id = Uuid::new_v4();

        let v1 = LocalCredentialAuthority::new_v1_for_test(
            "https://issuer.example.test".to_owned(),
            env_id,
            user_id,
            "subject-1".to_owned(),
            cred_id,
            2,
        );
        let v1_json = serde_json::to_string(&v1).unwrap();
        let v1_parsed: LocalCredentialAuthority = serde_json::from_str(&v1_json).unwrap();
        assert_eq!(v1_parsed, v1);
        assert_eq!(serde_json::to_string(&v1_parsed).unwrap(), v1_json);
        assert_eq!(v1_parsed.version(), 1);
        assert_eq!(v1_parsed.achieved_profile(), LocalAuthProfile::PasswordOnly);
        assert_eq!(v1_parsed.amr_strings(), vec!["pwd".to_owned()]);

        let v2 = LocalCredentialAuthority::new_v2(
            "https://issuer.example.test".to_owned(),
            env_id,
            user_id,
            "subject-1".to_owned(),
            2,
            LocalAuthProfile::AttestedHardwareKey,
            vec![AmrValue::Pwd, AmrValue::Hwk, AmrValue::Mfa],
            vec![
                VerifiedLocalFactor {
                    kind: LocalFactorKind::Password,
                    factor_id: cred_id,
                    security_revision: 3,
                },
                VerifiedLocalFactor {
                    kind: LocalFactorKind::WebAuthn,
                    factor_id: wa_id,
                    security_revision: 1,
                },
            ],
        )
        .unwrap();
        let v2_json = serde_json::to_string(&v2).unwrap();
        let v2_parsed: LocalCredentialAuthority = serde_json::from_str(&v2_json).unwrap();
        assert_eq!(v2_parsed, v2);
        assert_eq!(serde_json::to_string(&v2_parsed).unwrap(), v2_json);
        assert_eq!(v2_parsed.version(), 2);
        assert_eq!(v2_parsed.primary_factor_id(), wa_id);

        // Reject unknown versions, hybrid v1/v2 payloads, and cross-wired factor/amr sets.
        let mut bad_v3: serde_json::Value = serde_json::from_str(&v2_json).unwrap();
        bad_v3["version"] = serde_json::json!(3);
        assert!(serde_json::from_value::<LocalCredentialAuthority>(bad_v3).is_err());

        let mut hybrid: serde_json::Value = serde_json::from_str(&v2_json).unwrap();
        hybrid["credential_id"] = serde_json::json!(cred_id);
        assert!(serde_json::from_value::<LocalCredentialAuthority>(hybrid).is_err());

        let mut wrong_amr: serde_json::Value = serde_json::from_str(&v2_json).unwrap();
        wrong_amr["achieved_profile"] = serde_json::json!("password_plus_security_key");
        assert!(serde_json::from_value::<LocalCredentialAuthority>(wrong_amr).is_err());
    }
}
