//! Mutations, audit, and the final authority check share the account lock.
use super::super::management::local_auth_trust::replica::OfflineLocalAuthTrustInputs as Inputs;
use super::*;
use crate::local_auth_verifier::{self as verifier, Assertion, Conveyance};
use crate::local_credentials::{
    factors::{FactorKind, Incarnation},
    VerifiedLocalFactor,
};
use crate::web::local_auth::retirement::{self, ActivePolicy};
use aegaeon_pure::local_auth::{
    attestation,
    authority::LocalFactorKind,
    policy::{
        derive_local_amr, AmrValue, AttestedHardwarePairing, LocalAuthEvidence, PasskeyEvidence,
        PasskeyPolicy,
    },
};
use sqlx::{PgConnection, Row};

mod availability;
pub(in crate::web) use availability::after_totp_retirement;
#[cfg(test)]
pub(super) use availability::{after_retirement, minimum};

type Checked<T> = std::result::Result<T, FactorError>;
pub(super) fn account(site: &Site<'_>, proof: &Authority) -> Result<AccountFactors> {
    if proof.issuer() != site.state.issuer.as_str()
        || proof.environment_id() != site.state.environment_id
        || proof.is_legacy_v1()
    {
        return Err(Error::Invalid);
    }
    Ok(AccountFactors::new(
        site.state.db_pool.clone(),
        proof.environment_id(),
        proof.end_user_id(),
    ))
}

pub(super) async fn current(
    db: &mut PgConnection,
    site: &Site<'_>,
    revision: Option<i64>,
) -> Checked<ActivePolicy> {
    let env = site.state.environment_id;
    let active = retirement::lock(db, env, &site.policy).await?;
    if active.version != site.version
        || active.policy != site.policy
        || active.document.as_ref().is_some_and(|doc| doc != site.ext)
    {
        return Err(FactorError::Unavailable);
    }
    locked_binding(db, site, revision).await?;
    Ok(active)
}

// Called only after retirement::lock has pinned the environment and policy.
async fn locked_binding(
    db: &mut PgConnection,
    site: &Site<'_>,
    revision: Option<i64>,
) -> Checked<()> {
    let env = site.state.environment_id;
    let keys = site.keys.selection;
    let live:bool=sqlx::query_scalar("SELECT EXISTS(
        SELECT 1 FROM aegaeon.active_runtime_environments e
        LEFT JOIN aegaeon_lifecycle.current g ON g.singleton
        WHERE e.environment_id=$1 AND e.configuration_version_id=$2 AND e.issuer_url=$3 COLLATE \"C\"
        AND (g.singleton IS NULL OR (g.deployment_id=$4 AND g.generation=$5))
        AND NOT pg_is_in_recovery())")
        .bind(env).bind(site.version).bind(site.state.issuer.as_str())
        .bind(keys.deployment_id()).bind(keys.generation())
        .fetch_one(&mut *db).await?;
    if !live || site.state.runtime_restart.is_requested() {
        return Err(FactorError::Unavailable);
    }
    if let Some(expected) = revision {
        // Management always takes FOR UPDATE on the environment first.
        // Its conflicting lock also covers a missing trust row and split
        // serving roles, which lack UPDATE and cannot take FOR SHARE here.
        let can_lock: bool = sqlx::query_scalar(
            "SELECT has_any_column_privilege('aegaeon.environment_local_auth_trust_state','UPDATE')"
        ).fetch_one(&mut *db).await?;
        let query = if can_lock {
            "SELECT revision FROM aegaeon.environment_local_auth_trust_state WHERE environment_id=$1 FOR SHARE"
        } else {
            "SELECT revision FROM aegaeon.environment_local_auth_trust_state WHERE environment_id=$1"
        };
        let actual = sqlx::query_scalar::<_, i64>(query)
            .bind(env)
            .fetch_optional(db)
            .await?
            .unwrap_or(1);
        if actual != expected {
            return Err(FactorError::Unavailable);
        }
    }
    Ok(())
}

async fn backup_policy(
    db: &mut PgConnection,
    site: &Site<'_>,
    user: Uuid,
    eligible: bool,
) -> Checked<()> {
    if !eligible {
        return Ok(());
    }
    let policy = &site.ext.passkey;
    if policy.disallow_backup_eligible
        || (!policy.role_disallow_backup_eligible.is_empty()
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM aegaeon.organization_memberships
          WHERE environment_id=$1 AND end_user_id=$2 AND state='active' AND roles ?| $3)",
            )
            .bind(site.state.environment_id)
            .bind(user)
            .bind(&policy.role_disallow_backup_eligible)
            .fetch_one(db)
            .await?)
    {
        return Err(FactorError::Invalid);
    }
    Ok(())
}
// The existing request_id index permits an exact lookup of the registration
// receipt. Only a successful, UV-required discoverable enrollment writes it.
pub(super) async fn passwordless_registration(
    db: &mut PgConnection,
    acct: &AccountFactors,
    id: Uuid,
    registered_at: i64,
) -> Checked<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM aegaeon.audit_events
        WHERE request_id=$1 AND environment_id=$2 AND event_type='auth.local.webauthn.registered.v1'
        AND occurred_at BETWEEN to_timestamp($4::bigint) - interval '5 minutes'
                            AND to_timestamp($4::bigint) + interval '5 minutes'
        AND outcome='success' AND target_type='end_user' AND target_id=$3
        AND data->>'factor_id'=$1 AND data->'discoverable_uv'='true'::jsonb)",
    )
    .bind(id.to_string())
    .bind(acct.environment)
    .bind(acct.user.to_string())
    .bind(registered_at)
    .fetch_one(db)
    .await?)
}

async fn audit(
    db: &mut PgConnection,
    acct: &AccountFactors,
    event: &str,
    id: Uuid,
    discoverable_uv: bool,
    request_id: &str,
) -> Checked<()> {
    let mut data = serde_json::json!({"factor":"webauthn","factor_id":id});
    let request = if event == "auth.local.webauthn.registered.v1" {
        data["discoverable_uv"] = serde_json::json!(discoverable_uv);
        id.to_string()
    } else {
        request_id.to_owned()
    };
    let rows=sqlx::query("INSERT INTO aegaeon.audit_events
            (team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
            actor_type,actor_id,target_type,target_id,request_id,data)
            SELECT team_id,tenant_id,environment_id,$2,'authentication','success','info',clock_timestamp(),
            'end_user',$3,'end_user',$3,$4,$5 FROM aegaeon.active_runtime_environments WHERE environment_id=$1")
        .bind(acct.environment).bind(event).bind(acct.user.to_string()).bind(request)
        .bind(data).execute(db).await?.rows_affected();
    if rows != 1 {
        return Err(FactorError::Unavailable);
    }
    Ok(())
}

// Prefetch only when the proof might require a trust snapshot. A miss
// never authorizes an operation: authorize reads the locked credential.
pub(super) async fn needs_hardware(site: &Site<'_>, proof: &Authority) -> Result<bool> {
    if proof.achieved_profile() == Profile::AttestedHardwareKey {
        return Ok(true);
    }
    let Some(key) = proof.webauthn_factor() else {
        return Ok(false);
    };
    sqlx::query_scalar(
        "SELECT x5c IS NOT NULL FROM aegaeon.end_user_webauthn_credentials
        WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND revoked_at IS NULL",
    )
    .bind(site.state.environment_id)
    .bind(proof.end_user_id())
    .bind(key.factor_id)
    .fetch_optional(&site.state.db_pool)
    .await
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::Invalid)
}

/// Only a genuinely first key can be provisioned with just the password.
/// Possession of a still-current factor is required for later changes.
async fn authorize(
    db: &mut PgConnection,
    site: &Site<'_>,
    p: &Pending,
    acct: &AccountFactors,
    inputs: Option<&Inputs>,
) -> Checked<()> {
    current(db, site, inputs.map(Inputs::revision)).await?;
    if p.trust_revision.is_some() && p.trust_revision != inputs.map(Inputs::revision) {
        return Err(FactorError::Invalid);
    }
    let proof = p.proof.as_ref().ok_or(FactorError::Invalid)?;
    if !proof
        .current_under_policy_on(
            db,
            proof.subject(),
            Some(&site.policy),
            Some(p.primary_time.ok_or(FactorError::Invalid)?),
            true,
        )
        .await?
    {
        return Err(FactorError::Invalid);
    }
    if let Some(key) = proof.webauthn_factor() {
        let row=sqlx::query("SELECT id,credential_id,public_key,rp_id_hash,cose_algorithm,backup_eligible,requested_conveyance,aaguid,x5c,registered_at,sign_count
            FROM aegaeon.end_user_webauthn_credentials
            WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND rp_id_hash=$4 AND revoked_at IS NULL FOR SHARE")
            .bind(acct.environment).bind(acct.user).bind(key.factor_id).bind(site.rp_hash().as_slice())
            .fetch_optional(&mut *db).await?.ok_or(FactorError::Invalid)?;
        backup_policy(db, site, acct.user, row.try_get("backup_eligible")?).await?;
        if proof.achieved_profile() == Profile::AttestedHardwareKey
            || row.try_get::<Option<Vec<Vec<u8>>>, _>("x5c")?.is_some()
        {
            if p.trust_revision.is_none() {
                return Err(FactorError::Invalid);
            }
            availability::check_proof(site, inputs, &row)?;
        }
    } else {
        let previous:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM aegaeon.end_user_webauthn_credentials WHERE environment_id=$1 AND end_user_id=$2)
            OR EXISTS(SELECT 1 FROM aegaeon.end_user_totp_factors WHERE environment_id=$1 AND end_user_id=$2)
            OR EXISTS(SELECT 1 FROM aegaeon.end_user_retired_factor_ids WHERE end_user_id=$2 AND factor_kind IN ('webauthn','totp'))")
            .bind(acct.environment).bind(acct.user).fetch_one(&mut *db).await?;
        if previous || proof.achieved_profile() != Profile::PasswordOnly {
            return Err(FactorError::Invalid);
        }
    }
    Ok(())
}
pub(super) async fn list(
    site: &Site<'_>,
    p: &Pending,
    inputs: Option<&Inputs>,
) -> Result<Vec<Uuid>> {
    let acct = account(site, p.proof()?)?;
    Ok(acct.write(async |db|{
        authorize(db,site,p,&acct,inputs).await?;
        Ok(sqlx::query_scalar("SELECT id FROM aegaeon.end_user_webauthn_credentials
            WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL AND rp_id_hash=$3 ORDER BY registered_at,id")
            .bind(acct.environment).bind(acct.user).bind(site.rp_hash().as_slice()).fetch_all(db).await?)
    }).await?)
}
pub(super) async fn retire(
    db: &mut PgConnection,
    site: &Site<'_>,
    acct: &AccountFactors,
    id: Uuid,
    inputs: Option<&Inputs>,
    request_id: &str,
) -> Checked<()> {
    let revision=sqlx::query_scalar("SELECT security_revision FROM aegaeon.end_user_webauthn_credentials
        WHERE environment_id=$1 AND end_user_id=$2 AND id=$3 AND rp_id_hash=$4 AND revoked_at IS NULL FOR UPDATE")
        .bind(acct.environment).bind(acct.user).bind(id).bind(site.rp_hash().as_slice()).fetch_optional(&mut *db).await?.ok_or(FactorError::Invalid)?;
    acct.revoke_on(
        db,
        FactorKind::WebAuthn,
        Incarnation { id, revision },
        site.now,
    )
    .await?;
    availability::after_retirement(db, site, acct, inputs).await?;
    audit(
        db,
        acct,
        "auth.local.webauthn.revoked.v1",
        id,
        false,
        request_id,
    )
    .await
}
pub(super) async fn revoke(
    site: &Site<'_>,
    p: &Pending,
    id: Uuid,
    inputs: Option<&Inputs>,
    request_id: &str,
) -> Result<()> {
    let acct = account(site, p.proof()?)?;
    acct.write(async |db| {
        authorize(db, site, p, &acct, inputs).await?;
        retire(db, site, &acct, id, inputs, request_id).await
    })
    .await?;
    Ok(())
}
pub(super) async fn register(
    site: &Site<'_>,
    p: &Pending,
    cred: &Reply,
    request_id: &str,
) -> Result<()> {
    let Step::Register { mode, replace } = p.step else {
        return Err(Error::Invalid);
    };
    let acct = account(site, p.proof()?)?;
    let object = decode(&cred.attestation)?;
    let client = decode(&cred.client)?;
    let id = decode(&cred.id)?;
    let decoded =
        attestation::parse(&object, &site.rp_hash(), !mode.password()).ok_or(Error::Invalid)?;
    let certified =
        mode.hardware() || matches!(decoded.statement, attestation::Statement::Full { .. });
    let bundle = if certified || p.trust_revision.is_some() {
        Some(trust(site.state).await?)
    } else if replace.is_some() {
        site.for_availability(None).await
    } else {
        None
    };
    let inputs = bundle.as_ref();
    let data = decoded.data;
    let model = *data.credential.ok_or(Error::Invalid)?.aaguid;
    let requested = if mode.hardware() {
        Conveyance::Direct
    } else {
        Conveyance::None
    };
    acct.write(async |db| {
        authorize(db, site, p, &acct, inputs).await?;
        let registration = site
            .verify(inputs.filter(|_| certified), p, model, |context| {
                context
                    .register(&client, &object, requested)
                    .ok_or(Error::Invalid)
            })
            .map_err(Error::factor)?;
        if registration.credential.id != id {
            return Err(FactorError::Invalid);
        }
        backup_policy(db, site, acct.user, registration.state.backup.eligible).await?;
        let discoverable_uv = !mode.password() && registration.state.user_verified;
        if !mode.password() && !discoverable_uv {
            return Err(FactorError::Invalid);
        }
        let factor = acct
            .register_webauthn_on(db, registration, site.rp_hash(), requested, site.now)
            .await?;
        audit(
            db,
            &acct,
            "auth.local.webauthn.registered.v1",
            factor.id,
            discoverable_uv,
            request_id,
        )
        .await?;
        // A large clock discrepancy must not commit a credential whose
        // discovery receipt is already outside the bounded lookup window.
        if discoverable_uv && !passwordless_registration(db, &acct, factor.id, site.now).await? {
            return Err(FactorError::Unavailable);
        }
        if let Some(old) = replace {
            retire(db, site, &acct, old, inputs, request_id).await?;
        }
        Ok(())
    })
    .await?;
    Ok(())
}

pub(super) async fn ids(site: &Site<'_>, acct: &AccountFactors) -> Result<Vec<serde_json::Value>> {
    let ids:Vec<Vec<u8>>=sqlx::query_scalar("SELECT credential_id FROM aegaeon.end_user_webauthn_credentials
        WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL AND rp_id_hash=$3 ORDER BY id")
        .bind(acct.environment).bind(acct.user).bind(site.rp_hash().as_slice()).fetch_all(&site.state.db_pool).await.map_err(|_|Error::Unavailable)?;
    Ok(ids
        .into_iter()
        .map(|id| serde_json::json!({"id":URL_SAFE_NO_PAD.encode(id),"type":"public-key"}))
        .collect())
}
// Called only after verification of presence and, in hardware modes, the
// signed attestation chain, current metadata, model and backup policy.
pub(super) fn verified_amr(
    mode: Mode,
    policy: PasskeyPolicy,
    registration_uv: bool,
    assertion: verifier::State,
) -> Checked<Vec<AmrValue>> {
    let evidence = match mode {
        Mode::SecurityKey => LocalAuthEvidence::PasswordPlusSecurityKey { assertion_up: true },
        Mode::Passkey => LocalAuthEvidence::PasskeyUv(PasskeyEvidence {
            registration_up: registration_uv,
            registration_uv,
            assertion_up: true,
            assertion_uv: assertion.user_verified,
            backup_eligible: assertion.backup.eligible,
        }),
        Mode::Hardware | Mode::HardwarePassword => LocalAuthEvidence::AttestedHardwareKey {
            proven_hardware_attestation: true,
            backup_eligible: assertion.backup.eligible,
            pairing: if mode.password() {
                AttestedHardwarePairing::WithPassword
            } else {
                AttestedHardwarePairing::PasswordlessUv {
                    registration_up: registration_uv,
                    registration_uv,
                    assertion_up: true,
                    assertion_uv: assertion.user_verified,
                }
            },
        },
    };
    derive_local_amr(evidence, policy)
        .map(|v| v.as_slice().to_vec())
        .map_err(|_| FactorError::Invalid)
}

fn authority(
    site: &Site<'_>,
    p: &Pending,
    mode: Mode,
    user: Uuid,
    identity: (String, i64),
    key: Incarnation,
    amr: Vec<AmrValue>,
) -> Checked<Authority> {
    let mut factors = Vec::new();
    if mode.password() {
        let (id, rev) = p
            .proof
            .as_ref()
            .and_then(Authority::password_factor)
            .ok_or(FactorError::Invalid)?;
        factors.push(VerifiedLocalFactor {
            kind: LocalFactorKind::Password,
            factor_id: id,
            security_revision: rev.ok_or(FactorError::Invalid)?,
        });
    }
    factors.push(VerifiedLocalFactor {
        kind: LocalFactorKind::WebAuthn,
        factor_id: key.id,
        security_revision: key.revision,
    });
    Authority::new_v2(
        site.state.issuer.to_string(),
        site.state.environment_id,
        user,
        identity.0,
        identity.1,
        mode.profile(),
        amr,
        factors,
    )
    .map_err(|_| FactorError::Invalid)
}
pub(super) async fn authenticate(
    site: &Site<'_>,
    inputs: Option<&Inputs>,
    p: &Pending,
    cred: &Reply,
    target: &mut Option<(Uuid, Uuid)>,
    request_id: &str,
) -> Result<Authority> {
    let Step::Authenticate { mode, manage } = p.step else {
        return Err(Error::Invalid);
    };
    let handle = cred.handle.as_deref().map(decode).transpose()?;
    let acct = if mode.password() {
        account(site, p.proof()?)?
    } else {
        AccountFactors::from_webauthn_handle(
            site.state.db_pool.clone(),
            site.state.environment_id,
            handle.as_deref().ok_or(Error::Invalid)?,
        )
        .await?
    };
    let assertion = Assertion {
        credential_id: &decode(&cred.id)?,
        client_data: &decode(&cred.client)?,
        authenticator_data: &decode(&cred.authenticator)?,
        signature: &decode(&cred.signature)?,
    };
    let auth_time = if mode.password() {
        p.primary_time
            .filter(|t| (p.started..=site.now).contains(t))
            .ok_or(Error::Invalid)?
    } else {
        site.now
    };
    let authority=acct.write(async |db|{
        let active = current(db,site,inputs.map(Inputs::revision)).await?;
        let identity=sqlx::query_as::<_,(String,i64)>("SELECT subject,organization_identity_revision FROM aegaeon.end_users
            WHERE environment_id=$1 AND id=$2 AND status='ACTIVE' AND organization_reauthentication_after<$3")
            .bind(acct.environment).bind(acct.user).bind(auth_time).fetch_optional(&mut *db).await?.ok_or(FactorError::Invalid)?;
        if mode.password(){
            let proof=p.proof.as_ref().ok_or(FactorError::Invalid)?;
            if proof.achieved_profile()!=Profile::PasswordOnly || !proof.current_under_policy_on(db,&identity.0,None,Some(auth_time),true).await?{return Err(FactorError::Invalid)}
        }
        let (key,verified,registered_at)=acct.assert_webauthn_on(db,&assertion,handle.as_deref(),|row|{
            let model=row.try_get::<&[u8],_>("aaguid")?.try_into().map_err(|_|FactorError::Invalid)?;
            if !site.ext.pub_key_cred_params.contains(&i32::from(row.try_get::<i16,_>("cose_algorithm")?)){return Err(FactorError::Invalid);}
            let result=site.verify(inputs.filter(|_| mode.hardware()),p,model,|ctx|verifier::verified_state(row,ctx,&assertion).map_err(Error::from)).map_err(Error::factor);
            // These two errors are returned only after signature and trust checks.
            if matches!(result, Err(FactorError::SuspectedClone | FactorError::Exhausted)) {
                *target=Some((acct.user,row.try_get("id")?));
            }
            result
        }).await?;
        backup_policy(db,site,acct.user,verified.backup.eligible).await?;
        let registration_uv = !mode.password() && passwordless_registration(db, &acct, key.id, registered_at).await?;
        let amr = verified_amr(mode,site.policy.passkey,registration_uv,verified)?;
        let proof=authority(site,p,mode,acct.user,identity,key,amr)?;
        if !proof.current_under_policy_on(db,proof.subject(),Some(&site.policy),Some(auth_time),true).await? {return Err(FactorError::Invalid)}
        if !manage{availability::minimum(db,site,&acct,inputs,&active).await?;}
        audit(db,&acct,"auth.local.webauthn.verified.v1",key.id,false,request_id).await?;
        Ok(proof)
    }).await?;
    Ok(authority)
}
