//! Check the post-mutation set while AccountFactors still holds the account lock.
use super::*;
use crate::web::local_auth::retirement::lock;
use sqlx::postgres::PgRow;

fn accepted(site: &Site<'_>, active: &ActivePolicy, profile: Profile) -> bool {
    site.policy.effective_accepted_profile_mask()
        & active.policy.effective_accepted_profile_mask()
        & profile.bit()
        != 0
}

// Fetch trust before taking the account lock. Check its revision and all
// surviving credentials inside the transaction that retired the TOTP factor.
pub(in crate::web) async fn after_totp_retirement(
    db: &mut PgConnection,
    state: &AppState,
    acct: &AccountFactors,
    inputs: Option<&Inputs>,
) -> Checked<()> {
    let policy = state
        .cfg
        .try_effective_local_auth_policy()
        .map_err(|_| FactorError::Unavailable)?;
    let active = lock(db, acct.environment, &policy).await?;
    // The caller has already locked and checked the ACTIVE password incarnation.
    if crate::web::local_password_session_acr_with_policy(&policy, None).is_ok()
        && crate::web::local_password_session_acr_with_policy(&active.policy, None).is_ok()
    {
        return Ok(());
    }
    let site = Site::load(state).map_err(|e| match e {
        Error::Disabled => FactorError::RetirementDenied,
        _ => e.factor(),
    })?;
    // TOTP retirement uses the intersection of the two policies. An older
    // DB policy must not relax stricter runtime requirements, or vice versa.
    locked_binding(db, &site, inputs.map(Inputs::revision)).await?;
    remaining(db, &site, acct, inputs, &active).await
}

enum Route {
    Usable,
    Invalid,
    TrustUnavailable,
}

fn current_hardware(site: &Site<'_>, inputs: Option<&Inputs>, row: &PgRow) -> Checked<Route> {
    let model = row
        .try_get::<&[u8], _>("aaguid")?
        .try_into()
        .map_err(|_| FactorError::Invalid)?;
    verifier::with_stored(row, site.rp_hash(), site.now, |stored| {
        if stored.eligible || stored.hardware.is_none() {
            return Ok(Route::Invalid);
        }
        let Some(inputs) = inputs else {
            return Ok(Route::TrustUnavailable);
        };
        match site.with_hardware(inputs, model, |hw| {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            Ok(hw.check_stored(stored, site.rp_hash(), now).is_some())
        }) {
            Ok(true) => Ok(Route::Usable),
            Err(Error::Unavailable) => Ok(Route::TrustUnavailable),
            _ => Ok(Route::Invalid),
        }
    })
}

pub(super) fn check_proof(site: &Site<'_>, inputs: Option<&Inputs>, row: &PgRow) -> Checked<()> {
    match current_hardware(site, inputs, row)? {
        Route::Usable => Ok(()),
        Route::TrustUnavailable => Err(FactorError::Unavailable),
        Route::Invalid => Err(FactorError::Invalid),
    }
}

async fn usable_key(
    db: &mut PgConnection,
    site: &Site<'_>,
    acct: &AccountFactors,
    inputs: Option<&Inputs>,
    has_password: bool,
    active: &ActivePolicy,
    row: &PgRow,
) -> Checked<Route> {
    let alg = row.try_get::<i16, _>("cose_algorithm")?;
    let document = active.document.as_ref().unwrap_or(site.ext);
    if !document.pub_key_cred_params.contains(&i32::from(alg))
        || !site.ext.pub_key_cred_params.contains(&i32::from(alg))
        || row.try_get::<i64, _>("registered_at")? > site.now
        || row.try_get::<i64, _>("sign_count")? >= i64::from(u32::MAX - 1)
    {
        return Ok(Route::Invalid);
    }
    let eligible = row.try_get("backup_eligible")?;
    // An old replica must not count a synced credential under a new role restriction.
    if eligible
        && (document.passkey.disallow_backup_eligible
            || (!document.passkey.role_disallow_backup_eligible.is_empty()
                && document.passkey.role_disallow_backup_eligible
                    != site.ext.passkey.role_disallow_backup_eligible))
    {
        return Ok(Route::Invalid);
    }
    match backup_policy(db, site, acct.user, eligible).await {
        Ok(()) => (),
        Err(FactorError::Invalid) => return Ok(Route::Invalid),
        Err(e) => return Err(e),
    }
    match verifier::with_stored(row, site.rp_hash(), site.now, |_| Ok(())) {
        Ok(()) => (),
        Err(FactorError::Invalid) => return Ok(Route::Invalid),
        Err(e) => return Err(e),
    }
    if has_password && accepted(site, active, Profile::PasswordPlusSecurityKey) {
        return Ok(Route::Usable);
    }
    let discoverable =
        passwordless_registration(db, acct, row.try_get("id")?, row.try_get("registered_at")?)
            .await?;
    if discoverable && accepted(site, active, Profile::PasskeyUv) {
        return Ok(Route::Usable);
    }
    if (has_password || discoverable)
        && document.hardware == site.ext.hardware
        && accepted(site, active, Profile::AttestedHardwareKey)
    {
        return current_hardware(site, inputs, row);
    }
    Ok(Route::Invalid)
}

pub(in crate::web::local_webauthn) async fn after_retirement(
    db: &mut PgConnection,
    site: &Site<'_>,
    acct: &AccountFactors,
    inputs: Option<&Inputs>,
) -> Checked<()> {
    let active = lock(db, acct.environment, &site.policy).await?;
    remaining(db, site, acct, inputs, &active).await
}

async fn has_password(db: &mut PgConnection, acct: &AccountFactors) -> Checked<bool> {
    let password: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM aegaeon.end_user_password_credentials
        WHERE end_user_id=$1 AND status='ACTIVE')",
    )
    .bind(acct.user)
    .fetch_one(&mut *db)
    .await?;
    Ok(password)
}

pub(in crate::web::local_webauthn) async fn minimum(
    db: &mut PgConnection,
    site: &Site<'_>,
    acct: &AccountFactors,
    inputs: Option<&Inputs>,
    active: &ActivePolicy,
) -> Checked<()> {
    if !site.ext.passkey.require_minimum_two_authenticators || has_password(db, acct).await? {
        return Ok(());
    }
    match remaining(db, site, acct, inputs, active).await {
        Err(FactorError::RetirementDenied) => Err(FactorError::Invalid),
        result => result,
    }
}

async fn remaining(
    db: &mut PgConnection,
    site: &Site<'_>,
    acct: &AccountFactors,
    inputs: Option<&Inputs>,
    active: &ActivePolicy,
) -> Checked<()> {
    if active.version != site.version {
        return Err(FactorError::Unavailable);
    }
    let password = has_password(db, acct).await?;
    if password && accepted(site, active, Profile::PasswordOnly) {
        return Ok(());
    }
    let required = if !password
        && (site.ext.passkey.require_minimum_two_authenticators
            || active
                .document
                .as_ref()
                .is_some_and(|doc| doc.passkey.require_minimum_two_authenticators))
    {
        2
    } else {
        1
    };
    let keys=sqlx::query("SELECT id,credential_id,public_key,rp_id_hash,cose_algorithm,backup_eligible,requested_conveyance,aaguid,x5c,registered_at,sign_count
        FROM aegaeon.end_user_webauthn_credentials
        WHERE environment_id=$1 AND end_user_id=$2 AND revoked_at IS NULL AND rp_id_hash=$3")
        .bind(acct.environment).bind(acct.user).bind(site.rp_hash().as_slice()).fetch_all(&mut *db).await?;
    let mut usable = 0;
    let mut unavailable = false;
    for row in keys {
        match usable_key(db, site, acct, inputs, password, active, &row).await? {
            Route::Usable => usable += 1,
            Route::TrustUnavailable => unavailable = true,
            Route::Invalid => continue,
        }
        if usable >= required {
            return Ok(());
        }
    }
    if password
        && crate::web::local_totp::available_on(site.state, &active.policy, acct, db).await?
    {
        return Ok(());
    }
    Err(if unavailable {
        FactorError::Unavailable
    } else {
        FactorError::RetirementDenied
    })
}
