use super::*;
use crate::local_credentials::{authenticate_local_user, hash_password};
use crate::remembered_consent::{
    remember_with_origin,
    tests::{ceiling, register},
    Decision, OriginBinding,
};
use crate::{organizations::repository_tests::Fixture, web::test_support::TestResult};
use sqlx::PgPool;

#[tokio::test]
#[ignore = "requires PostgreSQL; stale factor approvals retain history without consuming live capacity"]
async fn pg_remembered_consent_reset_and_policy_oracle_reclassify_live_slots() -> TestResult {
    let f = Fixture::new().await?;
    let result = exercise(&f).await;
    f.cleanup(result).await
}

async fn save_local(
    pool: &PgPool,
    a: &Authority,
    local: &crate::local_credentials::LocalCredentialAuthority,
) -> TestResult<Decision> {
    let mut tx = pool.begin().await?;
    let result = remember_with_origin(
        &mut tx,
        a,
        &OriginBinding::Local(local.clone(), Some("urn:test:pwd".into())),
        &ceiling(),
        3600,
    )
    .await?;
    tx.commit().await?;
    Ok(result)
}

async fn exercise(f: &Fixture) -> TestResult {
    let user = f.users[0];
    let subject: String = sqlx::query_scalar("SELECT subject FROM aegaeon.end_users WHERE id=$1")
        .bind(user)
        .fetch_one(&f.pool)
        .await?;
    let password = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
        .bind(user).bind(hash_password(&password)?).execute(&f.pool).await?;
    let original = authenticate_local_user(&f.pool, &f.env.issuer_url, &subject, &password)
        .await?
        .ok_or("password")?
        .authority;
    let mut authority = register(&f.pool, f.env.environment_id, user).await?;
    check_issuer_binding(&f.pool, &authority, &original).await?;
    for i in 0..64 {
        authority.token_resource = format!("https://resource.example/old-{i}");
        assert!(matches!(
            save_local(&f.pool, &authority, &original).await?,
            Decision::Remembered(_)
        ));
    }
    let fresh_password = Uuid::new_v4().to_string();
    sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2,updated_at=clock_timestamp() WHERE end_user_id=$1")
        .bind(user).bind(hash_password(&fresh_password)?).execute(&f.pool).await?;
    let current = authenticate_local_user(&f.pool, &f.env.issuer_url, &subject, &fresh_password)
        .await?
        .ok_or("fresh password")?
        .authority;
    for i in 0..64 {
        authority.token_resource = format!("https://resource.example/new-{i}");
        assert!(matches!(
            save_local(&f.pool, &authority, &current).await?,
            Decision::Remembered(_)
        ));
    }
    let retained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.remembered_consents WHERE environment_id=$1",
    )
    .bind(f.env.environment_id)
    .fetch_one(&f.pool)
    .await?;
    assert_eq!(retained, 128);
    authority.token_resource = "https://resource.example/old-0".into();
    assert_eq!(
        save_local(&f.pool, &authority, &current).await?,
        Decision::AtCapacity,
        "a stale row supplies no replacement credit"
    );
    authority.token_resource = "https://resource.example/new-0".into();
    assert!(
        matches!(
            save_local(&f.pool, &authority, &current).await?,
            Decision::Remembered(_)
        ),
        "a current row retains replacement credit at capacity"
    );
    // The active-policy oracle hides every password-only approval using
    // the same oracle as list/get. Old rows still count toward retained limits.
    let mut tx = f.pool.begin().await?;
    let mut context = Current::load(&mut tx, &authority).await?;
    assert_eq!(context.local_count(&mut tx, &authority, 64).await?, 64);
    let tightened = LocalAuthPolicy {
        password_only: aegaeon_pure::local_auth::policy::ProfileConfig::enabled_with_acr(
            "urn:test:pwd",
        ),
        minimum_profile: Some(aegaeon_pure::local_auth::policy::LocalAuthProfile::PasskeyUv),
        passkey_uv: aegaeon_pure::local_auth::policy::ProfileConfig::enabled_with_acr(
            "urn:test:passkey",
        ),
        ..Default::default()
    };
    let validation = tightened.validate(&["urn:test:pwd".into(), "urn:test:passkey".into()]);
    assert!(validation.is_ok(), "{validation:?}");
    let mut mapped = tightened.clone();
    mapped.minimum_profile = None;
    context
        .policies
        .insert(f.env.environment_id, mapped.clone());
    assert_eq!(context.local_count(&mut tx, &authority, 64).await?, 64);
    let check = |policy: &LocalAuthPolicy| {
        let (_, raw) =
            encode_origin_binding(&authority, &OriginBinding::Local(current.clone(), None))?;
        Ok::<_, sqlx::Error>(decode_local(raw.ok_or_else(invalid)?, policy).is_some())
    };
    assert!(check(&LocalAuthPolicy::default())?);
    assert!(!check(&mapped)?);
    std::mem::swap(&mut mapped.password_only.acr, &mut mapped.passkey_uv.acr);
    context
        .policies
        .insert(f.env.environment_id, mapped.clone());
    assert_eq!(context.local_count(&mut tx, &authority, 64).await?, 0);
    assert!(lock_live_for_origin_with_policy(
        &mut tx,
        &authority,
        None,
        None,
        &ceiling(),
        Some(&mapped)
    )
    .await?
    .is_none());
    context.policies.insert(f.env.environment_id, tightened);
    assert_eq!(context.local_count(&mut tx, &authority, 64).await?, 0);
    tx.rollback().await?;
    Ok(())
}

async fn check_issuer_binding(
    pool: &PgPool,
    authority: &Authority,
    original: &LocalCredentialAuthority,
) -> TestResult {
    let mut tx = pool.begin().await?;
    let context = Current::load(&mut tx, authority).await?;
    let issuer = original.issuer();
    let mut other_port = url::Url::parse(issuer)?;
    other_port.set_port(Some(12345)).map_err(|()| "port")?;
    for candidate in [
        issuer.to_owned(),
        format!("{issuer}/other"),
        issuer.replacen("https://", "http://", 1),
        other_port.to_string(),
    ] {
        let mut raw = serde_json::to_value(original)?;
        raw["issuer"] = serde_json::json!(candidate);
        let local = serde_json::from_value(raw)?;
        let decision = remember_with_origin(
            &mut tx,
            authority,
            &OriginBinding::Local(local, None),
            &ceiling(),
            3600,
        )
        .await?;
        let Decision::Remembered(id) = decision else {
            return Err("approval missing".into());
        };
        let live =
            crate::remembered_consent::lock_live(&mut tx, authority, Some(id), &ceiling()).await?;
        assert_eq!(live.is_some(), candidate == issuer);
        assert_eq!(
            context.local_count(&mut tx, authority, 64).await?,
            i64::from(candidate == issuer)
        );
    }
    tx.rollback().await?;
    Ok(())
}
