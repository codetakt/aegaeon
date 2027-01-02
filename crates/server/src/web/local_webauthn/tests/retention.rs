//! Exercise the real partition routing and the post-retirement policy gate.
use super::*;

const REGISTERED: i64 = 979516800;

async fn accepts(
    db: &mut sqlx::PgConnection,
    acct: &AccountFactors,
    key: Uuid,
    site: &Site<'_>,
) -> TestResult<bool> {
    let receipt = store::passwordless_registration(db, acct, key, REGISTERED).await?;
    let assertion = crate::local_auth_verifier::State {
        user_verified: true,
        counter: 1,
        backup: aegaeon_pure::local_auth::flags::BackupState {
            eligible: false,
            backed_up: false,
        },
    };
    Ok(store::verified_amr(Mode::Passkey, site.policy.passkey, receipt, assertion).is_ok())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_detach_and_restore_original_receipt() -> TestResult {
    let f = fixture_with_minimum(false, false).await?;
    let site = Site::load(&f.state).unwrap();
    let acct = AccountFactors::new(f.pool.clone(), f.state.environment_id, f.id);
    acct.webauthn_handle().await?;
    let key = insert_test_key(&f.pool, &acct, site.rp_hash(), false, REGISTERED).await?;
    let admin = crate::web::test_support::test_admin_pool(&f.pool).await?;
    let mut tx = admin.begin().await?;
    sqlx::query(
        "CREATE TABLE aegaeon.receipts_200101 PARTITION OF aegaeon.audit_events
        FOR VALUES FROM ('2001-01-01 00:00:00+00') TO ('2001-02-01 00:00:00+00')",
    )
    .execute(&mut *tx)
    .await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO aegaeon.audit_events
        (team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
         actor_type,actor_id,target_type,target_id,request_id,data)
        SELECT team_id,tenant_id,environment_id,'auth.local.webauthn.registered.v1',
        'authentication','success','info',to_timestamp($4::bigint),'end_user',$2,'end_user',$2,$3,
        jsonb_build_object('factor_id',$3::text,'discoverable_uv',true)
        FROM aegaeon.active_runtime_environments WHERE environment_id=$1 RETURNING id",
    )
    .bind(acct.environment)
    .bind(acct.user.to_string())
    .bind(key.to_string())
    .bind(REGISTERED)
    .fetch_one(&mut *tx)
    .await?;
    assert!(accepts(&mut tx, &acct, key, &site).await?);
    assert!(store::passwordless_registration(&mut tx, &acct, key, REGISTERED + 300).await?);
    assert!(!store::passwordless_registration(&mut tx, &acct, key, REGISTERED + 301).await?);
    sqlx::query("ALTER TABLE aegaeon.audit_events DETACH PARTITION aegaeon.receipts_200101")
        .execute(&mut *tx)
        .await?;
    assert!(!accepts(&mut tx, &acct, key, &site).await?);
    let routed: bool = sqlx::query_scalar(
        "INSERT INTO aegaeon.audit_events
        SELECT * FROM aegaeon.receipts_200101 WHERE id=$1
        RETURNING tableoid='aegaeon.audit_events_default'::regclass AND id=$1
        AND occurred_at=to_timestamp($2::bigint)",
    )
    .bind(id)
    .bind(REGISTERED)
    .fetch_one(&mut *tx)
    .await?;
    assert!(routed);
    assert!(accepts(&mut tx, &acct, key, &site).await?);
    tx.rollback().await?;
    admin.close().await;
    f.pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn pg_shared_redis_webauthn_unavailable_hardware_allows_independent_passkey() -> TestResult {
    let f = fixture_with_minimum(false, false).await?;
    let mut site = Site::load(&f.state).unwrap();
    let inputs = f.state.local_auth_trust_inputs().await?;
    let acct = AccountFactors::new(f.pool.clone(), f.state.environment_id, f.id);
    acct.webauthn_handle().await?;
    // Exercise the runtime fallback without an independent DB override.
    sqlx::query(
        "UPDATE aegaeon.environment_policies SET local_authentication=NULL WHERE environment_id=$1",
    )
    .bind(acct.environment)
    .execute(&f.pool)
    .await?;
    site.policy.password_only.enabled = false;
    site.policy.password_plus_security_key.enabled = false;
    site.policy.attested_hardware_key.enabled = true;
    insert_test_key(&f.pool, &acct, site.rp_hash(), true, site.now).await?;
    let result = acct
        .write(async |db| store::after_retirement(db, &site, &acct, Some(&inputs)).await)
        .await;
    assert_eq!(result, Err(FactorError::Unavailable));
    let key = insert_test_key(&f.pool, &acct, site.rp_hash(), false, site.now).await?;
    sqlx::query(
        "INSERT INTO aegaeon.audit_events
        (team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
         actor_type,actor_id,target_type,target_id,request_id,data)
        SELECT team_id,tenant_id,environment_id,'auth.local.webauthn.registered.v1',
        'authentication','success','info',to_timestamp($4::bigint),'end_user',$2,'end_user',$2,$3,
        jsonb_build_object('factor_id',$3::text,'discoverable_uv',true)
        FROM aegaeon.active_runtime_environments WHERE environment_id=$1",
    )
    .bind(acct.environment)
    .bind(acct.user.to_string())
    .bind(key.to_string())
    .bind(site.now)
    .execute(&f.pool)
    .await?;
    acct.write(async |db| store::after_retirement(db, &site, &acct, Some(&inputs)).await)
        .await?;
    f.pool.close().await;
    Ok(())
}
