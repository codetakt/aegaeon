use super::*;
use crate::{organizations::repository_tests::Fixture, web::test_support::TestResult};
use sqlx::PgPool;

pub(crate) async fn register(
    pool: &PgPool,
    environment: Uuid,
    user: Uuid,
) -> TestResult<Authority> {
    let registration:Uuid=sqlx::query_scalar("INSERT INTO aegaeon.clients(environment_id, configuration_version_id, client_identifier, name,client_type,redirect_uris,
        allowed_grant_types,allowed_scopes,token_endpoint_authentication_method,status,dpop_bound_access_tokens)
        SELECT id,active_configuration_version_id,$2,'Consent test','CONFIDENTIAL',ARRAY['https://client.example/cb'],ARRAY['authorization_code','refresh_token'],ARRAY['openid','offline_access','profile'],'private_key_jwt','ACTIVE',true
        FROM aegaeon.environments WHERE id=$1 RETURNING id").bind(environment).bind(Uuid::new_v4().to_string()).fetch_one(pool).await?;
    Ok(Authority {
        environment_id: environment,
        end_user_id: user,
        identity_revision: 1,
        client_registration_id: registration,
        client_revision: 1,
        profile_revision: 1,
        policy_id: Uuid::new_v4(),
        policy_revision: 1,
        token_resource: "https://issuer.example/userinfo".into(),
        grant: Grant::OidcOffline,
    })
}
pub(crate) fn ceiling() -> Ceiling {
    Ceiling {
        scopes: BTreeSet::from(["openid".into(), "offline_access".into()]),
        privileges: BTreeSet::new(),
    }
}
async fn save(pool: &PgPool, a: &Authority, c: &Ceiling) -> TestResult<Uuid> {
    let mut tx = pool.begin().await?;
    let Decision::Remembered(id) = remember(&mut tx, a, c, 3600).await? else {
        return Err("unexpected admission refusal".into());
    };
    tx.commit().await?;
    Ok(id)
}

#[tokio::test]
#[ignore = "requires PostgreSQL; durable saved user permissions"]
async fn pg_remembered_consent_replacement_locks_subsets_and_owner_revocation() -> TestResult {
    let f = Fixture::new().await?;
    let a = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    let narrow = ceiling();
    let mut wide = narrow.clone();
    wide.scopes.insert("profile".into());
    let first = save(&f.pool, &a, &wide).await?;
    let mut tx = f.pool.begin().await?;
    assert_eq!(
        lock_live(&mut tx, &a, Some(first), &narrow)
            .await?
            .ok_or("eligible subset")?
            .id,
        first
    );
    let mut changed = a.clone();
    changed.client_revision += 1;
    assert!(lock_live(&mut tx, &changed, None, &narrow).await?.is_none());
    assert!(!revoke(&mut tx, f.env.environment_id, f.users[1], first).await?);
    assert!(list(&mut tx, f.env.environment_id, f.users[1], None)
        .await?
        .items
        .is_empty());
    tx.commit().await?;
    let next = save(&f.pool, &a, &narrow).await?;
    assert_ne!(first, next);
    let mut tx = f.pool.begin().await?;
    assert!(lock_live(&mut tx, &a, Some(first), &narrow)
        .await?
        .is_none());
    assert!(lock_live(&mut tx, &a, None, &wide).await?.is_none());
    assert!(get(&mut tx, f.env.environment_id, f.users[0], first)
        .await?
        .is_none());
    let page = list(&mut tx, f.env.environment_id, f.users[0], None).await?;
    assert_eq!(page.items.iter().map(|r| r.id).collect::<Vec<_>>(), [next]);
    assert!(revoke(&mut tx, f.env.environment_id, f.users[0], next).await?);
    tx.commit().await?;
    let mut separate = f.pool.begin().await?;
    assert!(lock_live(&mut separate, &a, None, &narrow).await?.is_none());
    separate.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; concurrent admissions at the per-client limit"]
async fn pg_remembered_consent_quota_is_atomic_and_reapproval_at_limit_is_possible() -> TestResult {
    let f = Fixture::new().await?;
    let a = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    let c = ceiling();
    let mut tx = f.pool.begin().await?;
    let mut other = a.clone();
    for i in 0..63 {
        other.token_resource = format!("https://resource.example/{i}");
        assert!(matches!(
            remember(&mut tx, &other, &c, 60).await?,
            Decision::Remembered(_)
        ));
    }
    tx.commit().await?;
    let attempt = |mut candidate: Authority, name: &'static str| {
        let pool = f.pool.clone();
        let c = c.clone();
        async move {
            candidate.token_resource = format!("https://resource.example/{name}");
            let mut tx = pool.begin().await?;
            let decision = remember(&mut tx, &candidate, &c, 60).await?;
            tx.commit().await?;
            Ok::<_, sqlx::Error>(decision)
        }
    };
    let (one, two) = tokio::join!(attempt(a.clone(), "left"), attempt(a.clone(), "right"));
    assert!(matches!(
        (one?, two?),
        (Decision::Remembered(_), Decision::AtCapacity)
            | (Decision::AtCapacity, Decision::Remembered(_))
    ));
    save(&f.pool, &other, &c).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; the Environment limit includes retained withdrawals"]
async fn pg_remembered_consent_environment_quota_counts_withdrawn_rows() -> TestResult {
    let f = Fixture::new().await?;
    let a = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    let original = save(&f.pool, &a, &ceiling()).await?;
    let mut tx = f.pool.begin().await?;
    sqlx::query(
        "INSERT INTO aegaeon.remembered_consents (
            environment_id,end_user_id,client_registration_id,grant_kind,token_resource,resource_hash,
            identity_revision,client_revision,profile_revision,policy_id,policy_revision,
            scopes,privileges,approved_at,expires_at,revoked_at)
         SELECT environment_id,end_user_id,client_registration_id,grant_kind,token_resource,resource_hash,
            identity_revision,client_revision,profile_revision,policy_id,policy_revision,
            scopes,privileges,approved_at,expires_at,approved_at
         FROM aegaeon.remembered_consents CROSS JOIN generate_series(1,99998) WHERE id=$1",
    )
    .bind(original)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut other = register(&f.pool, f.env.environment_id, f.users[1]).await?;
    save(&f.pool, &other, &ceiling()).await?;
    let mut tx = f.pool.begin().await?;
    other.token_resource.push_str("/additional");
    assert_eq!(
        remember(&mut tx, &other, &ceiling(), 60).await?,
        Decision::AtCapacity
    );
    assert_eq!(
        remember(&mut tx, &a, &ceiling(), 60).await?,
        Decision::AtCapacity
    );
    assert!(lock_live(&mut tx, &a, Some(original), &ceiling())
        .await?
        .is_some());
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; publication and revocation must serialize"]
async fn pg_remembered_consent_publication_and_revocation_lock_both_orders() -> TestResult {
    let f = Fixture::new().await?;
    let a = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    let c = ceiling();
    let id = save(&f.pool, &a, &c).await?;
    let mut issuer = f.pool.begin().await?;
    assert!(lock_live(&mut issuer, &a, Some(id), &c).await?.is_some());
    let mut withdrawal = f.pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='250ms'")
        .execute(&mut *withdrawal)
        .await?;
    let blocked = revoke(&mut withdrawal, a.environment_id, a.end_user_id, id)
        .await
        .unwrap_err();
    assert_eq!(
        blocked
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("55P03")
    );
    withdrawal.rollback().await?;
    issuer.commit().await?;

    let mut withdrawal = f.pool.begin().await?;
    assert!(revoke(&mut withdrawal, a.environment_id, a.end_user_id, id).await?);
    let mut issuer = f.pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout='250ms'")
        .execute(&mut *issuer)
        .await?;
    let blocked = lock_live(&mut issuer, &a, Some(id), &c).await.unwrap_err();
    assert_eq!(
        blocked
            .as_database_error()
            .and_then(|e| e.code())
            .as_deref(),
        Some("55P03")
    );
    issuer.rollback().await?;
    withdrawal.commit().await?;
    let mut issuer = f.pool.begin().await?;
    assert!(lock_live(&mut issuer, &a, Some(id), &c).await?.is_none());
    issuer.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; check a saved approval's deadline after a row lock wait"]
async fn pg_remembered_consent_checks_expiry_after_acquiring_the_row_lock() -> TestResult {
    let f = Fixture::new().await?;
    let authority = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    let requested = ceiling();
    let mut reader = f.pool.begin().await?;
    let reader_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *reader)
        .await?;
    let mut writer = f.pool.begin().await?;
    let mut create = f.pool.begin().await?;
    let Decision::Remembered(id) = remember(&mut create, &authority, &requested, 5).await? else {
        return Err("expected saved approval".into());
    };
    create.commit().await?;
    sqlx::query("SELECT id FROM aegaeon.remembered_consents WHERE id=$1 FOR UPDATE")
        .bind(id)
        .fetch_one(&mut *writer)
        .await?;
    let (approval, waited) = tokio::join!(
        lock_live(&mut reader, &authority, Some(id), &requested),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let blocked: bool =
                        sqlx::query_scalar("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))")
                            .bind(reader_pid)
                            .fetch_one(&mut *writer)
                            .await?;
                    if blocked {
                        return Ok::<_, sqlx::Error>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await??;
            sqlx::query(
                "SELECT pg_sleep(GREATEST(0,extract(epoch FROM expires_at-clock_timestamp()))+0.02)
                FROM aegaeon.remembered_consents WHERE id=$1",
            )
            .bind(id)
            .execute(&mut *writer)
            .await?;
            writer.rollback().await?;
            TestResult::Ok(())
        }
    );
    waited?;
    assert!(approval?.is_none());
    reader.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; Organization authority and approval profiles"]
async fn pg_remembered_consent_distinguishes_membership_incarnations_roles_and_profiles(
) -> TestResult {
    let f = Fixture::new().await?;
    let mut authority = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    let organization = OrganizationAuthority {
        organization_id: f.organization.id,
        rar_audience: "org-resource".into(),
        domain_id: f.organization.scope.domain_id,
        domain_incarnation: Uuid::new_v4(),
        domain_revision: 1,
        client_binding_id: Uuid::new_v4(),
        client_binding_revision: 1,
        organization_generation: 1,
        membership_incarnation: Uuid::new_v4(),
        membership_generation: 1,
        role_versions: BTreeMap::from([("member".into(), 1)]),
    };
    authority.grant = Grant::OrganizationOffline {
        organization: organization.clone(),
    };
    let mut c = ceiling();
    c.privileges.insert("read".into());
    let id = save(&f.pool, &authority, &c).await?;
    let mut tx = f.pool.begin().await?;
    assert!(lock_live(&mut tx, &authority, Some(id), &c)
        .await?
        .is_some());
    for update in 0..4 {
        let mut changed = organization.clone();
        match update {
            0 => changed.domain_incarnation = Uuid::new_v4(),
            1 => changed.membership_incarnation = Uuid::new_v4(),
            2 => {
                changed.role_versions.insert("member".into(), 2);
            }
            _ => changed.rar_audience = "other".into(),
        }
        let mut stale = authority.clone();
        stale.grant = Grant::OrganizationOffline {
            organization: changed,
        };
        assert!(lock_live(&mut tx, &stale, Some(id), &c).await?.is_none());
    }
    c.privileges.insert("organization.invitations.issue".into());
    assert!(remember(&mut tx, &authority, &c, 3600).await.is_err());
    c.scopes.remove("offline_access");
    let key = crate::authcode::types::DpopKeyThumbprint::parse(&"A".repeat(43))
        .map_err(|_| "thumbprint")?;
    authority.grant = Grant::OrganizationOnline {
        organization: organization.clone(),
        online_sender_key: key,
    };
    assert!(matches!(
        remember(&mut tx, &authority, &c, 3600).await?,
        Decision::Remembered(_)
    ));
    assert!(lock_live(&mut tx, &authority, Some(id), &c)
        .await?
        .is_none());
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL; ambiguous consents and live capacity"]
async fn pg_ambiguous_consents_do_not_consume_live_capacity_or_replacement_credit() -> TestResult {
    let f = Fixture::new().await?;
    let mut authority = register(&f.pool, f.env.environment_id, f.users[0]).await?;
    for index in 0..64 {
        authority.token_resource = format!("https://resource.example/ambiguous/{index}");
        save(&f.pool, &authority, &ceiling()).await?;
    }
    let admin = crate::web::test_support::test_admin_pool(&f.pool).await?;
    sqlx::query("UPDATE aegaeon.remembered_consents SET origin_kind='ambiguous' WHERE environment_id=$1 AND end_user_id=$2")
        .bind(f.env.environment_id).bind(f.users[0]).execute(&admin).await?;
    admin.close().await;
    for index in 0..64 {
        authority.token_resource = format!("https://resource.example/live/{index}");
        save(&f.pool, &authority, &ceiling()).await?;
    }
    authority.token_resource = "https://resource.example/ambiguous/0".into();
    let mut tx = f.pool.begin().await?;
    assert_eq!(
        remember(&mut tx, &authority, &ceiling(), 3600).await?,
        Decision::AtCapacity
    );
    let page = list(&mut tx, f.env.environment_id, f.users[0], None).await?;
    assert_eq!(page.items.len(), 64);
    assert!(page
        .items
        .iter()
        .all(|item| item.token_resource.contains("/live/")));
    let retained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.remembered_consents WHERE environment_id=$1",
    )
    .bind(f.env.environment_id)
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(retained, 128);
    tx.rollback().await?;
    Ok(())
}
