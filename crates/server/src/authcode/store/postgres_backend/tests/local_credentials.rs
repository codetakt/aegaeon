use super::*;
use crate::local_credentials::{authenticate_local_user, hash_password, LocalCredentialAuthority};
use crate::web::test_support::{setup_test_environment, TestResult};
use zeroize::Zeroizing;

#[tokio::test]
#[ignore = "requires current PostgreSQL schema and restricted runtime role"]
async fn pg_local_credential_code_and_token_lineage_reject_reset() -> TestResult {
    // Reset holder, blocked publisher, and independent lock observer each need
    // one connection; the ordinary two-connection web fixture cannot observe it.
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .connect(&std::env::var("AEGAEON_DATABASE_URL")?)
        .await?;
    let result = async {
        let env = setup_test_environment(&pool).await?;
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,'subject','ACTIVE')")
            .bind(user).bind(env.environment_id).execute(&pool).await?;
        let password = Zeroizing::new(Uuid::new_v4().to_string());
        let hash = Zeroizing::new(hash_password(&password)?);
        sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
            .bind(user).bind(hash.as_str()).execute(&pool).await?;
        let authority = authenticate_local_user(&pool, &env.issuer_url, "subject", &password)
            .await?.ok_or("password refused")?.authority;
        let database = PostgresGrantDatabase::new(pool.clone(),
            &crate::config::RuntimeStateNamespace::from_environment_id(env.environment_id));
        let store = TokenStore::from_postgres(database.clone());
        let codes = AuthCodeStore::from_postgres(database, Duration::from_secs(60))?;
        let page_dependencies: Vec<_> = (0..200).map(|index| (index, authority.clone())).collect();
        let current = LocalCredentialAuthority::current_inventory_rows(
            &mut *pool.acquire().await?, "subject", &page_dependencies,
        ).await?;
        assert_eq!(current, (0..200).collect::<Vec<_>>());
        let mut input = AuthorizationCodeInput::new("client".into(), "subject".into(), None);
        input.local_authentication = Some(authority.clone());
        input.auth_time_epoch_secs = 1_700_000_000;
        let code = AuthorizationCode::new(input);
        codes.store_code_async(code.clone()).await?;
        let payload = codes.try_get_code_for_exchange_async(code.code.clone()).await?
            .ok_or("code absent")?.into_parts().1;

        let (mut access, refresh, mut meta) = grant(true);
        let mut refresh = refresh.ok_or("refresh absent")?;
        refresh.local_authentication = Some(authority.clone());
        refresh.auth_time_epoch_secs = 1_700_000_000;
        refresh.exchange_grant = exchange_tests::policy()?.capture(
            "issuer", "client", "subject", "client", &["read".into()], &["api.read".into()])
            .map(|g| g.with_lineage_deadline(SystemTime::now() + Duration::from_secs(900)));
        access.exchange_root = refresh.exchange_grant.as_ref().and_then(|g| g.root()).cloned();
        meta.exchange_grant = refresh.exchange_grant.clone();
        meta.local_authentication = Some(authority.clone());
        meta.auth_time_epoch_secs = Some(1_700_000_000);
        let (access_id, refresh_id) = store.store_issued_grant_async(access, Some(refresh), meta).await?;
        for kind in [crate::authcode::store::TokenInventoryKind::Grants, crate::authcode::store::TokenInventoryKind::Refresh] {
            assert_eq!(store.inventory_page("subject", kind, None, 200).await?.records.len(), 1);
        }

        // Add a separate legacy family after the initial one-grant inventory.
        // The reset below must invalidate both families.
        rotate_legacy_password(&store,&authority).await?;
        let refresh_id = refresh_id.ok_or("refresh absent")?;
        let parent = store.try_get_bearer_meta_async(access_id.clone()).await?.ok_or("metadata absent")?;
        let (child, child_meta) = exchange_tests::output(&parent)?;
        let child_id = store.store_exchanged_access_async(child, child_meta, parent.clone()).await?;
        assert!(store.try_verify_access_token_async(child_id.clone()).await?.is_some());
        // A caller cannot erase the captured dependency while redeeming a code.
        let (access, refresh, meta) = grant(false);
        assert!(store.store_issued_authorization_code_grant_async(AuthorizationCodeGrantCommit::new(
            codes.clone(), code.code.clone(), payload.clone(), access, refresh, meta, None)).await.is_err());
        assert!(codes.try_get_code_for_exchange_async(code.code.clone()).await?.is_some());

        let replacement = Zeroizing::new(hash_password(&Uuid::new_v4().to_string())?);
        let mut reset = pool.begin().await?;
        sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2 WHERE end_user_id=$1")
            .bind(user).bind(replacement.as_str()).execute(&mut *reset).await?;
        let (access, refresh, mut meta) = grant(false);
        meta.local_authentication = Some(authority.clone());
        meta.auth_time_epoch_secs = Some(1_700_000_000);
        let racing_store = store.clone();
        let mut racing = tokio::task::JoinSet::new();
        racing.spawn(async move { racing_store.store_issued_grant_async(access, refresh, meta).await });
        // Confirm actual publication is waiting for this credential transaction.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND usename=current_user AND wait_event_type='Lock' AND query LIKE '%FROM aegaeon.end_user_password_credentials pc%' AND query LIKE '%FOR SHARE%')")
                    .fetch_one(&pool).await?;
                if waiting { return Ok::<_, sqlx::Error>(()); }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await??;
        reset.commit().await?;
        assert!(tokio::time::timeout(Duration::from_secs(5), racing.join_next()).await?
            .ok_or("publication task missing")??.is_err());
        assert!(LocalCredentialAuthority::current_inventory_rows(
            &mut *pool.acquire().await?, "subject", &page_dependencies,
        ).await?.is_empty());
        for token in [access_id, child_id] {
            assert!(store.try_verify_access_token_async(token.clone()).await?.is_none());
            assert!(store.try_get_bearer_meta_async(token).await?.is_none());
        }
        assert!(store.try_get_refresh_token_async(refresh_id.clone()).await?.is_none());
        for kind in [crate::authcode::store::TokenInventoryKind::Grants, crate::authcode::store::TokenInventoryKind::Refresh] {
            assert!(store.inventory_page("subject", kind, None, 200).await?.records.is_empty());
            assert!(store.find_inventory_token("subject", kind, &aegaeon_crypto::hash::sha256_hex(refresh_id.as_bytes())).await?.is_none());
        }
        assert!(store.prepare_refresh_rotation_async(refresh_id).await.is_err());
        assert!(codes.try_get_code_for_exchange_async(code.code.clone()).await?.is_none());
        assert!(codes.store_code_async(code.clone()).await.is_err());
        let (access, refresh, mut meta) = grant(false);
        meta.local_authentication = Some(authority);
        meta.auth_time_epoch_secs = Some(1_700_000_000);
        assert!(store.store_issued_authorization_code_grant_async(AuthorizationCodeGrantCommit::new(
            codes, code.code, payload, access, refresh, meta, None)).await.is_err());
        let (child, child_meta) = exchange_tests::output(&parent)?;
        assert!(store.store_exchanged_access_async(child, child_meta, parent).await.is_err());
        // Pre-upgrade metadata has no reliable local/nonlocal origin. It is
        // inactive rather than inferred from ACR or today's password presence.
        let (access, refresh, meta) = grant(false);
        let digest = sha256_digest(access.token.as_bytes());
        let (legacy, _) = store.store_issued_grant_async(access, refresh, meta).await?;
        sqlx::query("UPDATE aegaeon.runtime_token_capabilities SET metadata=(metadata::jsonb-'local_authentication')::text WHERE token_digest=$1")
            .bind(digest.as_slice()).execute(&pool).await?;
        assert!(store.try_verify_access_token_async(legacy).await?.is_none());
        Ok(())
    }.await;
    pool.close().await;
    result
}

#[test]
fn local_credential_dependency_absence_is_not_nonlocal_authority() {
    fn absence_rejected<T: serde::Serialize + serde::de::DeserializeOwned>(value: T) {
        let mut value = serde_json::to_value(value).unwrap();
        assert!(value
            .get("local_authentication")
            .is_some_and(serde_json::Value::is_null));
        assert!(serde_json::from_value::<T>(value.clone()).is_ok());
        value
            .as_object_mut()
            .unwrap()
            .remove("local_authentication");
        assert!(serde_json::from_value::<T>(value).is_err());
    }
    absence_rejected(AuthorizationCode::new(AuthorizationCodeInput::new(
        "client".into(),
        "subject".into(),
        None,
    )));
    let (_, refresh, meta) = grant(true);
    absence_rejected(refresh.unwrap());
    absence_rejected(meta);
}

async fn rotate_legacy_password(
    store: &TokenStore,
    proof: &LocalCredentialAuthority,
) -> TestResult {
    let local = LocalCredentialAuthority::new_v1_for_test(
        proof.issuer().to_owned(),
        proof.environment_id(),
        proof.end_user_id(),
        proof.subject().to_owned(),
        proof.primary_factor_id(),
        proof.identity_revision(),
    );
    let (access, refresh, mut meta) = grant(true);
    let mut refresh = refresh.ok_or("no parent")?;
    refresh.auth_time_epoch_secs = 1_700_000_000;
    refresh.local_authentication = Some(local.clone());
    meta.auth_time_epoch_secs = Some(refresh.auth_time_epoch_secs);
    meta.local_authentication = Some(local.clone());
    let (_, token) = store
        .store_issued_grant_async(access, Some(refresh), meta)
        .await?;
    let parent = store
        .prepare_refresh_rotation_async(token.ok_or("no refresh")?)
        .await
        .map_err(|e| format!("{e:?}"))?;
    assert!(parent.amr.is_none());
    for canonical in [false, true] {
        let (access, mut child, mut meta) = super::rotation_tests::successor(&parent);
        child.amr = Some(if canonical {
            local.amr_strings()
        } else {
            vec!["otp".into()]
        });
        meta.local_authentication = Some(local.clone());
        meta.auth_time_epoch_secs = Some(parent.auth_time_epoch_secs);
        meta.amr.clone_from(&child.amr);
        let result = store
            .store_refreshed_grant_async(parent.token.clone(), access, child, meta)
            .await;
        if canonical {
            let (_, id) = result.map_err(|e| format!("{e:?}"))?;
            let stored = store
                .try_get_refresh_token_async(id)
                .await?
                .ok_or("child missing")?;
            assert_eq!(stored.amr, Some(local.amr_strings()));
        } else {
            assert!(matches!(
                result,
                Err(crate::authcode::store::RefreshRotationError::InconsistentGrant)
            ));
        }
    }
    Ok(())
}
