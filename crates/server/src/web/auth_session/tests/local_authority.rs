use super::super::{postgres::PostgresAuthSessions, *};
use crate::local_credentials::{authenticate_local_user, hash_password, LocalCredentialAuthority};
use crate::web::test_support::{setup_test_environment, test_pg_pool, TestResult};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) async fn publish(
    store: &AuthSessionStore,
    subject: &str,
    authority: LocalCredentialAuthority,
) -> Result<String, String> {
    store
        .try_create_bound_async(
            subject.to_owned(),
            AuthSessionTimes::local(now_epoch_secs()?),
            SessionAuthentication {
                local: Some(authority),
                ..Default::default()
            },
        )
        .await?
        .ok_or_else(|| "session missing".into())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with current schema and restricted runtime role"]
async fn pg_local_password_sessions_reject_changed_credentials_and_suspension() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let result = async {
        let env = setup_test_environment(&pool).await?;
        let user = Uuid::new_v4();
        let subject = format!("local-authority-{user}");
        sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')")
            .bind(user).bind(env.environment_id).bind(&subject).execute(&pool).await?;
        let password = Zeroizing::new(Uuid::new_v4().to_string());
        let first_hash = Zeroizing::new(hash_password(&password)?);
        sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
            .bind(user).bind(first_hash.as_str()).execute(&pool).await?;
        let verified = authenticate_local_user(&pool, &env.issuer_url, &subject, &password)
            .await?.ok_or("password verification refused")?.authority;
        let store = AuthSessionStore {
            backend: AuthSessionBackend::Postgres(PostgresAuthSessions::new(
                pool.clone(), format!("local-authority-{user}"), aegaeon_crypto::rand::random_array(),
            )), ttl_secs: 300, max_sessions: 16,
        };
        let sid = publish(&store, &subject, verified.clone()).await?;
        assert!(store.try_get_async(sid.clone()).await?.is_some());
        assert!(publish(&store, "another-subject", verified.clone()).await.is_err());
        let legacy = publish(&store, &subject, verified.clone()).await?;
        sqlx::query("UPDATE aegaeon.runtime_browser_sessions SET payload=(payload::jsonb-'local_authentication')::text WHERE token_digest=$1")
            .bind(aegaeon_crypto::hash::sha256_digest(legacy.as_bytes()).as_slice()).execute(&pool).await?;
        assert!(store.try_get_async(legacy).await?.is_none());

        let legacy_null = publish(&store, &subject, verified.clone()).await?;
        sqlx::query("UPDATE aegaeon.runtime_browser_sessions SET payload=jsonb_set(payload::jsonb,'{local_authentication}','null')::text WHERE token_digest=$1")
            .bind(aegaeon_crypto::hash::sha256_digest(legacy_null.as_bytes()).as_slice()).execute(&pool).await?;
        assert!(store.try_get_async(legacy_null.clone()).await?.is_none());
        sqlx::query("UPDATE aegaeon.runtime_browser_sessions SET subject_digest=$2 WHERE token_digest=$1")
            .bind(aegaeon_crypto::hash::sha256_digest(legacy_null.as_bytes()).as_slice())
            .bind(aegaeon_crypto::hash::sha256_digest(b"different-subject").as_slice()).execute(&pool).await?;
        assert!(store.try_get_async(legacy_null).await.is_err());

        // Account containment must invalidate a saved authentication time even
        // when none of its contributing factor incarnations changed.
        let now = now_epoch_secs()?;
        let old = store.try_create_bound_async(
            subject.clone(), AuthSessionTimes::local(now - 10),
            SessionAuthentication { local: Some(verified.clone()), ..Default::default() },
        ).await?.ok_or("backdated session missing")?;
        assert!(store.try_get_async(old.clone()).await?.is_some());
        sqlx::query("UPDATE aegaeon.end_users SET organization_reauthentication_after=$2 WHERE id=$1")
            .bind(user).bind(i64::try_from(now - 5)?).execute(&pool).await?;
        assert!(store.try_get_async(old).await?.is_none());
        let fresh = publish(&store, &subject, verified.clone()).await?;
        assert!(store.try_get_async(fresh).await?.is_some());

        let replacement = Zeroizing::new(Uuid::new_v4().to_string());
        let replacement_hash = Zeroizing::new(hash_password(&replacement)?);
        sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2 WHERE end_user_id=$1")
            .bind(user).bind(replacement_hash.as_str()).execute(&pool).await?;
        assert!(store.try_get_async(sid.clone()).await?.is_none());
        // A verification completed before reset cannot publish a new session
        // afterwards, including when publication was delayed by audit work.
        assert!(publish(&store, &subject, verified.clone()).await.is_err());
        assert!(authenticate_local_user(&pool, &env.issuer_url, &subject, &password).await?.is_none());
        let current = authenticate_local_user(&pool, &env.issuer_url, &subject, &replacement)
            .await?.ok_or("replacement password refused")?.authority;
        let replacement_sid = publish(&store, &subject, current.clone()).await?;
        assert!(store.try_get_async(replacement_sid.clone()).await?.is_some());

        // Restoring even the exact old password hash is a new credential state.
        sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$2 WHERE end_user_id=$1")
            .bind(user).bind(first_hash.as_str()).execute(&pool).await?;
        assert!(store.try_get_async(sid).await?.is_none());
        assert!(store.try_get_async(replacement_sid).await?.is_none());
        assert!(publish(&store, &subject, verified).await.is_err());
        let restored = authenticate_local_user(&pool, &env.issuer_url, &subject, &password)
            .await?.ok_or("restored password refused")?.authority;
        let live_sid = publish(&store, &subject, restored.clone()).await?;
        sqlx::query("UPDATE aegaeon.end_users SET status='SUSPENDED' WHERE id=$1")
            .bind(user).execute(&pool).await?;
        assert!(store.try_get_async(live_sid).await?.is_none());
        assert!(publish(&store, &subject, restored).await.is_err());
        assert!(authenticate_local_user(&pool, &env.issuer_url, &subject, &password).await?.is_none());
        Ok(())
    }.await;
    pool.close().await;
    result
}
