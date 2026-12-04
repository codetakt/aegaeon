mod rotation;
mod withdrawal;

use super::*;
use crate::local_credentials::{authenticate_local_user, hash_password};
use crate::organizations::{
    lifecycle::{Limits, Runtime},
    notification_envelope::{KeyVersion, PrivateDeliveryKey, PrivateKeyRing},
    request_work::CapacityClass,
};
use crate::web::test_support::{
    setup_test_environment, test_admin_pool, test_pg_pool, TestEnvironment, TestResult,
};
use aws_lc_rs::{
    encoding::AsDer,
    rsa::{KeySize, PrivateDecryptingKey},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL with restricted runtime, administrator and actual generation supplier"]
async fn pg_contact_change_atomic_proof_delivery_replay_revocation_and_capacity() -> TestResult {
    let pool = test_pg_pool().await?.ok_or("PostgreSQL required")?;
    let admin = test_admin_pool(&pool).await?;
    let result = exercise(&pool, &admin).await;
    admin.close().await;
    pool.close().await;
    result
}

async fn exercise(pool: &PgPool, admin: &PgPool) -> TestResult {
    let env = setup_test_environment(pool).await?;
    let previous: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT deployment_id,generation FROM aegaeon_lifecycle.current")
            .fetch_optional(admin)
            .await?;
    let selection = Selection::new(previous.map_or_else(Uuid::new_v4, |v| v.0), Uuid::new_v4())?;
    sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,$2,$3,$4)")
        .bind(selection.deployment_id())
        .bind(previous.map(|v| v.1))
        .bind(selection.generation())
        .bind(Uuid::new_v4())
        .execute(admin)
        .await?;
    let ring = configure(admin, &env, selection).await?;
    let runtime = Runtime::checked(
        selection,
        PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5)),
        pool.connect_options().as_ref().clone(),
        vec![(env.environment_id, env.issuer_url.clone())],
        Limits {
            ordinary: 8,
            revocation: 1,
            snapshot: 1,
        },
    )
    .await?;
    let selected_pool = runtime.pool().clone();
    let admin = admin.clone();
    let result = runtime
        .start(
            Some(env.environment_id),
            CapacityClass::Ordinary,
            move || async move {
                cases(&selected_pool, &admin, &env, selection, &ring)
                    .await
                    .map_err(|e| e.to_string())
            },
        )?
        .result()
        .await?;
    runtime.close().await;
    result.map_err(Into::into)
}

pub(crate) async fn configure(
    admin: &PgPool,
    env: &TestEnvironment,
    selection: Selection,
) -> TestResult<PrivateKeyRing> {
    configure_key(admin, env, selection, "contact_key_1").await
}

async fn configure_key(
    admin: &PgPool,
    env: &TestEnvironment,
    selection: Selection,
    version: &str,
) -> TestResult<PrivateKeyRing> {
    let now = i64::try_from(crate::util::now_unix_epoch_secs()?)?;
    let key = PrivateDecryptingKey::generate(KeySize::Rsa2048)?;
    let public = key.public_key().as_der()?.as_ref().to_vec();
    let pin = sha256_digest(&public);
    let meta = KeyVersion {
        id: version.into(),
        deployment_id: selection.deployment_id(),
        scope: Scope::Environment {
            environment_id: env.environment_id,
        },
        not_before: now - 60,
        seal_until: now + 100_000,
        open_until: now + 200_000,
    };
    let config = serde_json::json!({"version":1,"environmentId":env.environment_id,"authentication":"local_password","proofTtlSeconds":600});
    let route = serde_json::json!({"environmentId":env.environment_id,
        "channel":{"endpoint":"https://delivery.example.test/envelopes","credentialSha256":test_credential()?.digest(),"encryption":{"version":meta.id,
        "deploymentId":meta.deployment_id,"publicSpki":URL_SAFE_NO_PAD.encode(&public),"spkiSha256":URL_SAFE_NO_PAD.encode(pin),
        "notBefore":meta.not_before,"sealUntil":meta.seal_until,"openUntil":meta.open_until}}});
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=configuration_document || jsonb_build_object('contactVerification',$1::jsonb,'environmentNotificationDelivery',$2::jsonb) WHERE environment_id=$3 AND status='ACTIVE'")
        .bind(config).bind(route).bind(env.environment_id).execute(admin).await?;
    Ok(PrivateKeyRing::new(vec![PrivateDeliveryKey::new(
        meta,
        Zeroizing::new(key.as_der()?.as_ref().to_vec()),
        pin,
    )?])?)
}

pub(crate) fn test_credential(
) -> TestResult<crate::organizations::invitations::transport::Credential> {
    crate::organizations::invitations::transport::Credential::parse(
        URL_SAFE_NO_PAD.encode([37; 32]),
    )
    .map_err(|()| "fixture transport credential".into())
}

async fn fresh(pool: &PgPool, env: &TestEnvironment) -> TestResult<FreshLocalAuthentication> {
    let user = Uuid::new_v4();
    let password = Zeroizing::new(Uuid::new_v4().to_string());
    let hash = Zeroizing::new(hash_password(&password)?);
    sqlx::query(
        "INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES($1,$2,$3,'ACTIVE')",
    )
    .bind(user)
    .bind(env.environment_id)
    .bind(user.to_string())
    .execute(pool)
    .await?;
    sqlx::query("INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status) VALUES($1,$2,'ACTIVE')")
        .bind(user).bind(hash.as_str()).execute(pool).await?;
    let authority = authenticate_local_user(pool, &env.issuer_url, &user.to_string(), &password)
        .await?
        .ok_or("local login")?
        .authority;
    Ok(
        FreshLocalAuthentication::verify(pool, &authority, &password)
            .await?
            .ok_or("fresh login")?,
    )
}

pub(crate) async fn open_claimed_proof(
    pool: &PgPool,
    env: Uuid,
    selection: Selection,
    ring: &PrivateKeyRing,
    id: Uuid,
) -> TestResult<Zeroizing<String>> {
    let digest = test_credential()?.digest();
    let mut connection =
        crate::dcr_persistence::admitted_connection::AdmittedConnection::acquire(pool).await?;
    let mut tx = connection.begin().await?;
    let now = context::now(&mut tx).await?;
    let wrong = outbox::claim_delivery(
        &mut tx,
        env,
        selection,
        Uuid::new_v4(),
        outbox::ClaimRoute {
            credential_digest: &"b".repeat(64),
            ring,
        },
        1,
        now,
    )
    .await?;
    assert!(wrong.is_empty(), "wrong worker must not consume an attempt");
    let claims = outbox::claim_delivery(
        &mut tx,
        env,
        selection,
        Uuid::new_v4(),
        outbox::ClaimRoute {
            credential_digest: &digest,
            ring,
        },
        32,
        now,
    )
    .await?;
    tx.commit().await?;
    let mut proof = None;
    for claim in claims {
        let mut tx = connection.begin().await?;
        let admitted = admit_current(&mut tx, &claim, selection, &digest, now).await?;
        tx.commit().await?;
        let plaintext = admitted.open(ring, now)?;
        if claim.object_id == id {
            let payload: messages::ChallengePayload<'_> = serde_json::from_slice(&plaintext)?;
            proof = Some(Zeroizing::new(payload.proof.to_owned()));
        }
        let mut tx = connection.begin().await?;
        outbox::complete(
            &mut tx,
            &claim,
            crate::organizations::notification_retry::CompletedAttempt {
                attempts: claim.ordinal,
                observed_at: u64::try_from(now)?,
                outcome: crate::organizations::notification_retry::TransportOutcome::Accepted,
                retry_after: None,
            },
            0,
        )
        .await?;
        tx.commit().await?;
    }
    connection.release().await;
    proof.ok_or_else(|| "proof message missing".into())
}

async fn cases(
    pool: &PgPool,
    admin: &PgPool,
    env: &TestEnvironment,
    selection: Selection,
    ring: &PrivateKeyRing,
) -> TestResult {
    let fresh = fresh(pool, env).await?;
    let user = fresh.authority().end_user_id();
    let id = Uuid::new_v4();
    let address = "First+Case@Example.TEST";
    // This valid route can seal the short proof, but cannot cover a security notice.
    let original: serde_json::Value = sqlx::query_scalar("SELECT configuration_document FROM aegaeon.configuration_versions WHERE environment_id=$1 AND status='ACTIVE'")
        .bind(env.environment_id).fetch_one(admin).await?;
    let at = i64::try_from(crate::util::now_unix_epoch_secs()?)?;
    let mut short = original.clone();
    let key = &mut short["environmentNotificationDelivery"]["channel"]["encryption"];
    key["sealUntil"] = (at + 7200).into();
    key["openUntil"] = (at + 14_400).into();
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=$2 WHERE environment_id=$1 AND status='ACTIVE'")
        .bind(env.environment_id).bind(short).execute(admin).await?;
    assert!(matches!(
        begin_change(pool, &fresh, address, id).await,
        Err(RepositoryError::Unavailable)
    ));
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.notification_messages WHERE environment_id=$1",
    )
    .bind(env.environment_id)
    .fetch_one(admin)
    .await?;
    assert_eq!(queued, 0);
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=$2 WHERE environment_id=$1 AND status='ACTIVE'")
        .bind(env.environment_id).bind(original).execute(admin).await?;
    let first = begin_change(pool, &fresh, address, id).await?;
    assert_eq!(begin_change(pool, &fresh, address, id).await?, first);
    assert!(begin_change(pool, &fresh, "other@example.test", id)
        .await
        .is_err());
    assert!(complete_change(pool, &fresh, id, &"A".repeat(43))
        .await
        .is_err());
    let secret = open_claimed_proof(pool, env.environment_id, selection, ring, id).await?;
    let legacy = Uuid::new_v4();
    sqlx::query("INSERT INTO aegaeon.end_users(id,environment_id,subject,email,status) VALUES($1,$2,$3,$4,'SUSPENDED')")
        .bind(legacy).bind(env.environment_id).bind(legacy.to_string()).bind(address.to_ascii_lowercase())
        .execute(admin).await?;
    assert!(matches!(
        complete_change(pool, &fresh, id, &secret).await,
        Err(RepositoryError::Authority(AuthorityError::Conflict))
    ));
    assert_eq!(inspect_change(pool, &fresh, id).await?, None);
    sqlx::query("UPDATE aegaeon.end_users SET email=NULL WHERE id=$1")
        .bind(legacy)
        .execute(admin)
        .await?;
    let completed = complete_change(pool, &fresh, id, &secret).await?;
    assert_eq!(completed.revision, 1);
    let persisted: (String, String) =
        sqlx::query_as("SELECT address,comparison_key FROM aegaeon.verified_contacts WHERE id=$1")
            .bind(completed.contact_id)
            .fetch_one(pool)
            .await?;
    assert_eq!(
        persisted,
        (address.to_owned(), address.to_ascii_lowercase())
    );
    assert!(complete_change(pool, &fresh, id, &secret).await.is_err());
    assert_eq!(inspect_change(pool, &fresh, id).await?, Some(completed));
    assert!(sqlx::query(
        "UPDATE aegaeon.verified_contacts SET address='forged@example.test' WHERE end_user_id=$1"
    )
    .bind(user)
    .execute(pool)
    .await
    .is_err());
    let retired = Uuid::new_v4();
    begin_change(pool, &fresh, "Second@example.test", retired).await?;
    let retired_secret =
        open_claimed_proof(pool, env.environment_id, selection, ring, retired).await?;
    let successor = Uuid::new_v4();
    begin_change(pool, &fresh, "Third@example.test", successor).await?;
    assert!(complete_change(pool, &fresh, retired, &retired_secret)
        .await
        .is_err());
    let secret = open_claimed_proof(pool, env.environment_id, selection, ring, successor).await?;
    // Force real SQL capacity refusal after contact/proof/audit mutation; the
    // entire transaction must roll back, retaining the same usable proof.
    let capacity: i32 = sqlx::query_scalar(
        "SELECT active_messages FROM aegaeon.notification_queue_capacity WHERE environment_id=$1",
    )
    .bind(env.environment_id)
    .fetch_one(admin)
    .await?;
    sqlx::query("UPDATE aegaeon.notification_queue_capacity SET active_messages=9999,retained_messages=100000 WHERE environment_id=$1").bind(env.environment_id).execute(admin).await?;
    assert!(complete_change(pool, &fresh, successor, &secret)
        .await
        .is_err());
    assert!(inspect_change(pool, &fresh, successor).await?.is_none());
    let revision:i64=sqlx::query_scalar("SELECT revision FROM aegaeon.verified_contact_states WHERE environment_id=$1 AND end_user_id=$2").bind(env.environment_id).bind(user).fetch_one(pool).await?;
    assert_eq!(revision, 1);
    let retained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM aegaeon.notification_messages WHERE environment_id=$1",
    )
    .bind(env.environment_id)
    .fetch_one(admin)
    .await?;
    sqlx::query("UPDATE aegaeon.notification_queue_capacity SET active_messages=$2,retained_messages=$3 WHERE environment_id=$1")
        .bind(env.environment_id).bind(capacity).bind(i32::try_from(retained)?).execute(admin).await?;
    let (left, right) = tokio::join!(
        complete_change(pool, &fresh, successor, &secret),
        complete_change(pool, &fresh, successor, &secret)
    );
    assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);
    assert_eq!(left.or(right)?.revision, 2);
    withdrawal::roll_back_with_queued_notices(pool, env.environment_id, user).await?;
    let stale = Uuid::new_v4();
    begin_change(pool, &fresh, "Fourth@example.test", stale).await?;
    let stale_secret = open_claimed_proof(pool, env.environment_id, selection, ring, stale).await?;
    let original:serde_json::Value=sqlx::query_scalar("SELECT configuration_document FROM aegaeon.configuration_versions WHERE environment_id=$1 AND status='ACTIVE'").bind(env.environment_id).fetch_one(admin).await?;
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=configuration_document-'contactVerification' WHERE environment_id=$1 AND status='ACTIVE'").bind(env.environment_id).execute(admin).await?;
    assert!(complete_change(pool, &fresh, stale, &stale_secret)
        .await
        .is_err());
    sqlx::query("UPDATE aegaeon.configuration_versions SET configuration_document=$2 WHERE environment_id=$1 AND status='ACTIVE'").bind(env.environment_id).bind(original).execute(admin).await?;
    assert!(
        complete_change(pool, &fresh, stale, &stale_secret)
            .await
            .is_err(),
        "configuration restoration cannot revive a proof"
    );
    assert!(begin_change(pool, &fresh, "Fourth@example.test", stale)
        .await
        .is_err());
    let fifth = Uuid::new_v4();
    begin_change(pool, &fresh, "Fifth@example.test", fifth).await?;
    assert!(matches!(
        begin_change(pool, &fresh, "Sixth@example.test", Uuid::new_v4()).await,
        Err(RepositoryError::Authority(AuthorityError::Exhausted))
    ));
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM aegaeon.contact_change_notices WHERE environment_id=$1 AND end_user_id=$2").bind(env.environment_id).bind(user).fetch_one(pool).await?;
    assert_eq!(
        count, 3,
        "first enrollment then old/new contact change notices"
    );
    let unrelated = self::fresh(pool, env).await?;
    let other_proof = Uuid::new_v4();
    begin_change(pool, &unrelated, "Independent@example.test", other_proof).await?;
    withdrawal::release_with_pending_proof(pool, env.environment_id, user, fifth, other_proof)
        .await?;
    rotation::retire_pending_proof(pool, admin, env, selection, ring, other_proof).await
}
