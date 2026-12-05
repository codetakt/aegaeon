use super::*;

pub(super) async fn retire_pending_proof(
    pool: &PgPool,
    admin: &PgPool,
    env: &TestEnvironment,
    selection: Selection,
    old_keys: &PrivateKeyRing,
    operation: Uuid,
) -> TestResult {
    let new_keys = configure_key(admin, env, selection, "contact_key_2").await?;
    let digest = test_credential()?.digest();
    let mut tx = pool.begin().await?;
    let now = context::now(&mut tx).await?;
    let worker = Uuid::new_v4();
    let mut claim_with = async |ring: &PrivateKeyRing| {
        outbox::claim_delivery(
            &mut tx,
            env.environment_id,
            selection,
            worker,
            outbox::ClaimRoute {
                credential_digest: &digest,
                ring,
            },
            1,
            now,
        )
        .await
    };
    assert!(
        claim_with(&new_keys).await?.is_empty(),
        "the new key cannot open the pending proof"
    );
    let claims = claim_with(old_keys).await?;
    let [claim] = claims.as_slice() else {
        return Err("expected one claim with the previous key".into());
    };
    assert_eq!(claim.object_id, operation);
    tx.commit().await?;

    let mut tx = pool.begin().await?;
    assert!(matches!(
        admit_current(&mut tx, claim, selection, &digest, now).await,
        Err(RepositoryError::Authority(AuthorityError::Forbidden))
    ));
    tx.rollback().await?;
    let mut tx = pool.begin().await?;
    outbox::retire_not_admitted(&mut tx, claim, selection, now).await?;
    tx.commit().await?;
    let result: (String, bool, i32) = sqlx::query_as(
        "SELECT m.terminal_reason,m.encrypted_payload IS NULL,c.active_messages
         FROM aegaeon.notification_messages m JOIN aegaeon.notification_queue_capacity c USING (environment_id)
         WHERE m.environment_id=$1 AND m.id=$2",
    ).bind(env.environment_id).bind(claim.message_id).fetch_one(pool).await?;
    assert_eq!(result, ("authority_changed".into(), true, 0));
    Ok(())
}
