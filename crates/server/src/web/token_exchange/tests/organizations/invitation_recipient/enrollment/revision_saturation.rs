use super::*;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and Redis"]
async fn shared_redis_organizations_enrollment_recovery_saturates_password_revision() -> TestResult
{
    for revision in [i64::MAX - 1, i64::MAX] {
        recover_at_revision(revision).await?;
    }
    Ok(())
}

async fn recover_at_revision(revision: i64) -> TestResult {
    let f = setup::new().await?;
    let witness = Arc::clone(&f.witness);
    let result = in_epoch(
        &witness,
        Box::pin(async {
            enable(&f).await?;
            let transport = Transport::new(204, vec![], Duration::ZERO, false)?;
            let user = f.base.users[0];
            let previous_password = Uuid::new_v4().to_string();
            let replacement_password = Uuid::new_v4().to_string();
            let sibling_password = Uuid::new_v4().to_string();
            sqlx::query("UPDATE aegaeon.end_users SET email='invitee@example.test' WHERE id=$1")
                .bind(user).execute(&f.base.pool).await?;
            sqlx::query("INSERT INTO aegaeon.end_user_profiles(end_user_id,email_verified,verified_delivery_address)
                VALUES ($1,false,'Invitee@example.test') ON CONFLICT(end_user_id) DO UPDATE
                SET verified_delivery_address='Invitee@example.test'")
                .bind(user).execute(&f.base.pool).await?;
            let old_id: Uuid = sqlx::query_scalar("INSERT INTO aegaeon.end_user_password_credentials
                (end_user_id,password_hash,security_revision) VALUES ($1,$2,$3)
                ON CONFLICT(end_user_id) DO UPDATE SET id=gen_random_uuid(),
                password_hash=EXCLUDED.password_hash,security_revision=EXCLUDED.security_revision RETURNING id")
                .bind(user).bind(crate::local_credentials::hash_password(&previous_password)?)
                .bind(revision).fetch_one(&f.base.pool).await?;
            let subject: String = sqlx::query_scalar("SELECT subject FROM aegaeon.end_users WHERE id=$1")
                .bind(user).fetch_one(&f.base.pool).await?;
            let mut proofs = Vec::new();
            for key in ["first", "sibling"] {
                let (status, value) = request(&f, "password_recovery", &subject, key).await?;
                assert_eq!(status, StatusCode::OK, "{value}");
                let id = Uuid::parse_str(value["requestId"].as_str().ok_or("id")?)?;
                let envelope = delivered(&f, id, &transport).await?;
                proofs.push((id, envelope["capability"].as_str().ok_or("proof")?.to_owned()));
            }
            let (id, proof) = &proofs[0];
            let completed = post(&f, completion(*id, proof, &replacement_password), None).await?;
            assert_eq!(completed.0, StatusCode::OK, "{}", completed.1);
            let stored: (Uuid, i64) = sqlx::query_as("SELECT id,security_revision
                FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1")
                .bind(user).fetch_one(&f.base.pool).await?;
            assert_ne!(stored.0, old_id);
            assert_eq!(stored.1, revision.saturating_add(1));
            assert!(crate::local_credentials::authenticate_local_user(
                &f.base.pool, &f.state.issuer, &subject, &replacement_password).await?.is_some());
            assert!(crate::local_credentials::authenticate_local_user(
                &f.base.pool, &f.state.issuer, &subject, &previous_password).await?.is_none());
            let replay = post(&f, completion(*id, proof, &replacement_password), None).await?;
            assert_eq!(replay.0, StatusCode::OK, "{}", replay.1);
            let after_replay: (Uuid, i64) = sqlx::query_as("SELECT id,security_revision
                FROM aegaeon.end_user_password_credentials WHERE end_user_id=$1")
                .bind(user).fetch_one(&f.base.pool).await?;
            assert_eq!(after_replay, stored);
            let sibling = post(&f, completion(proofs[1].0, &proofs[1].1,
                &sibling_password), None).await?;
            assert_ne!(sibling.0, StatusCode::OK);
            drop(transport);
            Ok(())
        }),
    )
    .await;
    drop(witness);
    f.finish(result).await
}
