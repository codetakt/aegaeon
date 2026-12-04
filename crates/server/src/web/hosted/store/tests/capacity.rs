use super::*;

fn new_flow(store: &Store, link: &MailLink, now: i64) -> Flow {
    Flow::start(
        &cookies::new_browser(store),
        generation(),
        Uuid::new_v4(),
        link.clone(),
        crate::web::Locale::En,
        None,
        now,
    )
}

async fn admit(store: &Store, flow: &Flow) -> Result<()> {
    let mut tx = store.begin().await?;
    store.reserve(&mut tx, flow.domain, flow.invitation).await?;
    store.save(&mut tx, flow).await?;
    tx.commit().await?;
    Ok(())
}

async fn contest_last_slot(first: &Store, second: &Store, flow: &Flow) -> anyhow::Result<()> {
    let mut winner = first.begin().await.unwrap();
    first
        .reserve(&mut winner, flow.domain, flow.invitation)
        .await
        .unwrap();
    first.save(&mut winner, flow).await.unwrap();
    let mut waiter = second.begin().await.unwrap();
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *winner)
        .await?;
    let waiting: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *waiter)
        .await?;
    let release = async {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let blocked: bool = sqlx::query_scalar("SELECT $1=ANY(pg_blocking_pids($2))")
                    .bind(holder)
                    .bind(waiting)
                    .fetch_one(&first.pool)
                    .await?;
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<(), sqlx::Error>(())
        })
        .await??;
        winner.commit().await?;
        Ok::<(), anyhow::Error>(())
    };
    let (released, result) = tokio::join!(
        release,
        second.reserve(&mut waiter, flow.domain, flow.invitation)
    );
    released?;
    assert!(matches!(result, Err(Error::Unavailable)));
    waiter.rollback().await?;
    Ok(())
}

async fn flow_capacity(pool: &PgPool) -> anyhow::Result<()> {
    let env = Uuid::new_v4();
    let first = replica(pool.clone(), 1, env);
    let second = replica(pool.clone(), 1, env);
    let now = crate::web::hosted::now().unwrap();
    let link = invitation(env, now);
    for _ in 0..15 {
        admit(&first, &new_flow(&first, &link, now)).await.unwrap();
    }
    let mut final_flow = new_flow(&first, &link, now);
    contest_last_slot(&first, &second, &final_flow).await?;
    let another = invitation(env, now);
    admit(&second, &new_flow(&second, &another, now))
        .await
        .unwrap();
    let other_env = replica(pool.clone(), 1, Uuid::new_v4());
    let mut other_link = link.clone();
    other_link.environment_id = other_env.environment;
    admit(&other_env, &new_flow(&other_env, &other_link, now))
        .await
        .unwrap();

    completion_at_capacity(&first, &second, &mut final_flow, &link, now).await?;

    // Legacy cleanup has no flow ID. Each row still costs an Environment place.
    sqlx::query(
        "INSERT INTO hosted_invitation.cleanup(id,environment,deadline,sealed)
                 SELECT gen_random_uuid(),$1,$2,''::bytea FROM generate_series(1,9982)",
    )
    .bind(env)
    .bind(now + 200)
    .execute(pool)
    .await?;
    admit(&first, &new_flow(&first, &another, now))
        .await
        .unwrap();
    assert!(matches!(
        admit(&second, &new_flow(&second, &another, now)).await,
        Err(Error::Unavailable)
    ));
    admit(&other_env, &new_flow(&other_env, &other_link, now))
        .await
        .unwrap();
    Ok(())
}

async fn completion_at_capacity(
    first: &Store,
    second: &Store,
    final_flow: &mut Flow,
    link: &MailLink,
    now: i64,
) -> anyhow::Result<()> {
    // Complete the already admitted flow and retire its credentials at the limit.
    let mut tx = first.begin().await.unwrap();
    final_flow.clear(Step::Complete);
    final_flow.confirmation_until = Some(now + 20);
    first.save(&mut tx, final_flow).await.unwrap();
    for deadline in [now + 60, now + 120] {
        let cleanup: oauth::Cleanup = serde_json::from_value(serde_json::json!({
            "issuer":first.issuer, "client_id": format!("aegaeon-hosted-invitation-{}", final_flow.domain),
            "deadline":deadline, "refresh":aegaeon_crypto::rand::random_base64url(32),
        }))?;
        first.cleanup(&mut tx, final_flow, &cleanup).await.unwrap();
    }
    assert!(matches!(
        first.next_cleanup_slot(&mut tx, final_flow.id).await,
        Err(Error::Unavailable)
    ));
    tx.commit().await?;
    assert!(matches!(
        admit(second, &new_flow(second, link, now)).await,
        Err(Error::Unavailable)
    ));

    // The terminal confirmation expires first. Both queued families retain
    // just their original flow identity. The last expiry releases that place.
    for later in [now + 20, now + 60] {
        second.maintain_at(later).await.unwrap();
        assert!(second
            .find(
                &mut second.begin().await.unwrap(),
                Find::Handle(final_flow.handle)
            )
            .await
            .unwrap()
            .is_none());
        assert!(matches!(
            admit(first, &new_flow(first, link, now)).await,
            Err(Error::Unavailable)
        ));
    }
    second.maintain_at(now + 120).await.unwrap();
    admit(first, &new_flow(first, link, now)).await.unwrap();
    let scopes: i64 = sqlx::query_scalar("SELECT count(*) FROM hosted_invitation.cleanup_scope")
        .fetch_one(&first.pool)
        .await?;
    assert_eq!(scopes, 0);

    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL for competing hosted flow admissions"]
async fn pg_hosted_invitation_capacity_keeps_terminal_and_cleanup_work_charged(
) -> anyhow::Result<()> {
    with_hosted_schema(flow_capacity).await
}
