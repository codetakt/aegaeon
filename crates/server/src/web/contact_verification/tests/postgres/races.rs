use super::*;

async fn wait_for_blocker(admin: &PgPool, pid: i32, fragment: &str) -> Result<(), String> {
    tokio::time::timeout(Duration::from_secs(3),async {
        loop {
            let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE $2)").bind(pid).bind(format!("%{fragment}%")).fetch_one(admin).await?;
            if waiting { return Ok::<_,sqlx::Error>(()); }
            tokio::task::yield_now().await;
        }
    }).await.map_err(|e|e.to_string())?.map_err(|e|e.to_string())?;
    Ok(())
}

pub(super) async fn cases(
    state: &AppState,
    admin: &PgPool,
    selection: Selection,
    ring: &PrivateKeyRing,
) -> TestResult {
    let account = account(state).await?;
    let binding = binding(state, &account).await?;
    let fresh =
        FreshLocalAuthentication::verify(&state.db_pool, &account.authority, &account.password)
            .await?
            .ok_or("fresh")?;
    let id = Uuid::new_v4();
    verification::begin_change_bound(
        &state.db_pool,
        &fresh,
        Some(&binding),
        "race@example.test",
        id,
    )
    .await?;
    let proof = verification::open_browser_test_proof(
        &state.db_pool,
        state.environment_id,
        selection,
        ring,
        id,
    )
    .await?;
    let other = Account {
        sid: publish(state, &account.authority).await?,
        authority: account.authority.clone(),
        password: Zeroizing::new(account.password.to_string()),
    };
    let other_binding = super::binding(state, &other).await?;
    assert!(verification::begin_change_bound(
        &state.db_pool,
        &fresh,
        Some(&other_binding),
        "race@example.test",
        id
    )
    .await
    .is_err());
    assert!(verification::complete_change_bound(
        &state.db_pool,
        &fresh,
        Some(&other_binding),
        id,
        &proof
    )
    .await
    .is_err());
    // Logout wins: DELETE holds the actual session row, completion is observed
    // waiting for that exact PostgreSQL backend, then rejects after its commit.
    let mut logout = admin.begin().await?;
    let logout_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *logout)
        .await?;
    let session_namespace =
        RuntimeStateNamespace::from_generation(state.environment_id, selection.generation())
            .flow_namespace("browser", "session");
    sqlx::query("SELECT aegaeon.delete_runtime_browser_sessions($1,$2,NULL)")
        .bind(&session_namespace)
        .bind(sha256_digest(account.sid.as_bytes()).as_slice())
        .execute(&mut *logout)
        .await?;
    let (completion, release) = tokio::join!(
        verification::complete_change_bound(&state.db_pool, &fresh, Some(&binding), id, &proof),
        async {
            let observed =
                wait_for_blocker(admin, logout_pid, "FROM aegaeon.runtime_browser_sessions").await;
            logout.commit().await.map_err(|e| e.to_string())?;
            observed
        }
    );
    release?;
    assert!(completion.is_err());
    assert!(
        verification::inspect_change_bound(&state.db_pool, &fresh, Some(&other_binding), id)
            .await?
            .is_none()
    );

    // Completion wins: it holds SHARE on the browser row while waiting on
    // contact state. Real session deletion must wait until contact commit.
    let account = super::account(state).await?;
    let binding = super::binding(state, &account).await?;
    let fresh =
        FreshLocalAuthentication::verify(&state.db_pool, &account.authority, &account.password)
            .await?
            .ok_or("fresh")?;
    let id = Uuid::new_v4();
    verification::begin_change_bound(
        &state.db_pool,
        &fresh,
        Some(&binding),
        "winner@example.test",
        id,
    )
    .await?;
    let proof = verification::open_browser_test_proof(
        &state.db_pool,
        state.environment_id,
        selection,
        ring,
        id,
    )
    .await?;
    let mut contact = admin.begin().await?;
    let contact_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *contact)
        .await?;
    sqlx::query("SELECT revision FROM aegaeon.verified_contact_states WHERE environment_id=$1 AND end_user_id=$2 FOR UPDATE").bind(state.environment_id).bind(account.authority.end_user_id()).execute(&mut *contact).await?;
    let (completed, deleted) = tokio::join!(
        verification::complete_change_bound(&state.db_pool, &fresh, Some(&binding), id, &proof),
        async {
            let observed = wait_for_blocker(admin, contact_pid, "verified_contact_states").await;
            if let Err(error) = observed {
                contact.rollback().await.map_err(|e| e.to_string())?;
                return Err(error);
            }
            let producer_pid:i32=sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%verified_contact_states%' LIMIT 1").bind(contact_pid).fetch_one(admin).await.map_err(|e|e.to_string())?;
            let (deleted, released) = tokio::join!(
                state
                    .browser_auth
                    .auth_sessions
                    .try_delete_async(account.sid.clone()),
                async {
                    let observed =
                        wait_for_blocker(admin, producer_pid, "delete_runtime_browser_sessions")
                            .await;
                    contact.commit().await.map_err(|e| e.to_string())?;
                    observed
                }
            );
            released?;
            assert!(deleted?);
            Ok::<_, String>(())
        }
    );
    deleted?;
    assert_eq!(completed?.revision, 1);
    assert!(state
        .browser_auth
        .auth_sessions
        .try_get_async(account.sid.clone())
        .await?
        .is_none());
    let mut current = account;
    current.sid = publish(state, &current.authority).await?;
    let current_binding = super::binding(state, &current).await?;
    assert!(
        verification::inspect_change_bound(&state.db_pool, &fresh, Some(&current_binding), id)
            .await?
            .is_some()
    );

    expired_while_waiting(state, admin, selection, ring).await?;

    // Pending mail cannot open after the original browser has been deleted.
    let id = Uuid::new_v4();
    verification::begin_change_bound(
        &state.db_pool,
        &fresh,
        Some(&current_binding),
        "undelivered@example.test",
        id,
    )
    .await?;
    assert!(
        state
            .browser_auth
            .auth_sessions
            .try_delete_async(current.sid)
            .await?
    );
    assert!(verification::open_browser_test_proof(
        &state.db_pool,
        state.environment_id,
        selection,
        ring,
        id
    )
    .await
    .is_err());
    println!("contact browser races: different session rejected, observed logout-wins and completion-wins locks, receipt from new session, stale-session delivery refused");
    Ok(())
}

async fn expired_while_waiting(
    state: &AppState,
    admin: &PgPool,
    selection: Selection,
    ring: &PrivateKeyRing,
) -> TestResult {
    let account = account(state).await?;
    let binding = binding(state, &account).await?;
    let fresh =
        FreshLocalAuthentication::verify(&state.db_pool, &account.authority, &account.password)
            .await?
            .ok_or("fresh expiry")?;
    let id = Uuid::new_v4();
    verification::begin_change_bound(
        &state.db_pool,
        &fresh,
        Some(&binding),
        "expiry@example.test",
        id,
    )
    .await?;
    let proof = verification::open_browser_test_proof(
        &state.db_pool,
        state.environment_id,
        selection,
        ring,
        id,
    )
    .await?;
    let mut lock = admin.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await?;
    sqlx::query("SELECT revision FROM aegaeon.verified_contact_states WHERE environment_id=$1 AND end_user_id=$2 FOR UPDATE").bind(state.environment_id).bind(account.authority.end_user_id()).execute(&mut *lock).await?;
    let digest = sha256_digest(account.sid.as_bytes());
    sqlx::query("UPDATE aegaeon.runtime_browser_sessions SET expires_at=clock_timestamp()+interval '1 second' WHERE token_digest=$1").bind(digest.as_slice()).execute(admin).await?;
    let (completed, released) = tokio::join!(
        verification::complete_change_bound(&state.db_pool, &fresh, Some(&binding), id, &proof),
        async {
            let observed = wait_for_blocker(admin, pid, "verified_contact_states").await;
            if let Err(error) = observed {
                lock.rollback().await.map_err(|e| e.to_string())?;
                return Err(error);
            }
            let expired=sqlx::query("SELECT pg_sleep(GREATEST(0,extract(epoch FROM expires_at-clock_timestamp()))+0.02) FROM aegaeon.runtime_browser_sessions WHERE token_digest=$1").bind(digest.as_slice()).execute(admin).await;
            lock.commit().await.map_err(|e| e.to_string())?;
            expired.map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        }
    );
    released?;
    assert!(completed.is_err());
    let state: String =
        sqlx::query_scalar("SELECT state FROM aegaeon.contact_verifications WHERE id=$1")
            .bind(id)
            .fetch_one(admin)
            .await?;
    assert_eq!(state, "pending");
    println!("contact browser expiry: actual database session expired during observed lock wait; proof and contact transaction rolled back");
    Ok(())
}
