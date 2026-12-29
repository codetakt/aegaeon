//! Approval lifetime and organization authority changes across separate issuer readers.
use super::*;

#[derive(Clone, Copy)]
enum Change {
    Expiry,
    Credential(GrantKind),
    WithdrawDuringRefresh,
    DomainIncarnation,
    MembershipIncarnation,
}

impl Change {
    fn kind(self) -> GrantKind {
        match self {
            Self::Expiry => GrantKind::OidcOffline,
            Self::Credential(kind) => kind,
            Self::WithdrawDuringRefresh | Self::DomainIncarnation | Self::MembershipIncarnation => {
                GrantKind::OrganizationOffline
            }
        }
    }

    async fn apply(
        self,
        f: &Fixture,
        state: &AppState,
        key: &Ed25519KeyData,
        approval: uuid::Uuid,
        root: &str,
    ) -> TestResult {
        let env = f.env.environment_id;
        let changed = match self {
            Self::WithdrawDuringRefresh => {
                return withdraw_while_refresh_waits(f, state, key, approval, root).await
            }
            Self::Expiry => {
                // Wait for the deadline originally issued by the configured policy.
                sqlx::query("SELECT pg_sleep(greatest(0,extract(epoch FROM (expires_at-clock_timestamp())))::double precision)
                             FROM aegaeon.remembered_consents WHERE environment_id=$1 AND id=$2 AND revoked_at IS NULL")
                    .bind(env).bind(approval).fetch_one(&f.pool).await?;
                return Ok(());
            }
            Self::Credential(_) => {
                let replacement =
                    crate::local_credentials::hash_password(&uuid::Uuid::new_v4().to_string())?;
                sqlx::query("UPDATE aegaeon.end_user_password_credentials SET id=gen_random_uuid(),security_revision=security_revision+1,password_hash=$1 WHERE end_user_id=$2")
                    .bind(replacement).bind(f.users[1]).execute(&f.pool).await?
            }
            Self::DomainIncarnation | Self::MembershipIncarnation => {
                // Model an authority replacement independently of IDs and revisions.
                // Only the fixture administrator can write these protected fields.
                let admin = crate::web::test_support::test_admin_pool(&f.pool).await?;
                let result = if matches!(self, Self::DomainIncarnation) {
                    sqlx::query("UPDATE aegaeon.authorization_domains SET authority_incarnation=gen_random_uuid()
                                 WHERE environment_id=$1 AND id=$2 AND enabled AND import_operation_id IS NULL")
                        .bind(env).bind(f.organization.scope.domain_id).execute(&admin).await
                } else {
                    sqlx::query("UPDATE aegaeon.organization_memberships SET incarnation=gen_random_uuid()
                                 WHERE environment_id=$1 AND domain_id=$2 AND end_user_id=$3 AND state='active'")
                        .bind(env).bind(f.organization.scope.domain_id).bind(f.users[1]).execute(&admin).await
                };
                admin.close().await;
                result?
            }
        };
        assert_eq!(changed.rows_affected(), 1);
        Ok(())
    }
}

pub(super) async fn withdraw_while_refresh_waits(
    f: &Fixture,
    state: &AppState,
    key: &Ed25519KeyData,
    approval: uuid::Uuid,
    root: &str,
) -> TestResult {
    let mut writer = f.pool.begin().await?;
    assert!(
        crate::remembered_consent::revoke(&mut writer, state.environment_id, f.users[1], approval)
            .await?
    );
    let (response, commit) = tokio::join!(refresh(state, key, root), async {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity
                    WHERE datname=current_database() AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))")
                    .fetch_one(&mut *writer).await?;
                if waiting {
                    return Ok::<_, sqlx::Error>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await??;
        writer.commit().await?;
        TestResult::Ok(())
    });
    commit?;
    let (status, body) = response?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_grant");
    assert!(body.get("access_token").is_none() && body.get("refresh_token").is_none());
    Ok(())
}

async fn exercise(f: &Fixture, state: &AppState, change: Change) -> TestResult {
    let kind = change.kind();
    let scope = scopes(kind);
    let key = Ed25519SigningKey::generate()?;
    let (subject, password) = local_account(f).await?;
    let mut browser = Browser::default();
    let req = push(state, &key, kind, None, scope).await?;
    let form = signin(state, &mut browser, &req, &subject, &password).await?;
    let result = browser
        .request(
            state,
            "/auth/consent",
            Some(vec![
                ("transaction", transaction(&form.body)?),
                ("decision", "approve"),
                ("remember", "yes"),
            ]),
        )
        .await?;
    let (status, tokens) = redeem(state, &key, &req, &issued_code(&result, &state.issuer)?).await?;
    assert_eq!(status, StatusCode::OK);
    let access = tokens["access_token"].as_str().ok_or("access token")?;
    let refresh_token = tokens["refresh_token"].as_str().ok_or("refresh token")?;
    let dep = state
        .tokens
        .store
        .try_get_bearer_meta(access)?
        .and_then(|m| m.offline_dependency)
        .ok_or("issued token has no offline dependency")?;
    let approval = dep
        .approval_id
        .ok_or("issued token has no saved approval")?;
    let deadline: i64 = sqlx::query_scalar(
        "SELECT floor(extract(epoch FROM expires_at))::bigint
        FROM aegaeon.remembered_consents WHERE environment_id=$1 AND id=$2",
    )
    .bind(state.environment_id)
    .bind(approval)
    .fetch_one(&f.pool)
    .await?;
    assert_eq!(
        dep.expires_at, deadline,
        "the saved approval caps the root lifetime"
    );

    // Open fresh session, PAR and token-store handles against the same primaries.
    let mut reader = state.clone();
    connect_shared_stores(&mut reader).await?;
    let pending = push(&reader, &key, kind, Some("none"), scope).await?;
    let pending_code = browser.request(&reader, &pending.uri, None).await?;
    let pending_code = issued_code(&pending_code, &reader.issuer)?;
    let audience = crate::resource_audience::organizations(&reader.issuer);
    let child = match kind {
        GrantKind::OrganizationOffline => {
            let (status, response) = exchange(&reader, &key, access, &audience).await?;
            assert_eq!(status, StatusCode::OK);
            Some(
                response["access_token"]
                    .as_str()
                    .ok_or("organization token")?
                    .to_owned(),
            )
        }
        GrantKind::OidcOffline => {
            assert_eq!(
                userinfo(&reader, &key, access, Method::GET).await?.0,
                StatusCode::OK
            );
            None
        }
    };
    change
        .apply(f, &reader, &key, approval, refresh_token)
        .await?;
    assert!(redeem(&reader, &key, &pending, &pending_code)
        .await?
        .0
        .is_client_error());
    assert!(refresh(&reader, &key, refresh_token)
        .await?
        .0
        .is_client_error());
    if let Some(child) = child {
        assert!(exchange(&reader, &key, access, &audience)
            .await?
            .0
            .is_client_error());
        assert_eq!(
            context(&reader, &key, &child).await?,
            StatusCode::UNAUTHORIZED
        );
        inspect(&reader, &child, RS, false).await?;
    } else {
        for method in [Method::GET, Method::POST] {
            assert_eq!(
                userinfo(&reader, &key, access, method).await?.0,
                StatusCode::UNAUTHORIZED
            );
        }
    }
    let next = push(&reader, &key, kind, Some("none"), scope).await?;
    let sid = browser
        .cookies
        .get("aegaeon_auth_session")
        .ok_or("browser session")?;
    let expected = if matches!(change, Change::Credential(_)) {
        "login_required"
    } else {
        "consent_required"
    };
    super::super::scope_errors::authorize_error(&reader, sid, &next.uri, expected).await?;
    if matches!(change, Change::Credential(GrantKind::OrganizationOffline)) {
        let details = json!([{"type": TYPE, "locations":[audience],
            "privileges":[PRIVILEGE],"selection":"interactive"}])
        .to_string();
        let next = push_with_details(&reader, &key, Some("none"), scope, Some(&details)).await?;
        super::super::scope_errors::authorize_error(&reader, sid, &next.uri, "login_required")
            .await?;
    }
    Ok(())
}

async fn run_change(change: Change) -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let lifetime = if matches!(change, Change::Expiry) {
        20
    } else {
        300
    };
    let state = prepare(&f, change.kind(), lifetime).await?;
    let result = fixture::in_epoch(&state, Box::pin(exercise(&f, &state, change))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_expires_across_issuer_readers() -> TestResult {
    run_change(Change::Expiry).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_rechecks_domain_incarnation() -> TestResult {
    run_change(Change::DomainIncarnation).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_rechecks_membership_incarnation() -> TestResult {
    run_change(Change::MembershipIncarnation).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_requires_login_after_an_oidc_password_change() -> TestResult {
    run_change(Change::Credential(GrantKind::OidcOffline)).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_requires_login_before_organization_selection() -> TestResult {
    run_change(Change::Credential(GrantKind::OrganizationOffline)).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with a managed confidential client"]
async fn shared_redis_offline_consent_withdrawal_serializes_with_refresh_publication() -> TestResult
{
    run_change(Change::WithdrawDuringRefresh).await
}
