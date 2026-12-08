//! Mounted issuer and withdrawal requests share real transaction locks on both token stores.
use super::*;
use crate::offline_consent::publication_probe::{Phase, PAUSE};
use crate::web::authorization_consent_tests::reauthentication::field;
use std::time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Withdraw {
    User,
    Operator,
}

#[derive(Clone, Copy)]
enum Issuance {
    CodeExchange,
    Refresh,
}

async fn operator_session(f: &Fixture, state: &mut AppState) -> TestResult<String> {
    let management = crate::web::test_support::test_management_pool(&f.pool).await?;
    let administrator = Uuid::new_v4();
    sqlx::query("INSERT INTO aegaeon.administrators(id,email,password_hash,kind,status) VALUES($1,$2,'unused','HUMAN','ACTIVE')")
        .bind(administrator).bind(format!("{administrator}@example.test")).execute(&management).await?;
    sqlx::query(
        "INSERT INTO aegaeon.team_memberships(team_id,administrator_id,role) VALUES($1,$2,'OWNER')",
    )
    .bind(f.env.team_id)
    .bind(administrator)
    .execute(&management)
    .await?;
    state.management.database = Some(management);
    Arc::make_mut(&mut state.management.cfg).allowed_origins =
        vec!["https://admin.example.com".into()];
    state
        .management
        .human_session_for_test(administrator, crate::util::now_unix_epoch_secs()?)
        .ok_or_else(|| "missing operator session".into())
}

fn withdrawal_request(
    f: &Fixture,
    state: &AppState,
    sid: &str,
    dep: &crate::offline_consent::Dependency,
) -> TestResult<Request<Body>> {
    let policy = &dep.binding;
    let uri = format!(
        "/api/v1/teams/{}/environments/{}/clients/{}/offline-consent-policies",
        f.env.team_id, state.environment_id, policy.registration.registration_id
    );
    let payload = json!({"baseConfigurationVersionId":policy.registration.configuration_id,
        "target":policy.target, "expectedPolicyRevision":policy.policy_revision,
        "change":{"action":"withdraw","policyId":policy.policy_id}});
    Ok(Request::put(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "https://admin.example.com")
        .header(
            header::COOKIE,
            format!("aegaeon_admin_session={sid}; csrf_token=withdrawal-test"),
        )
        .header("x-csrf-token", "withdrawal-test")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12000))))
        .body(Body::from(serde_json::to_vec(&payload)?))?)
}

struct Issued {
    browser: Browser,
    key: Ed25519KeyData,
    root: String,
    dependency: Box<crate::offline_consent::Dependency>,
}

fn versioned_record<T: serde::Serialize + serde::de::DeserializeOwned>(record: &T) -> TestResult {
    #[derive(serde::Deserialize)]
    struct Legacy {
        #[serde(
            rename = "local_authentication",
            deserialize_with = "crate::local_credentials::LocalCredentialAuthority::deserialize_dependency"
        )]
        _local: Option<crate::local_credentials::LocalCredentialAuthority>,
    }
    let wire = serde_json::to_value(record)?;
    assert!(wire["local_authentication"]["offline_v1"].is_object());
    assert!(serde_json::from_value::<Legacy>(wire.clone()).is_err());
    let roundtrip: T = serde_json::from_value(wire.clone())?;
    assert!(serde_json::to_value(roundtrip)? == wire);
    Ok(())
}

async fn issue(f: &Fixture, state: &AppState) -> TestResult<Issued> {
    let key = Ed25519SigningKey::generate()?;
    let kind = GrantKind::OidcOffline;
    let (subject, password) = local_account(f).await?;
    let mut browser = Browser::default();
    let req = push(state, &key, kind, None, scopes(kind)).await?;
    let form = signin(state, &mut browser, &req, &subject, &password).await?;
    approve(state, browser, key, &req, &form).await
}

async fn approve(
    state: &AppState,
    mut browser: Browser,
    key: Ed25519KeyData,
    req: &Pushed,
    form: &Page,
) -> TestResult<Issued> {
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
    let code = issued_code(&result, &state.issuer)?;
    versioned_record(
        &state
            .tokens
            .issuer
            .code_store
            .try_get_code_async(code.clone())
            .await?
            .ok_or("code")?,
    )?;
    let (status, tokens) = redeem(state, &key, req, &code).await?;
    assert_eq!(status, StatusCode::OK, "{}", tokens["error"]);
    let root = tokens["refresh_token"].as_str().ok_or("root")?.to_owned();
    let access = tokens["access_token"].as_str().ok_or("access")?;
    let meta = state
        .tokens
        .store
        .try_get_bearer_meta_async(access.to_owned())
        .await?
        .ok_or("metadata")?;
    versioned_record(&meta)?;
    versioned_record(
        &state
            .tokens
            .store
            .try_get_refresh_token_async(root.clone())
            .await?
            .ok_or("refresh metadata")?,
    )?;
    Ok(Issued {
        browser,
        key,
        root,
        dependency: meta.offline_dependency.ok_or("missing dependency")?,
    })
}

async fn wait_for_blocked(pool: &sqlx::PgPool, pid: i32) -> TestResult {
    let blocked_by = "SELECT EXISTS(SELECT FROM pg_stat_activity
                      WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))";
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(blocked_by)
                .bind(pid)
                .fetch_one(pool)
                .await?;
            if blocked {
                return Ok::<(), sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    Ok(())
}

async fn race(
    f: &Fixture,
    state: &AppState,
    mut issued: Issued,
    operator: &str,
    who: Withdraw,
    first: Phase,
    issuance: Issuance,
) -> TestResult {
    let grant = match issuance {
        Issuance::Refresh => None,
        Issuance::CodeExchange => {
            let kind = GrantKind::OidcOffline;
            let request = push(state, &issued.key, kind, Some("none"), scopes(kind)).await?;
            let page = issued.browser.request(state, &request.uri, None).await?;
            Some((request, issued_code(&page, &state.issuer)?))
        }
    };
    let (held, observed) = watch::channel(None);
    let (release, resumed) = watch::channel(false);
    let policy_request = withdrawal_request(f, state, operator, &issued.dependency)?;
    let path = format!(
        "/auth/permissions/{}",
        issued.dependency.approval_id.ok_or("approval")?
    );
    let page = issued.browser.request(state, &path, None).await?;
    assert_eq!(page.status, StatusCode::OK);
    let form = vec![
        ("csrf_token", field(&page.body, "csrf_token")?),
        ("confirmation", field(&page.body, "confirmation")?),
    ];
    let reader = observed.clone();
    let writer = observed.clone();
    let management = crate::web::build_router(state.clone());
    let probe = (first, held, resumed);
    let writer_probe = probe.clone();
    let withdrawal = async {
        if first == Phase::Publication {
            wait_pid(writer).await?;
        }
        match who {
            Withdraw::Operator => {
                // Management requests have their own admission context.
                let reply = tokio::spawn(PAUSE.scope(writer_probe, async move {
                    management.oneshot(policy_request).await
                }))
                .await??;
                Ok::<_, Box<dyn std::error::Error>>(reply.status())
            }
            Withdraw::User => {
                let form = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
                Ok(PAUSE
                    .scope(
                        writer_probe,
                        issued.browser.request(state, &path, Some(form)),
                    )
                    .await?
                    .status)
            }
        }
    };
    let publication = async {
        if first == Phase::Withdrawal {
            wait_pid(reader).await?;
        }
        PAUSE
            .scope(probe, async {
                match grant {
                    Some((request, code)) => redeem(state, &issued.key, &request, &code).await,
                    None => refresh(state, &issued.key, &issued.root).await,
                }
            })
            .await
    };
    let check = async {
        let pid = wait_pid(observed).await?;
        let blocked = wait_for_blocked(&f.pool, pid).await;
        release.send_replace(true);
        blocked
    };
    let (published, withdrawn, observed) = tokio::join!(publication, withdrawal, check);
    observed?;
    assert_eq!(withdrawn?, StatusCode::OK);
    let (status, body) = published?;
    if first == Phase::Publication {
        assert_eq!(status, StatusCode::OK, "{}", body["error"]);
        let successor = body["refresh_token"].as_str().ok_or("successor")?;
        assert_eq!(
            refresh(state, &issued.key, successor).await?.1["error"],
            "invalid_grant"
        );
        let access = body["access_token"].as_str().ok_or("access")?;
        assert_eq!(
            userinfo(state, &issued.key, access, Method::GET).await?.0,
            StatusCode::UNAUTHORIZED
        );
    } else {
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        assert!(body.get("refresh_token").is_none() && body.get("access_token").is_none());
    }
    Ok(())
}

async fn wait_pid(mut observed: watch::Receiver<Option<i32>>) -> TestResult<i32> {
    let pid =
        *tokio::time::timeout(Duration::from_secs(6), observed.wait_for(Option::is_some)).await??;
    pid.ok_or_else(|| "missing publication backend".into())
}

async fn scenario(postgres: bool, who: Withdraw, first: Phase, issuance: Issuance) -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let mut state = prepare(&f, GrantKind::OidcOffline, 300).await?;
    let operator = operator_session(&f, &mut state).await?;
    if postgres {
        crate::web::test_support::use_postgres_grants(&mut state, true).await?;
    }
    let result = fixture::in_epoch(
        &state,
        Box::pin(async {
            let issued = issue(&f, &state).await?;
            race(&f, &state, issued, &operator, who, first, issuance).await
        }),
    )
    .await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with real issuer and user withdrawal routes"]
async fn shared_redis_offline_publication_serializes_with_user_http_withdrawal() -> TestResult {
    for postgres in [false, true] {
        for first in [Phase::Publication, Phase::Withdrawal] {
            for issuance in [Issuance::CodeExchange, Issuance::Refresh] {
                scenario(postgres, Withdraw::User, first, issuance).await?;
            }
        }
    }
    Ok(())
}
#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with real issuer and operator policy routes"]
async fn shared_redis_offline_publication_serializes_with_operator_http_withdrawal() -> TestResult {
    for postgres in [false, true] {
        for first in [Phase::Publication, Phase::Withdrawal] {
            for issuance in [Issuance::CodeExchange, Issuance::Refresh] {
                scenario(postgres, Withdraw::Operator, first, issuance).await?;
            }
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "uses an isolated PostgreSQL guard and Redis token store"]
async fn shared_redis_offline_publication_requires_live_guard_before_returning_tokens() -> TestResult
{
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = prepare(&f, GrantKind::OidcOffline, 300).await?;
    // Establish the browser grant before the fault. The issuer request below
    // has its own admission lifetime, as it does for an ordinary OIDC client.
    let issued = fixture::in_epoch(&state, Box::pin(issue(&f, &state))).await?;
    let result = async {
        let (held, observed) = watch::channel(None);
        let (release, resumed) = watch::channel(false);
        let response = PAUSE.scope(
            (Phase::BeforeExternalReply, held, resumed),
            refresh(&state, &issued.key, &issued.root),
        );
        let disconnect = async {
            let pid = wait_pid(observed).await?;
            let closed: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1,1000)")
                .bind(pid)
                .fetch_one(&f.pool)
                .await?;
            release.send_replace(true);
            assert!(closed);
            TestResult::Ok(())
        };
        let (response, disconnected) = tokio::join!(response, disconnect);
        disconnected?;
        let (status, body) = response?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "temporarily_unavailable");
        assert!(body.get("access_token").is_none() && body.get("refresh_token").is_none());
        Ok(())
    }
    .await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

#[tokio::test]
#[ignore = "uses PostgreSQL and Redis with an independently linked federated browser session"]
async fn shared_redis_offline_federated_root_tracks_its_connection_and_account_link() -> TestResult
{
    use crate::web::auth_session::{AuthSessionTimes, AuthenticationOrigin, SessionAuthentication};
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = prepare(&f, GrantKind::OidcOffline, 300).await?;
    let (_, mut facts) =
        crate::organizations::repository_tests::support_policy::evidence(&f).await?;
    let now = i64::try_from(crate::util::now_unix_epoch_secs()?)?;
    facts.auth_time = now - 1;
    facts.observed_at = now;
    let connection = facts.context.connection_id;
    let link = facts.account_link_id;
    let sid = state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            facts.subject.clone(),
            AuthSessionTimes::from_upstream(u64::try_from(now)?, facts.auth_time)
                .ok_or("session time")?,
            SessionAuthentication {
                origin: AuthenticationOrigin::Upstream {
                    connection_id: connection,
                },
                original: Some(facts),
                ..Default::default()
            },
        )
        .await?
        .ok_or("federated browser")?;
    let result = fixture::in_epoch(
        &state,
        Box::pin(async {
            let key = Ed25519SigningKey::generate()?;
            let kind = GrantKind::OidcOffline;
            let req = push(&state, &key, kind, None, scopes(kind)).await?;
            let mut browser = Browser::default();
            browser.cookies.insert("aegaeon_auth_session".into(), sid);
            let form = browser.request(&state, &req.uri, None).await?;
            let issued = approve(&state, browser, key, &req, &form).await?;
            assert!(matches!(
                issued.dependency.origin,
                crate::offline_consent::Origin::Upstream(_)
            ));
            let (status, rotated) = refresh(&state, &issued.key, &issued.root).await?;
            assert_eq!(status, StatusCode::OK);
            let root = rotated["refresh_token"].as_str().ok_or("root")?;
            let access = rotated["access_token"].as_str().ok_or("access")?;
            assert_eq!(
                userinfo(&state, &issued.key, access, Method::GET).await?.0,
                StatusCode::OK
            );
            let (status, denied) = issuer_resource(
                &state,
                &issued.key,
                access,
                Method::POST,
                "/oauth/upstream/refresh",
            )
            .await?;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(denied["error"], "invalid_token");
            assert!(denied["error_description"].as_str().is_some_and(
                |text| text.contains("offline permission does not cover upstream refresh")
            ));
            sqlx::query("UPDATE aegaeon.connections SET status='DISABLED' WHERE id=$1")
                .bind(connection)
                .execute(&f.pool)
                .await?;
            assert_eq!(
                userinfo(&state, &issued.key, access, Method::GET).await?.0,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                refresh(&state, &issued.key, root).await?.1["error"],
                "invalid_grant"
            );
            sqlx::query("UPDATE aegaeon.connections SET status='ACTIVE' WHERE id=$1")
                .bind(connection)
                .execute(&f.pool)
                .await?;
            sqlx::query("DELETE FROM aegaeon.account_links WHERE id=$1")
                .bind(link)
                .execute(&f.pool)
                .await?;
            assert_eq!(
                userinfo(&state, &issued.key, access, Method::POST).await?.0,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                refresh(&state, &issued.key, root).await?.1["error"],
                "invalid_grant"
            );
            Ok(())
        }),
    )
    .await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}
