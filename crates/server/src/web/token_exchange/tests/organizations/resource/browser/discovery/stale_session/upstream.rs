//! Retain the identity provider across a second cutoff at the picker.
use super::*;
use crate::organizations::authentication::OriginalAuthentication;
use crate::web::auth_session::{AuthSessionTimes, AuthenticationOrigin, SessionAuthentication};

async fn provider_session(
    state: &AppState,
    subject: &str,
    connection: Uuid,
    signed: Option<OriginalAuthentication>,
    time: i64,
    observed: i64,
) -> TestResult<String> {
    state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            subject.to_owned(),
            AuthSessionTimes::from_upstream(u64::try_from(observed)?, time)
                .ok_or("session time")?,
            SessionAuthentication {
                origin: AuthenticationOrigin::Upstream {
                    connection_id: connection,
                },
                original: signed,
                ..Default::default()
            },
        )
        .await?
        .ok_or_else(|| "session missing".into())
}

async fn check(f: &Fixture, state: &AppState) -> TestResult {
    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let user = f.users[1];
    let subject = format!("organization-user-{user}");
    let now = i64::try_from(crate::util::now_unix_epoch_secs()?)?;
    let mut fact =
        OriginalAuthentication::fixture(state.environment_id, user, &subject, now - 60, now);
    let connection = sqlx::query_scalar::<_, Uuid>("INSERT INTO aegaeon.connections
        (environment_id,configuration_version_id,connection_identifier,name,issuer_url,client_id,client_auth_method,status)
        SELECT environment_id,configuration_version_id,'picker-provider','Picker provider',$2,$3,'none','ACTIVE'
        FROM aegaeon.active_runtime_environments WHERE environment_id=$1 RETURNING id")
        .bind(state.environment_id).bind(&fact.issuer).bind(&fact.upstream_client_id).fetch_one(&f.pool).await?;
    fact.context.connection_id = connection;
    let mut browser = Browser::default();
    let uri = selector_uri(state, &key)?;
    set_cutoff(f, fact.auth_time).await?;
    let unknown = provider_session(state, &subject, connection, None, fact.auth_time, now).await?;
    scope_errors::authorize_error(state, &unknown, &uri, "login_required").await?;

    let first_sid = provider_session(
        state,
        &subject,
        connection,
        Some(fact.clone()),
        fact.auth_time,
        now,
    )
    .await?;
    browser
        .cookies
        .insert("aegaeon_auth_session".into(), first_sid);
    let first = browser.request(state, &uri, None).await?;
    let location = first.location.ok_or("no provider redirect")?;
    let provider = url::Url::parse(&state.issuer)?.join(&location)?;
    assert_eq!(provider.path(), "/oauth/upstream/picker-provider/authorize");
    let resume = provider
        .query_pairs()
        .find(|(k, _)| k == "return_to")
        .ok_or("resume")?
        .1
        .into_owned();
    let mut upstream = crate::web::upstream_tests::make_auth_request(
        "second-cutoff",
        std::time::Duration::from_secs(60),
    );
    upstream.context = fact.context.clone();
    upstream.return_to = Some(resume.clone());
    upstream.issued_at =
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(u64::try_from(now - 30)?);
    fact.auth_time = now - 10;
    let sid = provider_session(
        state,
        &subject,
        connection,
        Some(fact.clone()),
        fact.auth_time,
        now,
    )
    .await?;
    let mut headers = axum::http::HeaderMap::new();
    let cookies = browser
        .cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    headers.insert(header::COOKIE, cookies.parse()?);
    crate::web::authorize_reauthentication::federated::complete(state, &headers, &upstream, &sid)
        .await
        .map_err(|r| format!("provider completion {}", r.status()))?;
    browser.cookies.insert("aegaeon_auth_session".into(), sid);
    let picker = browser.request(state, &resume, None).await?;
    assert_eq!(picker.status, StatusCode::OK, "{}", picker.body);
    let handle = transaction(&picker.body)?;
    set_cutoff(f, fact.auth_time).await?;
    let form = vec![("transaction", handle), ("decision", "select:0")];
    let again = browser
        .request(state, "/auth/consent", Some(form.clone()))
        .await?;
    assert_eq!(again.status, StatusCode::FOUND, "{}", again.body);
    let next =
        url::Url::parse(&state.issuer)?.join(&again.location.ok_or("second provider redirect")?)?;
    assert_eq!(next.path(), provider.path());
    assert_ne!(next, provider);
    assert!(browser
        .request(state, "/auth/consent", Some(form))
        .await?
        .status
        .is_client_error());
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_organizations_federated_picker_can_require_fresh_sign_in_twice() -> TestResult
{
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = configured_discovery(&f).await?;
    let result = fixture::in_epoch(&state, Box::pin(check(&f, &state))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}
