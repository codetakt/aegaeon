use super::*;
use crate::{
    organizations::repository_tests::support_policy,
    web::auth_session::{AuthenticationOrigin, SessionAuthentication},
};

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_organizations_consent_localizes_administrative_access() -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = configured(&f).await?;
    let result = fixture::in_epoch(&state, Box::pin(exercise(&f, &state))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

async fn exercise(f: &Fixture, state: &AppState) -> TestResult {
    let (mut policy, mut evidence) = support_policy::evidence(f).await?;
    let now = crate::util::now_unix_epoch_secs()?;
    evidence.auth_time = i64::try_from(now)? - 10;
    evidence.observed_at = i64::try_from(now)?;
    policy.entitlements[0].audience = format!("{}/organizations", state.issuer);
    support_policy::configure(f, "support", 1, Some(policy)).await?;
    let times = crate::web::AuthSessionTimes::from_upstream(now, evidence.auth_time)
        .ok_or("original authentication time")?;
    let sid = state
        .browser_auth
        .auth_sessions
        .try_create_bound_async(
            evidence.subject.clone(),
            times,
            SessionAuthentication {
                origin: AuthenticationOrigin::Upstream {
                    connection_id: evidence.context.connection_id,
                },
                original: Some(evidence),
                ..Default::default()
            },
        )
        .await?
        .ok_or("authenticated support session")?;
    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    let uri = authorize_selection(
        state,
        &key,
        json!({
            "identifier": IDENTIFIER, "privileges": [PRIVILEGE], "administrative_access": true
        }),
    )?;

    for (locale, heading, notice, duration) in [
        (
            "en",
            "Organization access",
            "separately activated, audited support grant",
            "at most five minutes after the original authentication",
        ),
        (
            "ja",
            "組織へのアクセス",
            "別途有効化され監査されるサポート用の付与",
            "元の認証から最長5分",
        ),
    ] {
        let (status, html) = page_in_language(state, &sid, &uri, None, Some(locale)).await?;
        assert_eq!(status, StatusCode::OK, "{html}");
        for expected in [
            format!("<html lang=\"{locale}\">").as_str(),
            heading,
            notice,
            duration,
            OWNER,
            IDENTIFIER,
            PRIVILEGE,
            "name=\"decision\" value=\"approve\"",
            "name=\"decision\" value=\"deny\"",
        ] {
            assert!(
                html.contains(expected),
                "missing {expected} on {locale} form"
            );
        }
        let fields = [("transaction", transaction(&html)?), ("decision", "deny")];
        let (status, result) = page(state, &sid, "/auth/consent", Some(&fields)).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(result.contains("error=access_denied"));
        assert!(code(&result, &state.issuer).is_err());
    }
    Ok(())
}
