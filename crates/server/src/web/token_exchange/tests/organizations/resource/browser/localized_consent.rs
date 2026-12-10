use super::*;
use crate::{
    organizations::repository_tests::support_policy,
    web::auth_session::{AuthenticationOrigin, SessionAuthentication},
};

#[tokio::test]
#[ignore = "requires isolated restricted PostgreSQL and Redis"]
async fn shared_redis_organizations_consent_describes_only_issuer_management_privileges(
) -> TestResult {
    let f = Fixture::with_identifier(IDENTIFIER).await?;
    let state = configured(&f).await?;
    let result = fixture::in_epoch(&state, Box::pin(management_privileges(&f, &state))).await;
    fixture::finish(&state).await?;
    f.cleanup(result).await
}

async fn management_privileges(f: &Fixture, state: &AppState) -> TestResult {
    let own = crate::resource_audience::organizations(&state.issuer);
    let keys = [
        PRIVILEGE,
        "organization.members.read",
        "organization.members.manage",
        "documents.read",
    ];
    let mut tx = f.pool.begin().await?;
    crate::organizations::repository::lock_domain(&mut tx, f.organization.scope).await?;
    sqlx::query("UPDATE aegaeon.organization_client_bindings SET targets=$1,revision=revision+1 WHERE environment_id=$2 AND client_identifier=$3")
        .bind(json!([{"audience":own,"privileges":keys},{"audience":"management-api","privileges":keys}]))
        .bind(state.environment_id).bind(OWNER).execute(&mut *tx).await?;
    sqlx::query("UPDATE aegaeon.organization_role_definitions SET privileges=$1,version=version+1 WHERE environment_id=$2 AND role_key='reader'")
        .bind(json!(keys)).bind(state.environment_id).execute(&mut *tx).await?;
    tx.commit().await?;
    let sid = session(state, format!("organization-user-{}", f.users[1])).await?;
    let key = aegaeon_crypto::signing::Ed25519SigningKey::generate()?;
    for (audience, management, described) in [
        (own.as_str(), true, true),
        ("management-api", true, false),
        (own.as_str(), false, false),
    ] {
        let changed = sqlx::query("UPDATE aegaeon.authorization_domain_targets SET management=$1 WHERE environment_id=$2 AND domain_id=$3 AND audience=$4")
            .bind(management).bind(state.environment_id).bind(f.organization.scope.domain_id).bind(audience).execute(&f.pool).await?;
        assert_eq!(changed.rows_affected(), 1);
        let uri = authorize_selection_at(
            state,
            &key,
            audience,
            json!({"identifier": IDENTIFIER, "privileges": keys}),
        )?;
        for (locale, descriptions) in [
            (
                "en",
                [
                    "Read the organization and account identifiers",
                    "View this organization’s members",
                    "Change membership status and roles",
                    "Issue, view, or revoke invitations",
                ],
            ),
            (
                "ja",
                [
                    "組織とアカウントの識別子",
                    "この組織のメンバー一覧",
                    "メンバーの参加状態と役割を変更",
                    "招待を発行し、内容を確認したり取り消したり",
                ],
            ),
        ] {
            let (status, html) = page_in_language(state, &sid, &uri, None, Some(locale)).await?;
            assert_eq!(status, StatusCode::OK, "{html}");
            let before_decision = html
                .split_once("<form method=\"post\" action=\"/auth/consent\">")
                .ok_or("consent form missing")?
                .0;
            assert!(before_decision.contains(IDENTIFIER));
            for key in keys {
                assert!(before_decision.contains(&format!("<code>{key}</code>")));
            }
            assert!(before_decision.contains("<code>documents.read</code></bdi></li>"));
            for copy in descriptions {
                assert_eq!(
                    before_decision.contains(copy),
                    described,
                    "{audience}: {copy}"
                );
            }
            let fields = [("transaction", transaction(&html)?), ("decision", "deny")];
            let (status, result) = page(state, &sid, "/auth/consent", Some(&fields)).await?;
            assert_eq!(status, StatusCode::OK);
            assert!(result.contains("error=access_denied"));
        }
    }
    Ok(())
}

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
            "別の手続きで有効になり、利用は監査の対象",
            "最初の認証から最長5分",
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
