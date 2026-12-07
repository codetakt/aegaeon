use super::fixture::*;
use crate::web::{logout_confirmation::storage, test_support::TestResult};
use axum::http::{header, Method, StatusCode};
use serde_json::json;
use std::time::Duration;

fn signed(f: &Fixture, subject: &str, sid: &str, exp: i64) -> TestResult<String> {
    Fixture::sign_claims(&json!({
        "iss": f.state.issuer.as_str(), "aud": CLIENT, "sub": subject, "sid": sid,
        "iat": exp - 60, "exp": exp, "unrelated_mapped_claim": "synthetic-mapped-value"
    }))
}

async fn begin(f: &Fixture, session: &Session, token: &str) -> TestResult<Transaction> {
    f.start(
        Method::POST,
        &[
            ("id_token_hint", token),
            ("post_logout_redirect_uri", REDIRECT),
            ("state", "opaque +& value"),
        ],
        Some(&session.id),
    )
    .await
}

pub(super) async fn hint_expiry(f: &Fixture) -> TestResult {
    let a = f.session("minimal-logout-one", None).await?;
    let b = f.session("minimal-logout-two", None).await?;
    let now = crate::util::now_unix_epoch_secs_i64()?;
    // The entry verifier includes the last second of its 60-second leeway.
    let last_valid = now + 10;
    let hint = signed(f, "minimal-logout-one", &a.oidc, last_valid - 60)?;
    let first = begin(f, &a, &hint).await?;
    let other_hint = signed(f, "minimal-logout-two", &b.oidc, last_valid - 60)?;
    let second = begin(f, &b, &other_hint).await?;
    assert_eq!(
        second.show(&f.state, Some(&b.id)).await?.status,
        StatusCode::OK
    );
    assert!(crate::util::now_unix_epoch_secs_i64()? <= last_valid);
    let raw: String = sqlx::query_scalar(
        "SELECT row_to_json(l)::text FROM aegaeon.logout_confirmations l WHERE token_sha256=$1",
    )
    .bind(storage::digest(&first.token))
    .fetch_one(&f.state.db_pool)
    .await?;
    let stored: serde_json::Value = serde_json::from_str(&raw)?;
    assert_eq!(
        stored.get("request_snapshot"),
        Some(&serde_json::Value::Null)
    );
    for excluded in [
        &hint[..],
        "unrelated_mapped_claim",
        "synthetic-mapped-value",
        "opaque +& value",
        "minimal-logout-one",
    ] {
        assert!(!raw.contains(excluded));
    }
    let secret = first
        .cookie
        .split_once('=')
        .ok_or("missing browser binding")?
        .1;
    let pending = storage::load(&f.state, &first.token, secret)
        .await
        .map_err(|r| format!("load {}", r.status()))?;
    assert!(pending.query.hint_verified);
    assert!((now..=last_valid).contains(&pending.query.verified_at));
    assert_eq!(pending.query.client_id(), Some(CLIENT));
    assert_eq!(pending.query.state.as_deref(), Some("opaque +& value"));
    while crate::util::now_unix_epoch_secs_i64()? <= last_valid {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let stale = send(
        &f.state,
        Method::POST,
        "/logout",
        None,
        None,
        &serde_urlencoded::to_string([("id_token_hint", hint.as_str())])?,
    )
    .await?;
    assert_eq!(stale.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        first.show(&f.state, Some(&a.id)).await?.status,
        StatusCode::OK
    );
    assert_eq!(
        first.choose(&f.state, Some(&a.id), "cancel").await?.status,
        StatusCode::OK
    );
    f.intact(&a).await?;
    let completed = second.choose(&f.state, Some(&b.id), "confirm").await?;
    assert_eq!(completed.status, StatusCode::SEE_OTHER);
    let target = url::Url::parse(completed.headers[header::LOCATION].to_str()?)?;
    assert!(target
        .query_pairs()
        .any(|(k, v)| k == "state" && v == "opaque +& value"));
    f.ended(&b).await?;
    assert_eq!(
        second
            .choose(&f.state, Some(&b.id), "confirm")
            .await?
            .status,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

pub(super) async fn registration_replacement(f: &Fixture) -> TestResult {
    let session = f.session("original-logout-registration", None).await?;
    let request = f
        .start(
            Method::GET,
            &[
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", REDIRECT),
            ],
            Some(&session.id),
        )
        .await?;
    assert_eq!(
        request.show(&f.state, Some(&session.id)).await?.status,
        StatusCode::OK
    );
    let host = crate::web::issuer_host_from_url(&f.state.issuer).ok_or("missing issuer host")?;
    let old = crate::dcr_persistence::load_dynamic_registration_by_token(
        &f.state.db_pool,
        &host,
        CLIENT,
        &format!("logout-registration-{CLIENT}"),
    )
    .await?
    .ok_or("missing registered client")?;
    crate::dcr_persistence::delete_dynamic_registration(&f.state.db_pool, &old, "logout-test")
        .await?;
    let mut replacement = crate::web::test_support::sample_registered_client(CLIENT);
    replacement.post_logout_redirect_uris = vec![REDIRECT.into()];
    crate::dcr_persistence::create_dynamic_registration(
        &f.state.db_pool,
        &host,
        &replacement,
        &["code".into()],
        "replacement-logout-registration",
        "logout-test",
    )
    .await?;
    assert_eq!(
        request.show(&f.state, Some(&session.id)).await?.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request
            .choose(&f.state, Some(&session.id), "confirm")
            .await?
            .status,
        StatusCode::BAD_REQUEST
    );
    f.intact(&session).await
}
