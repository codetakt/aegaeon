use super::*;
use crate::web::authorization_transactions::{begin, Kind};

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_authorization_transactions_fix_snapshot_isolation() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("PostgreSQL test URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        // An operator may change the database default. Admission must still
        // count a fresh snapshot after acquiring its environment lock.
        let strict = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query("SET default_transaction_isolation='repeatable read'")
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(pool.connect_options().as_ref().clone())
            .await?;
        let inherited: String = sqlx::query_scalar("SHOW default_transaction_isolation")
            .fetch_one(&strict)
            .await?;
        assert_eq!(inherited, "repeatable read");
        let mut tx = begin(
            &strict,
            env.environment_id,
            Kind::Login,
            "/authorize",
            &serde_json::json!({}),
        )
        .await
        .map_err(|r| format!("admission failed: {}", r.status()))?;
        let actual: String = sqlx::query_scalar("SHOW transaction_isolation")
            .fetch_one(&mut *tx)
            .await?;
        tx.rollback().await?;
        strict.close().await;
        assert_eq!(
            actual, "read committed",
            "counts require a fresh post-lock snapshot"
        );
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_authorization_transactions_enforce_serialized_byte_limits() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("PostgreSQL test URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let uri = "é".repeat(16_384);
        let snapshot = Value::String("\n".repeat(32_767));
        assert_eq!(uri.len(), 32_768);
        assert_eq!(serde_json::to_vec(&snapshot)?.len(), 65_536);
        for kind in [Kind::Login, Kind::Consent] {
            let tx = begin(&pool, env.environment_id, kind, &uri, &snapshot)
                .await
                .map_err(|r| format!("boundary rejected: {}", r.status()))?;
            tx.rollback().await?;
            for (uri, snapshot) in [
                (format!("{uri}a"), snapshot.clone()),
                (uri.clone(), Value::String("\n".repeat(32_768))),
            ] {
                let response = begin(&pool, env.environment_id, kind, &uri, &snapshot)
                    .await
                    .expect_err("oversized persisted payload must be rejected");
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
        }
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_authorization_transactions_lock_deadline_is_recoverable() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("PostgreSQL test URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let snapshot = serde_json::json!({});
        let owner = begin(
            &pool,
            env.environment_id,
            Kind::Login,
            "/authorize",
            &snapshot,
        )
        .await
        .map_err(|r| format!("owner rejected: {}", r.status()))?;
        let response = begin(
            &pool,
            env.environment_id,
            Kind::Login,
            "/authorize",
            &snapshot,
        )
        .await
        .expect_err("an unreleased same-kind lock must eventually reach its deadline");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        owner.rollback().await?;
        let recovered = begin(
            &pool,
            env.environment_id,
            Kind::Login,
            "/authorize",
            &snapshot,
        )
        .await
        .map_err(|r| format!("lock did not recover: {}", r.status()))?;
        recovered.rollback().await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegaeon.authorization_logins WHERE environment_id=$1",
        )
        .bind(env.environment_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(count, 0, "a timed-out admission must not allocate a row");
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn pg_hosted_footer_links_do_not_register_protocol_destinations() -> TestResult {
    let pool = test_pg_pool()
        .await?
        .ok_or("PostgreSQL test URL required")?;
    let env = setup_test_environment(&pool).await?;
    let result = async {
        let (mut state, sid) = fixture(&pool, &env).await?;
        update_test_policy(&mut state, |policy| policy.oidc_enable_logout = true).await?;
        let home = "https://service.example/home";
        let doc = serde_json::from_value(serde_json::json!({
            "links": {"home":home, "terms":"https://service.example/terms",
                      "privacy":"https://service.example/privacy"}
        }))?;
        state.presentation = Arc::new(
            crate::runtime_configuration::PresentationDocument::settings(Some(&doc))
                .map_err(|e| e.message())?,
        );
        let authorize = authorize_uri(&state, Some("consent"))?;
        let (status, form) = send(&state, &sid, &authorize, None, None).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(form.contains(&format!("href=\"{home}\" referrerpolicy=\"no-referrer\"")));

        let mut url = url::Url::parse(&state.issuer)?.join(&authorize)?;
        let fields = url.query_pairs().into_owned().collect::<Vec<_>>();
        url.query_pairs_mut()
            .clear()
            .extend_pairs(fields.iter().map(|(key, value)| {
                (
                    key.as_str(),
                    if key == "redirect_uri" {
                        home
                    } else {
                        value.as_str()
                    },
                )
            }));
        let authorize = &url[url::Position::BeforePath..];
        let logout = format!(
            "/logout?{}",
            serde_urlencoded::to_string([
                ("client_id", CLIENT),
                ("post_logout_redirect_uri", home)
            ])?
        );
        let app = crate::web::build_router(state).layer(Extension(ConnectInfo(SocketAddr::from(
            ([127, 0, 0, 1], 12345),
        ))));
        for (uri, error) in [
            (authorize, "invalid_redirect_uri"),
            (&logout, "invalid_request"),
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(uri).body(Body::empty())?)
                .await?;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert!(!response.headers().contains_key(header::LOCATION));
            let json: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
            assert_eq!(json["error"], error);
            if uri == logout {
                assert_eq!(
                    json["error_description"],
                    "post_logout_redirect_uri is not registered"
                );
            }
        }
        for path in [
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
        ] {
            let response = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty())?)
                .await?;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let json: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
            for key in ["op_policy_uri", "op_tos_uri"] {
                assert!(json.get(key).is_none(), "{path} advertises {key}");
            }
        }
        Ok(())
    }
    .await;
    finish_test(result, cleanup_test_environment(&pool, &env).await)
}
