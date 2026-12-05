use super::{replica, setup_schema};
use crate::organizations::{
    lifecycle::{tests::Fixture, Limits, Runtime, Selection},
    witness::deployment::dispatch::Dispatcher,
};
use crate::web::{
    build_observed_router,
    hosted::{cookies, ACTION, LANDING},
    hosted_page::tests::run_browser,
    test_support::{
        setup_test_environment, test_admin_pool, test_app_state_from_owned_pool, test_pg_pool,
        TestResult,
    },
    AppState,
};
use axum::http::StatusCode;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet};
use uuid::Uuid;

async fn serve(
    state: AppState,
    dispatch: &Dispatcher,
    servers: &mut JoinSet<std::io::Result<()>>,
) -> TestResult<String> {
    let router = build_observed_router(state, dispatch.clone());
    let listen = TcpListener::bind(("127.0.0.1", 0)).await?;
    let address = listen.local_addr()?;
    servers.spawn(async move {
        axum::serve(
            listen,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    Ok(format!("http://{address}"))
}

async fn check_landings(f: &Fixture) -> TestResult {
    let primary = test_pg_pool().await?.ok_or("isolated primary required")?;
    let env = setup_test_environment(&primary).await?;
    let environment = env.environment_id;
    setup_schema(&f.database, f.endpoint.get_username()).await?;
    let admin = test_admin_pool(&primary).await?;
    let selected: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT deployment_id, generation FROM aegaeon_lifecycle.current")
            .fetch_optional(&admin)
            .await?;
    let (deployment, generation) = match selected {
        Some(pair) => pair,
        None => {
            let deployment = Uuid::new_v4();
            let generation = Uuid::new_v4();
            sqlx::query("SELECT aegaeon_lifecycle.activate_v1($1,NULL,$2,$3)")
                .bind(deployment)
                .bind(generation)
                .bind(Uuid::new_v4())
                .execute(&admin)
                .await?;
            (deployment, generation)
        }
    };
    admin.close().await;
    let current = Runtime::checked(
        Selection::new(deployment, generation)?,
        PgPoolOptions::new().max_connections(4),
        primary.connect_options().as_ref().clone(),
        vec![(environment, env.issuer_url.clone())],
        Limits {
            ordinary: 4,
            revocation: 1,
            snapshot: 1,
        },
    )
    .await?;
    primary.close().await;
    let result = async {
        let state = test_app_state_from_owned_pool(current.pool().clone(), &env).await?;
        browser_cases(state, f, &Dispatcher::current(current.clone())).await
    }
    .await;
    current.close().await;
    result
}

async fn browser_cases(mut state: AppState, f: &Fixture, dispatch: &Dispatcher) -> TestResult {
    let links = serde_json::from_value(serde_json::json!({
        "support": "https://service.example.test/support",
    }))?;
    let presentation = |name| {
        crate::web::PresentationSettings::new(name, Some("ja"))?
            .with_footer(Some(&links), false)
            .map_err(|error| error.message())
    };
    state.presentation = Arc::new(presentation(None)?);
    let environment = state.environment_id;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut servers = JoinSet::new();
    assert!(state.hosted.is_none());
    let unconfigured = serve(state.clone(), dispatch, &mut servers).await?;
    state.presentation = Arc::new(presentation(Some("Example & Co"))?);

    // A bound, non-listening TCP port keeps the dedicated endpoint
    // unreachable throughout the test. The primary and dispatcher remain live.
    let endpoint = tokio::net::TcpSocket::new_v4()?;
    endpoint.bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let unreachable_pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(1))
        .connect_lazy_with(
            PgConnectOptions::new()
                .host("127.0.0.1")
                .port(endpoint.local_addr()?.port()),
        );
    let offline = Arc::new(replica(unreachable_pool, 1, environment));
    state.hosted = Some(offline.clone());
    let unreachable = serve(state.clone(), dispatch, &mut servers).await?;

    let dedicated = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(f.endpoint.clone())
        .await?;
    let online = Arc::new(replica(dedicated, 1, environment));
    assert!(online.landing_clock().await.is_some());
    state.hosted = Some(online.clone());
    // This router represents a separate replica with its own restart signal.
    state.runtime_restart = Default::default();
    let restarting = serve(state.clone(), dispatch, &mut servers).await?;
    let ready = client.get(format!("{restarting}{LANDING}")).send().await?;
    assert_eq!(ready.status(), StatusCode::OK);
    assert!(ready.headers().contains_key("set-cookie"));
    assert!(ready.text().await?.contains("data-csrf="));
    state.runtime_restart.request_restart(
        crate::runtime_restart::RuntimeRestartRequest::runtime_authority_drift(
            "hosted-landing",
            state.runtime_authority.issuer_host(),
            "test-drift",
        ),
    );

    let cases = [
        ("unconfigured", unconfigured),
        ("unreachable", unreachable),
        ("restart pending", restarting),
    ];
    for (condition, backend) in &cases {
        // Use a valid anonymous envelope so an input rejection cannot pass
        // as evidence that stateful work is unavailable.
        let flow = uuid::Uuid::new_v4();
        let browser = cookies::new_browser(&online);
        let now = crate::web::hosted::now().unwrap();
        let response = client
            .post(format!("{backend}{ACTION}"))
            .header("origin", state.issuer.as_str())
            .header("cookie", format!("{}={browser}", cookies::BROWSER))
            .header(
                "x-csrf-token",
                cookies::landing_csrf(&online, &browser, Some(flow), now),
            )
            .json(&serde_json::json!({"action":"resume","flow":flow}))
            .send()
            .await?;
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{condition}"
        );
    }
    let pages = serde_json::json!({"outages": cases});
    tokio::task::spawn_blocking(move || run_browser(pages)).await?;
    offline.pool.close().await;
    online.pool.close().await;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL, Node, OpenSSL and AEGAEON_CHROMIUM"]
async fn pg_hosted_landing_browser_during_unavailability() -> TestResult {
    let f = Fixture::new().await?;
    let result = check_landings(&f).await;
    f.finish().await?;
    result
}
