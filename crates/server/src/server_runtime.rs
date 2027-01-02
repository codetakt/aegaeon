#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(deprecated))]
use anyhow::{Context, Result};
use clap::Parser;
use std::sync::Arc;
use tracing::{info, warn};

use aegaeon_observability::metrics::OAuthMetrics;
use prometheus::Registry;

use crate::config::{BootstrapConfig, RuntimeStateNamespace, ServerConfig};
use crate::db::{connect_required_pool, preflight_required_schema_revision};
use crate::dcr_persistence::preflight_dynamic_registration_schema;
#[cfg(test)]
use crate::kms::{KeyManager, KeyManagerError};
use crate::metrics_integration::MetricsIntegration;
use crate::middleware::tls::TransportSecurity;
use crate::oidc::{OidcConfig, OidcSessionStore};
use crate::runtime_authority::RuntimeAuthorityState;
use crate::runtime_configuration::DatabaseRuntimeConfiguration;
use crate::runtime_fatal::terminate_runtime;
use crate::runtime_restart::RuntimeRestartState;
use crate::web::build_router;
use crate::web::management::ManagementState;
use crate::web::AppState as ServerAppState;

#[path = "main/app_state.rs"]
mod app_state;
#[path = "main/background_tasks.rs"]
mod background_tasks;
#[path = "main/bootstrap_env.rs"]
mod bootstrap_env;
#[path = "main/browser_auth_runtime.rs"]
mod browser_auth_runtime;
#[path = "main/client_runtime.rs"]
mod client_runtime;
#[path = "main/dcr_runtime.rs"]
mod dcr_runtime;
#[path = "main/device_runtime.rs"]
mod device_runtime;
#[path = "main/dpop.rs"]
mod dpop;
#[path = "main/federation_runtime.rs"]
mod federation_runtime;
#[path = "main/oidc_runtime.rs"]
mod oidc_runtime;
#[path = "main/organization_runtime.rs"]
mod organization_runtime;
#[path = "main/protocol_runtime.rs"]
mod protocol_runtime;
#[path = "main/runtime_config.rs"]
mod runtime_config;
#[path = "main/runtime_key_managers.rs"]
mod runtime_key_managers;
#[path = "main/sync_runtime.rs"]
mod sync_runtime;
#[path = "main/token_runtime.rs"]
mod token_runtime;
#[path = "main/upstream_runtime.rs"]
mod upstream_runtime;

pub use organization_runtime::deliver_organization_invitation;
pub use organization_runtime::{run_notification_reissue, run_notification_worker};

use app_state::{app_state_from_parts, AppStateParts};
pub use background_tasks::ObservedBackgroundTasks;
use background_tasks::{
    spawn_cleanup_task, spawn_runtime_authority_notification_listener_task,
    spawn_runtime_config_monitor_task,
};
use bootstrap_env::runtime_issuer_host_from_env;
#[cfg(test)]
use bootstrap_env::{env_flag, env_num, env_optional_non_empty, env_optional_trimmed};
use browser_auth_runtime::browser_auth_runtime_for_authority;
use client_runtime::client_registry_for_runtime_authority;
use dcr_runtime::dcr_runtime_for_authority;
use device_runtime::device_runtime_stores_from_postgres;
use dpop::dpop_middleware_from_shared_store_env;
use federation_runtime::federation_runtime_for_authority;
use oidc_runtime::{
    effective_issuer, oidc_sessions_from_postgres, userinfo_endpoint_for_oidc_runtime,
};
use protocol_runtime::protocol_runtime_stores_from_postgres;
use runtime_config::{
    hydrate_database_runtime_config, log_runtime_state_boundary, runtime_issuer_for_authority,
    validate_runtime_boundaries_for_authority,
};
use runtime_key_managers::runtime_key_managers;
#[cfg(test)]
use runtime_key_managers::DisabledKeyManager;
use sync_runtime::{prepare_runtime_sync_for_authority, RuntimeSyncPlan};
use token_runtime::token_runtime_from_postgres;
use upstream_runtime::upstream_runtime_for_authority;

#[derive(Parser, Debug)]
#[command(name = "aegaeon-server")]
#[command(about = "OAuth 2.x Authorization Server", long_about = None)]
struct Args {
    /// Host to bind to
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// Port to bind to
    #[arg(short, long, default_value = "8080")]
    port: u16,
}

struct BuiltServerRuntime {
    state: ServerAppState,
    database_runtime_config: DatabaseRuntimeConfiguration,
    runtime_sync: RuntimeSyncPlan,
}

struct RuntimeAuthority {
    oidc_runtime: Option<Arc<OidcConfig>>,
    authorization_runtime: crate::runtime_configuration::AuthorizationRuntime,
    oidc_sessions: Option<OidcSessionStore>,
    issuer: String,
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();
}

fn log_startup(args: &Args) {
    info!("Starting Aegaeon identity provider");
    info!("Listening on {}:{}", args.host, args.port);
}

fn register_metrics() -> Result<(Arc<Registry>, Arc<MetricsIntegration>)> {
    let registry = Arc::new(Registry::new());
    let oauth_metrics = Arc::new(OAuthMetrics::new(&registry)?);
    let metrics = Arc::new(MetricsIntegration::new(oauth_metrics));
    MetricsIntegration::register_global(&metrics);
    Ok((registry, metrics))
}

fn startup_runtime_issuer_host() -> Result<String> {
    let issuer_host = runtime_issuer_host_from_env()?;
    info!("Runtime issuer host selector {}", issuer_host);
    Ok(issuer_host)
}

async fn hydrate_database_runtime(
    bootstrap_config: BootstrapConfig,
    issuer_host: &str,
    prepared_pool: Option<sqlx::PgPool>,
) -> Result<(ServerConfig, sqlx::PgPool, DatabaseRuntimeConfiguration)> {
    let db_pool = match prepared_pool {
        Some(pool) => pool,
        None => connect_required_pool(bootstrap_config.database()).await?,
    };
    preflight_required_schema_revision(&db_pool).await?;
    crate::db::preflight_client_dpop_minimum(&db_pool).await?;
    info!("PostgreSQL schema revision preflight completed");
    preflight_dynamic_registration_schema(&db_pool).await?;
    info!("Dynamic client registration database schema preflight completed");
    let (server_config, database_runtime_config) =
        hydrate_database_runtime_config(bootstrap_config, &db_pool, issuer_host).await?;
    Ok((server_config, db_pool, database_runtime_config))
}

async fn runtime_authority(
    server_config: &ServerConfig,
    database_runtime_config: &DatabaseRuntimeConfiguration,
    grant_database: &crate::authcode::store::PostgresGrantDatabase,
) -> Result<RuntimeAuthority> {
    let runtime_issuer = runtime_issuer_for_authority(database_runtime_config);
    let authorization_runtime = database_runtime_config
        .derive_authorization_runtime(server_config.clone())
        .await?;
    let oidc_runtime = authorization_runtime.oidc();
    validate_runtime_boundaries_for_authority(
        server_config,
        oidc_runtime.is_some(),
        database_runtime_config,
    )?;
    log_runtime_state_boundary(server_config);

    let oidc_sessions = oidc_sessions_from_postgres(oidc_runtime.as_deref(), grant_database)?;
    let issuer = effective_issuer(&runtime_issuer, oidc_runtime.as_deref());
    Ok(RuntimeAuthority {
        authorization_runtime,
        oidc_runtime,
        oidc_sessions,
        issuer,
    })
}

fn validate_explicit_ps256_policy(
    private_key_jwt_enabled: bool,
    client_jwt_allowed_algs: &[String],
    verified_backend_available: bool,
    issuer: &str,
) -> Result<()> {
    let explicit_ps256_declared = private_key_jwt_enabled
        && client_jwt_allowed_algs
            .iter()
            .any(|algorithm| algorithm.eq_ignore_ascii_case("PS256"));
    if explicit_ps256_declared && !verified_backend_available {
        anyhow::bail!(
            "issuer {issuer} explicitly enables PS256 private_key_jwt client authentication, \
             but the verified RSASSA-PSS backend is not linked; refusing to start to avoid \
             silently rejecting every PS256 client assertion"
        );
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "existing server bootstrap orchestration; new oversized functions remain gated"
)]
async fn build_server_runtime_with_inputs(
    startup_issuer_host: String,
    bootstrap_config: BootstrapConfig,
    observed: Option<organization_runtime::Startup>,
) -> Result<BuiltServerRuntime> {
    // #581: mount ceremony completions before the active configuration and
    // its password-recovery guard are validated.
    if crate::local_auth_ceremonies::mount_local_totp_from_env().map_err(anyhow::Error::msg)? {
        info!("TOTP sign-in mounted as a password-reset completion ceremony");
    }
    if crate::local_auth_ceremonies::mount_local_webauthn_from_env().map_err(anyhow::Error::msg)? {
        info!("security-key sign-in mounted as a password-reset completion ceremony");
    }
    let (server_config, db_pool, database_runtime_config) = hydrate_database_runtime(
        bootstrap_config,
        &startup_issuer_host,
        observed.as_ref().map(|s| s.pool.clone()),
    )
    .await?;
    if let Some(startup) = &observed {
        startup.check(&server_config, &database_runtime_config)?;
    }
    let runtime_state_namespace = match &observed {
        Some(startup) => startup.namespace()?,
        None => RuntimeStateNamespace::from_environment_id(database_runtime_config.environment_id),
    };
    let grant_database = crate::authcode::store::PostgresGrantDatabase::new(
        db_pool.clone(),
        &runtime_state_namespace,
    );
    let base_url = database_runtime_config.issuer_url.clone();
    let database_runtime_policy = &database_runtime_config.state.policy;
    anyhow::ensure!(
        observed.is_some()
            || !database_runtime_policy
                .authorization_details_types_supported
                .iter()
                .any(
                    |kind| kind == crate::organizations::ORGANIZATION_ACCESS_TYPE
                        || kind == crate::organizations::consent::GRANT_TYPE
                ),
        "Organizations requires independent runtime configuration and observed serving"
    );
    let verified_rsa_pss_backend_available = aegaeon_jose::verified_rsa_pss_backend_available();
    validate_explicit_ps256_policy(
        database_runtime_policy.private_key_jwt_enabled,
        &database_runtime_policy.client_jwt_allowed_algs,
        verified_rsa_pss_backend_available,
        &base_url,
    )?;
    if !verified_rsa_pss_backend_available {
        warn!(
            target: "runtime_capability",
            issuer = %base_url,
            algorithm = "PS256",
            backend = "verified_rsassa_pss",
            verification = "fail_closed",
            metadata = "suppressed",
            "verified PS256 backend is unavailable; PS256 verification remains fail-closed and PS256 metadata advertising is suppressed"
        );
    }
    let authority =
        runtime_authority(&server_config, &database_runtime_config, &grant_database).await?;
    let RuntimeAuthority {
        authorization_runtime,
        oidc_runtime,
        oidc_sessions,
        issuer,
    } = authority;

    if issuer != base_url
        || oidc_runtime
            .as_ref()
            .is_some_and(|oidc| oidc.issuer != base_url)
    {
        anyhow::bail!("effective and database issuer mismatch");
    }
    crate::web::namespace_runtime::validate_database_inputs(
        &db_pool,
        database_runtime_config.environment_id,
        &issuer,
    )
    .await?;

    let (registry, metrics) = register_metrics()?;
    let transport_security = TransportSecurity::new(server_config.transport.clone());
    let cfg = authorization_runtime.configuration();

    let clients = Arc::new(client_registry_for_runtime_authority(
        &db_pool,
        database_runtime_policy,
        cfg.as_ref(),
        &runtime_state_namespace,
    )?);

    let protocol_runtime = protocol_runtime_stores_from_postgres(
        cfg.as_ref(),
        &grant_database,
        metrics.clone(),
        &runtime_state_namespace,
    )?;

    let runtime_keys = &database_runtime_config.runtime_keys;
    let (key_manager, jwt_introspection_key_manager) =
        runtime_key_managers(cfg.as_ref(), runtime_keys)?;
    let token_runtime = token_runtime_from_postgres(
        cfg.as_ref(),
        key_manager.clone(),
        runtime_keys,
        oidc_runtime.as_deref(),
        oidc_sessions.clone(),
        &issuer,
        &grant_database,
    )?;

    let dpop_middleware = Arc::new(dpop_middleware_from_shared_store_env(
        &db_pool,
        cfg.as_ref(),
        &issuer,
        &runtime_state_namespace,
    )?);

    let runtime_authority_state =
        RuntimeAuthorityState::from_authorization_runtime(authorization_runtime);
    let runtime_sync = prepare_runtime_sync_for_authority(
        &db_pool,
        &database_runtime_config,
        &runtime_authority_state,
        clients.as_ref(),
    )
    .await?;

    let userinfo_endpoint = userinfo_endpoint_for_oidc_runtime(
        oidc_runtime.as_deref(),
        token_runtime.validator.as_ref(),
        &db_pool,
        &issuer,
    );

    let dcr_runtime = dcr_runtime_for_authority(
        &db_pool,
        cfg.as_ref(),
        database_runtime_policy,
        &database_runtime_config,
    )
    .await?;

    let upstream_runtime = upstream_runtime_for_authority(
        &db_pool,
        cfg.as_ref(),
        database_runtime_policy,
        &runtime_state_namespace,
    )?;
    let browser_auth_runtime = browser_auth_runtime_for_authority(
        &db_pool,
        database_runtime_policy,
        &runtime_state_namespace,
    )?;
    let device_runtime = device_runtime_stores_from_postgres(
        cfg.as_ref(),
        &grant_database,
        &runtime_state_namespace,
    )?;
    let federation_runtime = federation_runtime_for_authority(&db_pool, database_runtime_policy)?;

    let management_database = match &observed {
        Some(startup) => startup.management_database(&cfg.database).await?,
        None => match cfg.database.management_from_env()? {
            Some(config) => Some(connect_required_pool(&config).await?),
            None => None,
        },
    };
    if let Some(pool) = &management_database {
        crate::lti::database::validate_pools(&db_pool, pool).await?;
    }
    let mut lti_presence =
        crate::lti::database::connection(&db_pool, database_runtime_config.environment_id).await?;
    let lti_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM aegaeon.lti_registrations
         WHERE environment_id=$1 AND active_revision IS NOT NULL)",
    )
    .bind(database_runtime_config.environment_id)
    .fetch_one(lti_presence.as_mut()?)
    .await?;
    crate::lti::database::finish(lti_presence, database_runtime_config.environment_id).await?;
    if lti_enabled && management_database.is_none() {
        anyhow::bail!(
            "LTI requires AEGAEON_MANAGEMENT_DATABASE_URL with a separate attribute writer"
        );
    }
    let mut management = ManagementState::try_from_env_with_database(
        management_database.as_ref().unwrap_or(&db_pool),
        &runtime_state_namespace,
    )
    .await?;
    management.database = management_database;
    management.local_auth_runtime_policy =
        Some(Arc::new(database_runtime_config.state.policy.clone()));
    crate::policy::local_authentication::validate_local_auth_installation(
        &database_runtime_config
            .state
            .policy
            .try_effective_local_auth_policy()
            .map_err(anyhow::Error::msg)?,
        database_runtime_config
            .state
            .policy
            .local_authentication
            .is_some(),
        &database_runtime_config.issuer_host,
        &database_runtime_config.issuer_url,
        management.cfg.management_rp_id.as_deref(),
        management.cfg.rc8_totp_sha1_contract_confirmed,
    )?;

    let state = app_state_from_parts(AppStateParts {
        cfg,
        presentation: Arc::new(database_runtime_config.state.presentation.clone()),
        hosted: crate::web::hosted::Store::configured(
            &issuer,
            database_runtime_config.environment_id,
            &runtime_state_namespace,
        )
        .await?,
        base_url,
        issuer,
        environment_id: database_runtime_config.environment_id,
        runtime_authority: runtime_authority_state,
        runtime_restart: RuntimeRestartState::new(),
        clients,
        token: token_runtime,
        transport: transport_security,
        dpop: dpop_middleware,
        protocol: protocol_runtime,
        oidc: oidc_runtime,
        oidc_sessions,
        userinfo_endpoint,
        db_pool,
        registry,
        upstream: upstream_runtime,
        browser_auth: browser_auth_runtime,
        dcr: dcr_runtime,
        runtime_sync: runtime_sync.clone(),
        management,
        federation: federation_runtime,
        key_manager,
        jwt_introspection_key_manager,
        device: device_runtime,
    })
    .await?;
    state.refresh_local_auth_trust().await?;

    let state = if observed.is_some() {
        state
    } else {
        state
            .bind_brand_asset_primary()
            .await
            .context("could not bind branding reads to the startup primary")?
    };
    Ok(BuiltServerRuntime {
        state,
        database_runtime_config,
        runtime_sync,
    })
}

async fn spawn_server_background_tasks(runtime: &BuiltServerRuntime) -> Result<()> {
    let cleanup_interval_secs = u64::from(
        runtime
            .database_runtime_config
            .state
            .policy
            .cleanup_interval_seconds,
    );
    spawn_cleanup_task(&runtime.state, cleanup_interval_secs);
    spawn_runtime_config_monitor_task(
        &runtime.state,
        &runtime.database_runtime_config,
        runtime.runtime_sync.config_monitor_interval_secs,
    )?;
    spawn_runtime_authority_notification_listener_task(
        &runtime.state,
        &runtime.database_runtime_config,
    )
    .await?;
    Ok(())
}

async fn serve(args: &Args, state: ServerAppState) -> Result<()> {
    let runtime_restart = state.runtime_restart.clone();
    let app = build_router(state);
    let addr: std::net::SocketAddr = format!("{}:{}", args.host, args.port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        runtime_restart.notified().await;
    })
    .await?;

    Ok(())
}

/// Start the configured server and its required supervised runtime monitors.
///
/// # Errors
/// Refuses invalid startup authority or reports listener/lifecycle failure.
pub async fn run() -> Result<()> {
    run_profile(false).await
}

/// Start the Organizations distribution with mandatory independent authority.
/// Database policy, missing environment variables and command-line arguments
/// cannot downgrade this entry to the unobserved runtime.
///
/// # Errors
/// Refuses absent/invalid authority and reports startup or lifecycle failures.
pub async fn run_organizations() -> Result<()> {
    run_profile(true).await
}

async fn run_profile(organizations_required: bool) -> Result<()> {
    init_tracing();
    let args = Args::parse();
    log_startup(&args);
    if organizations_required || std::env::var_os("AEGAEON_ORGANIZATION_RUNTIME_CONFIG").is_some() {
        return organization_runtime::serve(&args).await;
    }
    let runtime = start_runtime().await?;
    let runtime_restart = runtime.state.runtime_restart.clone();
    serve(&args, runtime.state).await?;
    if let Some(request) = runtime_restart.request() {
        tracing::error!(
            target: "runtime_restart",
            request_id = request.request_id(),
            issuer_host = request.issuer_host(),
            reason = ?request.reason(),
            "runtime restart requested; terminating process after graceful shutdown"
        );
        terminate_runtime();
    }
    if runtime_restart.is_requested() {
        tracing::error!(
            target: "runtime_restart",
            "runtime restart requested without readable metadata; terminating process after graceful shutdown"
        );
        terminate_runtime();
    }
    Ok(())
}

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;

/// Construct opaque server state using the configured database and issuer.
///
/// # Errors
/// Refuses missing namespace adoption, incompatible physical authority, or runtime configuration.
pub async fn from_environment() -> Result<ServerAppState> {
    anyhow::ensure!(
        std::env::var_os("AEGAEON_ORGANIZATION_RUNTIME_CONFIG").is_none(),
        "observed deployments require the server or delivery lifecycle entry"
    );
    Ok(start_runtime().await?.state)
}

async fn start_runtime() -> Result<BuiltServerRuntime> {
    crate::install_rustls_crypto_provider();
    let runtime = build_server_runtime_with_inputs(
        startup_runtime_issuer_host()?,
        BootstrapConfig::try_from_env()?,
        None,
    )
    .await?;
    spawn_server_background_tasks(&runtime).await?;
    Ok(runtime)
}
