use super::*;

pub(super) struct Context {
    pub environment: Uuid,
    pub team: Uuid,
    pub tenant: Uuid,
    pub issuer: String,
    pub configuration: Uuid,
    pub digest: [u8; 32],
    pub selection: Selection,
    pub policy: super::super::configuration::Configuration,
    pub local_acr: Option<String>,
    pub default_acr: Option<String>,
    pub local_auth_policy: aegaeon_pure::local_auth::policy::LocalAuthPolicy,
    pub delivery: crate::organizations::operators::mutations::delivery::Channel,
    pub key: PublicDeliveryKey,
}

impl Context {
    pub(super) async fn load(
        tx: &mut Transaction<'_, Postgres>,
        fresh: &FreshLocalAuthentication,
    ) -> Result<Self, RepositoryError> {
        let authority = fresh.authority();
        let context = Self::environment(tx, authority.environment_id()).await?;
        require(
            context.issuer == authority.issuer()
                && authority.satisfies_active_policy(&context.local_auth_policy)
                && fresh.current_on(tx).await?,
        )?;
        Ok(context)
    }

    pub(super) async fn environment(
        tx: &mut Transaction<'_, Postgres>,
        environment: Uuid,
    ) -> Result<Self, RepositoryError> {
        let owner =
            crate::organizations::request_work::async_store::current_epoch_owner(environment)?;
        let selection = owner
            .epoch_binding()?
            .runtime_selection()
            .map_err(|_| AuthorityError::Forbidden)?;
        let row = sqlx::query("SELECT e.id,t.team_id,e.tenant_id,e.issuer_url,cv.id AS configuration_id,cv.configuration_document FROM aegaeon.environments e JOIN aegaeon.tenants t ON t.id=e.tenant_id JOIN aegaeon.teams team ON team.id=t.team_id JOIN aegaeon.configuration_versions cv ON cv.id=e.active_configuration_version_id AND cv.environment_id=e.id WHERE e.id=$1 AND e.status='ACTIVE' AND t.status='ACTIVE' AND team.status='ACTIVE' AND cv.status='ACTIVE' FOR SHARE OF e,t,team,cv")
            .bind(environment).fetch_optional(&mut **tx).await?.ok_or(AuthorityError::Forbidden)?;
        let issuer: String = row.try_get("issuer_url")?;
        let raw: serde_json::Value = row.try_get("configuration_document")?;
        let document = crate::runtime_configuration::parse_configuration_document_v1(&raw)?;
        require(document.issuer_url == issuer)?;
        let policy = document
            .contact_verification
            .ok_or(AuthorityError::Forbidden)?;
        policy.validate(&document.policy)?;
        require(policy.environment_id == environment)?;
        let delivery = document
            .environment_notification_delivery
            .ok_or(AuthorityError::Forbidden)?
            .channel_for(environment, selection.deployment_id())?;
        let encryption = delivery
            .encryption
            .as_ref()
            .ok_or(AuthorityError::Forbidden)?;
        let key = encryption.environment_public_key(environment)?;
        let local_auth_policy = document.policy.effective_local_auth_policy();
        Ok(Self {
            environment,
            team: row.try_get("team_id")?,
            tenant: row.try_get("tenant_id")?,
            issuer,
            configuration: row.try_get("configuration_id")?,
            digest: sha256_digest(&serde_json::to_vec(&raw)?),
            selection,
            delivery,
            key,
            policy,
            local_acr: document.policy.local_password_acr,
            default_acr: document.policy.default_acr,
            local_auth_policy,
        })
    }

    pub(super) fn session_acr_matches(
        &self,
        local: &LocalCredentialAuthority,
        session_acr: Option<&str>,
    ) -> bool {
        if self.local_auth_policy.is_legacy_password_only_mode() {
            session_acr == self.local_acr.as_deref()
                && local.session_satisfies_policy(&self.local_auth_policy, session_acr, None)
        } else {
            local.session_satisfies_policy(
                &self.local_auth_policy,
                session_acr,
                self.default_acr.as_deref(),
            )
        }
    }

    pub(super) async fn audit(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        user: Uuid,
        operation: Uuid,
        event: &str,
        revision: i64,
    ) -> Result<(), RepositoryError> {
        sqlx::query("INSERT INTO aegaeon.audit_events(team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,actor_type,actor_id,target_type,target_id,request_id,data) VALUES($1,$2,$3,$4,'authentication','SUCCESS','INFO',now(),'end_user',$5,'verified_contact',$6,$6,$7)")
            .bind(self.team).bind(self.tenant).bind(self.environment).bind(event).bind(user.to_string()).bind(operation.to_string())
            .bind(serde_json::json!({"contactRevision":revision,"configurationVersion":self.configuration}))
            .execute(&mut **tx).await?;
        Ok(())
    }
}

pub(super) async fn now(tx: &mut Transaction<'_, Postgres>) -> Result<i64, RepositoryError> {
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut **tx)
            .await?;
    require(now >= 0)?;
    Ok(now)
}
