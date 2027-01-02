//! Server-resolved role assurance for local authentication (#581 F-3).
//!
//! `localAuthentication.passkey.roleDisallowBackupEligible` (#572) lists the
//! organization role keys whose holders must not rely on a backup-eligible
//! (`BE=1`, synced) WebAuthn credential. The role set is always resolved on
//! the server from current membership rows or from the selected authority's
//! server-computed role versions; a client-supplied role never selects the
//! policy. The backup-eligibility fact is read from the live credential row;
//! a missing or revoked row is an unknown `BE` and fails closed.
//!
//! Rechecks run after a completed ceremony (before a durable step-up
//! challenge is marked complete), at the authorization step-up gate, and when
//! a selected Organizations authority is issued or used. An empty list keeps
//! every path byte-for-byte equivalent to the pre-#581 behavior.
use crate::local_credentials::LocalCredentialAuthority;
use crate::management::types::PolicyDocument;
use aegaeon_pure::local_auth::continuation::{
    role_assurance, role_permits, uses_webauthn, RoleAssurance,
};
use aegaeon_pure::local_auth::policy::LocalAuthPolicy;
use sqlx::PgConnection;
use std::collections::BTreeSet;
use uuid::Uuid;

/// The Environment's `roleDisallowBackupEligible` role keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleBackupPolicy {
    roles: Vec<String>,
}

impl RoleBackupPolicy {
    #[must_use]
    pub(crate) fn new(roles: &[String]) -> Self {
        let roles: BTreeSet<&str> = roles.iter().map(String::as_str).collect();
        Self {
            roles: roles.into_iter().map(str::to_string).collect(),
        }
    }

    /// The list configured on the active policy document; absent local
    /// authentication configuration lists no role.
    #[must_use]
    pub(crate) fn from_policy_document(policy: &PolicyDocument) -> Self {
        policy
            .local_authentication
            .as_ref()
            .map_or_else(Self::default, |configured| {
                Self::new(&configured.passkey.role_disallow_backup_eligible)
            })
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    /// Role assurance for server-resolved role keys.
    #[must_use]
    pub(crate) fn assurance_for<'a>(
        &self,
        held: impl IntoIterator<Item = &'a str>,
    ) -> RoleAssurance {
        role_assurance(held, &self.roles)
    }
}

/// Live backup eligibility of the authority's contributing WebAuthn
/// credential: `None` when the authority has no WebAuthn factor, or when the
/// exact `(id, security_revision)` row is missing or revoked.
///
/// # Errors
/// Storage and admission-scope errors.
pub(crate) async fn live_backup_eligible(
    connection: &mut PgConnection,
    local: &LocalCredentialAuthority,
    lock: bool,
) -> Result<Option<bool>, sqlx::Error> {
    let Some(factor) = local.webauthn_factor() else {
        return Ok(None);
    };
    crate::organizations::request_work::async_store::ensure_environment_if_scoped(
        local.environment_id(),
    )?;
    let locking = if lock { " FOR SHARE" } else { "" };
    let query = format!(
        "SELECT backup_eligible FROM aegaeon.end_user_webauthn_credentials
         WHERE environment_id=$1 AND end_user_id=$2 AND id=$3
           AND security_revision=$4 AND revoked_at IS NULL{locking}"
    );
    sqlx::query_scalar::<_, bool>(&query)
        .bind(local.environment_id())
        .bind(local.end_user_id())
        .bind(factor.factor_id)
        .bind(factor.security_revision)
        .fetch_optional(connection)
        .await
}

/// The single definition of a held role: every role key of a membership of
/// the Environment whose state is not `removed`. Invited and suspended
/// memberships count (conservative), so a role granted while a ceremony is in
/// flight is never missed. Every role-assurance read (the hosted WebAuthn
/// ceremony, the `/authorize` live-session recheck, the step-up gate and
/// ceremony completion) uses this fragment, so they decide on the same set.
macro_rules! held_role_rows {
    () => {
        "FROM aegaeon.organization_memberships m
         CROSS JOIN LATERAL jsonb_array_elements_text(m.roles) AS r(role)
         WHERE m.environment_id=$1 AND m.end_user_id=$2 AND m.state <> 'removed'"
    };
}

/// Every held role key (see `held_role_rows!`).
pub(crate) const HELD_ROLE_KEYS_SQL: &str = concat!("SELECT DISTINCT r.role ", held_role_rows!());

/// Whether any held role key (see `held_role_rows!`) is listed in `$3`.
pub(crate) const HOLDS_LISTED_ROLE_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 ",
    held_role_rows!(),
    " AND r.role = ANY($3))"
);

/// Every role key the subject currently holds in the Environment.
///
/// # Errors
/// Storage and admission-scope errors.
pub(crate) async fn held_role_keys(
    connection: &mut PgConnection,
    environment_id: Uuid,
    end_user_id: Uuid,
) -> Result<BTreeSet<String>, sqlx::Error> {
    crate::organizations::request_work::async_store::ensure_environment_if_scoped(environment_id)?;
    let roles: Vec<String> = sqlx::query_scalar(HELD_ROLE_KEYS_SQL)
        .bind(environment_id)
        .bind(end_user_id)
        .fetch_all(connection)
        .await?;
    Ok(roles.into_iter().collect())
}

/// Whether the subject currently holds any of `listed` in the Environment,
/// under exactly the held-role condition of [`held_role_keys`] and the
/// exact, case-sensitive key comparison of `role_assurance`.
///
/// # Errors
/// Storage and admission-scope errors.
pub(crate) async fn holds_listed_role(
    connection: &mut PgConnection,
    environment_id: Uuid,
    end_user_id: Uuid,
    listed: &[String],
) -> Result<bool, sqlx::Error> {
    if listed.is_empty() {
        return Ok(false);
    }
    crate::organizations::request_work::async_store::ensure_environment_if_scoped(environment_id)?;
    sqlx::query_scalar::<_, bool>(HOLDS_LISTED_ROLE_SQL)
        .bind(environment_id)
        .bind(end_user_id)
        .bind(listed)
        .fetch_one(connection)
        .await
}

/// Recheck a role-derived requirement for `local` with `assurance`. Without
/// a role-derived requirement this returns `true` without any query.
///
/// # Errors
/// Storage and admission-scope errors.
pub(crate) async fn assurance_holds(
    connection: &mut PgConnection,
    policy: &LocalAuthPolicy,
    assurance: RoleAssurance,
    local: &LocalCredentialAuthority,
    lock: bool,
) -> Result<bool, sqlx::Error> {
    if assurance == RoleAssurance::default() {
        return Ok(true);
    }
    let profile = local.achieved_profile();
    let backup_eligible = if assurance.disallow_backup_eligible && uses_webauthn(profile) {
        live_backup_eligible(connection, local, lock).await?
    } else {
        None
    };
    Ok(role_permits(policy, profile, backup_eligible, assurance))
}

/// Resolve the subject's held roles on the server and return the role
/// assurance with the live `BE` fact it needs (`None` when not needed).
///
/// # Errors
/// Storage and admission-scope errors.
pub(crate) async fn resolve_held(
    connection: &mut PgConnection,
    roles: &RoleBackupPolicy,
    local: &LocalCredentialAuthority,
) -> Result<(RoleAssurance, Option<bool>), sqlx::Error> {
    if roles.is_empty() {
        return Ok((RoleAssurance::default(), None));
    }
    let held = held_role_keys(connection, local.environment_id(), local.end_user_id()).await?;
    let assurance = roles.assurance_for(held.iter().map(String::as_str));
    let backup_eligible =
        if assurance.disallow_backup_eligible && uses_webauthn(local.achieved_profile()) {
            live_backup_eligible(connection, local, false).await?
        } else {
            None
        };
    Ok((assurance, backup_eligible))
}

/// Recheck the subject's server-held roles for an existing local session.
///
/// # Errors
/// Storage and admission-scope errors.
pub(crate) async fn held_roles_permit(
    connection: &mut PgConnection,
    policy: &LocalAuthPolicy,
    roles: &RoleBackupPolicy,
    local: &LocalCredentialAuthority,
) -> Result<bool, sqlx::Error> {
    let (assurance, backup_eligible) = resolve_held(connection, roles, local).await?;
    if assurance == RoleAssurance::default() {
        return Ok(true);
    }
    Ok(role_permits(
        policy,
        local.achieved_profile(),
        backup_eligible,
        assurance,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_list_is_normalized_and_matched_exactly() {
        let policy = RoleBackupPolicy::new(&[
            "org-admin".to_string(),
            "billing".to_string(),
            "org-admin".to_string(),
        ]);
        assert_eq!(
            policy.roles,
            vec!["billing".to_string(), "org-admin".to_string()]
        );
        assert!(!policy.is_empty());
        assert!(policy.assurance_for(["org-admin"]).disallow_backup_eligible);
        assert!(
            !policy
                .assurance_for(["Org-Admin", "member"])
                .disallow_backup_eligible
        );
        assert!(RoleBackupPolicy::default().is_empty());
        assert_eq!(
            RoleBackupPolicy::from_policy_document(&PolicyDocument::default()),
            RoleBackupPolicy::default()
        );
        let mut local = crate::policy::local_authentication::LocalAuthenticationPolicy::default();
        local.passkey.role_disallow_backup_eligible = vec!["org-admin".into()];
        let document = PolicyDocument {
            local_authentication: Some(local),
            ..PolicyDocument::default()
        };
        assert_eq!(
            RoleBackupPolicy::from_policy_document(&document),
            RoleBackupPolicy::new(&["org-admin".to_string()])
        );
    }
}
