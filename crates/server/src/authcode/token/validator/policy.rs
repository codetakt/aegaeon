use super::{BearerTokenValidationError, TokenPolicyContext, TokenPolicyError, TokenValidator};
use crate::authcode::types::{AccessToken, BearerTokenMeta, SenderBinding};
use crate::metrics_integration::MetricsIntegration;
use crate::policy::SenderConstraint;
use crate::util::jwk_thumbprint_matches;
use std::collections::HashSet;

impl TokenValidator {
    fn require_organization_epoch(meta: &BearerTokenMeta) -> Result<(), TokenPolicyError> {
        let original = meta
            .exchange_grant
            .as_ref()
            .filter(|grant| grant.organization.is_some());
        let valid = match (original, meta.selected_organization.as_ref()) {
            (None, None) => !meta.authorization_details.as_ref().is_some_and(|details| {
                details.as_array().is_some_and(|items| {
                    items.iter().any(|item| {
                        matches!(
                            item.get("type").and_then(serde_json::Value::as_str),
                            Some(
                                crate::organizations::consent::GRANT_TYPE
                                    | crate::organizations::ORGANIZATION_ACCESS_TYPE
                                    | crate::organizations::selection::TYPE
                            )
                        )
                    })
                })
            }),
            (None, Some(_)) => false,
            (Some(grant), None) => {
                grant.original_details_match(meta.authorization_details.as_ref())
            }
            (Some(grant), Some(selected)) => {
                grant.has_client_scope_ceiling()
                    && selected.epoch.is_some()
                    && grant.organization.as_ref().is_some_and(|original| {
                        original.consent.require_current_epoch().is_ok()
                            && selected.version == original.consent.version
                            && selected.epoch == original.consent.epoch
                    })
            }
        };
        if valid {
            Ok(())
        } else {
            Err(Self::refresh_parent_revoked())
        }
    }

    fn enforce_policies(
        &self,
        meta: &BearerTokenMeta,
        context: &TokenPolicyContext<'_>,
    ) -> Result<(), TokenPolicyError> {
        if meta.authorization_details.is_some()
            || meta.selected_organization.is_some()
            || meta
                .exchange_grant
                .as_ref()
                .is_some_and(|grant| grant.organization.is_some())
        {
            return Err(TokenPolicyError::Validation(
                BearerTokenValidationError::invalid("unsupported authorization details"),
            ));
        }
        if self.policy.require_scope_subset() && !context.requested_scopes.is_empty() {
            let granted: HashSet<&str> = meta.granted_scopes.iter().map(String::as_str).collect();
            if let Some(missing) = context
                .requested_scopes
                .iter()
                .find(|scope| !granted.contains(**scope))
            {
                return Err(TokenPolicyError::insufficient_scope(*missing));
            }
        }

        if self.policy.require_audience_match() {
            let required = context
                .resource_audience
                .ok_or(TokenPolicyError::ResourceAudienceRequired)?;
            if meta.audience != required {
                return Err(TokenPolicyError::InvalidAudience);
            }
        }

        // Enforce the mechanism committed into this token, regardless of which
        // mechanism the environment currently defaults to for new issuance.
        // Disabling a refresh-policy option never removes an existing cnf binding.
        match (
            &meta.sender_binding,
            context.sender_dpop_jkt,
            context.sender_mtls_fingerprint,
        ) {
            (Some(SenderBinding::DPoP { jkt }), Some(present), _)
                if jwk_thumbprint_matches(jkt, present) => {}
            (Some(SenderBinding::Mtls { fingerprint }), _, Some(present))
                if fingerprint == present => {}
            (Some(SenderBinding::DPoP { .. }), Some(_), _)
            | (Some(SenderBinding::Mtls { .. }), _, Some(_)) => {
                return Err(Self::sender_binding_mismatch());
            }
            (Some(SenderBinding::DPoP { .. }), None, _)
            | (Some(SenderBinding::Mtls { .. }), _, None) => {
                return Err(Self::sender_binding_missing());
            }
            (None, _, _)
                if self.policy.enforce_sender_binding()
                    && self.policy.sender_constrained != SenderConstraint::None =>
            {
                return Err(Self::sender_binding_missing());
            }
            (None, _, _) => {}
        }

        Ok(())
    }

    /// Validate bearer token and enforce `SecurityPolicy` toggles against request context.
    ///
    /// # Errors
    ///
    /// Returns an error when bearer token validation fails or the request violates the configured
    /// scope, audience, or sender-binding policy.
    pub fn validate_with_policy(
        &self,
        auth_header: &str,
        context: TokenPolicyContext<'_>,
    ) -> Result<(AccessToken, BearerTokenMeta), TokenPolicyError> {
        let (access_token, meta_opt) = self
            .validate_bearer_token_with_meta(auth_header)
            .map_err(TokenPolicyError::from)?;
        let meta = meta_opt.ok_or(TokenPolicyError::BearerMetadataUnavailable)?;
        self.enforce_policies(&meta, &context)?;

        self.validate_refresh_parent(&meta)?;

        Ok((access_token, meta))
    }

    /// Validate bearer token and enforce `SecurityPolicy` toggles against request context,
    /// using the blocking worker pool for token-store I/O.
    ///
    /// # Errors
    ///
    /// Returns an error when bearer token validation fails or the request violates the configured
    /// scope, audience, or sender-binding policy.
    pub async fn validate_with_policy_async(
        &self,
        auth_header: String,
        context: TokenPolicyContext<'_>,
    ) -> Result<(AccessToken, BearerTokenMeta), TokenPolicyError> {
        let (access_token, meta_opt) = self
            .validate_bearer_token_with_meta_async(auth_header)
            .await
            .map_err(TokenPolicyError::from)?;
        let meta = meta_opt.ok_or(TokenPolicyError::BearerMetadataUnavailable)?;
        self.enforce_policies(&meta, &context)?;

        self.validate_refresh_parent_async(&meta).await?;

        Ok((access_token, meta))
    }

    /// Enforce the configured `SecurityPolicy` for an already validated token metadata object.
    ///
    /// # Errors
    ///
    /// Returns an error when the provided metadata violates the configured scope, audience,
    /// sender-binding, or refresh-chain policy.
    pub fn enforce_with_meta(
        &self,
        meta: &BearerTokenMeta,
        context: TokenPolicyContext<'_>,
    ) -> Result<(), TokenPolicyError> {
        self.enforce_policies(meta, &context)?;

        self.validate_refresh_parent(meta)
    }

    /// Enforce the configured `SecurityPolicy` for an already validated token metadata object,
    /// using the blocking worker pool for refresh-chain lookups.
    ///
    /// # Errors
    ///
    /// Returns an error when the provided metadata violates the configured scope, audience,
    /// sender-binding, or refresh-chain policy.
    pub async fn enforce_with_meta_async(
        &self,
        meta: &BearerTokenMeta,
        context: TokenPolicyContext<'_>,
    ) -> Result<(), TokenPolicyError> {
        self.enforce_policies(meta, &context)?;

        self.validate_refresh_parent_async(meta).await
    }

    /// Check unconditional refresh-grant authority and optional parent lifecycle.
    /// This is not audience, scope, sender-binding or current-authorization validation.
    ///
    /// # Errors
    /// Returns `RefreshParentRevoked` for an invalid parent and
    /// `TokenStoreUnavailable` when its status cannot be determined.
    pub(crate) fn validate_refresh_parent(
        &self,
        meta: &BearerTokenMeta,
    ) -> Result<(), TokenPolicyError> {
        Self::require_organization_epoch(meta)?;
        if !self
            .token_store
            .try_bearer_grant_active(meta)
            .map_err(TokenPolicyError::token_store_unavailable)?
        {
            return Err(Self::refresh_parent_revoked());
        }
        if self.policy.retain_refresh_chain() {
            if let Some(parent) = &meta.refresh_parent {
                let current = self
                    .token_store
                    .try_get_refresh_token(parent)
                    .map_err(TokenPolicyError::token_store_unavailable)?;
                if !current
                    .is_some_and(|current| Self::parent_matches_grant(&current, parent, meta))
                {
                    return Err(Self::refresh_parent_revoked());
                }
            }
        }
        Ok(())
    }

    /// Check grant authority and optional parent lifecycle using the blocking I/O pool.
    ///
    /// # Errors
    /// Returns `RefreshParentRevoked` for an invalid parent and
    /// `TokenStoreUnavailable` when its status cannot be determined.
    pub(crate) async fn validate_refresh_parent_async(
        &self,
        meta: &BearerTokenMeta,
    ) -> Result<(), TokenPolicyError> {
        Self::require_organization_epoch(meta)?;
        if !self
            .token_store
            .try_bearer_grant_active_async(meta.clone())
            .await
            .map_err(TokenPolicyError::token_store_unavailable)?
        {
            return Err(Self::refresh_parent_revoked());
        }
        if self.policy.retain_refresh_chain() {
            if let Some(parent) = &meta.refresh_parent {
                let current = self
                    .token_store
                    .try_get_refresh_token_async(parent.clone())
                    .await
                    .map_err(TokenPolicyError::token_store_unavailable)?;
                if !current
                    .is_some_and(|current| Self::parent_matches_grant(&current, parent, meta))
                {
                    return Err(Self::refresh_parent_revoked());
                }
            }
        }

        Ok(())
    }

    fn parent_matches_grant(
        current: &crate::authcode::types::RefreshToken,
        parent: &str,
        meta: &BearerTokenMeta,
    ) -> bool {
        current.token == parent
            && !current.rotated
            && std::time::SystemTime::now() < current.expires_at
            && current.client_id == meta.client_id
            && current.user_id == meta.user_id
            && current.refresh_grant == meta.refresh_grant
    }

    fn sender_binding_missing() -> TokenPolicyError {
        Self::emit_sender_binding_failure("sender_binding_missing");
        TokenPolicyError::sender_binding_missing()
    }

    fn sender_binding_mismatch() -> TokenPolicyError {
        Self::emit_sender_binding_failure("sender_binding_mismatch");
        TokenPolicyError::sender_binding_mismatch()
    }

    fn refresh_parent_revoked() -> TokenPolicyError {
        Self::emit_refresh_policy_violation("refresh_parent_revoked");
        TokenPolicyError::RefreshParentRevoked
    }

    fn emit_sender_binding_failure(reason: &str) {
        MetricsIntegration::with_global(|metrics| {
            metrics.record_sender_binding_failure(reason);
        });
    }

    fn emit_refresh_policy_violation(reason: &str) {
        MetricsIntegration::with_global(|metrics| {
            metrics.record_refresh_policy_violation(reason);
        });
    }
}
