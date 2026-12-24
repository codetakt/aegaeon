-- Ordinary application privileges for the reviewed schema in this PR.
-- Run after migrations and subject-ownership provisioning. Default: ROLLBACK.
-- Protected Organizations/ownership/lifecycle grants use their separate scripts.
-- No future-table/default privileges, ownership, CREATE, TRUNCATE, or delegation.
\set ON_ERROR_STOP on
\if :{?runtime_role}
\else
  \echo 'runtime_role is required'
  \quit 3
\endif
-- A separate management writer is checked as a serving role, while catalog
-- preflight retains the primary runtime as the sole snapshot-entry grantee.
\if :{?authority_runtime_role}
\else
  \set authority_runtime_role :runtime_role
\endif
\if :{?commit}
\else
  \set commit false
\endif
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
SELECT aegaeon.subject_history_preflight(:'authority_runtime_role');
SELECT aegaeon.subject_history_check_runtime_role(:'runtime_role');
GRANT USAGE ON SCHEMA aegaeon TO :"runtime_role";
GRANT SELECT,INSERT,UPDATE,DELETE ON
  aegaeon.account_links,
  aegaeon.administrators,
  aegaeon.api_key_capabilities,
  aegaeon.api_keys,
  aegaeon.application_authorizations,
  aegaeon.authorization_consents,
  aegaeon.authorization_logins,
  aegaeon.client_secrets,
  aegaeon.clients,
  aegaeon.configuration_versions,
  aegaeon.connections,
  aegaeon.control_plane_policies,
  aegaeon.dynamic_client_registrations,
  aegaeon.end_user_password_credentials,
  aegaeon.end_user_profiles,
  aegaeon.end_user_recovery_tokens,
  aegaeon.end_users,
  aegaeon.environment_dcr_bearer_tokens,
  aegaeon.environment_key_stores,
  aegaeon.environment_policies,
  aegaeon.environment_revoked_client_secrets,
  aegaeon.environment_scope_allowlist,
  aegaeon.environments,
  aegaeon.federation_entity_cache,
  aegaeon.federation_logout_recovery_incidents,
  aegaeon.federation_trust_anchors,
  aegaeon.federation_trust_chains,
  aegaeon.logout_confirmations,
  aegaeon.lti_identifiers,
  aegaeon.lti_launch_intents,
  aegaeon.lti_registration_revisions,
  aegaeon.lti_registrations,
  aegaeon.management_user_runtime_commands,
  aegaeon.oauth_profiles,
  aegaeon.runtime_authorization_codes,
  aegaeon.runtime_authorization_observations,
  aegaeon.runtime_browser_session_scopes,
  aegaeon.runtime_browser_sessions,
  aegaeon.runtime_csrf_tokens,
  aegaeon.runtime_device_codes,
  aegaeon.runtime_dpop_nonces,
  aegaeon.runtime_exchange_roots,
  aegaeon.runtime_jwks_bindings,
  aegaeon.runtime_jwks_fetches,
  aegaeon.runtime_keys,
  aegaeon.runtime_logout_relays,
  aegaeon.runtime_management_session_scopes,
  aegaeon.runtime_management_sessions,
  aegaeon.runtime_oidc_auth_bindings,
  aegaeon.runtime_oidc_clients,
  aegaeon.runtime_oidc_sessions,
  aegaeon.runtime_par_requests,
  aegaeon.runtime_refresh_families,
  aegaeon.runtime_replay_entries,
  aegaeon.runtime_request_object_jtis,
  aegaeon.runtime_security_budgets,
  aegaeon.runtime_stepup_challenges,
  aegaeon.runtime_token_capabilities,
  aegaeon.runtime_token_subjects,
  aegaeon.runtime_upstream_auth,
  aegaeon.team_memberships,
  aegaeon.teams,
  aegaeon.tenants TO :"runtime_role";
-- End-user WebAuthn uses insert and consume only. Do not grant these
-- capabilities to a separate management writer.
SELECT :'runtime_role' = :'authority_runtime_role' AS local_auth_writer \gset
\if :local_auth_writer
GRANT SELECT, INSERT, DELETE ON aegaeon.runtime_webauthn_challenges TO :"runtime_role";
\endif
GRANT SELECT, INSERT, UPDATE (enabled,revision,configuration_version_id,configuration_revision,
    selection_revision,client_revision,profile_id,profile_revision,environment_revision,condition_reference,
    condition_description,allowed_scopes,allowed_privileges,lifetime_seconds)
  ON aegaeon.offline_consent_policies TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE (environment_id) ON aegaeon.remembered_consent_admission TO :"runtime_role";
-- A saved approval's scope and authority are immutable. A new decision gets a new ID.
GRANT SELECT, INSERT, DELETE, UPDATE (revoked_at) ON aegaeon.remembered_consents TO :"runtime_role";
-- Presentation data may be staged or deleted, but published bytes cannot be overwritten.
-- The ordinary asset route binds these identifiers at startup, even when the
-- lifecycle table has no selection. It cannot activate or change a generation.
GRANT USAGE ON SCHEMA aegaeon_lifecycle TO :"runtime_role";
GRANT SELECT(singleton,deployment_id,generation) ON aegaeon_lifecycle.current TO :"runtime_role";
GRANT SELECT, INSERT, DELETE ON aegaeon.hosted_brand_assets TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE(environment_id) ON aegaeon.hosted_brand_asset_capacity TO :"runtime_role";
GRANT SELECT, INSERT, DELETE, UPDATE(active,rollback,render_until,drained_deployment,drained_generation) ON aegaeon.hosted_brand_web_pins TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE (generation) ON aegaeon.end_user_registration_generations TO :"runtime_role";
-- Withdrawal releases only the subject's verified address and outstanding mail.
-- A separately provisioned management writer does not need enqueue or claim authority.
GRANT SELECT, UPDATE(revoked_at) ON aegaeon.verified_contacts TO :"runtime_role";
GRANT SELECT, UPDATE(state) ON aegaeon.contact_verifications TO :"runtime_role";
GRANT SELECT ON aegaeon.contact_change_notices TO :"runtime_role";
GRANT SELECT, UPDATE(state,terminal_reason,terminal_at,encrypted_payload,last_outcome,
  attempt_id,worker_id,lease_until)
  ON aegaeon.notification_messages TO :"runtime_role";
GRANT SELECT, UPDATE(completed_at,outcome) ON aegaeon.notification_attempts TO :"runtime_role";
GRANT SELECT, UPDATE(active_messages,public_active_messages)
  ON aegaeon.notification_queue_capacity TO :"runtime_role";
GRANT SELECT,INSERT ON aegaeon.audit_events, aegaeon.audit_events_default TO :"runtime_role";
GRANT SELECT ON aegaeon.user_attribute_sources, aegaeon.active_runtime_environments TO :"runtime_role";
-- SELECT FOR SHARE on this joined view requires one updateable view column.
GRANT UPDATE(configuration_version_id) ON aegaeon.active_runtime_environments TO :"runtime_role";
SELECT aegaeon.subject_history_check_runtime_role(:'runtime_role');
SELECT aegaeon.subject_history_preflight(:'authority_runtime_role');
\if :commit
COMMIT;
\else
ROLLBACK;
\endif
