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
-- A combined serving/management role retains control-plane capabilities.
-- When roles are separate, pass the canonical management role to both runs.
\if :{?management_runtime_role}
\else
  \set management_runtime_role :runtime_role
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
-- Factor incarnation and retirement rows are maintained exclusively by
-- aegaeon_subject_owner SECURITY DEFINER triggers; runtime receives read-only visibility.
GRANT SELECT ON aegaeon.end_user_retired_factor_ids TO :"runtime_role";
-- End-user WebAuthn uses insert and consume only. Do not grant these
-- capabilities to a separate management writer.
SELECT :'runtime_role' = :'authority_runtime_role' AS local_auth_writer \gset
-- Clear only predecessor table grants before rebuilding the allowlist.
-- Preserve detection of unexpected standalone column grants.
SELECT has_table_privilege(:'runtime_role', 'aegaeon.end_user_recovery_permits', 'INSERT') AS direct_permit_insert \gset
\if :direct_permit_insert
REVOKE INSERT ON aegaeon.end_user_recovery_permits FROM :"runtime_role";
\endif
\if :local_auth_writer
GRANT SELECT, INSERT, DELETE ON aegaeon.runtime_webauthn_challenges TO :"runtime_role";
GRANT SELECT, INSERT ON
    aegaeon.end_user_webauthn_handles,
    aegaeon.end_user_webauthn_credentials,
    aegaeon.end_user_totp_replay_state,
    aegaeon.end_user_totp_factors,
    aegaeon.end_user_recovery_codes,
    aegaeon.end_user_recovery_requests TO :"runtime_role";
GRANT SELECT ON aegaeon.end_user_recovery_permits TO :"runtime_role";
GRANT UPDATE (sign_count, backup_state, security_revision, revoked_at) ON aegaeon.end_user_webauthn_credentials TO :"runtime_role";
GRANT UPDATE (security_revision, revoked_at, wrapping_key_id, encrypted_seed) ON aegaeon.end_user_totp_factors TO :"runtime_role";
GRANT UPDATE (last_accepted_step, consecutive_failures, locked_until) ON aegaeon.end_user_totp_replay_state TO :"runtime_role";
GRANT UPDATE (redeemed_at, revoked_at) ON aegaeon.end_user_recovery_codes TO :"runtime_role";
GRANT UPDATE (notification_state, notified_at, closed_at) ON aegaeon.end_user_recovery_requests TO :"runtime_role";
GRANT UPDATE (consumed_at) ON aegaeon.end_user_recovery_permits TO :"runtime_role";
\endif
-- Separate management roles receive metadata and containment operations only.
\if :local_auth_writer
\else
REVOKE SELECT ON aegaeon.end_user_recovery_requests, aegaeon.end_user_recovery_permits
  FROM :"runtime_role";
GRANT SELECT(environment_id,end_user_id,id,credential_id,cose_algorithm,sign_count,backup_eligible,backup_state,aaguid,requested_conveyance,registered_at,security_revision,revoked_at),
      UPDATE(security_revision,revoked_at) ON aegaeon.end_user_webauthn_credentials TO :"runtime_role";
GRANT SELECT(environment_id,end_user_id,id,algorithm,envelope_version,wrapping_key_id,security_revision,revoked_at),
      UPDATE(security_revision,revoked_at) ON aegaeon.end_user_totp_factors TO :"runtime_role";
GRANT SELECT(environment_id,end_user_id,lookup_id,redeemed_at,revoked_at),
      UPDATE(revoked_at) ON aegaeon.end_user_recovery_codes TO :"runtime_role";
GRANT SELECT(environment_id,end_user_id,request_id,issued_at,recovery_session_expires_at,
    password_verified,recovery_code_verified,notification_state,notified_at,closed_at), UPDATE(closed_at)
  ON aegaeon.end_user_recovery_requests TO :"runtime_role";
GRANT SELECT(environment_id,end_user_id,request_id,purpose,approved_at,permit_ttl,expires_at,
    approved_by,approval_evidence_id,consumed_at)
  ON aegaeon.end_user_recovery_permits TO :"runtime_role";
\endif
GRANT EXECUTE ON FUNCTION aegaeon.issue_local_factor_recovery_permit(uuid,uuid,uuid,text,bigint,bigint,uuid,uuid)
  TO :"runtime_role";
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
GRANT SELECT ON aegaeon.environment_local_auth_trust_state,
    aegaeon.environment_local_auth_trust_anchors,aegaeon.environment_local_auth_mds_snapshots,
    aegaeon.environment_local_auth_crls,aegaeon.environment_local_auth_replica_observations,
    aegaeon.environment_local_auth_crl_highwater TO :"runtime_role";
SELECT :'runtime_role' = :'management_runtime_role' AS local_auth_trust_writer \gset
\if :local_auth_trust_writer
GRANT INSERT, UPDATE(revision,mds_max_serial,active_mds_digest,active_mds_serial,updated_at)
  ON aegaeon.environment_local_auth_trust_state TO :"runtime_role";
GRANT INSERT, UPDATE(status,retired_by_administrator_id,retired_at)
  ON aegaeon.environment_local_auth_trust_anchors TO :"runtime_role";
GRANT INSERT, UPDATE(active,activated_by_administrator_id,activated_at)
  ON aegaeon.environment_local_auth_mds_snapshots TO :"runtime_role";
GRANT INSERT, UPDATE(active,superseded_at)
  ON aegaeon.environment_local_auth_crls TO :"runtime_role";
\else
REVOKE INSERT,UPDATE ON aegaeon.environment_local_auth_trust_state,
    aegaeon.environment_local_auth_trust_anchors,aegaeon.environment_local_auth_mds_snapshots,
    aegaeon.environment_local_auth_crls FROM :"runtime_role";
REVOKE UPDATE(revision,mds_max_serial,active_mds_digest,active_mds_serial,updated_at)
  ON aegaeon.environment_local_auth_trust_state FROM :"runtime_role";
REVOKE UPDATE(status,retired_by_administrator_id,retired_at)
  ON aegaeon.environment_local_auth_trust_anchors FROM :"runtime_role";
REVOKE UPDATE(active,activated_by_administrator_id,activated_at)
  ON aegaeon.environment_local_auth_mds_snapshots FROM :"runtime_role";
REVOKE UPDATE(active,superseded_at) ON aegaeon.environment_local_auth_crls FROM :"runtime_role";
\endif
GRANT INSERT, UPDATE(observed_revision,observed_trust_fingerprint,observed_mds_serial,observed_mds_digest,
    observed_crl_set_digest,verified_ok,observed_at,high_water_mds_serial,high_water_active_mds_serial,high_water_revision)
  ON aegaeon.environment_local_auth_replica_observations TO :"runtime_role";
GRANT SELECT, INSERT, UPDATE (generation) ON aegaeon.end_user_registration_generations TO :"runtime_role";
-- Withdrawal releases only the subject's verified address and outstanding mail.
-- A separately provisioned management writer does not need enqueue or claim authority.
GRANT SELECT ON aegaeon.verified_contact_states TO :"runtime_role";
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
-- Verify each SET-reachable role and its inherited privileges before commit.
-- ADMIN can change membership options even when INHERIT and SET are false.
-- Management must not administer roles, including otherwise inaccessible bridges.
\if :local_auth_writer
\else
SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_roles AS reachable
 WHERE pg_catalog.pg_has_role(:'runtime_role', reachable.oid, 'SET')
 AND (
    EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles AS administered
      WHERE pg_catalog.pg_has_role(reachable.oid, administered.oid, 'MEMBER WITH ADMIN OPTION')
    )
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_totp_factors','encrypted_seed','SELECT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_codes','verifier','SELECT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_requests','recovery_session_id','SELECT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_permits','recovery_session_id','SELECT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_permits','recovery_session_expires_at','SELECT')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_recovery_permits','INSERT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_webauthn_credentials','x5c','SELECT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_webauthn_credentials','public_key','SELECT')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_webauthn_handles','SELECT,INSERT,UPDATE')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_totp_replay_state','SELECT,INSERT,UPDATE')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_webauthn_credentials','INSERT')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_totp_factors','INSERT')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_recovery_codes','INSERT')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_webauthn_credentials','sign_count','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_webauthn_credentials','backup_state','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_totp_factors','encrypted_seed','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_totp_factors','wrapping_key_id','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_codes','redeemed_at','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_requests','notification_state','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_requests','notified_at','UPDATE')
 OR pg_catalog.has_column_privilege(reachable.oid,'aegaeon.end_user_recovery_permits','consumed_at','UPDATE')
 OR pg_catalog.has_any_column_privilege(reachable.oid,'aegaeon.end_user_recovery_requests','INSERT')
 )
) AS excess_factor_management_authority \gset
\if :excess_factor_management_authority
DO $guard$
BEGIN
  RAISE EXCEPTION 'separate management role has excess factor authority';
END
$guard$;
\endif
\endif
SELECT aegaeon.subject_history_check_runtime_role(:'runtime_role');
SELECT aegaeon.subject_history_preflight(:'authority_runtime_role');
\if :commit
COMMIT;
\else
ROLLBACK;
\endif
