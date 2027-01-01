#!/usr/bin/env bash
# Shared list of Tamarin proofs and lemmas for CI and flake verification.
# Paths are relative to proofs/tamarin.
PROOFS=(
	# Diagnostic selected-state policy; no product refinement claim.
	"organizations/restore_credentials.spthy:selected_password_can_authenticate,authentication_uses_selected_state,old_session_rejected,fresh_session_can_resume,omitted_generation_accepts_old_session"
	"organizations/external_proof_recovery.spthy:old_nonce_proof_rejected,durable_nonce_proof_single_use,fresh_nonce_can_resume,assertion_requires_established_horizon,assertion_can_resume,omitted_nonce_accepts_consumed_proof,omitted_wait_accepts_consumed_assertion"
	# --- authcode ---
	"authcode/snapshot_redemption.spthy:redemption_reachable,stale_worker_reachable,code_single_use,request_binding,validation_before_commit"
	"authcode/code_injection.spthy:no_code_injection,state_binding,code_exchange_reachable"
	"authcode/authcode_session_integrity.spthy:"
	"session_integrity,code_single_use,state_csrf_protection,"
	"nonce_replay_protection,authorization_binding,pkce_code_injection_prevention,"
	"user_authentication,client_authentication,token_session_binding,"
	"no_token_without_authorization,session_flow_reachable"
	"authcode/csrf_protection.spthy:csrf_protection,state_unpredictability,response_accepted_reachable"
	"authcode/code_replay.spthy:code_single_use,code_freshness,code_redemption_reachable"
	"authcode/state_echo_integrity.spthy:"
	"StateEcho,StateFreshness,StateSingleUse,StateUnpredictability,client_accept_reachable"
	"authcode/refresh_token_rotation.spthy:"
	"rotation_single_use,replay_detection_and_revocation,rotation_chain_integrity,"
	"cross_client_isolation,rotation_count_monotonicity,no_token_after_revocation,"
	"rotation_reachable,replay_detection_reachable"

	# --- authorize ---
	"authorize/error_redirect_state.spthy:ErrorRedirectEchoesState,StateEchoEq,redirect_reachable"
	"authorize/success_redirect_code_state.spthy:"
	"SuccessStateEcho,CodeFreshAndBound,RedirectRequiresRequest,CodeIssuedUnique,code_issued_reachable"

	# --- bearer ---
	"bearer/bearer_bcp.spthy:"
	"no_access_after_revocation,mixup_resistance,redirect_uri_exact_match,"
	"dpop_sender_constraint,auth_code_single_use,token_unforgeability,session_integrity,"
	"bearer_flow_reachable"
	"bearer/cnf_single_key.spthy:cnf_single_key,cnf_both_kinds_reachable"

	# --- client_auth ---
	"client_auth/token_endpoint_auth_required.spthy:TokenAuth,token_granted_reachable"
	"client_auth/client_authentication.spthy:client_authentication,client_credential_secrecy,client_authenticated_reachable"
	"client_auth/private_key_jwt.spthy:"
	"pkjwt_client_auth_integrity,pkjwt_audience_binding,"
	"pkjwt_unforgeability,pkjwt_no_replay,token_issued_reachable"

	# --- dpop ---
	"dpop/dpop_replay.spthy:"
	"dpop_resource_grant_reachable,dpop_replay_impossible,"
	"dpop_authentication,dpop_injective_agreement,dpop_freshness_guaranteed"

	# --- introspection ---
	"introspection/introspection_security.spthy:"
	"introspection_requires_authz,introspection_active_was_issued,"
	"introspection_inactive_claim_sound,introspection_confidentiality,"
	"introspection_cache_control,token_owner_privacy,introspection_response_reachable"

	# --- jwt_bearer ---
	"jwt_bearer/jwt_bearer_security.spthy:"
	"jwt_bearer_grant_integrity,jwt_bearer_unforgeability,jwt_bearer_no_replay,"
	"jwt_bearer_grant_reachable"

	# --- lti ---
	# Transactional LTI publication only; browser, crypto and suppliers are separate.
	"lti/launch_publication.spthy:publication_reachable,overlapping_workers_reachable,rollback_retry_reachable,intent_single_commit,immutable_authority_binding,request_validated_before_commit,revision_revocation,revoked_revision_cannot_commit"

	# --- local_auth ---
	# Design contracts only (#575, 25 + 30 = 55 selected lemmas): no mounted
	# ceremony or Rust refinement. Insecure_* rules are negative controls
	# witnessed by exists-trace lemmas.
	"local_auth/webauthn_downgrade.spthy:"
	"password_only_session_reachable,password_plus_totp_session_reachable,"
	"password_plus_security_key_session_reachable,passkey_uv_session_reachable,"
	"attested_hardware_key_session_reachable,attested_hardware_key_passwordless_session_reachable,"
	"phishing_resistant_session_reachable,passkey_satisfies_totp_requirement_reachable,"
	"rejected_webauthn_attempt_reachable,trusted_policy_resists_weaker_request_reachable,"
	"pw_revision_revocation,replaced_password_rejected,revoked_password_blocks_session_issuance,"
	"challenge_single_acceptance,"
	"rejected_attempt_consumes_challenge,webauthn_injective_agreement,"
	"different_origin_intermediary_rejected,transaction_bound_to_serving_environment,"
	"achieved_profile_has_method_evidence,"
	"no_downgrade_under_phishing_resistant_requirement,trusted_environment_minimum_enforced,"
	"passkey_dominates_totp_only_when_mfa_eligible,issued_session_respects_fixed_acr_order,"
	"origin_check_omitted_accepts_relay,capability_check_omitted_allows_totp_downgrade"
	"local_auth/lost_factor_recovery.spthy:"
	"revision_revocation,pw_revision_revocation,network_recovery_request_reachable,"
	"passkey_only_recovery_with_code_reachable,passkey_only_recovery_without_code_reachable,"
	"password_second_factor_recovery_with_code_reachable,"
	"password_second_factor_recovery_without_code_reachable,"
	"password_email_code_compromise_with_owner_sign_in_reachable,"
	"passkey_session_survives_password_reset_reachable,"
	"replaced_password_rejected,revoked_password_blocks_sign_in_completion,"
	"revoked_password_invalidates_bound_session,"
	"email_reset_rejected_for_passkey_only,replacement_factor_not_adversary_chosen,"
	"password_email_code_do_not_bypass_second_factor,"
	"adversary_session_use_requires_stolen_factor,"
	"replacement_requires_independent_permit,replacement_only_from_owner_request,"
	"second_factor_requires_live_password,"
	"permit_single_use_before_expiry,permit_issuance_requires_live_revision_and_session,"
	"old_factor_rejected_after_replacement,old_session_rejected_after_replacement,"
	"unused_recovery_code_rejected_after_replacement,"
	"outstanding_requests_invalidated_after_replacement,"
	"ordinary_session_requires_eligible_sign_in,"
	"recovery_cookie_never_grants_ordinary_session,"
	"no_ordinary_session_from_recovery_ceremony,"
	"password_and_code_alone_would_allow_takeover,account_name_approval_would_admit_adversary_request"

	# --- oidc ---
	"oidc/iss_mixup.spthy:no_issuer_mixup,issuer_binding,issuer_validated_reachable"
	"oidc/oidc_core.spthy:"
	"id_token_session_binding,nonce_replay_prevention,session_integrity,"
	"token_binding_integrity,auth_code_single_use,no_access_after_revocation,"
	"id_token_secrecy,auth_time_consistency,pkce_code_injection_prevention,"
	"pkce_flow_reachable,oidc_verify_reachable"
	"oidc/id_token_nonce.spthy:nonce_session_integrity,session_established_reachable"
	"oidc/logout_session_termination.spthy:"
	"logout_requires_id_token,no_id_token_after_logout,backchannel_logout_jti_stable,"
	"backchannel_logout_reachable"
	"oidc/front_channel_logout.spthy:"
	"session_termination_reach,post_logout_redirect_validation,no_open_redirect,"
	"iframe_origin_check,logout_consistency,fc_logout_reachable"
	"oidc/userinfo_security.spthy:"
	"access_token_required,scope_claim_correspondence,no_claim_leakage,"
	"sub_consistency,token_binding_check,sender_binding_reachable"

	# --- par ---
	"par/par_redirect_integrity.spthy:"
	"redirect_integrity,request_uri_single_use,no_request_uri_injection,"
	"request_uri_consumed_on_use,request_uri_issued_unique,par_flow_reachable"
	"par/par_security.spthy:par_redirect_binding,par_integrity,par_flow_reachable"
	"par/jar_par_fixation.spthy:jar_parameter_fixation,jar_flow_reachable"

	# --- pkce ---
	"pkce/pkce_security.spthy:token_issuance_reachable,mismatched_verifiers_cannot_inject_codes"

	# --- rar ---
	"rar/rar_authorization_details.spthy:"
	"par_authorization_details_used,par_storage_requires_auth,"
	"par_precedence_over_query,request_object_precedence_over_query,"
	"request_object_precedence_over_form,request_object_overrides_form_in_par,"
	"authorization_details_reachable"

	# --- resource ---
	"resource/resource_indicators.spthy:resource_access_reachable,resource_audience_enforced"

	# --- revocation ---
	"revocation/revocation_auth.spthy:token_revocation_reachable,authorized_revocation,revocation_authorization"

	# --- stepup ---
	"stepup/stepup_soundness.spthy:token_issuance_reachable,stepup_soundness"
	"stepup/stepup_acr_enforcement.spthy:"
	"access_granted_by_dominance_reachable,mfa_passkey_satisfies_totp_reachable,"
	"stepup_upgrade_reachable,stepup_standard_upgrade_reachable,reauth_after_max_age_reachable,"
	"acr_level_enforcement,unknown_acr_fails_closed,phishing_resistant_enforcement,"
	"non_mfa_passkey_cannot_satisfy_totp,seckey_and_passkey_incomparable,"
	"achieved_acr_preserved,challenge_session_binding,no_acr_downgrade,"
	"step_up_preserves_identity,challenge_single_use,max_age_triggers_reauth"

	"token_exchange/token_exchange_targets.spthy:registered_target,grant_origin,no_write_regrowth,root_revocation,revocation_stops_descendants,revocation_stops_online_use,distinct_target_reachable,repeated_narrowing_reachable"
	# --- token_exchange ---
	"token_exchange/token_exchange_security.spthy:"
	"token_exchange_scope_subset,token_exchange_preserves_audience_and_client,"
	"token_exchange_preserves_sender_binding,token_exchange_reachable"

	# --- federation ---
	"federation/upstream_issuer_policy.spthy:current_policy_origin,legacy_never_accepted,exact_present_issuer,required_issuer_present,single_consumption,profile_code_reachable,discovery_error_reachable,optional_absent_reachable,legacy_submission_reachable,required_omission_submission_reachable,mismatch_submission_reachable"
	"federation/upstream_browser_binding.spthy:"
	"store_lifecycle,deadline_lifecycle,browser_secret_secrecy,consume_browser_and_route_binding,"
	"accepted_browser_and_route_binding,single_consumption,"
	"validated_snapshot_consumed,no_stale_snapshot_consumed,"
	"no_expired_consumption,no_expired_acceptance,"
	"code_callback_reachable,error_callback_reachable,"
	"concurrent_validation_reachable,stale_rejection_reachable,"
	"expiry_rejection_reachable,delayed_return_restarts,"
	"wrong_browser_submission_reachable,wrong_route_submission_reachable,"
	"forged_cookie_submission_reachable,wrong_browser_preserves_legitimate_callback,"
	"wrong_route_preserves_legitimate_callback"
	"federation/rp_brokering.spthy:"
	"flow_relay_integrity,pkce_upstream_required,code_confusion_prevention,"
	"issuer_validation_before_downstream,upstream_code_single_use,"
	"mixup_resistance_brokered,no_downstream_without_upstream,"
	"federation_login_reachable"
	"federation/id_token_chain.spthy:"
	"chain_binding,upstream_jwks_verification,nonce_chain_integrity,"
	"at_hash_downstream_only,claims_provenance,issuer_rewriting_integrity,"
	"no_downstream_without_upstream,downstream_token_unforgeability,"
	"end_to_end_authentication,ds_idtoken_verified_reachable"
	"federation/account_linking.spthy:"
	"unique_upstream_binding,squatting_prevention,linkage_immutability,"
	"cross_idp_isolation,no_auth_without_link,unlink_requires_admin,"
	"account_isolation,link_requires_honest_idp,linked_session_reachable"
	"federation/trust_chain.spthy:"
	"chain_to_trust_anchor,intermediate_chain_key_authenticity,"
	"subordinate_statement_authenticity,metadata_policy_enforcement,"
	"entity_key_uniqueness,key_rotation_authorization,no_trust_without_chain,"
	"intermediate_must_be_verified,direct_chain_no_intermediate,"
	"chain_resolved_reachable"
	"federation/upstream_refresh_rotation.spthy:"
	"rotation_single_use,replay_triggers_detection,token_chain_integrity,"
	"consumed_was_active,cross_client_isolation,token_rotated_reachable"
	"federation/account_unlinking.spthy:"
	"no_auth_after_unlink,unlink_requires_admin,link_uniqueness,auth_requires_link,"
	"fed_auth_reachable"
	"federation/federation_key_rotation.spthy:"
	"idp_key_was_active,token_provenance,verified_uses_registered_key,"
	"rotation_continuity,post_rotation_old_key_valid,registered_key_authenticity,"
	"token_verified_reachable"
	"federation/federation_ssrf_chain.spthy:"
	"no_internal_fetch,authority_hint_validated,chain_requires_fetch,"
	"ssrf_chain_resolved_reachable"
	"federation/rp_authorize_callback.spthy:"
	"authorize_callback_binding,trust_chain_cache_soundness,"
	"id_token_issuer_verification,no_callback_without_chain,"
	"cache_reuse_consistency,session_state_integrity,id_token_unforgeability,"
	"callback_processed_reachable"
	"federation/cache_poisoning_resistance.spthy:"
	"no_unverified_cache,attacker_cannot_poison,environment_isolation,"
	"cache_entry_authenticity,no_stale_key_cache,cache_hit_reachable"
	"federation/account_link_isolation.spthy:"
	"cross_tenant_isolation,cross_env_denial,upstream_sub_binding,"
	"environment_scoped_login,link_tenant_binding,isolated_fed_auth_reachable"
	# --- federation trust anchor rotation ---
	# 5 machine-checkable security lemmas + 2 non-vacuity witnesses.
	# EXCLUDED under CI budget: revoked_anchor_no_trust, rollback_prevention.
	# Both need unbounded rotation-chain backward search that does not converge
	# (>550s wall, 44-47 GB RSS locally; OOM-guard killed; the reuse helper is
	# itself non-convergent). Memory footprint alone exceeds hosted-runner RAM.
	# Same budget-exclusion class as management/policy_downgrade (batch-F precedent).
	"federation/trust_anchor_rotation.spthy:"
	"anchor_continuity,no_trust_gap_during_rotation,new_anchor_requires_admin,"
	"anchor_key_authenticity,no_stale_anchor_cache,"
	"trust_anchor_rotation_reachable,trust_anchor_cache_hit_reachable"

	# --- management ---
	"management/policy_downgrade.spthy:"
	"policy_monotonicity,no_silent_downgrade,"
	"downgrade_requires_registered_admin,upgrade_always_allowed,policy_upgrade_reachable"
	"management/key_rotation_race.spthy:"
	"always_one_active_key,rotation_single_use,env_key_was_activated,"
	"rotation_preserves_environment,key_provenance,key_rotation_reachable"
	"management/policy_enforcement_monotonicity.spthy:"
	"fallback_monotonicity,child_cannot_weaken_parent,global_pkce_enforced,"
	"timed_exception_auto_expire,exception_requires_admin,"
	"resolution_preserves_global,effective_policy_deterministic,policy_resolution_reachable"

	# --- device_auth (RFC 8628) ---
	"device_auth/device_authorization_security.spthy:"
	"no_token_without_user_approval,device_code_single_use,"
	"user_code_device_binding,no_token_after_expiry,device_code_not_in_network,"
	"environment_isolation,polling_requires_valid_code,no_token_after_denial,"
	"device_token_reachable"

	# --- introspection (RFC 9701 JWT) ---
	"introspection/jwt_introspection_security.spthy:"
	"response_unforgeability,audience_binding,issuer_binding,no_token_swap,"
	"jti_replay_prevention,cross_tenant_isolation,jwt_introspection_response_reachable"

	# --- federation OP ---
	"federation/op_entity_configuration.spthy:"
	"entity_config_self_signed,entity_config_integrity,"
	"subordinate_only_for_registered,fetch_serves_valid_subordinate,"
	"resolve_chain_integrity,no_cross_environment_subordinate,"
	"chain_unforgeability,rp_trusted_via_chain_reachable"

	# --- sd_jwt (RFC 9901 Selective Disclosure) ---
	"sd_jwt/sd_jwt_selective_disclosure.spthy:"
	"disclosure_non_forgeability,selective_privacy,binding_integrity,"
	"no_disclosure_without_key,salt_uniqueness,no_disclosure_without_salt,"
	"presentation_verified_reachable"

	# --- dcr (RFC 7591/7592 Dynamic Client Registration Management) ---
	"dcr/dcr_management_security.spthy:"
	"registration_token_binding,no_unauthorized_update,client_identity_integrity,"
	"registration_access_token_secrecy,no_unauthorized_delete,rat_rotation_on_update,"
	"client_registration_reachable"

)

normalize_tamarin_proofs() {
	local part
	local current=""

	TAMARIN_PROOF_SPECS=()
	for part in "${PROOFS[@]}"; do
		if [[ $part == *:* ]]; then
			if [[ -n $current ]]; then
				TAMARIN_PROOF_SPECS+=("$current")
			fi
			current="$part"
		else
			current+="$part"
		fi
	done

	if [[ -n $current ]]; then
		TAMARIN_PROOF_SPECS+=("$current")
	fi
}
