# Tamarin Proof Status

Last updated: 2026-03-10

> **Status note (2026-12-27):** The counts below are a historical 2026-03-10
> snapshot. The current required selection is `ci/tamarin_proofs.sh`, and
> results are admitted per requested lemma by
> `scripts/validation/admit_tamarin_lemmas.py` (see
> `docs/verification/runbooks/tamarin-evidence-admission.md`). Six selected
> theories carry registered wellformedness exceptions recorded in
> `spec/tamarin-evidence.json`; `no_token_after_revocation` in
> `authcode/refresh_token_rotation.spthy` now quantifies `new_rt` and `count`.
> Under Issue #579, `stepup/stepup_acr_enforcement.spthy` was refactored to a
> rule-generated five-profile lattice with bounded per-epoch slots (resolving
> Session-provenance non-convergence), verified across 5 `exists-trace`
> reachability witnesses and 11 all-trace lemmas (`0` wellformedness warnings),
> promoted into `ci/tamarin_proofs.sh`, and removed from
> `ci/tamarin_proofs_extended.sh`.
>
> **Status note (2026-12-28, #575):** `ci/tamarin_proofs.sh` now also selects
> the 2 local authentication design-contract theories (`25 + 30 = 55` lemmas,
> bringing `ci/tamarin_proofs.sh` to `61` theories / `419` lemma selections in
> total) listed under
> [Local Authentication Design Contracts](#local-authentication-design-contracts-575).
> The historical 2026-03-10 counts below do not include them.

## Summary

- **54 total `.spthy` files** in `proofs/tamarin/`
- **51 claim-supporting models verified in CI** via `ci/tamarin_proofs.sh` / `scripts/flake/verify_tamarin.sh` (50 from the 2026-03-10 baseline snapshot plus `stepup/stepup_acr_enforcement.spthy` promoted under Issue #579)
- **215/215 claim-supporting lemmas verified** in the fresh 2026-03-10 baseline rerun (plus 16 lemmas in `stepup/stepup_acr_enforcement.spthy`)
- **1 extended model kept outside the blocking CI baseline** (`federation/trust_anchor_rotation.spthy`; `stepup/stepup_acr_enforcement.spthy` promoted to `ci/tamarin_proofs.sh` under Issue #579)
- **2 shared theory libraries** (included by other models, not verified independently)

## CI-Verified Models (51)

| Directory | Model | Status |
|-----------|-------|--------|
| authcode/ | code_injection.spthy | Verified |
| authcode/ | code_replay.spthy | Verified |
| authcode/ | csrf_protection.spthy | Verified |
| authcode/ | authcode_session_integrity.spthy | Verified |
| authcode/ | state_echo_integrity.spthy | Verified (implemented; 4 lemmas: StateEcho, StateFreshness, StateSingleUse, StateUnpredictability) |
| authcode/ | refresh_token_rotation.spthy | **Phase 8** — 6 lemmas: rotation_single_use, replay_detection_and_revocation, rotation_chain_integrity, cross_client_isolation, rotation_count_monotonicity, no_token_after_revocation |
| authorize/ | error_redirect_state.spthy | Verified |
| authorize/ | success_redirect_code_state.spthy | Verified |
| bearer/ | bearer_bcp.spthy | Verified |
| bearer/ | cnf_single_key.spthy | Verified |
| client_auth/ | client_authentication.spthy | Verified |
| client_auth/ | token_endpoint_auth_required.spthy | Verified |
| client_auth/ | private_key_jwt.spthy | Verified |
| dpop/ | dpop_replay.spthy | Verified |
| introspection/ | introspection_security.spthy | Verified |
| jwt_bearer/ | jwt_bearer_security.spthy | Verified |
| oidc/ | oidc_core.spthy | Verified |
| oidc/ | id_token_nonce.spthy | Verified |
| oidc/ | iss_mixup.spthy | Verified |
| oidc/ | logout_session_termination.spthy | Verified |
| oidc/ | front_channel_logout.spthy | **Phase 8** — 5 lemmas: session_termination_reach, post_logout_redirect_validation, no_open_redirect, iframe_origin_check, logout_consistency |
| oidc/ | userinfo_security.spthy | **Phase 8** — 5 lemmas: access_token_required, scope_claim_correspondence, no_claim_leakage, sub_consistency, token_binding_check |
| par/ | par_security.spthy | Verified |
| par/ | par_redirect_integrity.spthy | Verified |
| par/ | jar_par_fixation.spthy | Verified |
| pkce/ | pkce_security.spthy | Verified |
| rar/ | rar_authorization_details.spthy | Verified |
| resource/ | resource_indicators.spthy | Verified |
| revocation/ | revocation_auth.spthy | Verified |
| stepup/ | stepup_soundness.spthy | Verified (reworked 2026-08-05: reachability witness added; previously vacuous) |
| stepup/ | stepup_acr_enforcement.spthy | Verified (promoted 2026-12-27 under Issue #579: 5 reachability witnesses + 11 five-profile ACR/phishing-resistance/max_age lemmas) |
| token_exchange/ | token_exchange_security.spthy | Verified |
| federation/ | id_token_chain.spthy | Verified (T-4/T-5/T-7 fixed; 9 lemmas including unforgeability) |
| federation/ | rp_brokering.spthy | Verified (fixed 2026-02-13; 7 sound lemmas) |
| federation/ | account_linking.spthy | Verified (enhanced 2026-02-13; 8 lemmas) |
| federation/ | trust_chain.spthy | Verified (enhanced 2026-02-13; 9 lemmas) |
| federation/ | upstream_refresh_rotation.spthy | Verified (5 lemmas: rotation_single_use, replay_triggers_detection, token_chain_integrity, consumed_was_active, cross_client_isolation) |
| federation/ | account_unlinking.spthy | Verified (4 lemmas: no_auth_after_unlink, unlink_requires_admin, link_uniqueness, auth_requires_link) |
| federation/ | federation_key_rotation.spthy | Verified (5 lemmas: token_provenance, verified_uses_registered_key, rotation_continuity, post_rotation_old_key_valid, registered_key_authenticity) |
| federation/ | federation_ssrf_chain.spthy | Verified (3 lemmas: no_internal_fetch, authority_hint_validated, chain_requires_fetch) — C-3 finding |
| federation/ | rp_authorize_callback.spthy | Verified (7 lemmas: authorize_callback_binding, trust_chain_cache_soundness, id_token_issuer_verification, no_callback_without_chain, cache_reuse_consistency, session_state_integrity, id_token_unforgeability) |
| federation/ | cache_poisoning_resistance.spthy | Verified (5 lemmas: no_unverified_cache, attacker_cannot_poison, environment_isolation, cache_entry_authenticity, no_stale_key_cache) |
| federation/ | account_link_isolation.spthy | Verified (5 lemmas: cross_tenant_isolation, cross_env_denial, upstream_sub_binding, environment_scoped_login, link_tenant_binding) |
| management/ | policy_downgrade.spthy | Verified (3 lemmas: policy_monotonicity, no_silent_downgrade, upgrade_always_allowed) — H-4 finding |
| management/ | key_rotation_race.spthy | Verified (4 lemmas: always_one_active_key, rotation_preserves_environment, rotation_single_use, key_provenance) — M-5 finding |
| management/ | policy_enforcement_monotonicity.spthy | Verified (7 lemmas: fallback_monotonicity, child_cannot_weaken_parent, global_pkce_enforced, timed_exception_auto_expire, exception_requires_admin, resolution_preserves_global, effective_policy_deterministic) |
| device_auth/ | device_authorization_security.spthy | **Phase 6** — 8 lemmas: no_token_without_user_approval, device_code_single_use, user_code_device_binding, no_token_after_expiry, device_code_not_in_network, environment_isolation, polling_requires_valid_code, no_token_after_denial |
| introspection/ | jwt_introspection_security.spthy | **Phase 6** — 6 lemmas: response_unforgeability, audience_binding, issuer_binding, no_token_swap, jti_replay_prevention, cross_tenant_isolation |
| federation/ | op_entity_configuration.spthy | **Phase 6** — 7 lemmas: entity_config_self_signed, entity_config_integrity, subordinate_only_for_registered, fetch_serves_valid_subordinate, resolve_chain_integrity, no_cross_environment_subordinate, chain_unforgeability |

## Local Authentication Design Contracts (#575)

Both theories are symbolic design contracts. They claim no mounted HTTP
ceremony and no Rust refinement. Every lemma below is selected individually
and admitted by `scripts/validation/admit_tamarin_lemmas.py` under the
600-second per-lemma budget.

| Model | Lemmas | Notes |
|---|---|---|
| local_auth/webauthn_downgrade.spthy | 25 (1 induction helper `pw_revision_revocation`; 10 reachability, witnessing both password-paired and passwordless `attested_hardware_key` paths, challenge rejection, and caller requests weaker than the Environment floor; 12 security; 2 negative-control witnesses) | Five #531 / #579 profiles under a trusted serving-Environment policy floor, per-Environment RP ID / origin bindings (`rp_id(env)`, `rp_origin(env)`), and fixed-rank ACR order (`transaction_bound_to_serving_environment`). Covers pre-verification transaction-bound challenge consumption, password-incarnation invalidation on reset across both password verification and password-dependent session issuance (`pw_revision_chain` and `session_reach`), injective agreement, a different-origin intermediary, enforcement of the bound serving Environment minimum, and no downgrade under an Environment floor or original caller `TransactionStarted` phishing-resistant requirement. |
| local_auth/lost_factor_recovery.spthy | 30 (2 induction helpers `revision_revocation` and `pw_revision_revocation`; 7 reachability, including a separately enrolled passwordless passkey session on a password-holding account surviving an email password reset; 19 security; 2 negative-control witnesses) | Lost last factor, with and without a recovery code. Covers the independent #315 permit, explicit separation between `!PasswordlessEligible` passkeys and second-factor-only authenticators on `password_second_factor` accounts (`second_factor_requires_live_password`), two-axis password-incarnation invalidation on reset or rotation across password preparation, sign-in completion, and already-issued password-dependent session use while preserving independent factors and passwordless passkey sessions, the #321 email-reset and session-authority non-bypass, live account-revision and recovery-session requirements at permit issuance (`permit_issuance_requires_live_revision_and_session`), single-use permits before abstract linear-token expiry (wall-clock finite TTL bounds and the `min(approved_at + permit_ttl, recovery_session_expires_at)` deadline arithmetic are external #571 / #579 premises outside Tamarin), revocation of old factors, sessions, unused codes and sibling outstanding recovery requests/permits on replacement, and zero ordinary-session privilege across recovery initiation and replacement (`ordinary_session_requires_eligible_sign_in`, `recovery_cookie_never_grants_ordinary_session`, and `no_ordinary_session_from_recovery_ceremony`). Uses goal-ordering tactics `revision_chain`, `pw_revision_chain`, `pw_lemma_unfold`, `session_reach`, `security_non_bypass`, `permit_issuance_live`, and `post_replacement_order`. |

Premises are recorded in
`docs/verification/claims/assumptions/current-register.md` §5. Model scope is
recorded in `docs/verification/claims/model-fidelity-register.md`.

## Excluded from CI

| File | Reason |
|------|--------|
| common.spthy | Shared theory library (included by other models) |
| common/common_model.spthy | Shared theory library (included by other models) |
| federation/trust_anchor_rotation.spthy | Extended federation trust-anchor lifecycle model. Not referenced by the current compliance-matrix claim set; kept in `ci/tamarin_proofs_extended.sh` because `revoked_anchor_no_trust` / `rollback_prevention` exceed the blocking CI budget. |

## Fixes Applied

### T-4: issuer_rewriting_integrity (id_token_chain.spthy)
- **Problem**: Lemma was trivially satisfied — DownstreamRP_Verify used `!DS_IDToken_Record` (server-side fact) to match the token, so the issuer was always correct by construction.
- **Fix**: DownstreamRP_Verify now uses purely cryptographic verification (`In()` + `verify()` against broker public key). The RP receives tokens from the attacker-controlled network. The lemma proves that the claimed issuer must be the broker's registered issuer, or a signing key was compromised. Non-trivial because the attacker could inject tokens with arbitrary issuers, but only broker-signed tokens pass verification.

### T-5/T-7: Federation secrecy lemmas (id_token_chain.spthy)
- **Problem**: Secrecy lemmas were trivially satisfied because tokens are public via `Out()` (front-channel transport by design).
- **Fix**: Replaced with **unforgeability** properties:
  - `downstream_token_unforgeability`: A verified downstream token was either legitimately issued by the broker (with a valid upstream chain), or a signing key was compromised.
  - `end_to_end_authentication`: Downstream RP authentication requires upstream IdP authentication, unless a key was compromised.
  - These are non-trivial because the RP performs crypto-only verification on tokens received from the network.

### state_echo_integrity.spthy (placeholder → implemented)
- **Problem**: Was a placeholder with only commented-out sketch.
- **Fix**: Full implementation with 3 rules (Client_Initiate, AS_Issue_Code, Client_Accept) and 4 verified lemmas (StateEcho, StateFreshness, StateSingleUse, StateUnpredictability).

## Phase 6 New Models

### device_auth/device_authorization_security.spthy (RFC 8628)
Models the Device Authorization Grant flow. Device obtains (device_code, user_code) from AS; user authorizes via out-of-band verification URI; device polls for token. Key design: device_code never enters Out() (HTTPS-only channel), user_code is public. Linear fact chain: AS_Pending → AS_Approved → consumed by AS_Issue_Token. Covers DA-1 through DA-7 threat model. Hash-based storage modeled via h(device_code).

### introspection/jwt_introspection_security.spthy (RFC 9701)
Models JWT-formatted introspection responses. Extends the existing RFC 7662 model with signed responses. Uses builtins: signing for SUF-CMA unforgeability proofs. JWT response binds token identity, audience (RS), and issuer (AS) inside the signed claims. Non-trivial: RS receives JWT via In() (Dolev-Yao attacker can inject forged responses). Covers JI-1 through JI-6 threat model. Note: implementation uses HS256 (HMAC); model uses asymmetric signing — properties hold for both against network attacker.

### stepup/stepup_acr_enforcement.spthy (RFC 9470 + Five-Profile Local ACR Lattice, CI-gated)
Refines minimal `stepup_soundness.spthy` (2 lemmas) to Aegaeon's fixed-rank five-profile local ACR partial order (`password_only`, `password_plus_totp`, `password_plus_security_key`, `passkey_uv` keyed by Environment `mfa_eligible` / `not_mfa_eligible` policy, `attested_hardware_key`) plus orthogonal `phishing_resistant` enforcement, unknown-ACR fail-closed rejection, achieved-ACR preservation, challenge single-use, five-profile downgrade exclusion (`no_acr_downgrade`), and `max_age` expiry/re-authentication.

**Promoted to `ci/tamarin_proofs.sh` (2026-12-27, Issue #579).** The historical 2026-08-25 backward-search non-convergence was resolved by structuring session stages as a strict acyclic DAG of linear stage facts (`Session_Fresh` -> `StepUp_Challenge` -> `Session_SteppedUp`, `Expired_Session` -> `Session_Reauthed`) and replacing global ordering `restriction`s with Environment-keyed rule-generated `!Satisfies` facts (`Env_Setup_MfaEligible` / `Env_Setup_NotMfaEligible`, aligned with `#575`). All 16 selected lemmas (5 `exists-trace` non-vacuity witnesses + 11 security properties) verify in seconds under `tamarin-prover` 1.12.0 with `0` wellformedness warnings and back `WEBAUTHN-012` (`partial`) alongside `fstar/stepup/StepUp.fst` and `stepup/stepup_soundness.spthy`. Modeling bounds — one linear resource access per terminal stage (`F_Session_Live`), no post-access expiry or post-reauth step-up in the same trace, and `no_acr_downgrade` permitting incomparable resource-requested step-ups while excluding same-profile and strict downward lattice transitions — are recorded in the theory header and `docs/verification/claims/model-fidelity-register.md`.

The #579 ceremony-evidence repair requires a linear `AuthCeremony` in both
step-up completion modes, as in initial authentication and max-age reauthentication.
`achieved_acr_preserved` now relates access to the ceremony producer event and its
session-bound consumption. Standard and phishing-resistant step-up each have a
reachability witness. Ceremony producers remain an abstraction of successful
profile verification, not proof of runtime factor ownership or cryptographic
verification. Removing either step-up ceremony premise must invalidate the
strengthened correspondence; a successful run of the old label-only lemma is
insufficient evidence for that requirement.

### federation/op_entity_configuration.spthy (Federation OP)
Models Aegaeon as OP in federation. Entity Configuration (iss==sub, self-signed), subordinate statement issuance (registered RPs only), fetch/resolve endpoint security. Full chain verification: RP → OP → TA with JWS checks at each level. Key rotation with grace period. Proves unforgeability under Dolev-Yao.

## Phase 8 New Models

### authcode/refresh_token_rotation.spthy (RFC 9700 Local Refresh Token Rotation)
Models the AS-side refresh token rotation mechanism per RFC 9700 §6.1. Refresh tokens are bound to (client, user) with a monotonically increasing rotation_count. Each rotation consumes the old RT (linear fact) and issues a fresh RT. Replay detection: if a consumed RT is presented again, the AS detects the attack and triggers cascade revocation of the entire token family. Key design: Active_RT is a linear fact (consumed on rotation), Consumed_RT is persistent (enables replay detection), Revoked_Family triggers cascade invalidation. Models client compromise (RT leak to Dolev-Yao attacker). Implementation correspondence: TokenStore::rotate_refresh_token (store.rs:360), RefreshToken::rotate (types.rs:250), TokenStore::revoke_token (store.rs:398).

### oidc/front_channel_logout.spthy (OIDC Front-Channel Logout)
Extends the back-channel-only logout model (logout_session_termination.spthy) with front-channel (iframe-based) logout and post_logout_redirect_uri security. Models RP-initiated logout via end_session_endpoint with id_token_hint validation (JWS signature check via signing builtin). Front-channel: OP renders iframes with src constrained to registered frontchannel_logout_uri per RP. Post-logout redirect: validated against client's registered post_logout_redirect_uris allowlist (no open redirect). Proves that front-channel and back-channel notifications produce consistent session termination for the same sid. Implementation correspondence: logout() handler (web/mod.rs:7884), validate_post_logout_redirect_uri (client_registry.rs:286), dispatch_backchannel_logout (web/mod.rs:7840).

### oidc/userinfo_security.spthy (OIDC UserInfo Endpoint)
Models the UserInfo endpoint (OIDC Core §5.3) security. Access tokens issued with specific scopes; UserInfo returns only claims matching the granted scope. Sub claim always returned (OIDC Core §5.3.2). Sender-constrained tokens (DPoP/mTLS) require proof-of-possession: binding_proof must match binding_key stored at issuance. Attacker model includes token theft without binding key (stolen bearer token cannot pass sender binding check). Scope→claim correspondence is structurally enforced: Active_Token carries granted scope, !User_Claim requires matching scope. Implementation correspondence: UserinfoEndpoint::fetch_userinfo (userinfo.rs:273), filter_claims_by_scope (userinfo.rs:190), TokenPolicyContext enforcement.

## Lemma Count Summary

| Category | Models | Lemmas |
|----------|--------|--------|
| authcode | 6 | 26 |
| authorize | 2 | 6 |
| bearer | 2 | 13 |
| client_auth | 3 | 7 |
| device_auth | 1 | 8 |
| dpop | 1 | 4 |
| introspection | 2 | 12 |
| jwt_bearer | 1 | 3 |
| oidc | 6 | 25 |
| par | 3 | 13 |
| pkce | 1 | 1 |
| rar | 1 | 6 |
| resource | 1 | 1 |
| revocation | 1 | 2 |
| stepup | 2 | 8 |
| token_exchange | 1 | 3 |
| federation | 13 | 81 |
| management | 3 | 14 |
| **Total** | **52** | **245** |
