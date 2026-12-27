module StepUp

open FStar.All
open FStar.Bytes
open Random

type session_id = string
type client_id = string
type request_id = string
type timestamp = nat

type stepup_challenge = {
  id: challenge_id;
  client: client_id;
  session: session_id;
  request: request_id;
  issued_at: timestamp;
  expires_at: timestamp;
  completed: bool;
}

let issued_before_expires (c: stepup_challenge) : Tot bool =
  c.issued_at <= c.expires_at

let challenge_valid_at (c: stepup_challenge) (now: timestamp) : Tot bool =
  c.issued_at <= now && now <= c.expires_at

let issue_challenge
  (client: client_id)
  (session: session_id)
  (request: request_id)
  (now: timestamp)
  (ttl: nat)
  (entropy: bytes{Bytes.length entropy = 32})
  : Tot stepup_challenge =
  {
    id = fresh_challenge_id entropy;
    client;
    session;
    request;
    issued_at = now;
    expires_at = now + ttl;
    completed = false;
  }

let can_consume_challenge (c: stepup_challenge) (now: timestamp) : Tot bool =
  not c.completed && challenge_valid_at c now

let complete_challenge
  (c: stepup_challenge)
  (now: timestamp)
  : Tot (option stepup_challenge) =
  if can_consume_challenge c now then
    Some { c with completed = true }
  else
    None

let stepup_satisfied (c: stepup_challenge) (now: timestamp) : Tot bool =
  c.completed && challenge_valid_at c now

let can_issue_token
  (requires_stepup: bool)
  (challenge: option stepup_challenge)
  (now: timestamp)
  : Tot bool =
  if requires_stepup then
    match challenge with
    | Some c -> stepup_satisfied c now
    | None -> false
  else
    true

let lemma_issue_binds_inputs
  (client: client_id)
  (session: session_id)
  (request: request_id)
  (now: timestamp)
  (ttl: nat)
  (entropy: bytes{Bytes.length entropy = 32})
  : Lemma
    (ensures (let c = issue_challenge client session request now ttl entropy in
      c.client = client /\
      c.session = session /\
      c.request = request /\
      c.issued_at = now /\
      c.expires_at = now + ttl /\
      c.completed = false))
  = ()

let lemma_issue_bounds
  (client: client_id)
  (session: session_id)
  (request: request_id)
  (now: timestamp)
  (ttl: nat)
  (entropy: bytes{Bytes.length entropy = 32})
  : Lemma
    (ensures (let c = issue_challenge client session request now ttl entropy in
      issued_before_expires c))
  = ()

let lemma_complete_rejects_replay
  (c: stepup_challenge)
  (now: timestamp)
  : Lemma
    (requires c.completed)
    (ensures (complete_challenge c now = None))
  = ()

let lemma_stepup_enforced
  (c: stepup_challenge)
  (now: timestamp)
  : Lemma
    (requires (can_issue_token true (Some c) now))
    (ensures (stepup_satisfied c now))
  = ()

(* Five-profile fixed-rank local ACR dominance lattice and orthogonal
   phishing-resistant capability (Issue #579 / RFC 9470 alignment).
   Mirrors crates/pure/src/local_auth/policy.rs; HTTP/session wiring and
   multi-backend storage remain outside this simplified F* module. *)
type local_auth_profile =
  | PasswordOnly
  | PasswordPlusTotp
  | PasswordPlusSecurityKey
  | PasskeyUv
  | AttestedHardwareKey

let is_phishing_resistant (p: local_auth_profile) : Tot bool =
  match p with
  | PasswordOnly | PasswordPlusTotp -> false
  | PasswordPlusSecurityKey | PasskeyUv | AttestedHardwareKey -> true

let profile_emits_mfa (p: local_auth_profile) (passkey_mfa: bool) : Tot bool =
  match p with
  | PasswordOnly -> false
  | PasswordPlusTotp | PasswordPlusSecurityKey | AttestedHardwareKey -> true
  | PasskeyUv -> passkey_mfa

let profile_dominates
  (achieved required: local_auth_profile)
  (passkey_mfa: bool)
  : Tot bool =
  if achieved = required then true
  else
    match achieved, required with
    | AttestedHardwareKey, _ -> true
    | _, PasswordOnly -> true
    | PasswordPlusSecurityKey, PasswordPlusTotp -> true
    | PasskeyUv, PasswordPlusTotp -> passkey_mfa
    | _, _ -> false

let acr_satisfies
  (achieved required: local_auth_profile)
  (require_pr: bool)
  (passkey_mfa: bool)
  : Tot bool =
  profile_dominates achieved required passkey_mfa &&
  (not require_pr || is_phishing_resistant achieved)

let can_issue_token_for_session
  (achieved_before achieved_after required: local_auth_profile)
  (require_pr: bool)
  (passkey_mfa: bool)
  (challenge: option stepup_challenge)
  (now: timestamp)
  : Tot bool =
  if acr_satisfies achieved_before required require_pr passkey_mfa then
    true
  else
    acr_satisfies achieved_after required require_pr passkey_mfa &&
    can_issue_token true challenge now

let lemma_dominates_reflexive (a: local_auth_profile) (passkey_mfa: bool)
  : Lemma (ensures (profile_dominates a a passkey_mfa))
  = ()

let lemma_dominates_antisymmetric
  (a b: local_auth_profile)
  (passkey_mfa: bool)
  : Lemma
    (requires (profile_dominates a b passkey_mfa /\ profile_dominates b a passkey_mfa))
    (ensures (a = b))
  = ()

let lemma_dominates_transitive
  (a b c: local_auth_profile)
  (passkey_mfa: bool)
  : Lemma
    (requires (profile_dominates a b passkey_mfa /\ profile_dominates b c passkey_mfa))
    (ensures (profile_dominates a c passkey_mfa))
  = ()

let lemma_dominates_preserves_phishing_resistant
  (a b: local_auth_profile)
  (passkey_mfa: bool)
  : Lemma
    (requires (profile_dominates a b passkey_mfa /\ is_phishing_resistant b))
    (ensures (is_phishing_resistant a))
  = ()

let lemma_dominates_preserves_mfa
  (a b: local_auth_profile)
  (passkey_mfa: bool)
  : Lemma
    (requires (profile_dominates a b passkey_mfa /\ profile_emits_mfa b passkey_mfa))
    (ensures (profile_emits_mfa a passkey_mfa))
  = ()

let lemma_passkey_totp_dominance_is_conditional (passkey_mfa: bool)
  : Lemma
    (ensures (profile_dominates PasskeyUv PasswordPlusTotp passkey_mfa = passkey_mfa))
  = ()

let lemma_seckey_and_passkey_incomparable (passkey_mfa: bool)
  : Lemma
    (ensures (
      not (profile_dominates PasswordPlusSecurityKey PasskeyUv passkey_mfa) /\
      not (profile_dominates PasskeyUv PasswordPlusSecurityKey passkey_mfa)))
  = ()

let lemma_totp_never_satisfies_phishing_resistant
  (required: local_auth_profile)
  (passkey_mfa: bool)
  : Lemma
    (ensures (not (acr_satisfies PasswordPlusTotp required true passkey_mfa)))
  = ()

let lemma_insufficient_acr_requires_completed_stepup_and_sufficient_session
  (achieved_before achieved_after required: local_auth_profile)
  (require_pr: bool)
  (passkey_mfa: bool)
  (challenge: option stepup_challenge)
  (now: timestamp)
  : Lemma
    (requires (
      not (acr_satisfies achieved_before required require_pr passkey_mfa) /\
      can_issue_token_for_session achieved_before achieved_after required require_pr passkey_mfa challenge now))
    (ensures (
      acr_satisfies achieved_after required require_pr passkey_mfa /\
      Some? challenge /\
      stepup_satisfied (Some?.v challenge) now))
  = ()
