module LocalAuth.WebAuthnCeremony

module L = FStar.List.Tot
module S = LocalAuth.State
open FStar.Mul

(* Context::authenticate_checked, in the same check order: purpose and
   credential identity, clientDataJSON, RP hash and AT flag, flags, then the
   signature (and stored hardware receipt) before reporting a counter refusal. *)
let verify_assertion p ctx chb s a =
  if creating ctx.binding.purpose || s.id <> a.credential_id || not (id_ok s.id) then Rejected
  else match p.parse_client a.client_data_json with
  | None -> Rejected
  | Some cv ->
    if not (client_ok ctx chb cv) then Rejected
    else if a.auth.rp_hash <> p.sha256 ctx.binding.rp_id || flag_at a.auth.flags then Rejected
    else match check_flags a.auth.flags ctx.require_uv (Some s.eligible) with
    | FlagsErr _ -> Rejected
    | FlagsOk backup ->
      let signed = p.verify s.key_alg s.key (signed_message p a.auth a.client_data_json) a.signature in
      let receipt = stored_hardware_ok p ctx s in
      (match S.evaluate_counter s.counter a.auth.count with
       | S.CounterExhausted | S.CounterDidNotAdvance ->
         if signed && receipt then CounterRefused (S.evaluate_counter s.counter a.auth.count)
         else Rejected
       | _ ->
         if signed && receipt
         then Verified ({ v_counter = a.auth.count; v_backup = backup; v_uv = flag_uv a.auth.flags })
         else Rejected)

let assertion_ceremony p ctx ch now s a commit_ok =
  let c = claim_of ch now in
  let v = if c.may_check then verify_assertion p ctx ch.value s a else Rejected in
  match v with
  | Verified st ->
    if profile_admits ctx s st && commit_ok then
      { challenge_consumed = c.consumed; verdict = v;
        credential_update = Some ({ s with counter = st.v_counter;
                                           backed_up = st.v_backup.backed_up });
        session = Some ({ e_target = ctx.target; e_uv = st.v_uv;
                          e_backup_eligible = st.v_backup.eligible; e_credential = s.id }) }
    else { challenge_consumed = c.consumed; verdict = v; credential_update = None; session = None }
  | _ -> { challenge_consumed = c.consumed; verdict = v; credential_update = None; session = None }

(* Context::register: purpose, clientDataJSON, attestation authenticator data
   (AT set, flags with no stored eligibility, registration counter), offered
   algorithm, key validity and statement handling. *)
let verify_registration p ctx chb r =
  if not (creating ctx.binding.purpose) then None
  else match p.parse_client r.r_client_data_json with
  | None -> None
  | Some cv ->
    if not (client_ok ctx chb cv) then None
    else if r.r_auth.rp_hash <> p.sha256 ctx.binding.rp_id || not (flag_at r.r_auth.flags) then None
    else match check_flags r.r_auth.flags ctx.require_uv None with
    | FlagsErr _ -> None
    | FlagsOk backup ->
      if r.r_auth.count = S.u32_max || not (id_ok r.r_credential_id) then None
      else if not (L.mem r.r_credential_alg ctx.allowed_algorithms) then None
      else if not (p.valid_key r.r_credential_alg r.r_credential_key) then None
      else
        let msg = signed_message p r.r_auth r.r_client_data_json in
        let base = { id = r.r_credential_id; key_alg = r.r_credential_alg; key = r.r_credential_key;
                     eligible = backup.eligible; backed_up = backup.backed_up;
                     counter = r.r_auth.count; hardware = None } in
        match ctx.policy, r.r_statement with
        | Ordinary, StNone -> Some base
        | Ordinary, StSelf (salg, sg) ->
          if salg = r.r_credential_alg && p.verify salg r.r_credential_key msg sg
          then Some base else None
        | RequireHardware _, StNone -> None
        | RequireHardware _, StSelf _ -> None
        | Ordinary, StFull (salg, sg, lalg, lkey, chain_ok) ->
          if chain_ok && lalg = salg && p.verify salg lkey msg sg then Some base else None
        | RequireHardware h, StFull (salg, sg, lalg, lkey, chain_ok) ->
          if chain_ok && hardware_allowed h backup.eligible && lalg = salg && p.verify salg lkey msg sg
          then Some ({ base with hardware = Some ({ r_rp_hash = p.sha256 ctx.binding.rp_id;
                                                   r_id = r.r_credential_id;
                                                   r_key = r.r_credential_key }) })
          else None

let registration_ceremony p ctx ch now r commit_ok =
  let c = claim_of ch now in
  let v = if c.may_check then verify_registration p ctx ch.value r else None in
  match v with
  | Some s ->
    if registration_admits ctx s && commit_ok
    then { r_challenge_consumed = c.consumed; created = Some s }
    else { r_challenge_consumed = c.consumed; created = None }
  | None -> { r_challenge_consumed = c.consumed; created = None }

(* ---------------- Proofs ---------------- *)

let signed_message_layout p a cdj =
  L.append_assoc a.rp_hash (a.flags :: be32 a.count) a.tail;
  L.append_assoc (a.rp_hash @ (a.flags :: be32 a.count)) a.tail (p.sha256 cdj);
  L.append_assoc a.rp_hash ((a.flags :: be32 a.count) @ a.tail) (p.sha256 cdj);
  L.append_assoc (a.flags :: be32 a.count) a.tail (p.sha256 cdj);
  L.append_length a.rp_hash (a.flags :: be32 a.count);
  L.append_length (a.rp_hash @ (a.flags :: be32 a.count)) a.tail;
  L.append_length (auth_data_bytes a) (p.sha256 cdj)

let be32_faithful n = ()

let be32_injective m n = be32_faithful m; be32_faithful n

let verified_assertion_is_signed p ctx chb s a = ()

let verified_assertion_flags_and_counter p ctx chb s a = ()

let counter_refusal_is_classified p ctx chb s a = ()

let assertion_release_requires_verified_commit p ctx ch now s a commit_ok = ()

let assertion_update_preserves_identity_and_eligibility p ctx ch now s a commit_ok =
  let c = claim_of ch now in
  if c.may_check then
    match verify_assertion p ctx ch.value s a with
    | Verified _ -> verified_assertion_flags_and_counter p ctx ch.value s a
    | _ -> ()
  else ()

let consumed_challenge_releases_nothing p ctx ch now s a commit_ok = ()

let assertion_replay_releases_nothing p ctx ch now later s a b commit_ok =
  S.bound_claim_is_final ch.used ch.issued ch.expires now later

let passkey_backup_eligible_rejected p ctx ch now s a commit_ok =
  let c = claim_of ch now in
  if c.may_check then
    match verify_assertion p ctx ch.value s a with
    | Verified _ -> verified_assertion_flags_and_counter p ctx ch.value s a
    | _ -> ()
  else ()

let passkey_requires_uv p ctx ch now s a commit_ok =
  let c = claim_of ch now in
  if c.may_check then
    match verify_assertion p ctx ch.value s a with
    | Verified _ -> verified_assertion_flags_and_counter p ctx ch.value s a
    | _ -> ()
  else ()

let hardware_only_rejections p ctx ch now s a commit_ok =
  let c = claim_of ch now in
  if c.may_check then
    match verify_assertion p ctx ch.value s a with
    | Verified _ ->
      verified_assertion_flags_and_counter p ctx ch.value s a;
      verified_assertion_is_signed p ctx ch.value s a
    | _ -> ()
  else ()

let verified_registration_contract p ctx chb r = ()

let registration_rejects_unoffered_algorithm p ctx chb r = ()

let hardware_registration_rejections p ctx chb r = ()

let registration_release_requires_verified_commit p ctx ch now r commit_ok = ()

private let rec invariant_steps (p:provider) (ctx:context) (s:stored)
  (steps:list (challenge & int & assertion & bool))
  : Lemma (requires (s.backed_up ==> s.eligible))
          (ensures (let t = apply_updates p ctx s steps in
                    t.eligible = s.eligible /\ t.id = s.id /\ t.key = s.key /\
                    (t.backed_up ==> t.eligible) /\ t.counter >= s.counter))
          (decreases steps) =
  match steps with
  | [] -> ()
  | hd :: rest ->
    let (ch, now, a, ok) = hd in
    assertion_update_preserves_identity_and_eligibility p ctx ch now s a ok;
    let r = assertion_ceremony p ctx ch now s a ok in
    (match r.credential_update with
     | Some u -> invariant_steps p ctx u rest
     | None -> invariant_steps p ctx s rest)

let backup_eligibility_is_invariant p ctx s steps = invariant_steps p ctx s steps

(* ---------------- Witnesses ---------------- *)

let rec zeros (n:nat) : Tot (l:bytes{L.length l = n}) =
  if n = 0 then [] else 0 :: zeros (n - 1)

let zero_hash : hash32 = zeros 32

(* A toy provider: constant hash; a signature verifies iff it equals the message. *)
let toy : provider = {
  sha256 = (fun _ -> zero_hash);
  verify = (fun _ _ msg sg -> msg = sg);
  valid_key = (fun _ _ -> true);
  parse_client = (fun raw -> match raw with
                  | [0] -> Some ({ ctype = WebAuthnGet; cchallenge = [7]; corigin = 1 })
                  | [1] -> Some ({ ctype = WebAuthnCreate; cchallenge = [7]; corigin = 1 })
                  | _ -> None)
}

let sign_in_ctx : context = {
  binding = { rp_id = [9]; origin = 1; purpose = AccountSignIn };
  require_uv = true;
  allowed_algorithms = [Es256];
  policy = Ordinary;
  target = Passkey;
  disallow_backup_eligible = false
}

let live_challenge : challenge = { used = false; bound = true; issued = 0; expires = 300; value = [7] }

(* BE=1 synced passkey with zero counter. *)
let synced : stored = {
  id = [5]; key_alg = Es256; key = [6]; eligible = true; backed_up = true;
  counter = 0; hardware = None
}

(* flags = UP|UV|BE|BS = 1 + 4 + 8 + 16 *)
let synced_auth : auth_data = { rp_hash = zero_hash; flags = 29; count = 0; tail = [] }

let synced_assertion : assertion = {
  credential_id = [5];
  client_data_json = [0];
  auth = synced_auth;
  signature = signed_message toy synced_auth [0]
}

let witness_assertion_releases () =
  assert_norm (Some? (assertion_ceremony toy sign_in_ctx live_challenge 10 synced synced_assertion true).session);
  assert_norm (None? (assertion_ceremony toy sign_in_ctx live_challenge 10 synced synced_assertion false).session)

let counter_stored : stored = { synced with counter = 5 }

let witness_counter_refusal () =
  assert_norm (CounterRefused? (verify_assertion toy sign_in_ctx [7] counter_stored synced_assertion))

let witness_backup_policy_matters () =
  assert_norm (Some? (assertion_ceremony toy sign_in_ctx live_challenge 10 synced synced_assertion true).session);
  assert_norm (None? (assertion_ceremony toy ({ sign_in_ctx with disallow_backup_eligible = true })
                        live_challenge 10 synced synced_assertion true).session)

let enroll_ctx : context = { sign_in_ctx with binding = { sign_in_ctx.binding with purpose = Enrollment } }

(* flags = UP|UV|AT = 1 + 4 + 64 *)
let enroll_auth : auth_data = { rp_hash = zero_hash; flags = 69; count = 0; tail = [3] }

let self_registration : registration = {
  r_client_data_json = [1];
  r_auth = enroll_auth;
  r_credential_id = [5];
  r_credential_alg = Es256;
  r_credential_key = [6];
  r_statement = StSelf (Es256, signed_message toy enroll_auth [1])
}

let witness_registration_releases () =
  assert_norm (Some? (registration_ceremony toy enroll_ctx live_challenge 10 self_registration true).created);
  assert_norm (None? (registration_ceremony toy enroll_ctx live_challenge 10 self_registration false).created)

let all_facts : hardware_facts = {
  direct = true; verified_full = true; matches_model = true;
  protected = true; non_exportable = true; current_metadata = true
}

let hardware_ctx : context =
  { enroll_ctx with policy = RequireHardware all_facts; target = Hardware }

let full_registration : registration =
  { self_registration with r_statement = StFull (Es256, signed_message toy enroll_auth [1], Es256, [8], true) }

let witness_hardware_registration () =
  assert_norm (Some? (verify_registration toy hardware_ctx [7] full_registration));
  assert_norm (Some? (Some?.v (verify_registration toy hardware_ctx [7] full_registration)).hardware)

let witness_tampered_flags_rejected () =
  assert_norm (Verified? (verify_assertion toy sign_in_ctx [7] synced synced_assertion));
  assert_norm (Rejected? (verify_assertion toy sign_in_ctx [7] synced
                            ({ synced_assertion with auth = { synced_auth with flags = 13 } })))
