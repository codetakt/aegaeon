module LocalAuth.WebAuthnCeremony

module L = FStar.List.Tot
module S = LocalAuth.State
open FStar.Mul
let op_At (#a:Type) (x y:list a) : list a = L.append x y

(* Ceremony-level transition contract for WebAuthn registration and assertion
   (#577), stacked on the single-use challenge claim and the signCount policy
   of LocalAuth.State. Mirrors crates/server/src/local_auth_verifier/mod.rs
   (Context::register, Context::authenticate_checked, check_stored_hardware)
   and crates/pure/src/local_auth/{flags,auth_data,attestation,mds}.rs.

   Model boundary. Hashing, signature verification, key validation, the
   clientDataJSON parser and certificate/metadata evaluation are fields of a
   caller-supplied [provider] record or plain Boolean inputs. Every lemma is
   universally quantified over them; no axiom or provider property is added.
   CBOR/COSE byte layout, the credential bytes inside authenticator data,
   extension encodings, HTTP, database atomicity and concurrency are outside
   the model. A [commit_ok] input stands for the caller's durable commit. *)

type byte = n:nat{n < 256}
type bytes = list byte
type hash32 = h:bytes{L.length h = 32}

type alg = | Es256 | Es384 | Ed25519

(* Ceremony type field of a parsed clientDataJSON. *)
type client_type = | WebAuthnCreate | WebAuthnGet

type client_view = {
  ctype: client_type;
  cchallenge: bytes;
  corigin: nat
}

noeq type provider = {
  sha256: bytes -> hash32;
  (* verify alg key message signature; includes the key-shape and signature
     length checks of local_auth_verifier::verify. *)
  verify: alg -> bytes -> bytes -> bytes -> bool;
  valid_key: alg -> bytes -> bool;
  parse_client: bytes -> option client_view
}

type purpose =
  | DiscoverableSignIn
  | AccountSignIn
  | Enrollment
  | SecondFactor
  | StepUp
  | RecoveryEnrollment

let creating (p:purpose) : bool = Enrollment? p || RecoveryEnrollment? p

let expected_type (p:purpose) : client_type =
  if creating p then WebAuthnCreate else WebAuthnGet

(* --- Authenticator flags (flags.rs). Bits are read from the raw byte. --- *)

let bit (raw:byte) (mask:pos) : bool = (raw / mask) % 2 = 1
let flag_up (raw:byte) : bool = bit raw 1
let flag_uv (raw:byte) : bool = bit raw 4
let flag_be (raw:byte) : bool = bit raw 8
let flag_bs (raw:byte) : bool = bit raw 16
let flag_at (raw:byte) : bool = bit raw 64

type backup_state = { eligible: bool; backed_up: bool }

type flags_error =
  | InvalidBackupState
  | UserPresenceRequired
  | UserVerificationRequired
  | BackupEligibilityMutated

type flags_result = | FlagsOk of backup_state | FlagsErr of flags_error

(* Same order of checks as flags::check_flags. *)
let check_flags (raw:byte) (require_uv:bool) (stored_eligible:option bool) : flags_result =
  let be = flag_be raw in
  let bs = flag_bs raw in
  if bs && not be then FlagsErr InvalidBackupState
  else if not (flag_up raw) then FlagsErr UserPresenceRequired
  else if require_uv && not (flag_uv raw) then FlagsErr UserVerificationRequired
  else match stored_eligible with
       | Some previous -> if previous <> be then FlagsErr BackupEligibilityMutated
                          else FlagsOk ({ eligible = be; backed_up = bs })
       | None -> FlagsOk ({ eligible = be; backed_up = bs })

(* --- Authenticator data and the signed message (auth_data.rs, mod.rs signed). --- *)

type counter = c:nat{c <= S.u32_max}

type auth_data = {
  rp_hash: hash32;
  flags: byte;
  count: counter;
  (* Attested credential data and extensions, as received. *)
  tail: bytes
}

let be32 (n:counter) : bytes =
  [ (n / 16777216) % 256; (n / 65536) % 256; (n / 256) % 256; n % 256 ]

let auth_data_bytes (a:auth_data) : bytes =
  a.rp_hash @ (a.flags :: be32 a.count) @ a.tail

(* rp_id_hash || flags || sign_count || tail || sha256(clientDataJSON) *)
let signed_message (p:provider) (a:auth_data) (client_data_json:bytes) : bytes =
  auth_data_bytes a @ p.sha256 client_data_json

(* --- Ceremony context. --- *)

type binding = { rp_id: bytes; origin: nat; purpose: purpose }

(* Provider-evaluated hardware facts for mds::hardware_allowed. *)
type hardware_facts = {
  direct: bool;
  verified_full: bool;
  matches_model: bool;
  protected: bool;
  non_exportable: bool;
  current_metadata: bool
}

let hardware_allowed (h:hardware_facts) (backup_eligible:bool) : bool =
  h.direct && h.verified_full && h.matches_model && not backup_eligible &&
  h.protected && h.non_exportable && h.current_metadata

type verifier_policy = | Ordinary | RequireHardware of hardware_facts

(* The local profile the ceremony is serving. *)
type wa_target = | SecurityKey | Passkey | Hardware

type context = {
  binding: binding;
  require_uv: bool;
  allowed_algorithms: list alg;
  policy: verifier_policy;
  target: wa_target;
  (* PasskeyPolicy::disallow_backup_eligible *)
  disallow_backup_eligible: bool
}

let client_ok (ctx:context) (challenge:bytes) (cv:client_view) : bool =
  cv.ctype = expected_type ctx.binding.purpose &&
  cv.cchallenge = challenge && cv.corigin = ctx.binding.origin

(* Persisted challenge row, checked by LocalAuth.State.claim. *)
type challenge = {
  used: bool;
  bound: bool;
  issued: int;
  expires: int;
  value: bytes
}

let claim_of (ch:challenge) (now:int) : S.claim_result =
  S.claim ch.used ch.bound ch.issued ch.expires now

(* --- Stored credential and hardware receipt. --- *)

type receipt = { r_rp_hash: hash32; r_id: bytes; r_key: bytes }

type stored = {
  id: bytes;
  key_alg: alg;
  key: bytes;
  eligible: bool;
  backed_up: bool;
  counter: counter;
  hardware: option receipt
}

let id_ok (id:bytes) : bool = 1 <= L.length id && L.length id <= 1023

let stored_hardware_ok (p:provider) (ctx:context) (s:stored) : bool =
  match ctx.policy with
  | Ordinary -> true
  | RequireHardware h ->
    (match s.hardware with
     | None -> false
     | Some r ->
       not s.eligible && r.r_rp_hash = p.sha256 ctx.binding.rp_id &&
       r.r_id = s.id && r.r_key = s.key && hardware_allowed h s.eligible)

(* --- Assertion. --- *)

type assertion = {
  credential_id: bytes;
  client_data_json: bytes;
  auth: auth_data;
  signature: bytes
}

type verified_state = { v_counter: counter; v_backup: backup_state; v_uv: bool }

type verdict =
  | Rejected
  (* Signed assertion whose counter was exhausted or did not advance. *)
  | CounterRefused of S.counter_result
  | Verified of verified_state

val verify_assertion: provider -> context -> challenge_bytes:bytes -> stored -> assertion -> Tot verdict

(* Profile-specific admission of a verified assertion (policy.rs
   derive_local_amr and authority.rs scalar_factor_attributes_satisfy_policy). *)
let profile_admits (ctx:context) (s:stored) (v:verified_state) : bool =
  match ctx.target with
  | SecurityKey -> true
  | Passkey -> ctx.require_uv && v.v_uv &&
               not (ctx.disallow_backup_eligible && v.v_backup.eligible)
  | Hardware -> RequireHardware? ctx.policy && not v.v_backup.eligible &&
                Some? s.hardware

type session_evidence = {
  e_target: wa_target;
  e_uv: bool;
  e_backup_eligible: bool;
  e_credential: bytes
}

type assertion_result = {
  challenge_consumed: bool;
  verdict: verdict;
  (* Counter and backup-state publication; present only after commit. *)
  credential_update: option stored;
  session: option session_evidence
}

val assertion_ceremony:
  provider -> context -> challenge -> now:int -> stored -> assertion -> commit_ok:bool ->
  Tot assertion_result

(* --- Registration. --- *)

type statement =
  | StNone
  | StSelf of alg & bytes
  (* algorithm, signature, leaf algorithm, leaf key, chain verified by the
     ordinary trust store (or, for RequireHardware, by the hardware policy). *)
  | StFull of alg & bytes & alg & bytes & bool

type registration = {
  r_client_data_json: bytes;
  r_auth: auth_data;
  r_credential_id: bytes;
  r_credential_alg: alg;
  r_credential_key: bytes;
  r_statement: statement
}

val verify_registration: provider -> context -> challenge_bytes:bytes -> registration -> Tot (option stored)

let registration_admits (ctx:context) (s:stored) : bool =
  match ctx.target with
  | SecurityKey -> true
  | Passkey -> ctx.require_uv && not (ctx.disallow_backup_eligible && s.eligible)
  | Hardware -> RequireHardware? ctx.policy && not s.eligible && Some? s.hardware

type registration_result = {
  r_challenge_consumed: bool;
  created: option stored
}

val registration_ceremony:
  provider -> context -> challenge -> now:int -> registration -> commit_ok:bool ->
  Tot registration_result

(* ======================= Contract lemmas ======================= *)

(* Signed message layout: authenticatorData || sha256(clientDataJSON). *)
val signed_message_layout: p:provider -> a:auth_data -> cdj:bytes ->
  Lemma (signed_message p a cdj ==
         a.rp_hash @ (a.flags :: be32 a.count) @ a.tail @ p.sha256 cdj /\
         L.length (signed_message p a cdj) = 37 + L.length a.tail + 32)

(* The four counter bytes are the big-endian encoding of signCount. *)
val be32_faithful: n:counter ->
  Lemma (match be32 n with
         | [b0; b1; b2; b3] -> n = ((b0 * 256 + b1) * 256 + b2) * 256 + b3
         | _ -> False)

val be32_injective: m:counter -> n:counter ->
  Lemma (requires be32 m = be32 n) (ensures m = n)

(* A verified assertion carries a valid signature over the exact layout, from
   a matching credential, for the same RP and current challenge. *)
val verified_assertion_is_signed:
  p:provider -> ctx:context -> chb:bytes -> s:stored -> a:assertion ->
  Lemma (requires (Verified? (verify_assertion p ctx chb s a) \/
                   CounterRefused? (verify_assertion p ctx chb s a)))
        (ensures (not (creating ctx.binding.purpose) /\ s.id = a.credential_id /\ id_ok s.id /\
                  a.auth.rp_hash = p.sha256 ctx.binding.rp_id /\
                  not (flag_at a.auth.flags) /\
                  p.verify s.key_alg s.key (signed_message p a.auth a.client_data_json) a.signature /\
                  (match p.parse_client a.client_data_json with
                   | Some cv -> cv.ctype = WebAuthnGet /\ cv.cchallenge = chb /\
                                cv.corigin = ctx.binding.origin
                   | None -> False) /\
                  stored_hardware_ok p ctx s))

(* UP/UV and BE/BS consistency, and the signCount transition of LocalAuth.State. *)
val verified_assertion_flags_and_counter:
  p:provider -> ctx:context -> chb:bytes -> s:stored -> a:assertion ->
  Lemma (requires Verified? (verify_assertion p ctx chb s a))
        (ensures (let v = Verified?._0 (verify_assertion p ctx chb s a) in
                  flag_up a.auth.flags /\
                  (ctx.require_uv ==> v.v_uv) /\
                  v.v_uv = flag_uv a.auth.flags /\
                  v.v_backup.eligible = s.eligible /\
                  (v.v_backup.backed_up ==> v.v_backup.eligible) /\
                  v.v_counter = a.auth.count /\
                  (S.CounterOkZero? (S.evaluate_counter s.counter a.auth.count) \/
                   S.CounterOkAdvanced? (S.evaluate_counter s.counter a.auth.count)) /\
                  ((s.counter = 0 /\ v.v_counter = 0) \/ v.v_counter > s.counter) /\
                  v.v_counter < S.u32_max))

(* A counter refusal is never a verification and is only reported for a signed
   assertion whose counter is exhausted or did not advance. *)
val counter_refusal_is_classified:
  p:provider -> ctx:context -> chb:bytes -> s:stored -> a:assertion ->
  Lemma (requires CounterRefused? (verify_assertion p ctx chb s a))
        (ensures (let r = CounterRefused?._0 (verify_assertion p ctx chb s a) in
                  r = S.evaluate_counter s.counter a.auth.count /\
                  (S.CounterExhausted? r \/ S.CounterDidNotAdvance? r)))

(* Release only after a usable claim, a verified assertion, profile admission
   and a successful commit; session and credential update are released together. *)
val assertion_release_requires_verified_commit:
  p:provider -> ctx:context -> ch:challenge -> now:int -> s:stored -> a:assertion -> commit_ok:bool ->
  Lemma (let r = assertion_ceremony p ctx ch now s a commit_ok in
         (Some? r.session <==> Some? r.credential_update) /\
         r.challenge_consumed = (claim_of ch now).consumed /\
         (Some? r.session ==>
           ((claim_of ch now).may_check /\ commit_ok /\
            Verified? r.verdict /\ r.verdict = verify_assertion p ctx ch.value s a /\
            profile_admits ctx s (Verified?._0 r.verdict) /\
            (Some?.v r.session).e_target = ctx.target /\
            (Some?.v r.session).e_credential = s.id)) /\
         (not (claim_of ch now).may_check ==> r.verdict = Rejected))

(* The published credential differs from the stored one only in counter and
   backup state; BE never changes and BS=1 implies BE=1. *)
val assertion_update_preserves_identity_and_eligibility:
  p:provider -> ctx:context -> ch:challenge -> now:int -> s:stored -> a:assertion -> commit_ok:bool ->
  Lemma (let r = assertion_ceremony p ctx ch now s a commit_ok in
         Some? r.credential_update ==>
         (let u = Some?.v r.credential_update in
          u.id = s.id /\ u.key_alg = s.key_alg /\ u.key = s.key /\ u.hardware = s.hardware /\
          u.eligible = s.eligible /\ (u.backed_up ==> u.eligible) /\
          u.counter = a.auth.count /\ ((s.counter = 0 /\ u.counter = 0) \/ u.counter > s.counter)))

(* A consumed or foreign challenge never releases anything, whatever is supplied. *)
val consumed_challenge_releases_nothing:
  p:provider -> ctx:context -> ch:challenge -> now:int -> s:stored -> a:assertion -> commit_ok:bool ->
  Lemma (requires (ch.used \/ not ch.bound))
        (ensures (let r = assertion_ceremony p ctx ch now s a commit_ok in
                  None? r.session /\ None? r.credential_update /\ r.verdict = Rejected))

(* The challenge row after any attempt (consumed = true) cannot be reused. *)
val assertion_replay_releases_nothing:
  p:provider -> ctx:context -> ch:challenge{ch.bound} -> now:int -> later:int ->
  s:stored -> a:assertion -> b:assertion -> commit_ok:bool ->
  Lemma (let first = assertion_ceremony p ctx ch now s a commit_ok in
         let second = assertion_ceremony p ctx ({ ch with used = first.challenge_consumed }) later s b true in
         first.challenge_consumed /\ None? second.session /\ None? second.credential_update)

(* disallow_backup_eligible rejects BE=1 passkeys. *)
val passkey_backup_eligible_rejected:
  p:provider -> ctx:context -> ch:challenge -> now:int -> s:stored -> a:assertion -> commit_ok:bool ->
  Lemma (requires (ctx.target = Passkey /\ ctx.disallow_backup_eligible /\ s.eligible))
        (ensures None? (assertion_ceremony p ctx ch now s a commit_ok).session)

(* A passkey session needs UV under require_uv. *)
val passkey_requires_uv:
  p:provider -> ctx:context -> ch:challenge -> now:int -> s:stored -> a:assertion -> commit_ok:bool ->
  Lemma (requires (ctx.target = Passkey /\
                   (not ctx.require_uv \/ not (flag_uv a.auth.flags))))
        (ensures None? (assertion_ceremony p ctx ch now s a commit_ok).session)

(* Hardware-only: a BE=1 credential, a credential without a bound receipt, a
   failing hardware recheck, or an Ordinary verifier never yields a session. *)
val hardware_only_rejections:
  p:provider -> ctx:context -> ch:challenge -> now:int -> s:stored -> a:assertion -> commit_ok:bool ->
  Lemma (requires (ctx.target = Hardware /\
                   (s.eligible \/ None? s.hardware \/ Ordinary? ctx.policy \/
                    (RequireHardware? ctx.policy /\
                     not (hardware_allowed (RequireHardware?._0 ctx.policy) s.eligible)))))
        (ensures None? (assertion_ceremony p ctx ch now s a commit_ok).session)

(* Registration: allowlisted algorithm, valid key, verified statement,
   registration counter below u32 max, flags consistency, hardware receipt. *)
val verified_registration_contract:
  p:provider -> ctx:context -> chb:bytes -> r:registration ->
  Lemma (requires Some? (verify_registration p ctx chb r))
        (ensures (let s = Some?.v (verify_registration p ctx chb r) in
                  creating ctx.binding.purpose /\
                  L.mem r.r_credential_alg ctx.allowed_algorithms /\
                  p.valid_key r.r_credential_alg r.r_credential_key /\
                  r.r_auth.rp_hash = p.sha256 ctx.binding.rp_id /\
                  flag_at r.r_auth.flags /\ flag_up r.r_auth.flags /\
                  (ctx.require_uv ==> flag_uv r.r_auth.flags) /\
                  (match p.parse_client r.r_client_data_json with
                   | Some cv -> cv.ctype = WebAuthnCreate /\ cv.cchallenge = chb /\
                                cv.corigin = ctx.binding.origin
                   | None -> False) /\
                  s.id = r.r_credential_id /\ id_ok s.id /\
                  s.key_alg = r.r_credential_alg /\ s.key = r.r_credential_key /\
                  s.eligible = flag_be r.r_auth.flags /\ s.backed_up = flag_bs r.r_auth.flags /\
                  (s.backed_up ==> s.eligible) /\
                  s.counter = r.r_auth.count /\ s.counter < S.u32_max /\
                  (match r.r_statement with
                   | StNone -> Ordinary? ctx.policy
                   | StSelf (salg, sg) ->
                       Ordinary? ctx.policy /\ salg = r.r_credential_alg /\
                       p.verify salg r.r_credential_key
                         (signed_message p r.r_auth r.r_client_data_json) sg
                   | StFull (salg, sg, lalg, lkey, chain_ok) ->
                       chain_ok /\ lalg = salg /\
                       p.verify salg lkey (signed_message p r.r_auth r.r_client_data_json) sg) /\
                  (RequireHardware? ctx.policy <==> Some? s.hardware) /\
                  (RequireHardware? ctx.policy ==>
                    (not s.eligible /\
                     hardware_allowed (RequireHardware?._0 ctx.policy) s.eligible /\
                     (Some?.v s.hardware).r_rp_hash = p.sha256 ctx.binding.rp_id /\
                     (Some?.v s.hardware).r_id = s.id /\
                     (Some?.v s.hardware).r_key = s.key))))

(* An algorithm outside the offered pubKeyCredParams is always rejected. *)
val registration_rejects_unoffered_algorithm:
  p:provider -> ctx:context -> chb:bytes -> r:registration ->
  Lemma (requires not (L.mem r.r_credential_alg ctx.allowed_algorithms))
        (ensures None? (verify_registration p ctx chb r))

(* hardware_only rejects none/self attestation and BE=1 credentials. *)
val hardware_registration_rejections:
  p:provider -> ctx:context -> chb:bytes -> r:registration ->
  Lemma (requires (RequireHardware? ctx.policy /\
                   (StNone? r.r_statement \/ StSelf? r.r_statement \/ flag_be r.r_auth.flags)))
        (ensures None? (verify_registration p ctx chb r))

val registration_release_requires_verified_commit:
  p:provider -> ctx:context -> ch:challenge -> now:int -> r:registration -> commit_ok:bool ->
  Lemma (let res = registration_ceremony p ctx ch now r commit_ok in
         res.r_challenge_consumed = (claim_of ch now).consumed /\
         (Some? res.created ==>
           ((claim_of ch now).may_check /\ commit_ok /\
            res.created = verify_registration p ctx ch.value r /\
            registration_admits ctx (Some?.v res.created))))

(* A sequence of committed assertions never changes BE, never reaches
   u32 max, and keeps BS=1 ==> BE=1. *)
let rec apply_updates (p:provider) (ctx:context) (s:stored)
  (steps:list (challenge & int & assertion & bool)) : Tot stored (decreases steps) =
  match steps with
  | [] -> s
  | (ch, now, a, ok) :: rest ->
    let r = assertion_ceremony p ctx ch now s a ok in
    (match r.credential_update with
     | Some u -> apply_updates p ctx u rest
     | None -> apply_updates p ctx s rest)

val backup_eligibility_is_invariant:
  p:provider -> ctx:context -> s:stored -> steps:list (challenge & int & assertion & bool) ->
  Lemma (requires (s.backed_up ==> s.eligible))
        (ensures (let t = apply_updates p ctx s steps in
                  t.eligible = s.eligible /\ t.id = s.id /\ t.key = s.key /\
                  (t.backed_up ==> t.eligible) /\ t.counter >= s.counter))

(* ======================= Non-vacuity witnesses ======================= *)

(* Concrete providers and inputs for which each guarded outcome happens. *)
val witness_assertion_releases: unit ->
  Lemma (exists (p:provider) (ctx:context) (ch:challenge) (now:int) (s:stored) (a:assertion).
           Some? (assertion_ceremony p ctx ch now s a true).session /\
           None? (assertion_ceremony p ctx ch now s a false).session)

val witness_counter_refusal: unit ->
  Lemma (exists (p:provider) (ctx:context) (chb:bytes) (s:stored) (a:assertion).
           CounterRefused? (verify_assertion p ctx chb s a))

val witness_backup_policy_matters: unit ->
  Lemma (exists (p:provider) (ctx:context) (ch:challenge) (now:int) (s:stored) (a:assertion).
           Some? (assertion_ceremony p ctx ch now s a true).session /\
           None? (assertion_ceremony p ({ ctx with disallow_backup_eligible = true }) ch now s a true).session)

val witness_registration_releases: unit ->
  Lemma (exists (p:provider) (ctx:context) (ch:challenge) (now:int) (r:registration).
           Some? (registration_ceremony p ctx ch now r true).created /\
           None? (registration_ceremony p ctx ch now r false).created)

val witness_hardware_registration: unit ->
  Lemma (exists (p:provider) (ctx:context) (chb:bytes) (r:registration).
           RequireHardware? ctx.policy /\ ctx.target = Hardware /\
           Some? (verify_registration p ctx chb r) /\
           Some? (Some?.v (verify_registration p ctx chb r)).hardware)

val witness_tampered_flags_rejected: unit ->
  Lemma (exists (p:provider) (ctx:context) (chb:bytes) (s:stored) (a:assertion) (f:byte).
           Verified? (verify_assertion p ctx chb s a) /\
           Rejected? (verify_assertion p ctx chb s ({ a with auth = { a.auth with flags = f } })))
