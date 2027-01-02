module LocalAuth.InfoFlow

module L = FStar.List.Tot

(* Bounded information-flow model, not an extracted implementation or a
   cryptographic-provider / whole-HTTP / compiled-timing proof. *)

type byte = n:nat{n < 256}
type secrets = {
  totp_seed: list byte;
  recovery_plaintext: list byte;
  session_key: list byte
}

type operation = | Enroll | Confirm | SignIn | Rotate | Revoke | Inspect

type public_context = {
  shape_valid: bool;
  authorized: bool;
  commit_succeeded: bool;
  seed_page: bool;
  throttled: bool;
  locked: bool
}

type error_tag = | NoError | InvalidRequest | Forbidden | VerificationDenied | TooManyAttempts | Unavailable

type control_tag = | CheckShape | CheckAuthority | ReleaseVerification | Commit | Complete

type audit_tag = | Prepared | Denied | Failed | Locked | Throttled | Verified | Stored

type public_observation = {
  control: list control_tag;
  audit: list audit_tag;
  error: error_tag;
  verification: option bool
}

(* This channel is deliberately excluded from public log/error/control
   observations. A displayed enrollment seed is a real, authorized disclosure. *)
type private_enrollment = | NoSeed | EnrollmentSeed of list byte

type response = {
  observation: public_observation;
  enrollment: private_enrollment
}

(* Six public-width byte positions. The expected ASCII digits are formatted
   by the caller; decimal truncation and HMAC are outside this model. *)
type code6 = {
  d0: byte; d1: byte; d2: byte; d3: byte; d4: byte; d5: byte
}

type comparison_result = {
  matches: bool;
  visited: list nat;
  equalities: nat;
  accumulations: nat
}

val run: operation -> public_context -> bool -> secrets -> Tot response

val public_noninterference:
  op:operation -> ctx:public_context -> released_verification:bool -> a:secrets -> b:secrets ->
  Lemma ((run op ctx released_verification a).observation =
         (run op ctx released_verification b).observation)

val recovery_and_session_secrets_are_never_released:
  op:operation -> ctx:public_context -> released_verification:bool -> a:secrets ->
  b:secrets{a.totp_seed = b.totp_seed} ->
  Lemma (run op ctx released_verification a = run op ctx released_verification b)

val enrollment_release_requires_authorization:
  op:operation -> ctx:public_context -> released_verification:bool -> s:secrets -> seed:list byte ->
  Lemma (requires ((run op ctx released_verification s).enrollment = EnrollmentSeed seed))
        (ensures ((op = Enroll \/ op = Confirm \/ op = Rotate) /\
                  ctx.shape_valid /\ ctx.authorized /\ ctx.seed_page /\
                  ctx.commit_succeeded /\ seed = s.totp_seed))

val enrollment_disclosure_is_nonvacuous: unit -> Lemma True
val verification_disclosure_is_nonvacuous: unit -> Lemma True
val retry_disclosure_is_nonvacuous: unit -> Lemma True

val compare6: expected:code6 -> supplied:code6 -> Tot comparison_result

val compare6_functional:
  expected:code6 -> supplied:code6 ->
  Lemma ((compare6 expected supplied).matches <==> expected = supplied)

val compare6_fixed_operations:
  expected:code6 -> supplied:code6 ->
  Lemma (let r = compare6 expected supplied in
         r.visited = [5;4;3;2;1;0] /\ r.equalities = 6 /\ r.accumulations = 6)

val compare6_trace_independent:
  a:code6 -> b:code6 -> c:code6 -> d:code6 ->
  Lemma (let x = compare6 a b in let y = compare6 c d in
         x.visited = y.visited /\ x.equalities = y.equalities /\
         x.accumulations = y.accumulations)

val compare6_nonvacuous: unit -> Lemma True
