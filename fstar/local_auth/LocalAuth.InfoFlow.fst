module LocalAuth.InfoFlow

module L = FStar.List.Tot

(* Public observations and authorized private enrollment disclosure. The
   interface fixes the bounded proof surface; no provider axioms are added. *)

private let observe (op:operation) (ctx:public_context) (released:bool) : Tot public_observation =
  if not ctx.shape_valid then
    { control = [CheckShape]; audit = [Denied]; error = InvalidRequest; verification = None }
  else if not ctx.authorized then
    { control = [CheckShape; CheckAuthority]; audit = [Denied]; error = Forbidden; verification = None }
  else if op = Inspect then
    { control = [CheckShape; CheckAuthority; Complete]; audit = []; error = NoError; verification = None }
  else if ctx.throttled || ctx.locked then
    { control = [CheckShape; CheckAuthority];
      audit = (if ctx.locked then [Failed; Locked] else [Throttled]);
      error = TooManyAttempts; verification = None }
  else if op = Enroll then
    if ctx.commit_succeeded then
      { control = [CheckShape; CheckAuthority; Commit; Complete]; audit = [Prepared]; error = NoError; verification = None }
    else
      { control = [CheckShape; CheckAuthority; Commit]; audit = [Denied]; error = Unavailable; verification = None }
  else if not released then
    { control = [CheckShape; CheckAuthority; ReleaseVerification]; audit = [Failed]; error = VerificationDenied; verification = Some false }
  else if not ctx.commit_succeeded then
    { control = [CheckShape; CheckAuthority; ReleaseVerification; Commit]; audit = [Verified]; error = Unavailable; verification = Some true }
  else
    { control = [CheckShape; CheckAuthority; ReleaseVerification; Commit; Complete]; audit = [Verified; Stored]; error = NoError; verification = Some true }

let run op ctx released_verification s =
  let enrollment =
    if (op = Enroll || op = Confirm || op = Rotate) && ctx.seed_page
       && ctx.shape_valid && ctx.authorized && ctx.commit_succeeded
    then EnrollmentSeed s.totp_seed
    else NoSeed in
  { observation = observe op ctx released_verification; enrollment = enrollment }

let public_noninterference op ctx released_verification a b = ()
let recovery_and_session_secrets_are_never_released op ctx released_verification a b = ()
let enrollment_release_requires_authorization op ctx released_verification s seed = ()

let enrollment_disclosure_is_nonvacuous () =
  let ctx = {shape_valid = true; authorized = true; commit_succeeded = true;
             seed_page = true; throttled = false; locked = false} in
  let a = {totp_seed = [0]; recovery_plaintext = [2]; session_key = [3]} in
  let b = {totp_seed = [1]; recovery_plaintext = [4]; session_key = [5]} in
  assert ((run Enroll ctx false a).enrollment = EnrollmentSeed [0]);
  assert ((run Enroll ctx false b).enrollment = EnrollmentSeed [1]);
  assert ((run Enroll ctx false a).enrollment <> (run Enroll ctx false b).enrollment);
  assert ((run Enroll ctx false a).observation = (run Enroll ctx false b).observation)

let verification_disclosure_is_nonvacuous () =
  let ctx = {shape_valid = true; authorized = true; commit_succeeded = true;
             seed_page = true; throttled = false; locked = false} in
  let s = {totp_seed = []; recovery_plaintext = []; session_key = []} in
  assert ((run SignIn ctx false s).observation.verification = Some false);
  assert ((run SignIn ctx true s).observation.verification = Some true);
  assert ((run SignIn ctx true s).observation <> (run SignIn ctx false s).observation)

let retry_disclosure_is_nonvacuous () =
  let ctx = {shape_valid = true; authorized = true; commit_succeeded = true;
             seed_page = true; throttled = false; locked = false} in
  let s = {totp_seed = [1]; recovery_plaintext = []; session_key = []} in
  assert ((run Confirm ctx false s).enrollment = EnrollmentSeed [1]);
  assert ((run Confirm ctx false s).observation.error = VerificationDenied);
  let limited = {ctx with throttled = true} in
  assert ((run Confirm limited false s).enrollment = EnrollmentSeed [1]);
  assert ((run Confirm limited false s).observation.error = TooManyAttempts);
  assert ((run Rotate ctx false s).enrollment = EnrollmentSeed [1]);
  assert ((run SignIn ctx false s).enrollment = NoSeed)

private type comparison_state = { different: bool; visit: list nat; eq_count:nat; or_count:nat }

(* One abstract byte equality and Boolean accumulation per cell. This trace
   counts source-level primitives, not their native instruction latency. *)
private let cell (position:nat) (expected supplied:byte) (state:comparison_state) : Tot comparison_state =
  { different = state.different || expected <> supplied;
    visit = L.append state.visit [position];
    eq_count = state.eq_count + 1;
    or_count = state.or_count + 1 }

let compare6 expected supplied =
  let init = {different = false; visit = []; eq_count = 0; or_count = 0} in
  let s5 = cell 5 expected.d5 supplied.d5 init in
  let s4 = cell 4 expected.d4 supplied.d4 s5 in
  let s3 = cell 3 expected.d3 supplied.d3 s4 in
  let s2 = cell 2 expected.d2 supplied.d2 s3 in
  let s1 = cell 1 expected.d1 supplied.d1 s2 in
  let s0 = cell 0 expected.d0 supplied.d0 s1 in
  {matches = not s0.different; visited = s0.visit; equalities = s0.eq_count; accumulations = s0.or_count}

let compare6_functional expected supplied = ()
let compare6_fixed_operations expected supplied = ()
let compare6_trace_independent a b c d = ()

let compare6_nonvacuous () =
  let digits = {d0 = 48; d1 = 49; d2 = 50; d3 = 51; d4 = 52; d5 = 53} in
  let early = {digits with d5 = 54} in
  let late = {digits with d0 = 255} in
  assert ((compare6 digits digits).matches);
  assert (not (compare6 digits early).matches);
  assert (not (compare6 digits late).matches);
  assert ((compare6 digits early).visited = (compare6 digits late).visited)
