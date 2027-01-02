# Model Fidelity Register

Last updated: 2027-01-01

Status: current implementation baseline

Owner: Verification

Audience: verification reviewers, maintainers

This register classifies every checked-in F* module by how directly it mirrors
the current implementation semantics. The machine-readable inventory is
`model-fidelity.yaml`; `verify_verified_reqs.py --strict` rejects `toy-stub`
modules as grounding for `status: verified` entries.

## Classification

- `faithful`: the module is intended to model the implementation behavior used
  by the referenced claim.
- `simplified`: the module intentionally abstracts implementation detail, but
  may ground a verified entry when the matrix row states the narrowed claim.
- `toy-stub`: the module contains placeholder behavior or toy data and must not
  ground a verified matrix entry.

## ID Token audience policy correspondence

`IdToken.Spec` and its `IdToken` compatibility re-export are `simplified`.
The model accepts any audience list containing the client ID, requires `azp`
for every array and forbids it for a string audience. The Rust validator instead
accepts only a nonempty audience containing exclusively the expected client ID,
allows absent `azp` for either representation, and checks every supplied `azp`
against that ID. Model lemmas about mandatory or forbidden `azp` do not establish
the runtime policy. Row `OIDC-1-002` remains a required obligation but is `partial`;
finite validator and signed-path tests do not close the model-to-Rust gap.
Other model properties retain their stated scope. A passing F* run checks those
model predicates, not this runtime audience policy or the composed login flow.

## Initial High-Risk Entries

| Module | Classification | Reason |
|---|---|---|
| `fstar/pkce/Pkce.Verification.fst` | `toy-stub` | `base64url_encode` returns a constant 43-character placeholder at lines 34-39; verified PKCE S256 rows must use `fstar/pkce/Pkce.fst`, whose S256 model delegates through `Verified.Crypto.Bridge.sha256_of_string`. |
| `fstar/token/Bearer_validation.fst` | `toy-stub` | `validate_bearer` is a constant-`true` stub at lines 5-6 and is referenced only by implemented rows `6750-001` and `6750-003`, not by verified grounding. |
| `fstar/HACL_Wrapper.fst` | `toy-stub` | AEAD/HMAC wrappers return zero-filled placeholder outputs or unconditional decrypt success at lines 19-43; HACL grounding must use the bridge modules or linked C integration. |
| `fstar/EverCrypt.HMAC.fst` | `toy-stub` | `compute` returns a zero-filled MAC because `ec_hmac_compute` discards its computed result. Its `verify` therefore compares against zeros; it cannot ground HMAC computation or authentication. |
| `fstar/jose/Jose.Hmac_verification.fst` | `simplified` | Only the independent `ct_eq` comparison is cited by `7518-001`. The module's `verify` calls the placeholder `EverCrypt.HMAC.compute` and cannot ground HMAC or JWS signature verification. |
| `fstar/par/Client_auth.fst` | `toy-stub` | Lines 5-14 define a toy in-memory registry for `client_a`; partial rows `9126-002` and `9700-004` may reference it, but verified rows must not. |
| `fstar/par/Request_uri.fst` | `simplified` | Lines 62-72 model request URI issuance as a sequential counter; this preserves uniqueness reasoning but does not model RFC 9126 entropy. Runtime entropy remains evidenced by tests and runtime code. |
| `fstar/dpop/Dpop.Htu_validation.fst` | `simplified` | `validate_htu` and `validate_dpop_htu_for_spec_oracle` model exact-string equality. Production DPoP checks call `crates/ffi/src/dpop_uri.rs` to parse and validate HTTP(S) URIs and apply RFC 3986 normalization before comparison, rejecting proof query/fragment and excluding valid request query/fragment. The `9449-006` trace covers only the exact-string oracle; it does not establish correspondence with runtime parsing, normalization, or signature-verification composition. Signed FFI regression tests exercise finite runtime examples. |
| `fstar/stepup/StepUp.fst` | `simplified` | The F* module is a small pure model that binds a challenge to one immutable `session` and encodes the five-profile local ACR partial order (`profile_dominates`, `acr_satisfies`, `can_issue_token_for_session`). It does not model the runtime successor transfer during login session rotation (`crates/server/src/web/local_auth/post.rs` `complete_stepup_for_local_login`), string ACR mappings, federated attribution separation, or authorize-endpoint error responses. Its lemmas are discharged over the finite/pure model by definition unfolding with `()` proofs. |

## HMAC placeholder and comparison boundaries

`EverCrypt.HMAC.compute` allocates an all-zero MAC of the selected length and
calls `ec_hmac_compute`, whose body discards the result instead of copying it
into the output. Its imported `HACL_Wrapper` also contains placeholder HMAC
computations. These models provide no evidence of functional HMAC computation
or authentication. Their lax-import boundaries are separately recorded in
`spec/assumption-register.json`; requesting a proof run would not replace the
placeholder behavior.

`Jose.Hmac_verification.ct_eq` and its comparison loop inspect the supplied
byte arrays without calling `EverCrypt.HMAC.compute`. Row `7518-001` cites only
this comparison slice. The module's `verify` function uses the zero-output
model and is outside that claim. Correspondence to compiled constant-time
execution requires the separately identified extraction and runtime evidence.

The `toy-stub` and `simplified` classifications disclose these boundaries;
functional HMAC, provider correspondence and DRBG prerequisites remain open
for the placeholder paths. This correction changes no cryptographic function
or accepted premise.

## JWS protected-header decoding remains open

`fstar/FStar.Json.fst` is a `toy-stub`: `parse` always returns `None` and
`stringify` always returns `"{}"`. It supplies a JSON value type, but it cannot
ground byte-decoding correctness or a reachable successful byte-parser path.
`Jose.Jws_header` and `Jose.Jws_signature` are therefore `simplified`.
The header-record and `parse_json_spec` policy lemmas concern an already decoded
JSON value. Their byte wrappers depend on this stub. A conditional theorem over
successful decoding does not establish that decoding can succeed.

`Jose.Jws.Verify` is a simplified cryptographic signing-input primitive. It
decodes the compact segments and verifies the signature using `key.alg`, but
does not parse the protected JSON header or compare its `alg` with the key.
Its MAC/key-equivalence lemmas and forgery-event case split apply at that
primitive boundary. They do not establish RFC 7515 Sections 4.1.1/5.2 or
RFC 8725 Section 3.1 algorithm binding from protected bytes. Federation and
TrustMark models using this primitive inherit that open obligation.

Full wire-level algorithm binding requires a concrete protected-byte decoder,
header validation, equality with the verification algorithm, and reachable
matching-algorithm positive controls. Adding the current stub decoder as a
guard would reject every token and does not close this gap. The Rust header/key
comparison and runtime tests are separate evidence; this register does not
establish their correspondence to the F* models. The existing partial JWS
serialization/signing-input rows remain partial. Header AST guard rows retain
only their stated guard-level scope, with no byte-decoding or complete wire
verification claim.

## Low\* hash output capacity

`HashComputation.Low` requires at least 32, 48 or 64 output bytes for SHA-256,
SHA-384 or SHA-512 respectively, both at its allocating helper and at the foreign
hash call. The helper also limits the requested prefix to the selected digest
length, including when the buffer is larger. The C shim writes the full digest
on success and clears the same number of bytes on failure. The OIDC dispatcher
already supplies those capacities and copies the 16-, 24- or 32-byte prefix.
The ghost size function and refinements erase during
extraction: this adds no runtime bounds check for arbitrary C callers and changes
no C signature. The module's `faithful` classification describes this dispatch
and allocation structure, not completed cryptographic or memory correctness.

`nix run .#verify-lowstar` explicitly verifies the real module and
`tests/fstar/lowstar/TestHashOutputCapacity.fst` before extraction. The fixture
accepts exact and larger helper capacities, full digest-length prefixes in larger
buffers, and exact foreign-call capacities. Each one-byte-short helper or foreign
call, and each prefix one byte beyond the digest, must produce exactly F\* Error 19.
An unexpectedly accepted call or a different error fails the fixture.
The ordinary five-pass `verify-fstar` build does not include this Low\* target.

These checks establish capacity obligations at verified call sites, conditional
on the foreign declarations. The `bytes_prefix_of_buffer` heap effects, copied
contents and ownership, functional SHA-2 results, allocation/failure behavior,
provider evidence and correspondence to production remain open. Both foreign
entries remain `specified-not-attested` in `spec/assumption-register.json`.

## Federation metadata policy correspondence

`Jose.Federation.Policy.{Types,Merge,Order,Lemmas}` and their consumer
`Jose.Federation` are classified as `simplified`. They remain historical policy
algebra models, not a refinement of the current Rust metadata resolver.
In particular, the model selects a descendant default instead of rejecting
unequal defaults, uses `essential=true` without `value` as a conflict sentinel,
and omits null deletion, JSON object/number set domains, operator-combination
admission, immediate-superior metadata overlays and client scope conversion.
Its restrictiveness lemmas do not establish the Rust application's behavior.
The historical `Jose.Federation` anchor model also requires a nonoptional policy
and an exact subordinate-policy match. Rust accepts an absent local pin while
still resolving all signed policies; the model does not establish that admission
behavior or PostgreSQL refresh revalidation under current anchor row locks.

The runtime contract is recorded in the
[Federation specification](../../specs/openid-federation-spec.md#metadata-policy-resolution)
and the implemented `fed-rp-006` matrix row. That row cites implementation tests
and no formal proof. Existing solver success remains evidence only for the
identified models. Full-domain model/implementation correspondence and their
composition obligations remain open; these classification corrections do not
change a product requirement or discharge it.

## Review Rule

`fstar/oidc/OIDC.AuthorizationTransactions.fst` is a simplified admission and
retention slice. Serialized fresh counters bound capacity and a rolling insertion
budget; completion does not refund the budget. Cleanup preserves live and foreign
rows and removes expired local rows. The lock model separates advisory acquisition
from FK row locks and distinguishes waiting from a deadline failure. A source
bucket rejects before storage admission; arithmetic bounds cover one source's
overlapping rate windows under explicit clock and identity assumptions. The
runtime uses READ COMMITTED so counts after acquisition see earlier commits.
SQL locking/isolation, lock-key hash collisions, scheduler progress, source
identity, Redis windows, measured byte sizes and cleanup scheduling remain
test/review obligations, not machine-checked correspondence. The source budget
does not prove availability against many sources or shared-NAT fairness. This
module introduces no verified matrix claim.

The effective-target slice also models same-grant access-token re-minting:
a saved target takes precedence over legacy resource/client selection, just as
for refresh. The saved-target success and incorrect client fallback rejection
are separate obligations exercised against both token-store backends.

`fstar/authcode/AuthCode.Snapshot.fst` is an initial, simplified migration design
slice. Its public transition reads, validates and commits the same snapshot,
including the two successful encoding witnesses. It proves single consumption
in a successful single-key compare-and-consume transition. Its total decoder and
authorization predicate are parameters; their correspondence to serde and
production validation is unproved. A second transition specifies retiring the
code before publication, including partial errors and response loss without
restoring the code. The grant Lua uses that ordering; its complete correspondence
to this model is not mechanically checked.
Five further lemmas model lease ownership, expiry, acquisition, stale-owner
release and code retirement. Clock observation, Redis TTL and code-key reuse
remain outside that pure slice. Complete Lua effects are separately transcribed
in the finite-domain module described below. Concrete two-encoding witnesses are model examples, not JSON
integration tests. The module is selected by the F* gate and adds no matrix claim or release
assurance status. Hosted acceptance must be checked for the exact PR head.

`proofs/tamarin/authcode/snapshot_redemption.spthy` is a symbolic design slice
with attacker requests, overlapping workers and nondeterministic lease expiry.
Reads may return a historical snapshot even after consumption; only the current
linear code permits commit. Dropping lease exclusion and allowing stale reads
overapproximates concurrency. The model assumes fresh code generations and
immutable decoded records; it does not prove JSON decoding, Lua failure handling,
lease timing, recovery or storage durability. It has no conclusion-shaped
restrictions and adds no matrix claim.

`fstar/resource/ResourceIndicators.EffectiveTarget.fst` is a simplified migration
design slice for choosing an initial target and preserving its saved context on
refresh. It covers the implicit OIDC UserInfo target missing from the older
resource-only selector. The single-target model also checks scope attenuation,
sender binding, expiry, authorization and OIDC offline-consent inputs, and
requires supplied historical evidence to restore a legacy context. Scope
attenuation affects the access token only: RFC 6749 section 6 requires the
replacement refresh token to retain its original granted scope. The model
preserves that grant and the saved target, including an attenuated refresh
followed by another refresh with omitted scope. Earlier scope-context models
that narrowed the saved grant did not establish this requirement.
Code redemption additionally models the single-resource server policy permitted
by RFC 8707 section 2.2: omission preserves the grant, an exact explicit target
is accepted, and an unrecorded or different explicit target is rejected. A
default-target grant does not authorize adding a target at the token endpoint.
This models selection over parsed inputs, not the approval of the original grant.
Code redemption and refresh use a shared runtime selector. A local Kani harness
directly checks its production acceptance predicate on optional byte strings of
length 0 through 64, including both acceptance and rejection. The string adapter,
URI parsing, original grant approval and complete issuance are outside that
bounded check; the selector's retained target is also exercised by regressions.
Runtime refresh records save a versioned target context (audience, token issuer,
OIDC issuer). The HTTP path now parses requested scope, checks containment in the
stored grant, and carries the selected access scope separately through issuance
and rotation. HTTP and real Redis regressions exercise these transitions;
mechanically checked correspondence for parsing, the stored representation, and
Rust/Lua execution remains open. HTTP authorization now obtains explicit
per-request consent with a durable decision before code issuance; direct issuer
tests still start with an already-authorized grant. Complete consent provenance
correspondence, revocation freshness and obtaining legacy evidence remain open.
This module is selected by the F* gate and adds no matrix claim.

`fstar/oidc/OIDC.OfflineConsent.fst` models explicit, per-request consent at
the parsed-request and authenticated-session boundary. Without an established
alternative consent contract, offline access requires a code response and
`prompt=consent`; conflicting silent prompts are invalid. Its source selection
uses the signed or pushed prompt without an unsigned outer fallback, even
when a wrapper contains no prompt. PAR storage and continuation carry this
value, with HTTP regressions and a real Redis storage regression. Signed-request
HTTP regressions include direct JAR and PAR+JAR, with a combined Redis PAR/code/
token/JTI flow. These tests do not establish mechanical correspondence or a
complete Request Object conformance claim.
The decision transition
preserves the environment, issuer, subject, browser session and request binding,
requires an unexpired pending transaction and an affirmative action, and consumes
both approval and denial. HTTP parsing, random-token entropy, PostgreSQL
atomicity and Rust/SQL correspondence are not proven by these lemmas. The
module adds no verified matrix claim and is selected by the F* gate.

`fstar/oidc/OIDC.RequestObjectTarget.fst` separates a signed request's JWT issuer
from its authorization-server recipient. Its parsed-input admission model
requires successful client-key and JWT checks, a matching signed client ID and
the canonical AS issuer in the audience. The admitted recipient cannot come from
the JWT issuer or an unsigned outer issuer. Client-key and JWT validity are
abstract inputs: these lemmas do not prove signatures, JOSE parsing, freshness
checks, replay storage or Rust correspondence. The module is simplified, is selected by the F* gate and adds no verified
matrix claim.

Four additional lemmas describe assertion admission that excludes the Request
Object media type and authorization-request shape independently of audience.
Real-signature substitution regressions exercise both assertion validators,
including ordinary assertion controls. These parsed-input lemmas do not prove
JOSE decoding or Rust correspondence. The broader JWT-use separation row
`8725-107` is partial because complete correspondence and all JWT-kind
combinations remain open.

The runtime resolver uses the canonical issuer as its expected JWT audience and
returns a distinct AS recipient alongside unchanged signed claims. Stored PAR
requests are checked for that recipient before consent; obsolete target records
require a new request. Real-signature HTTP regressions exercise valid requests,
wrong audiences/client IDs, invalid signatures, expiry, outer parameters and
legacy records. Five tests of the former issuer-merging helpers were replaced
by these request-level regressions because the helpers conflated JWT issuer
and AS recipient; no verified row cites the new simplified model.

When adding a F* module or using a new module in `spec/compliance-matrix.yaml`,
update `model-fidelity.yaml` in the same change. Do not cite a `toy-stub`
module from a `verified` row; replace the block with a faithful or explicitly
simplified model, or downgrade the row status.

`fstar/oidc/OIDC.Reauthentication.fst` models a pending login challenge bound to
an immutable request snapshot, issuer, environment, client and browser. A form
CSRF binding and successful credentials complete it for a new session; a matching
session consumes the receipt once. Expiry, substitution and replay are rejected.
The receipt satisfies the login prompt without changing signed claims; session
validity and step-up checks remain independent. Parsed inputs, credential checks,
randomness and storage atomicity are assumptions. HTTP, SQL and Rust correspondence
remain review and test obligations. No verified matrix claim is added.

`fstar/authcode/AuthCode.RedisGrant.fst` transcribes the production authorization
grant Lua together with its unchanged `GrantCommit` envelope: version/type
preflight, OIDC cleanup and ordered grant/token publication into a small Redis
command model. Failed commands preserve earlier writes; successful `SET` clears
expiry while mutation of existing collections and `INCR` preserve it. Shared
JSON fixtures generate concrete F* trace obligations and drive the unmodified
production Lua in isolated Redis. The invocation carries all 21 keys and 29
arguments, including disabled-envelope aliases. Existing malformed-state cases
remain present; preflight now rejects wrong types and exhausted versions before
code consumption. Grant collision/type/expiry and independent-access replay
cases cover the added envelope. All keys, complete values, collection members,
ZSET scores and version values are compared. The comparator also observes exact
absolute expiration when the script should preserve it. A TCP proxy discards a
completed Lua success reply; resubmission must not change any observed state.

This is finite test-and-review correspondence, not mechanically checked
Rust/Lua refinement. The adapter supplies finite canonical integer parsing and
increment tables, string concatenation and the singleton refresh-children JSON
encoding and admissible version strings. The deadline predicate is constant over
an explicit fixture time window, checked against Redis TIME before and after
every invocation. The clock remaining inside that window during execution is
an explicit premise; bracketing observations cannot exclude an intermediate
clock step. This is an adapter premise; it does not prove timer behavior,
clock monotonicity, exact-boundary scheduling or the full refresh-rotation path.
The original finite scenarios remain, with expectations updated for earlier
fail-closed rejection and grant-collision replay. General parsing, arbitrary key aliasing/corruption, arbitrary runtime
faults, distributed durability, clock scheduling and Rust/HTTP response delivery
are outside this proof. Disabled-feature placeholder aliases and selected
malformed Redis states are explicitly tested; dynamic cleanup links are not
claimed to be constrained against arbitrary corrupted records. The model adds
no verified matrix claim. Regenerate cases with
`python3 scripts/validation/authcode_redis_fixtures.py`; run them against real Redis
with `python3 scripts/validation/check_authcode_redis_grant.py --out-dir OUTPUT`.

## Management initialization

`Management.Initialization` is a simplified atomic transaction model. It proves
first-owner immutability, complete initialization, rollback, and isolation of
other environments under serialized fresh reads. Rust/SQL correspondence, input
validation, password hashing and PostgreSQL locking remain separate obligations.
The namespace-selection lemma assumes the managed digest function and proves
independence from the caller's function; PostgreSQL name resolution and SHA-256
implementation are outside that lemma. No compliance row is promoted on the
strength of this model.

## Token exchange target authority

`fstar/token/TokenExchange.TargetPolicy.fst` is `simplified`. It proves decisions
on canonical target identities, explicit original/current capability sets,
source-scope attenuation, and monotone revocation-root denial. String/URI parsing,
policy serialization and digest construction, snapshot persistence, real-time
rounding, and Redis implementation correspondence remain separate obligations.
The companion Tamarin target model is a fixed read-only temporal slice with
abstract client and sender authentication. Its online-use property requires a
root check at use time and says nothing about offline JWT validation.

The new target-aware behavior supersedes raw audience equality and raw scope
subset as global exchange requirements. The legacy bearer models still describe
the same-audience mode. Target-aware rows remain partial until their concrete
correspondence and full model obligations are discharged.

## Exchange and configuration composition

`TokenExchange.GrantLaws`, `TokenExchange.Lifetime`,
`Configuration.Membership`, and `TokenExchange.Integration` are `simplified`.
They prove general capability attenuation, an integer-nanosecond lifetime bound,
membership preservation across an abstract atomic activation, and composition
with immutable captured authority, refresh-parent target precedence and root
denial. A non-exchange configuration change can preserve exchange-policy identity;
a changed exchange-policy identity rejects the old captured grant.

These models do not refine Rust ownership, clock conversion, PostgreSQL
transactions or runtime reload, Redis scripts or their error prefixes. Production
endpoint and database regressions provide separate test evidence. Neither those
tests nor these model proofs establish machine-checked implementation
correspondence, and no compliance row is promoted on their strength.

The lifetime model accepts signed integer timestamps, including dates before the
Unix epoch. `server-exchange-lifetime` separately checks the actual
`token_exchange_expires_in` Rust helper over every i64 second field, valid
nanosecond field and positive u64 TTL on the pinned x86_64 Linux target. It uses
real `SystemTime` construction and subtraction without stubs, and compares the
result with the seconds/borrow oracle proved in `TokenExchange.Lifetime`.
This helper proof does not establish JWT NumericDate conversion, real-clock
behavior, Redis numeric/time semantics, root horizons or grant composition.
The model remains `simplified`; machine-checked implementation correspondence
for the complete token lifecycle remains open.

## Assumption-Boundary Changes (2026-09-11)

This section records the model changes made on 2026-09-11 when the six crypto
lemma `assume val`s were removed. Current classifications are listed in
`model-fidelity.yaml`; subsequent HMAC and JWS corrections are described
above. The entries record what a reviewer must re-check.

| Module | Change | Reviewer note |
|---|---|---|
| `fstar/crypto/Verified.Crypto.Bridge.fst` | `sha256_of_string` and the HMAC wrappers are `opaque_to_smt` instead of `irreducible`; new bad-event definitions (`sha256_collision`, `string_encoding_collision`, `ed25519_forgery`), key-equivalence predicate and proved case-split lemmas; three axioms removed. | The HACL\* hash/Ed25519 wrappers stay `irreducible`; no identity or constant model was introduced. Over-length fallbacks are proved unreachable for `FStar.Bytes`. |
| `fstar/crypto/Verified.Crypto.Hmac.KeyEquiv.fst` (new, `faithful`) | Proves that a short HMAC key and its zero-padded form are distinct yet equivalent, via `friend Spec.Agile.HMAC`. | The `friend` exposes the provider's `wrap`/`hmac` bodies; the graph records it as an implementation-exposing edge. |
| `fstar/HashComputation.fst` | `compute_hash` is `opaque_to_smt`; SMTPat injectivity axiom removed; `hash_collision`, `truncation_collision`, `oidc_hash_collision` and case-split lemmas added. | Consumers (`HashComputation.Model`, `Dpop.Ath_validation`, `IdToken.Spec`) re-verified without the axiom. |
| `fstar/jose/Jose.SdJwt.fst` | `disclosure_digest` is `opaque_to_smt`; SMTPat axiom removed; `lemma_non_forgeability`, `lemma_reconstruction_subset` and helpers carry the finite premise `no_collision_with_issued` / `no_presented_collision`; `*_or_collision` theorems added. | Matrix row 9901-001 states the conditional form. |
| `fstar/jose/Jose.Jws.Verify.fst` | `jws_verify` is `opaque_to_smt` (body unchanged); false axiom removed; `mac_key_equiv`, forgery events, key-equivalence, success-path and case-split lemmas added. Compromise is closed under the same normalized-key equivalence as issuance. | `Jose.Federation` and `TrustMark` use only `jws_verify` and its excluded-middle lemma; re-verified. The regression theorem rejects classifying a MAC made with a leaked equivalent key as a cryptographic forgery. |
| `fstar/pkce/Pkce.fst` | `s256` is `opaque_to_smt`; `s256_collision`, `lemma_s256_collision_witness`, `lemma_pkce_s256_binding_cases` added. | Abstraction of `s256` for downstream proofs is unchanged unless revealed. |

## Forgery-event key provenance (2026-09-12)

The Bridge and JWS Ed25519 events now require membership in an explicit honest
key-generation history. HMAC events require an algorithm-specific generation
record, normalized-key equivalence and at least 32/48/64 bytes for HS256/384/512
on both the generated and verifying keys. The case splits retain a separate
outcome for keys outside this domain. Issuance and compromise still use the full
primitive key-equivalence relation: a leaked short equivalent key must exclude
the entire class from the forgery event.

These histories are inputs from an external security game. The HMAC registry is
the game's private key-generation state, not an attacker-visible list of keys.
F* does not prove
their generation, entropy, oracle-history completeness or correspondence to a
runtime key registry. The computational premises apply only to a consistent
external trace, not arbitrary lists accepted by the model's type signatures.
The assumption graph associates events with modules; it does not establish these
argument-level provenance obligations. All premise statuses and model
classifications remain unchanged. The JWS wire/header binding gap remains open.

`TestForgeryKeyProvenance` checks the positive registration domain, missing
registrations, all three HMAC length boundaries and algorithm separation.
`TestHmacEquivalentCompromise` supplies a qualified registry and proves that
leaking an equivalent key still excludes the forgery event.

## Redis boolean argument leaf

`AuthCode.RedisFlag` is a `simplified` representation specification. The
production Kani harness checks the complete boolean domain against the same
exact ASCII relation. The model and its `TestAuthCodeRedisFlag` fixture do not
establish Rust/Lua transition correspondence or change a compliance status. See
[Redis boolean argument encoding](../kani/redis-boolean-encoding.md) for the
checked boundary and remaining caller, transport and storage obligations.

The expected-rejection fixture lives under `tests/fstar/property`, outside the
`fstar/` model-fidelity catalog. It runs in a separate required control gate,
not an additional admitted proof pass. Its source hashes and output are retained.

## Application authorization revision arithmetic

`Authorization.ProjectionRevision` is a `simplified` integer model of the
revision allocator. The adjacent production Kani harness covers all signed
64-bit counters and both enable states against that relation. Identity,
authority, transactions and revocation propagation remain outside this leaf.
See [revision bounds](../kani/authorization-revision-bounds.md).

`TestAuthorizationProjectionRevision` is an expected-rejection fixture under
`tests/fstar/property`, outside the `fstar/` model-fidelity catalog. It runs in
a separate required control gate, not an additional admitted proof pass. Its
source hashes and output are retained.

## Upstream callback browser binding and consumption

`OidcRp.BrowserBinding` and `OidcRp.BrowserBindingWitnesses` are `simplified`
functional models of decoded snapshot admission, exact callback route/digest
binding, byte-equality CAS, strict freshness at three clock observations, and
consumption before code/error continuation. Decoder and cookie admission are
supplier boundaries; the arbitrary hash function has no injectivity premise.
The symbolic timestamps cover post-Unix seconds through u64 maximum and valid
fractions; they do not model all platform `SystemTime` values or Lua encoding.
The normal/error and final-fraction witnesses prevent vacuous reject-all models.
A same-byte reinsertion witness records the absence of generation/tombstone
protection. Single consumption requires no intervening insertion. See the
[model/source contract](../oidc/upstream-browser-binding-fstar.md).

The older `OidcRp.Transitions` and `OidcRp.Properties` are `simplified` as well.
Their callback returns an authenticated record without updating the store;
the single-use lemma applies to a separate update with uniqueness and session-ID
preconditions. They omit browser digest and callback route checks, byte-CAS,
independent clock observations, and production consumption before issuer/error
handling. Their successful verification does not establish these runtime
properties. `UpstreamRefresh` concerns account-link generation and connection
currentness, a separate resource from authorization-state consumption.

These classifications and model results do not establish Rust/Lua refinement,
cryptographic entropy/collision resistance, Redis supplier behavior, browser
cookie semantics, or released-artifact/full-system assurance.

## Upstream issuer policy

`fstar/federation/OidcRp.IssuerPolicy.fst` is `simplified`. It models exact string
identity, profile/discovery policy freezing and versioned record admission.
Its all-string functional lemmas are not a Rust, serde, URL parser, Redis or
network refinement. See [scope and correspondence](../oidc/upstream-issuer-policy.md).
The existing browser-binding model still receives issuer validation as a supplier;
this module does not establish composition with that model or a release artifact.

## Individual Federation cache timestamp ordering

`Federation.PgRepo` remains `simplified`. The forward individual-cache migration
removes the obsolete expiration-after-acquisition CHECK. Its model now permits
retained rows with expiration at or before acquisition without changing either
timestamp; uniqueness remains the entity-store invariant. Retrieval still
requires `now < expires_at`, and cleanup removes expired rows. The existing six
property families and the independent chain expiration/staleness contract remain.
A focused lemma specifies exact single-row retention and non-reuse at acquisition.
The theorem and harness require successful scoped tool runs before their
statements may be treated as checked evidence for a particular revision.

The F* timestamps are `nat`, while product repository timestamps use signed
`i64` values and database timestamp precision. The companion Kani array store
is bounded to four rows and 64-byte identifiers; it is a non-DB model. Its added
`proof_entity_cache_retains_expired_acquisition` expresses insert/replacement, exact
signed timestamps, uniqueness, strict non-reuse and cleanup for expiration at or
before acquisition. Native model tests also exercise equal, earlier and extreme
integer timestamps and tenant preservation. These checks do not prove SQL,
transactions, clock conversion, JWS admission or production correspondence.
Signed expiration caps are validated externally by statement admission and the
refresh/cache wrappers. No matrix row is promoted and no product assurance
obligation is discharged by this model alignment.

## Local authenticator counters and TOTP steps

The F* model in `fstar/local_auth/LocalAuth.State.fst` describes the
signature counter transition and TOTP window using natural numbers. The
Rust core also rejects negative clock and replay-floor inputs. The Kani
harnesses in `crates/kani-harness/src/local_auth.rs` exercise the Rust
functions over their machine integer domains. The correspondence covers
these arithmetic decisions. The PostgreSQL tests exercise signed concurrent assertions and the
account replay floor. The proofs do not cover database serialization,
envelope handling, recovery permits or password incarnation triggers.
End-to-end ceremony verification remains open under #531.
The global matrix records these local policy checks as WEBAUTHN-003,
WEBAUTHN-004, and 6238-002. Before enabling the ceremonies, record the
applicable WebAuthn and TOTP editions and server roles in the standards
baseline and exercise the mounted authentication and storage paths.

For 6238-002, the required `totp_six_digits` harness checks safe dynamic
truncation and range for all 20- and 32-byte digests. At unwind 8 it also
checks every six-byte input and expected `u32` against decimal decoding.
RFC 6238 Appendix B vectors exercise the providers and leading zeros.
Timing, MAC correctness and durable replay prevention remain outside this
harness. Configuration must supply canonical IDNA names for RP comparisons.
The Rust predicate rejects malformed host syntax as a conflict and checks
DNS suffixes at label boundaries.

For WEBAUTHN-006, `LocalAuth.State.claim` models the transition in
`crates/pure/src/local_auth/challenge.rs` before verification. The model
uses mathematical integers. The required Kani harness checks signed
64-bit deadline arithmetic, invalid stored windows, transaction mismatch
and replay against a widened arithmetic oracle. It represents identifier
equality by two choices for each identifier. Unit tests exercise the
separate checks on purpose, account, RP and decoded client data. A
successful claim permits verification only. The adapter must supply fresh
random bytes, canonical issuer settings, a trusted clock and transaction
identity. The unmounted PostgreSQL adapter commits the deletion before
calling a verifier. A database integration test exercises two independent
connection pools and deferred commit failures. The formal model does not
cover SQL isolation, failover, decoding, credentials or signatures. Browser
integration and deployment qualification remain open under #531.

## Local TOTP ceremony information flow

In an optional-MFA environment that accepts `PasswordOnly`, first enrollment
without prior TOTP history is trust on first use (TOFU). A relying application
can infer from a subsequent TOTP sign-in that the password holder enrolled a
factor, without independent assurance of the original enrollment. To exclude
TOFU, raise `minimumProfile` above password-only and restrict enrollment to the
invitation or recovery permit path.

`fstar/local_auth/LocalAuth.InfoFlow.fsti` fixes the interface for the
implementation in `LocalAuth.InfoFlow.fst`. The model records public control,
audit and error tags and an explicitly released verification-result Boolean.
For the same public context and released result, `public_noninterference`
proves equal modeled public observations for arbitrary secrets. This is a
**type-level model property**: `observe` takes no secret argument. It does not
establish HTTP noninterference, native timing or provider constant time. Keeping
the seed fixed also makes the modeled response independent of recovery plaintext
and session keys.

Authorized private setup-key disclosure includes `Enroll` preparation and the
`Confirm` / `Rotate` seed pages. `seed_page` explicitly records that admitted
phase. Private 401 retry and 429 throttle/lockout pages may redisplay the same
seed after Origin, pending, device and single-use CSRF checks. The model includes
those error branches and witnesses; sign-in has no seed output. `commit_succeeded`
is the phase-local publication premise for preparation/retry (including shared
nonce publication), not an assertion that a new factor INSERT succeeded. Failed
or unknown storage commits return 503, clear the pending state and release no
seed or proof. The disclosed seed alone cannot produce a session. Sign-in never
performs initial enrollment, and self-service enrollment never issues a session.

Abstract audit tags summarize concrete `auth.local.totp.*.v1` events: preparation,
verification, failure, lockout, throttle and committed lifecycle changes. The
model does not encode their database schema or exact event multiplicity. Lifecycle
audits commit atomically with enrollment/rotation/revocation; HTTP failure and
rate observations are separate fail-closed audit writes. The seed, code and
pending cookie are absent from audit payloads. PostgreSQL rollback tests and
production-session publication interleavings check these source correspondences;
they are not proved by the model. Request-shape denials before identifying an
account are abstract model observations, not claims of a per-account audit row.
Whole-HTTP implementation refinement remains unproved.

`compare6_functional` proves byte-vector equality. The fixed-operation and trace
lemmas establish six abstract byte equalities and six accumulations, visiting
positions 5 through 0 regardless of either input. Expected decimal digits are
already formatted inputs at the intended boundary; `code6` itself permits all
byte values, so ASCII validity is not an interface refinement. The production Rust `code_matches`
function also performs a public length check, decimal formatting, XOR/OR
accumulation, ASCII validation and a remaining-digit check. Its machine-domain
functional contract is checked separately by `totp_six_digits`. For a value in
0..999999 and its six-byte decimal encoding, both predicates express equality
with that encoding; the Kani oracle also rejects non-ASCII supplied bytes and
out-of-range expected values. Source inspection shows six reverse iterations,
with XOR/OR, ASCII accumulation and division in every iteration and no
mismatch-dependent return. The F* trace coarsens each iteration to one byte
equality and one accumulation; it is not an extraction or refinement proof of
the individual Rust operations. Abstract trace length does not establish native
instruction counts or physical constant time.

Request validity, authorization, commit success and the released verification
result are premises supplied by a caller. The model does not prove Origin/CSRF
checks, password freshness, HTTP rendering and logging correspondence, SQL
atomicity or replay-floor persistence, HMAC correctness, provider timing or
compiled-code timing. Seed rendering and the concrete handlers require separate
source review and integration tests. The model adds no assumed provider axioms
and does not close the existing broader ceremony and deployment obligations.
Matrix row 6238-003 remains partial. Both module files are required in pass 2b;
per-module admission, graph consistency and existing assumption qualification
remain separate gates with their existing limits.

## Offline WebAuthn interpretation and verification

The required local-authenticator-state harnesses call production functions
in `crates/pure/src/local_auth` directly. No parser stub is involved. The
[registry](../../../spec/kani-evidence.json) records the individual unwinds.

| Input | Production boundary | Checked domain and remaining limits |
|---|---|---|
| Client data | 4096 bytes, four container levels, 64 values including the root | `client_wire` scans and verifies one 182-byte get document with a symbolic expected challenge at unwind 184. `client_wire_mutations` checks the syntax scanner on every single-byte substitution and prefix length of a 23-byte object with a surrogate pair, a number, an array and an inner object at unwind 24. These mutations stop before UTF-8, duplicate and binding checks. `client_utf8_span` checks all one- and two-byte inputs to the UTF-8 check at unwind 4. `challenge_encoding` covers every 43-byte encoding at unwind 45. Other JSON layouts, repetitions and total lengths are sampled by tests and fuzzing. |
| Authenticator data | 1202 bytes, 1023-byte credential ID, at most one extension pair, one CBOR map level | `authenticator_wire` checks arbitrary strings through 167 bytes at unwind 34, with both modes, fixed expected hash and symbolic policy and previous state. This fits the complete header, a short ID, longest key and empty extension map. A fixed assertion exercises every one-byte `credProtect` value and an unknown name. Longer IDs use the same checked slice. Unit tests cover the ID limit and truncations. |
| COSE key | 110 bytes, one map, at most five pairs | `cose_wire` covers all lengths through the maximum, all byte values and provider key serialization at unwind 4. Point validation is external. |
| Attestation | 65535 bytes, three container levels, three pairs per map, six certificates of at most 16384 bytes each, signature at most 104 bytes | `attestation_wire` checks all single-byte substitutions and prefix lengths of a short packed envelope with `authData` first and `x5c` first in the statement. `attestation_profiles` covers all three subtypes, other key orders including `attStmt` before `fmt`, and a full six-slot array. Both use unwind 34. These checks do not enumerate all simultaneous mutations, arbitrary chain sizes or DER internals. |
| Metadata decisions | 32 MiB compact input, 192 KiB encoded header, 16384 entries | `metadata_policy` checks full-width serial and instant comparisons, a fixed leap-day transition, deny precedence, all five adverse statuses and hardware decision bits at unwind 18. The signed payload, date grammar as a whole and certificate validation remain outside this model. |

The adapter hashes original client bytes and verifies original authenticator
bytes. Registration requires the credential algorithm to be among those offered
for this ceremony. With ED set, only a canonical empty map or a single
`credProtect` value from 1 through 3 is allowed. This output grants no
additional authority. Full packed statements require a verified signature
and a path to a trusted anchor. Any leaf AAGUID extension must be noncritical
and match the signed data. Without it, the hardware profile requires that the
terminating anchor's DER subject and public key information identify just
this AAGUID across all entries of the signed snapshot, including excluded
entries. A root or an intermediate can serve as the anchor. On reuse, the
adapter checks historical leaf and intermediate validity and evaluates offline CRLs,
metadata and policy at the current time.
A currently trusted anchor may use a later validity interval for the same
subject and public key. An anchor issued after registration must be valid
at the current time; an anchor already valid at registration retains its
historical-time check. This permits current reissued anchor representations
without rechecking leaf expiry at use. Provider qualification remains external.
It also requires direct conveyance, model authorization, a matching
signed metadata entry, hardware protection, positive non-exportability
qualification and no backup eligibility. An adverse report applies at its
effective date even if version or certificate scope cannot be established.
See [RC-8](assumptions/runtime-contract-register.md#rc-8-runtime-limits).

The fixture suite exercises separate application and management RPs. Hosted
WebAuthn ceremonies invoke the adapter for registration and authentication. The storage adapter in #571
rechecks persisted receipts, and #580 connects their dependencies to live
session and grant evaluation. Management trust ingestion and serving-replica
synchronization in #572 invoke the offline verifier; those connections are
specified below. The hosted ceremonies are described in #577, recovery
ceremonies under #578, and final correspondence and protocol evidence under
issue #573. Tamarin, full F* correspondence, deployment qualification and the broader
product claim remain open.

## Local WebAuthn ceremony

When the minimum accepts `PasswordOnly`, `manage_first` trusts the first
password holder to enroll a key, including a qualified hardware key.
This trust-on-first-use (TOFU) boundary cannot distinguish a stolen password.
Operators requiring independent enrollment must raise `minimumProfile` and use
a separately authorized permit flow. The mounted bootstrap cannot consume a permit.

Passwordless AMR derivation requires the registration receipt for a
discoverable key with verified user presence and verification, followed by
a verified UV assertion. The SQL receipt and account-locked checks for a
remaining sign-in method are implementation obligations outside the model.

The simplified model in `fstar/local_auth/LocalAuth.WebAuthnCeremony.fsti`
and `.fst` composes `LocalAuth.State.claim` and `evaluate_counter` with
the offline verification contract. It represents the signed message,
flags, algorithm offers, attestation statements, model eligibility and
stored hardware evidence. Both files are required in the final F* pass.

The model quantifies over hash, signature and key providers and takes
parser results, certificate and metadata facts and commit success as inputs.
The tail of authenticator data abstracts over credential and extension bytes.
The profile and release predicates describe obligations on the hosted
ceremony. HTTP, browser behavior, SQL concurrency, actual cryptographic
providers and Rust refinement remain outside this proof. The cross-profile
model is separate. These checks leave product assurance claims unchanged.

## Local-authentication five-profile ACR/AMR lattice and RFC 9470 alignment

`crates/pure/src/local_auth/policy.rs` defines the internal fail-closed
`LocalAuthPolicy` (disabling all four new WebAuthn/TOTP profiles by default),
the five local authentication profiles (`password_only`, `password_plus_totp`,
`password_plus_security_key`, `passkey_uv`, `attested_hardware_key`), exact
RFC 8176 `amr` derivation (`derive_local_amr`, never inferring `hwk`, `pin`,
or `fpt` from UV or `BE=0` alone), injective profile-to-ACR validation aligned
with `acr_values_supported`, the fixed-rank partial order with conditional
`passkey_uv > password_plus_totp` dominance (strictly gated on explicit
`passkey.multifactor_eligible`, matching `"mfa"` emission) and orthogonal
`phishing_resistant` enforcement, and the deterministic
`is_policy_relaxation(old, new)` classifier for #572.

- **Kani evidence (`local-authenticator-state`, row `WEBAUTHN-012`):**
  `local_auth::policy_lattice_and_amr` symbolically checks all 5x5x5 profile
  triples, both `passkey.multifactor_eligible` modes, orthogonal
  `phishing_resistant` monotonicity, omitted-`requested_acr` enforcement of
  `minimum_profile` / `require_phishing_resistant` in `local_session_satisfies`,
  and all boolean WebAuthn/hardware evidence flags in `derive_local_amr`.
  `local_auth::policy_relaxation_soundness` symbolically checks both soundness
  and converse completeness of `is_scalar_policy_relaxation` over all 5-bit
  profile masks, equivalence-class ACR slot assignments (`0..10`, including
  fail-closed duplicate-slot detection, in-place renaming or clearing of an
  enabled profile's existing ACR slot, and bidirectional single-step ACR swaps
  or reassignments across any two distinct profiles for #315 step-up gating),
  cross-mode `passkey.multifactor_eligible` minimum-profile and accepted-set
  requirement preservation, optional minimum profiles, boolean flags, TOTP skew
  steps, and `u32`/`u64` lockout, recovery-permit, and recovery-session TTL
  bounds. `local_auth::authority_profile_factor_bijection` symbolically checks
  bidirectional equivalence (`<=>`) of `validate_local_authority_shape` across
  all five `LocalAuthProfile` variants, all factor-kind sequences of length
  `0..=3`, and all `amr` sequences of length `0..=4` against the 7 canonical
  `(achieved_profile, factor_kinds, amr)` tuples produced by `derive_local_amr`,
  bidirectional equivalence of `scalar_authority_satisfies_active_policy`
  across all `ScalarAuthorityPolicy` 5-bit profile enablement masks, optional
  `minimum_profile` floors, `require_phishing_resistant`, and
  `passkey_multifactor_eligible` modes (including fail-closed rejection when
  `PasskeyUv` `amr` disagrees with active `passkey_multifactor_eligible` or
  when a profile is disabled or falls below the active floor), and
  bidirectional equivalence of `scalar_factor_attributes_satisfy_policy` across
  `Option<bool>` TOTP SHA-1, WebAuthn `backup_eligible`, and `attested_direct`
  flags (while raw ACR string injectivity/comparisons and `BTreeSet<Aaguid>`
  membership in the `authority_satisfies_active_policy`,
  `authority_session_satisfies_policy`, and `factor_attributes_satisfy_policy`
  wrappers are covered by deterministic Rust unit tests). The harness constructs
  `ScalarAuthorityPolicy` directly: `ScalarAuthorityPolicy::from_policy`,
  `LocalAuthPolicy::enabled_profile_mask`, and correspondence between the scalar
  and full-policy `is_legacy_password_only_mode` predicates are reviewed source
  correspondences, outside this harness's symbolic proof. Its policy oracle also
  shares the `dominates` and `is_phishing_resistant` primitives with the decision
  kernel; their lattice and assurance properties are checked separately by
  `local_auth::policy_lattice_and_amr`, rather than derived independently by
  `authority_profile_factor_bijection`. Because
  `is_policy_relaxation(old, new)`
  is a stateless two-policy diff classifier for #315 gating (it does not mutate
  sessions or track retired ACR history across multi-step disable-then-reuse
  transitions), preventing existing sessions from being retroactively upgraded
  is enforced at session and grant evaluation time by
  `LocalCredentialAuthority` v2 (`crates/server/src/local_credentials/authority.rs`,
  delivered in #580), which binds the dynamic five-profile `achieved_profile`,
  verified `amr`, and contributing `(kind, factor_id, security_revision)`
  tuples across browser sessions, authorization codes, refresh/access tokens,
  device grants, remembered/offline consents, Organizations approvals/invitations,
  hosted entry, and contact verifications. The live authority boundaries are
  documented in `docs/design/organizations/identity-lifecycle.md`; active-policy
  checks are enforced at `/authorize` and token
  publication, remembered/offline-consent reuse and listing, hosted entry,
  Organizations consent capture and selected-authority reuse (including retained
  delegated invitations), recipient challenge delivery/acceptance, and contact
  verification. Historical custody validation does not establish live authority.
  These runtime checks reject unbound local sessions in production and under every
  non-legacy policy. The #572 policy PATCH and configuration activation paths
  apply the relaxation classifier, fail-closed management step-up consumer
  contract and re-authentication on ACR mapping changes. Strong step-up binding to the exact
  mutation target remains a separate #315 obligation, as described below.
  The local-login receipt adapter separately reads binding-only metadata from
  an unexpired, decoded browser row. That snapshot can rotate the same receipt
  into fresh local authentication while retaining its request and expiry; it
  cannot establish live session authority. `LocalLoginCompletion::Restart`
  carries only locale data, while `Ready` requires current authority and a
  matching binding before step-up completion. PostgreSQL/HTTP regressions cover
  cutoff-only invalidation, concurrent single-use rotation, preserved expiry
  and a subsequent fresh sign-in. The scalar Kani harness does not prove this
  receipt storage, cancellation or HTTP continuation lifecycle.

  Raw ACR string comparisons in
  `authority_session_satisfies_policy` / `local_bound_session_satisfies`,
  raw string interning, and `BTreeSet<Aaguid>` allow/deny checks are covered by
  deterministic Rust unit tests.
- **Effective minimum across MFA-mode changes:** The scalar policy classifier
  fixes the minimal old accepted profiles under the old MFA eligibility mode
  before checking new accepted profiles in both modes. With TOTP and an
  MFA-eligible passkey accepted and no explicit minimum, removing eligibility
  must preserve the old effective TOTP floor; matching the previously accepted
  passkey to itself does not suffice. Unit regressions cover TOTP retained and
  removed, and Kani checks the minimal set against an independent closed-form
  five-profile oracle and the cross-mode preservation condition. This remains a
  classifier contract. The #572 management paths consume its result for the
  existing #315 gate; this does not prove the HTTP transaction correspondence or
  discharge the stronger target-binding obligation.
  Common MFA guarantees are also preserved separately from profile-tag
  reflexivity: if every old accepted ceremony emitted MFA, a new accepted
  non-MFA ceremony is a relaxation, including passkey-only and mixed
  security-key/passkey policies. An empty new accepted set introduces no such
  ceremony; previously accepted password or non-MFA passkey methods do not
  establish a common MFA guarantee.
- **RFC 9470 proof alignment and Tamarin modeling bounds:**
  `fstar/stepup/StepUp.fst` (retained as `simplified`) and
  `proofs/tamarin/stepup/stepup_acr_enforcement.spthy` (promoted to
  `ci/tamarin_proofs.sh` with 5 `exists-trace` reachability witnesses and 11
  security lemmas) encode the five-profile partial order via Environment-keyed
  rule-generated `!Satisfies` facts (`Env_Setup_MfaEligible` /
  `Env_Setup_NotMfaEligible`, aligned with `#575`, rather than global ordering
  restrictions), proving unknown-ACR fail-closed rejection
  (`unknown_acr_fails_closed`), conditional `passkey_uv` multifactor dominance,
  orthogonal `phishing_resistant` enforcement, achieved-ACR preservation, and
  five-profile step-up downgrade exclusion (`no_acr_downgrade`). Initial
  authentication, both step-up completion modes, and max-age reauthentication
  consume a linear `AuthCeremony` fact for the actually achieved profile.
  `achieved_acr_preserved` binds a resource access to that evidence's
  `Ceremony_Completed` event and its session consumption, not merely to an
  emitted assurance label. Separate standard and phishing-resistant step-up
  reachability witnesses guard against vacuous completion paths. These ceremony
  producers abstract successful profile verification; they do not prove runtime
  cryptographic verification, factor ownership, or mounted HTTP ceremonies.
  In Tamarin,
  each session progresses through an acyclic linear stage graph (`Session_Fresh`
  -> at most one `StepUp_Challenge` -> `Session_SteppedUp`, at most one
  `max_age` expiry -> `Session_Reauthed`, and one linear resource access per
  terminal stage without post-access expiry or post-reauth step-up) so backward
  search terminates without `Session` self-loops; `no_acr_downgrade` excludes
  same-profile and strict downward transitions while permitting step-up to a
  resource-requested incomparable profile (matching Rust's recording of the
  newly achieved ACR). Multi-ceremony factor and recovery interleaving is
  modeled separately under #575. Existing verified
  `9470-101`..`9470-103` rows keep their narrowed scope without expanding the
  paused product-wide claim. The #572 configuration loader hydrates the
  declared multi-profile policy and retains `legacy_password_only` as the
  fallback when the local-authentication document is absent; this configuration
  connection adds no formal proof discharge. `WEBAUTHN-012` remains `partial`.
- **Runtime compatibility and OIDC Core §5.5.1.1 boundary:** For existing
  single-ACR password-only Environments, `ServerConfig::effective_local_auth_policy`
  and `session_acr_satisfies_required` preserve bit-identical pre-#579
  validation and exact-string comparison with zero observable change. Whenever
  extended profiles, `minimum_profile`, or `require_phishing_resistant` are
  active, `session_acr_satisfies_required` enforces the Environment's effective
  minimum assurance on local sessions even when `acr_values` is omitted.
  Federated/upstream sessions (and legacy rows without explicit local origin)
  remain separately attributable and exact-match only. Voluntary `acr_values`
  requests emit the actually achieved session `acr` (OIDC Core §2). Discovery
  advertises `claims_parameter_supported: false`
  (`crates/server/src/oidc/discovery/construction.rs`); if OIDC Core §5.5.1.1
  `claims` parameter support is ever enabled, essential `claims.id_token.acr`
  `value`/`values` must match an explicitly requested value or fail closed.

## Local authentication Tamarin design contracts

Issue #575 adds two symbolic theories under `proofs/tamarin/local_auth/`.
Both are design contracts. Neither is mounted, refines the Rust
implementation, or extends the paused product-wide Task 3 claim. The
protocol premises are listed in
[current-register.md §5](assumptions/current-register.md#5-tamarin-protocol-premises-local-authentication-575).

`webauthn_downgrade.spthy` covers the five #531 / #579 profiles under each
Environment's trusted policy floor (`!EnvPolicyFloor(env, env_min, env_pr)`),
the fixed-rank ACR order, and the orthogonal phishing-resistant requirement,
allowing caller preferences only to strengthen the trusted floor. That includes
separate reachability witnesses for both the password-paired and passwordless UV
`attested_hardware_key` paths, a shared transaction-bound challenge claim step
before verification, and linear password-incarnation state (`ActivePw`) so
resets invalidate replaced passwords. Its lemmas state the following:

- injective agreement on serving Environment, account, credential, RP ID
  (`rp_id(env)`), origin (`rp_origin(env)`) and challenge, and strict binding of
  every password-bearing and discoverable transaction to its serving
  Environment from transaction start through finish and session issuance
  (`transaction_bound_to_serving_environment`);
- single claim per issued challenge and non-acceptance after a rejected finish
  attempt;
- rejection of replaced passwords after an email reset across both password
  verification and password-dependent session issuance, while keeping
  passwordless passkey and UV hardware-key issuance independent;
- rejection of a different-origin intermediary;
- that the achieved profile has matching method evidence;
- enforcement of the trusted Environment minimum profile and no downgrade to
  TOTP, recovery codes, #321 email reset, or weaker caller-supplied preferences
  under an Environment floor or original caller `TransactionStarted`
  phishing-resistant requirement (`no_downgrade_under_phishing_resistant_requirement`).

Matrix rows WEBAUTHN-006 and WEBAUTHN-007 cite four of these lemmas and stay
`partial`.

`lost_factor_recovery.spthy` covers both lost-last-factor cases, with and
without a recovery code. Its lemmas state the following:

- replacement enrollment requires an independent #315 permit for the owner's
  exact request, even after a valid password or recovery code;
- password resets and owner password rotations invalidate replaced passwords
  across password preparation, sign-in completion, and already-issued
  password-dependent session use, while preserving independent WebAuthn/TOTP
  factors and separately enrolled `!PasswordlessEligible` passkey sessions on
  password-holding accounts (`passkey_session_survives_password_reset_reachable`);
- second-factor-only authenticators on `password_second_factor` accounts carry
  no `!PasswordlessEligible` capability and cannot issue a passwordless session
  even if stolen (`second_factor_requires_live_password`);
- a phished password, #321 email reset, and leaked recovery code neither bypass
  the second factor nor expose an honest owner's ordinary session secret or let
  the adversary exercise session authority without stealing the factor;
- permit issuance itself requires both the originating recovery session and its
  account revision to remain live (`permit_issuance_requires_live_revision_and_session`),
  and the permit is single-use while both the permit and recovery-session linear
  tokens remain unexpired;
- old factors, sessions, unused recovery codes, and sibling outstanding
  recovery requests/permits opened under the replaced revision are invalidated
  after replacement;
- every ordinary session originates from an eligible sign-in preparation and
  completion (`ordinary_session_requires_eligible_sign_in`), recovery cookies
  never serve as ordinary session authority even when no replacement occurs
  (`recovery_cookie_never_grants_ordinary_session`), and any ordinary session
  under the replacement revision requires fresh sign-in preparation and
  completion strictly after replacement
  (`no_ordinary_session_from_recovery_ceremony`).

No matrix row is added or promoted for recovery.

The account revision and password incarnation are each split into a persistent
binding (`!AccountRev`, `!AccountPw`) and a unary linear token (`ActiveRev`,
`ActivePw`). The helpers `revision_revocation` and `pw_revision_revocation`
are proved by induction using the `revision_chain` and `pw_revision_chain`
tactics (and password-bearing reachability witnesses use `session_reach`),
which change only the order in which goals are solved. Sign-in is split into a
channel-preserving factor-presentation step and a completion step that rechecks
password-incarnation liveness for password-dependent accounts and records that
incarnation in `!PasswordSession`, while keeping passkey-only sessions in
`!PasskeySession` independent of password state. The split represents the same
single request.

The following are abstractions, not implementation correspondence:

- `Expire_Permit` and `Expire_Recovery_Session` model simultaneous liveness of
  two independent linear tokens; wall-clock timestamps, finite TTL bounds and
  the `min(approved_at + permit_ttl, recovery_session_expires_at)` deadline
  arithmetic are external implementation obligations (#571 / #579), not
  evaluated inside Tamarin.
- `Operator_StepUp` and `IndependentClaim` stand in for trusted inputs.
- `Server_Replace_Factor` replaces factors atomically. Its refinement against
  the #571 storage is separate.
- `Insecure_*` rules are negative controls.

Signature counters, TOTP replay and BE/BS flags remain with the F\* and Kani
`local_auth` evidence above. Anti-enumeration and rate limiting are outside
Tamarin.

## Local-authentication management and serving trust (#572)

The implementation connects `configurationDocument` local-authentication policy,
policy PATCH and configuration activation to the five-profile classifier and
installation checks in `policy/local_authentication.rs`. Those paths validate
RP separation, the declarative `acknowledgeNoRecoveryPath` condition and the
RC-8 SHA-1 installation gate. Hardware policy pins are checked against a locked
trust bundle before policy or trust mutations commit. New profiles remain
disabled by default; reading a policy document does not establish successful
end-user verification or deployment qualification.

`web/management/local_auth_trust/store.rs` reads a complete trust generation in a
repeatable-read transaction. Its `store/verification.rs` checks stored metadata
against the signed MDS payload, configured anchors and authenticated DER CRLs,
including persisted issuer chains, CRL numbers, signatures, paths and current
validity. An uploaded chain does not become a configured trust anchor. The DER
admission profile is bounded and accepts its supported v2 CRL extension profile;
it does not claim support for every optional X.509 CRL extension.

`server_runtime.rs` and `main/background_tasks/runtime_config/monitor.rs` invoke
`AppState::refresh_local_auth_trust` during startup and periodic checks.
Missing peers, expired inputs and temporary storage outages block required
serving trust and readiness while authorized management recovery remains
available. Integrity and rollback failures retain the startup or restart
guard. Optional trust failures isolate trust-dependent consumers.
`AppState::local_auth_trust_inputs` performs a fresh consistent synchronization
for trust-bearing consumers, and its owned input object's borrow-bound callback
rechecks current time and trust before yielding `Snapshot` / `Trust` references.
The hosted WebAuthn endpoints use this adapter for current trust checks.
Explicit replica identities and inventory, current matching observations and the
configured trust pins gate readiness. An in-process cache is not the only
rollback floor: PostgreSQL retains revision and MDS serial high-water marks and
per-issuer CRL number/time watermarks. A separately provisioned, exclusively owned
local receipt retains high-water history across process restart and a
database-only restore. Its storage and retention are operator assumptions;
restoring both database and receipt below their history is outside that
protection and still requires the controlled restore procedure.

The six trust relations are included in the protected physical catalog and owned
by the subject NOLOGIN role. CRL high-water updates use a SECURITY DEFINER trigger
with an atomic conditional UPSERT; serving and management logins have no direct
watermark write authority. Finite PostgreSQL 18.6 tests check fresh/upgrade/schema
and actual dump/restore catalog equality, restricted-role provisioning, complete
restored contents, and competing same-issuer older/equal CRL insertions. These
SQL fixtures establish catalog, privilege and state-transition observations;
their stored bytes are not qualified signed MDS/CRL provider evidence.

Recovery permit issue and single-factor revocation handlers hold account,
management-role and session locks through core mutation, attributable audit and
COMMIT. Permit issue uses the exact request identifier and a narrow SECURITY
DEFINER function that returns only approval/expiry timestamps; the separate
management role does not read recovery-session secrets. Core and management
audits share the mutation transaction. Factor revocation preserves the
account-wide TOTP replay floor. Runtime test definitions cover audit-insert
failure and concurrent management-role/session changes as well as trust reload,
pin and generation-consistency refusals. Their source presence and the finite
SQL results do not substitute for acceptance of the complete candidate's runtime
and CI results.

The `localAuthTrustRefresh` API-key capability permits routine offline MDS/CRL
refresh and trust reads within its Team; it does not authorize trust-anchor
administration, recovery permits or policy relaxation. Interactive mutation
routes retain lifecycle-role and current-session checks; automated refresh uses
its separate capability scope. The distinct local-auth action names
in `management/local_auth_actions.rs` target registry version 2; they are not yet
connected to the canonical management v1 grant evaluator (#314). The test-only
step-up registry binds administrator, session, action and Environment. Production
keeps the disabled provider until #315 supplies the actual consumer; exact factor,
request and mutation-content binding remains under #315. Neither boundary is
closed by the action enum, a green SQL suite or an ordinary management request.

The hosted WebAuthn ceremonies enforce the role-based backup eligibility
and two-authenticator settings. The #581 candidate continues the
`roleDisallowBackupEligible` check on the server: after a local ceremony before
a step-up completion is transferred, at every live `/authorize` session reuse
(including resumption after reauthentication and the consent POST), at the
authorization step-up gate, and at selected Organizations issuance and use.
Role keys come from current membership rows (any state other than `removed`)
or the server-computed decision, and the backup-eligibility fact from the exact
live WebAuthn credential row (missing or revoked rows fail closed). That
evidence is pure unit tests, mutants, SQL checks of the query shapes and
HTTP/PostgreSQL escalation tests on a disposable database; no Kani harness,
F* module or Tamarin model represents the role recheck. Optional offline
trust failures evict the affected Environment's trust inputs and are measured;
unrelated authentication does not lose readiness. Required hardware trust still
fails closed at startup and during periodic verification.

This is implementation and finite execution evidence, not a new witnessed or
qualified supply path, a runtime/proof correspondence result, live Staging
qualification, release readiness or additional Task 3 proof discharge. Existing
`partial` statuses and the paused broader product claim remain unchanged.
