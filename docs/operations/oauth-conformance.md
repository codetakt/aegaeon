# OAuth authentication errors, sender binding and authorization details

Last updated: 2026-12-06

Status: current implementation baseline

Owner: Operations

Audience: operators, maintainers

## Client authentication errors

For recognized Basic, client_secret_post and private_key_jwt authentication,
`/token`, `/device_authorization`, `/par`, `/introspect` and `/revoke` return
`401 invalid_client` with one Basic `WWW-Authenticate` challenge when client
authentication fails. Token and device authorization now include this challenge;
their existing JSON envelope and no-cache headers are preserved. A Basic challenge
on a body-authentication failure advertises a supported HTTP scheme, as permitted
by RFC 6749 §5.2; it does not change the client's registered authentication method.
RFC 7662 §2.3 also requires 401 for invalid introspection client credentials.

After form and header admission, Basic combined with a nonempty client_secret
and no client assertion returns `400 invalid_request` without a challenge.
Clients that previously received `401 invalid_client` for this combination at
PAR, introspection or revocation must handle the corrected category. A client
assertion combined with Basic, client_secret_post, or both returns
`401 invalid_client` with a Basic challenge (RFC 7521 §4.2.1). Either remaining
client assertion field counts; empty form values are omitted and whitespace
remains a supplied value. The JWT bearer grant's `assertion` field is separate.

Mixtures are rejected before assertion validation and replay reservation.
An assertion authenticated successfully before a later profile rejection remains
consumed; clients need a fresh assertion when retrying. Internal backend errors
remain generic server errors without an authentication challenge.

A supplied Basic scheme is an authentication attempt even when its payload is
missing or undecodable. Bare `Basic`, mixed-case variants and Basic followed only
by spaces or tabs participate in the same mixture checks. With Basic alone, these
requests return `401 invalid_client` and the endpoint's Basic challenge before
client identity selection. Malformed Basic precedes a missing or empty outer `client_id` for plain and
signed PAR requests, and registration snapshot errors at introspection. Decodable
credentials still require the explicit outer PAR identity in both request forms.
Earlier transport, URI and form admission still takes precedence. Valid Basic
retains existing identity, registration and secret checks.

On upgrade, clients sending incomplete Basic alongside body credentials or public
client requests must remove that header or supply valid credentials for their
registered method. A rejected assertion mixture does not consume the assertion.
Existing leading/separator whitespace acceptance and rejection of trailing
payload whitespace remain; these application checks do not define proxy or wire
normalization. An entirely empty Authorization value is distinct from bare Basic.

Duplicate/nontext headers, entirely empty values, malformed scheme syntax and
unsupported schemes retain their prior behavior and remain outside this bounded
correction. Their challenge classification is not certified here. Existing
profile-error realms and late revocation/JWT-introspection refusals retain their
behavior.

## Error field encoding

Outgoing OAuth `error` and `error_description` values use the ASCII alphabet
in RFC 6749 §§4.1.2.1, 4.2.2, 5.2 and appendices A.7/A.8, also used by
RFC 6750 §3 challenge attributes. Valid nonempty error codes and descriptions
are preserved. Each disallowed description character becomes one `?`, including
quotes, backslashes, controls and non-ASCII Unicode characters. Absent or empty
descriptions are omitted. An empty or malformed error code becomes `server_error`.

This happens before JSON, query, form-post or challenge encoding. Ordinary
transport escaping still applies to valid punctuation. The same rule applies to
registration diagnostics, upstream error passthrough, public error helpers and
direct serialization of `ParError` and `TokenResponse::Error`. Their stored and
in-memory values are preserved. State and issuer values, destinations, response
modes, HTTP status and authentication/replay/storage behavior are unchanged.

Consumers that display diagnostics will see question marks in place of invalid
characters and must tolerate an omitted empty description. Normalization does
not redact secrets; internal failures continue to use fixed public descriptions.
This correction does not establish all OAuth error categories, header admission
or resource-server challenge composition. No configuration or storage migration
is required.

## Dynamic registration validation errors

POST `/register` and authenticated PUT `/register/:client_id` preserve the
RFC 7591 §3.2.2 validation category. Malformed `redirect_uris` arrays or rejected
redirect values return `400 invalid_redirect_uri`; other client metadata,
including logout URI fields, returns `400 invalid_client_metadata`. Duplicate
members retain the metadata-error category and malformed JSON remains
`invalid_request`. Existing validation rules and ordering still apply.

An invalid submitted software statement returns `400 invalid_software_statement`.
A verified statement with a validly shaped but unacceptable redirect URI returns
`invalid_redirect_uri`; conflicts with the request metadata remain
`invalid_client_metadata`. When optional software-statement verification is not
configured, a submitted statement returns `400 unapproved_software_statement`,
including malformed statement input. This local approval policy preserves the
existing refusal; requests that omit the optional statement retain their behavior.

Parser backend, self-check, clock and defensive verifier configuration failures
return `500 server_error` with fixed public descriptions. Metadata and internal
errors include no-store/no-cache and do not add an authentication challenge.
Initial-token and registration-token authentication errors, full software-statement
metadata semantics, and registration replacement rules are separate contracts.
A synchronization failure after a database commit still returns 503; it does not
mean the registration or rotated registration token was rolled back.

Rust callers must update exhaustive matches for the new
`ClientRegistrationParseError::InvalidRedirectUri` and
`SoftwareStatementVerificationError::{Unapproved, Internal}` variants. The existing
`Invalid` and `BackendPolicy` variants remain. Public String-returning registration
and redirect validation functions retain their signatures and diagnostics, while
HTTP handlers consume typed causes from the same validation pass. No storage or
configuration migration is required for this error-category change.

## Dynamic registration Bearer authentication

Required initial-access-token checks on POST `/register` and owner-token checks
on GET, HEAD, PUT and DELETE `/register/:client_id` use the RFC 6750 sections 2–3
response contract (see also RFC 7592 sections 2.1–2.3 and OIDC Registration
section 4.4). Missing or whitespace-only Authorization, or a single textual
unsupported scheme, returns an empty 401 with exactly
`WWW-Authenticate: Bearer realm="aegaeon"`. Duplicate/nontext Authorization,
bare Bearer and extra Bearer token words return `400 invalid_request`; a
structurally admitted but nonmatching token returns `401 invalid_token`.
Error-bearing responses have one Bearer realm/error challenge, fixed JSON
description, issuer and no-store/no-cache. The empty 401 also has no-store/no-cache.

Rejected `access_token` query parameters, including empty values and aliases
already rejected by URI admission, receive a Bearer `invalid_request` challenge
on enabled protected DCR routes and their supported methods. Query tokens never
authenticate. Other forbidden credential keys, generic query limits, unrelated
routes, lookalike paths and unsupported methods retain generic URI refusal.
Open initial registration retains its behavior, including ignoring unused
Authorization headers. Disabled DCR remains a handler-level 404; outer transport
or URI admission can still reject a request first.

Transport, runtime, body-limit, path and content-type checks keep their existing
precedence. Authenticated metadata errors and internal failures do not acquire
Bearer challenges. A matching owner token still authorizes read/update/delete;
unknown clients and wrong client/issuer/token combinations return the same 401.
Initial and owner tokens are distinct credentials. No new permission policy or
recovery after a committed mutation is established by these error responses.

Upgrade clients to inspect status and `WWW-Authenticate` before assuming an
error body is JSON: missing or unsupported authentication now has an empty body.
Existing case-insensitive Bearer names, accepted whitespace and token formats
remain unchanged. No configuration or database migration is required.

## DPoP responses

RFC 9449 §§5, 7.1 and 9 distinguish authorization-server and resource-server
responses. The token endpoint returns `400 invalid_dpop_proof` for malformed,
invalid or replayed proofs, and `400 use_dpop_nonce` with `DPoP-Nonce` for nonce
challenges. Resource endpoints return 401 with a DPoP `WWW-Authenticate`
challenge including `algs="EdDSA"`. Their nonce challenges also include `DPoP-Nonce`.
See [protected-resource authentication errors](resource-authentication-errors.md) for
the empty unauthenticated response, malformed credentials and proof-effect order.

Empty proof identifiers are refused before nonce/replay-store access. Valid
identifiers still undergo replay detection; the server does not claim to infer
the randomness of a client-generated identifier.

Nonce records are scoped separately to the AS and RS within each runtime
namespace. One expiring Redis record per role retains only the current and previous
values. Concurrent challenges reuse the current value until its TTL elapses;
traffic never extends its deadline. Redis time governs rotation, and the previous
value is accepted for at most one additional TTL. Long idle periods do not renew
expired nonces. Value and expiry are stored atomically with `SET ... PX`; a
record without a retained expiry is refused as a backend error. Clients must keep separate nonce state for each issuer and role.
After upgrading, previously issued nonce values may receive a new challenge;
retry with a fresh proof and the nonce from the applicable endpoint. Backend
failures return 503 without misclassifying them as invalid credentials.

A DPoP-bound token presented with Bearer authentication is rejected even when
the request also includes a valid proof. A Bearer `invalid_token` challenge for
that attempted scheme is consistent with RFC 9449 §7.2. Certificate-bound
tokens use Bearer authentication with `cnf.x5t#S256`, as specified by RFC 8705.
The scheme check also applies to the upstream-refresh resource. When explicit
ingress policy requires a certificate, missing or malformed certificate metadata
returns `401 invalid_token` with a Bearer challenge on UserInfo, `/resource` and
`/oauth/upstream/refresh` (RFC 8705 §3.1 and RFC 6750 §3.1). UserInfo GET
and POST preserve the attempted scheme in the challenge even when a proof is
present. Structurally admitted DPoP credentials without their proof return
`invalid_dpop_proof` for every header separator accepted by the resource parser.
A bare DPoP scheme is malformed credentials and returns 400 `invalid_request`
before proof or nonce processing.

Device-code responses and saved access-token records use the confirmation
actually issued: `DPoP` for `cnf.jkt`, and `Bearer` for certificate-bound or
unbound tokens. Clients must use the returned scheme when presenting the token.

## Mixed DPoP and certificate-bound clients

Keep the environment's DPoP default and nonce enforcement. Enable `mtlsEnabled`
and select `senderConstrained: MTLS` on an administrative OAuth profile for
clients that use certificate binding. Other profiles continue to use DPoP.
Disabling the refresh-policy option cannot remove a binding from an already
bound refresh token. Such tokens always require the original key or certificate.
Setting a profile to NONE does not remove an environment binding requirement.
DPoP and mTLS are alternative mechanisms; a resource checks the binding stored
in each token, independently of the default selected for new issuance.

Terminate TLS at a trusted proxy that verifies client certificates, removes all
client-supplied certificate forwarding headers, and forwards only the verified
certificate's SHA-256 fingerprint. Configure an explicit trusted proxy range
and HTTPS enforcement. A client-supplied header or an untrusted direct
connection is not certificate evidence.

An environment's mTLS token policy no longer enables certificate requirements
for browser login, consent and management routes. Operators who require client
certificates on every ingress request must explicitly set
`AEGAEON_REQUIRE_MTLS_FROM_PROXY=1`. That transport policy remains enforced.
Separate mTLS endpoint aliases/hosts can require certificates during the TLS
handshake while the browser-facing listener permits ordinary HTTPS. A failed
TLS handshake has no OAuth HTTP error response. When an HTTP resource request
reaches the server without the certificate required for its token, it receives
401 `invalid_token`.

This profile support implements certificate-bound tokens, not OAuth
`tls_client_auth` or `self_signed_tls_client_auth`. Those authentication methods
and mTLS DCR admission remain unsupported and are rejected. DCR's standard
`tls_client_certificate_bound_access_tokens` flag denotes mTLS specifically;
it is not an alias for generic sender binding or DPoP. Management-created mTLS
clients use a supported client authentication method in addition to binding.

## RAR support boundary and upgrades

No runtime RAR type currently implements semantic validation, attenuation and
resource authorization. A type name alone cannot enable these semantics.
Activation and startup reject nonempty `authorizationDetailsTypesSupported`.
The token endpoint rejects nonempty `authorization_details` with 400
`invalid_authorization_details` before consuming a code, rotating a refresh
token or publishing access tokens. Duplicate nonempty token form parameters
return `invalid_request`. Empty values are omitted before duplicate checks per
RFC 6749 §3.2; unknown unrelated OAuth extensions remain ignored.

Stored RAR-bearing codes and refresh grants are rejected with `invalid_grant`
before consumption or rotation. Exchange refuses such subjects with
`invalid_request`, including legacy same-audience exchange. Resources reject
stored details they cannot enforce with `invalid_token`. Existing constraints
are retained in storage; clients must obtain new authorization after their
intended permissions can be expressed by supported mechanisms. Removing the
request parameter cannot remove constraints from an existing grant.

Before upgrading an environment with a nonempty type allowlist, remove that
allowlist through the old binary's management API using an audited
configuration activation. Coordinate clients relying on RAR: new constrained
requests will be refused. Keep the prior binary and configuration evidence
for rollback planning; do not modify the migration ledger or silently erase
constraints from tokens. The protocol-only repair did not change migrations. The application adapter described below adds a migration; use its upgrade procedure.

The RAR matrix remains partial: structural models and persistence tests do not
establish full endpoint conformance or type-specific authorization. Internal
tests of fabricated stored details do not prove such subjects are issuable
over supported HTTP endpoints.

## Authorization diagnostics

Consent errors return the general description `consent request could not be validated; restart authorization`.
Missing Origin does not assert that a stored transaction is expired or already used.
Each consent submission receives a server-generated `x-request-id`; structured warning events carry
that identifier and a stable reason for Origin, session, snapshot, or transaction admission failures.
Storage failures remain `503 temporarily_unavailable`. Authorization-code refusals log a stable
reason with the authorization request identifier.
Events do not include raw state, nonce, code, consent token, Request Object, or database payloads.
The public OAuth error categories and redirect validation remain unchanged.

## Optional application authority

The adapter is an explicit application extension, not an OIDC profile claim mapper.
An empty `application_authorizations` table releases no application authority.
User-editable profile attributes, OAuth scope names and client-supplied organization
headers never grant roles. The privileged projection accepts only the contract's
USER/SUPER_ADMIN global roles and ORGANIZATION_ADMIN/ORGANIZATION_STAFF memberships.
These roles have no implicit hierarchy.

An interactive OWNER or ADMINISTRATOR with valid Origin/CSRF submits
`POST /api/v1/teams/{teamId}/environments/{environmentId}/application-authorizations`.
The generated management OpenAPI documents its typed request and the required
integer `revision` in its successful JSON response. `baseRevision: 0`
creates an entry; updates require the current revision, the same `authority` label,
a strictly increasing `sourceRevision`, and an audit reason. Each entry identifies
one registered client, one subject, and explicit claim-release audiences.
Creating or enabling an entry requires active identities. Disabling an existing
entry remains possible after client deletion or subject suspension/deletion, with
the same management authorization, revision, authority and audit requirements.
A disable request cannot create a new entry. Reactivating identities does not
restore an old grant; enabling the projection requires a fresh revision.
The audit event and update commit together. A service principal has subject equal
to client ID and both role arrays empty; human code issuance rejects that ambiguous
identity. Management API keys cannot write projections.

Application grants capture the projection revision at authorization. Approved
device issuance also captures the approved client and subject's current projection,
keeps its publication lock until token storage completes, and records the same
snapshot in the JWT mint input and token metadata. Code exchange, refresh, token
exchange, introspection and local resources recheck current authority.
Changing or disabling a projection invalidates old grants; adding permissions never
upgrades an old token or refresh family. Obtain new interactive authorization.
For token exchange, `organization_id` selects exactly one existing membership and
removes SUPER_ADMIN. A parent with organization claims that has not yet selected
an organization requires a canonical selector. An already-selected parent retains
that organization when the selector is omitted; an explicit different organization
is rejected. A subsequent exchange cannot widen scope or add audiences.
This application contract is configured explicitly by the relying application:
use `GET /application/authorization` at the configured issuer and the documented
`organization_id` request parameter. OIDC discovery does not advertise this
application-specific contract. The two earlier experimental application
metadata keys have been removed; consumers of that candidate must use explicit
configuration. Any future discovery extension requires an `aeg_*` name and an
explicit, default-off policy toggle; none is introduced by this change.

The token endpoint ignores unknown request names, including `organizationId`;
it is not an alias for `organization_id`. Repeated unknown fields remain ignored.
This follows RFC 6749 §3.2 without discarding a recognized authorization
restriction: nonempty canonical `organization_id` is supported only by token
exchange and returns `400 invalid_request` on other grants. Parameter names are
case-sensitive. Empty or valueless canonical fields are omitted before applicability
and duplicate checks; one nonempty plus empty fields is one selector, while two
nonempty canonical fields are rejected, even when equal or percent-encoded to
the same name. Empty `scope` therefore preserves the grant-specific omission
behavior, including the original refresh grant scope. Empty
`authorization_details` is absent; any nonempty value remains unsupported and
is rejected before a code is consumed or a refresh token is rotated.

Consumers requiring organization selection must send the canonical name.
Ignoring `organizationId` means the request behaves as if that field were absent;
it does not mean the caller's intended restriction was applied. Canonical A plus
an unknown camelCase B still selects A. A camelCase-only request cannot select
an unselected organization-bearing parent, cannot switch a preselected parent,
and can retain existing global-only roles on an otherwise valid exchange just
as an omitted selector can. A request cannot invent application authority or
membership. This compatibility correction preserves the known grant restriction,
existing authority/currentness checks and grant consumption rules.

The context endpoint uses the original UserInfo token and sender proof, returning
issuer/subject/client ID with authoritative application claims. This does not let
an OAuth client infer privileges by decoding an unverified access token.

The projection's audience list controls application claim release. A valid token
for another OAuth audience may still authorize ordinary OAuth resource access,
but its JWT and introspection response omit application claims, and the application
context endpoint rejects it. Token metadata retains the projection even when
claims are omitted, so later projection changes still invalidate online use.
UserInfo and ordinary resource responses do not copy application projection claims.

Organization memberships also require a configured, live membership authority.
The [machine-readable reader contract](../../spec/application-membership-reader-contract.json)
records the three required relations and columns, compatible join operations,
exact issuer/subject matching, role/status values and NULL behavior. It specifies
the existing read interface, not an external production schema or migration.
The PostgreSQL token-route fixture consumes it to construct an owned schema;
its bigint, UUID and timestamp types are finite test witnesses, not mandated
external storage types. Reader relations resolve through the dedicated connection's
trusted search path. Matching binding rows contribute their union; the reader
does not detect ambiguous mappings or enforce external uniqueness constraints.
Configure the [application authority database connection](../configurations/environment/core-system.md#application-authority-database-connection)
with separate SELECT-only credentials
for `authorization_subject_bindings`, `organization_users` and `organizations`.
The adapter requires an exact HTTPS issuer/subject mapping to the authority's
user identifier. Provision that mapping through the authority's privileged,
audited administration. A projection cannot create a membership, reactivate an inactive member or
invent a role. Membership removal is checked on every use with no positive cache
and a two-second lookup deadline. Unavailable authority fails closed with 503;
removed or changed authority rejects the credential. Concurrent operations may
have authorized before removal commits; subsequent online checks reject the token.
A projection-row shared lock serializes publication with projection updates only.
The external membership DB and Redis are not claimed to form a distributed transaction.

Remote DB connections require `sslmode=verify-full`; the effective SQLx settings,
including query overrides, are validated. Loopback and local sockets are allowed
for isolated tests. Give Aegaeon's authority reader dedicated SELECT-only credentials
and keep administrative binding credentials out of its runtime environment.

## Application migration and recovery

This version adds two migrations after the existing four, in this order:

1. `20260911090000_application_authorizations.sql` creates the projection table.
2. `20260913090000_application_authorization_identities.sql` binds projections to
   stable client and end-user records.

All six migration files and the updated `atlas.sum` must travel together. The
resulting migration head is `20260913090000`.
Before applying them, back up PostgreSQL and save the matching binaries, configuration,
key-encryption material and token-store state under the existing secret controls.
Stop old runtime replicas, apply migrations through Atlas, start the matching new
binary, and check management health and a complete authenticated request.

The identity migration leaves existing projections unbound and therefore rejected.
Review their retained authority and explicitly reauthorize the intended identities
through the audited management API, then obtain fresh OAuth grants. Do not infer
UUID bindings from reused textual identifiers or reset revisions in SQL. Follow
[Upgrading existing projections](../configurations/environment/management-plane.md#upgrading-existing-projections)
for the reauthorization procedure.

The startup verifier requires the compiled migration head. Once the new head is
applied, the old binary cannot restart against that database. There is no down
migration. Prefer a tested forward correction; rollback requires restoring the
pre-upgrade database and compatible runtime/token state with the old binary during
a coordinated outage. Never edit the migration ledger or delete authority rows
to make an old binary start. Before enabling the adapter, provision the documented
authority tables and read-only credentials. Missing authority schema or credentials
is a preparation failure.

Unit, PostgreSQL/Redis and HTTP evidence establish only their executed cases.
They do not establish a proof of the adapter's production behavior or its
composition with the authority database and token store.

## Introspection authentication and optional scope

`/introspect` requires successful authentication by a registered client using a
supported method. A client identifier or public registration is insufficient,
even with a profile allowing `none`. The legacy management setting
`requireClientAuthIntrospection=false` still round-trips unchanged, but its
effective runtime value is true. Upgrading requires credentialless introspection
callers to use registered credentials; no database rewrite or new migration is
required. Existing target and reader permissions continue to apply.

When `jwtIntrospectionEnabled=true`, requests without effective credentials return
HTTP 400 JSON `invalid_client`, an issuer, no `WWW-Authenticate`, and no-cache
headers, regardless of `Accept`. With that capability disabled, the ordinary
HTTP 401 `invalid_client` response retains its Basic challenge. Missing credentials
include a bare `client_id` and empty credential form fields. Whitespace remains
a supplied credential and follows the attempted-authentication error path. Existing
header admission and attempted-credential errors retain their categories.
Recognized invalid credentials, assertion mixtures and authenticated profile refusal
retain their existing HTTP 401 behavior. Basic authentication combined with
`client_secret_post` and no assertion instead returns HTTP 400 `invalid_request`
without `WWW-Authenticate`, including when JWT introspection is enabled. This
conflict is rejected before any token lookup.

This follows RFC 7662 §§2.1, 2.2, 2.3 and 4 and RFC 9701 §§5 and 8.2 for the
credentialless case. RFC 9701's broader failed-authentication wording versus
RFC 7662's explicit invalid-credential 401 rule remains a separate profile
interpretation; this change does not establish complete RFC 9701 conformance.
Recipient entitlement and response-protection profiles remain separate obligations.
Stored JWT validation is described below.

Active responses omit `scope` when it is unavailable. A stored string, including
an empty string, is preserved exactly in JSON and the signed response's inner
`token_introspection` object. Inactive responses remain exactly `{"active":false}`
inside the selected response format. Sender type and confirmation claims retain
their existing meaning; the introspector does not present the original token
sender's proof.

The public `TokenValidator::introspect_token` helper applies the same optional
scope rule and returns the stored token type instead of hardcoded `Bearer`.
It remains a local stored-status API: it does not authenticate a requester or
supply online resource-server authority, and refuses client-credentials records
and lookup errors with a false-only result. Use `/introspect` for authenticated
current-policy evaluation.

## Stored access-token signature verification

Under RFC 7662 §4, `/introspect` validates stored signed access tokens even after
`jwtAccessTokensEnabled` is disabled. Aegaeon's opaque tokens contain no periods;
any stored token containing a period must pass compact JWT parsing, signature,
access-token type, issuer, required-claim and time checks. When metadata exists,
the JWT audience must match its stored resource audience. Malformed dotted values
cannot fall back to opaque status. Existing requester visibility, grant-family,
parent and current-authority checks run before this additional verification.
Signature validity alone does not make a token active.

The requested token must exactly match the token inside its stored record,
including for opaque tokens. A second lookup key pointing to another token's
record is rejected without rewriting either record. JWT expiration is exclusive:
the current time must be strictly less than `exp` plus the configured leeway;
checked arithmetic rejects overflow.

Production verification uses only public material for `JWT_ACCESS_TOKEN_SIGNING`.
Active keys and retiring keys strictly before their configured expiry are eligible;
NEXT, REVOKED, expired or other-purpose keys are excluded. A retiring-only set works
without an active access signer or private-handle decryption. Empty access-key sets
support opaque deployments but cannot validate a JWT. The introspection response
signer cannot substitute for an access verification key. Invalid configured public
material prevents initialization. Retention policy and in-flight configuration
currentness retain their existing contracts.

`/jwks` publishes the same eligible public access-verification keys even while
new JWT issuance is disabled, alongside existing OIDC and introspection response
keys. Retiring access keys disappear at their expiry. An unavailable verification
clock or public-key backend returns HTTP 503 instead of a partial key set. This
does not extend a resource server's cached-key lifetime or change key retention.

Visible invalid JWTs produce the false-only inner object in JSON or a signed
introspection response. Verification/backend/parser-policy or clock unavailability
returns HTTP 503 without an active assertion or success metric. Invisible callers
receive the existing inactive result before protected verification work.

The built-in resource validator retains its strict mode: enabling JWT access-token
validation requires JWTs, while disabling it still verifies dotted tokens. Both
synchronous and asynchronous methods use this rule. Introspection accepts genuine
stored opaque tokens in either issuance mode. The local `introspect_token` helper
also verifies dotted tokens and collapses failures to false-only, while retaining
its limited authority described above. Existing library constructors adapt the
explicitly supplied `KeyManager`; `with_access_token_verifier` can supply a separate
verification capability. Production startup always installs the purpose-restricted
runtime access verifier.

Custom library verifiers with locally publishable keys should implement
`AccessTokenVerifier::access_token_public_jwks`. Its default returns no keys for
verifiers whose publication is managed elsewhere; supplying a custom verifier
does not automatically configure that external publication.

No storage migration or token rewriting is required. Custom library consumers
must stop injecting dotted opaque tokens; their existing bytes remain stored but
now fail closed unless they are valid JWT access tokens. This change does not
expand recipient entitlement or sender permissions, or establish complete JWT
parser, numerical, protection-profile or product assurance.

## OAuth Basic credential encoding

RFC 6749 section 2.3.1 and Appendix B require each logical client ID and secret
to be independently encoded with `application/x-www-form-urlencoded` before
joining them with a colon and applying Basic base64 encoding. A space becomes
`+`; a literal plus becomes `%2B`, a colon `%3A`, and a percent sign `%25`.
UTF-8 bytes use percent encoding. For example, client ID `client+id` and secret
`s: %` produce the pre-base64 value `client%2Bid:s%3A+%25`.

Aegaeon's Basic authentication consumers split the decoded Basic payload at its
first literal colon and decode each component exactly once. Malformed percent
escapes and invalid UTF-8 fail authentication. Neither a decoding failure nor an
authentication failure triggers a retry using raw credentials. Registrations
continue to store logical credentials; do not rename clients or rewrite stored
secrets to their encoded wire representation.

Clients that previously sent raw reserved characters must switch to this RFC
encoding. Ordinary generated credentials using ASCII letters, digits, hyphens
and underscores continue to work unchanged. Aegaeon also encodes its configured
logical credentials for Basic authentication on both upstream authorization-code
and refresh-token requests. `client_secret_post` continues to use the request's
normal form serialization. No storage migration or new configuration is needed.

## PAR authentication and stored credentials

Under RFC 9126 section 2.1, clients registered with `client_secret_basic`,
`client_secret_post`, or `private_key_jwt` must authenticate at `/par` with their
registered method. Disabling `requireClientAuthPar` or `requireClientAuthToken`
does not waive that requirement. A client registered with `none` can push a
request only when the PAR policy and downstream profile allow unauthenticated
clients. Unknown clients and incorrect or multiple authentication methods fail
before a request URI is stored.

New PAR records contain the validated authorization request and the internal
authentication outcome, without the plaintext `client_secret`. Later
reservation and login continuation use this outcome without carrying a password
forward; authorization still applies current client policy. This credential
minimization does not redefine signed Request Object contents.

Upgrade all PAR writers together. Older writers can still put plaintext secrets
in Redis during a mixed-version rollout. Readers accept legacy records but
discard their `client_secret`; reads and reservations do not scrub the existing
Redis bytes. Existing records expire within their original configured
`policy.parExpiresInSeconds` lifetime (default 90 seconds, maximum 600 seconds),
measured from the last old-writer insertion. This change does not establish that
an existing deployment has purged old secrets. Include retained Redis backups
and snapshots in the deployment's credential-retention review. No key rotation,
configuration change, or persistent schema migration is required by the format
change itself.

## RP state and nonce observations

Distinct authorization transactions may carry the same admissible RP-supplied
`state` or `nonce`, including requests from the same client. Aegaeon preserves
both decoded values in their own authorization-code context, echoes `state` in
the authorization response, and includes `nonce` in the ID Token. This removes an unnecessary AS-wide uniqueness restriction; RFC 6749
sections 4.1.1, 4.1.2 and 10.12 and OpenID Connect Core sections 3.1.2.1 and
3.1.3.7 leave the RP responsible for its state/nonce validation and
unpredictability obligations. Existing required-presence, encoding, length and
profile checks still apply.

Redis and the process-local test backend retain distinct recently observed
state/nonce markers. Successful repeated values refresh the existing marker's
last-observation TTL and Redis sorted-index expiry. The TTL continues to derive
from `policy.authorizationCodeTimeToLiveSeconds`. `try_state_count`,
`try_nonce_count` and the historical `AuthCodeSnapshot.used_states`/`used_nonces`
fields describe retained observations, not transaction totals, accepted code
counts or prevented attacks. Membership never authorizes or rejects issuance.
The public `AuthorizationCodeIssueError::StateUsed` and `NonceUsed` variants
remain for source compatibility; normal issuance no longer emits them.

Authorization codes remain distinct and single-use, bound to their original
client, redirect URI and PKCE verifier. Repeating state/nonce does not permit
reuse of a PAR handle or a signed Request Object's `jti`. The existing Redis
code/PAR/JTI commit preflights version-counter and index errors before mutation.
No extra replay store or configuration variable is introduced.

Stored codes and the Redis keyspace remain readable without a flush, backfill
or identifier change. Update every authorization-serving instance for consistent
repeat acceptance: older instances still reject repeated values. Finite router
and Redis regressions cover repeated values and transaction isolation; older
proof-model assumptions of globally unique RP values are not evidence for this
behavior and require separate reassessment.

## Encrypted Request Object headers

When Request Object encryption is configured, `/authorize` and `/par` accept a
single RSA-OAEP/A256GCM compact JWE containing a signed compact Request Object.
Its protected header must explicitly contain `alg: "RSA-OAEP"`,
`enc: "A256GCM"`, and `cty: "JWT"`. The JWT content type also accepts
`application/jwt` and ASCII case variants; no whitespace or media-type parameters
are accepted. The inner signed Request Object still undergoes all normal client,
key, signature, claims, redirect and PKCE validation before authorization.

Clients with missing algorithm or content-type metadata must send a newly
signed/encrypted valid request. Editing a protected header invalidates its
authentication tag. This correction requires no database or key migration.
See the [JOSE header policy](../policies/jose-header-policy.md#jwe-and-encrypted-request-objects)
for library compatibility and generic non-JWT JWE behavior.

## RP-initiated logout confirmation

Aegaeon policy always requests explicit browser confirmation for both GET and
`application/x-www-form-urlencoded` POST requests at `/logout`.
[RP-Initiated Logout 1.0 section 2](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout)
requires asking when no hint is provided or when the hint does not belong to the
current OP/RP session and/or current End-User, and generally recommends asking.
The unconditional confirmation policy also covers a matching hint.

A confirmed sign-out with a destination returns an HTML continuation when the
client explicitly requests HTML. The browser navigates automatically. A link
provides the same return with JavaScript disabled. The confirmation form posts
only to the issuer. Clients using the default response receive HTTP 303 with
the validated destination and original caller state.

POST parameters belong exclusively in the body; a nonempty query on POST is rejected. Input is strictly decoded and bounded
before use, including malformed encoding and duplicate singleton rejection.
`id_token_hint` retains the current signature, own-issuer and time checks.
If `client_id` is also supplied, it must match the client identified by the hint.
A registered `client_id` alone can identify an exact registered
`post_logout_redirect_uri`. A redirect without any client identity is rejected.

An application session can outlast its last ID Token. If the hint has expired
beyond the issuer's entry leeway, the issuer rejects the request before opening
confirmation. The application can offer a fresh sign-out action using a form
POST with its registered `client_id` and exact registered
`post_logout_redirect_uri`, omitting the expired hint. Keep the parameters,
including optional `state`, in the form body. The user can confirm or cancel
on the issuer's page. Cancellation leaves the issuer session available.

A valid initial request responds with a 303 to `/logout/confirm`. It does not
end sessions, create an upstream relay, send logout notifications or redirect to
the RP. This extra top-level GET permits a browser returning from a cross-site
POST to send its ordinary SameSite session cookie. A single fixed-name
`__Host-aegaeon-logout` cookie is Secure, HttpOnly, SameSite=Lax, Path=/ and has no Domain.
The transaction and cookie secrets are independent 32-byte random values; only
their digests are stored. The continuation expires after five minutes. Each accepted start replaces the
cookie secret; only the transaction matching the browser's current cookie can
proceed. Older tabs must restart. Concurrent responses can replace or clear the
cookie and require a fresh request, but cannot approve a different transaction.
This bounds confirmation-cookie storage to one slot. The page uses neutral
requester wording: a public `client_id`, or possession of an ID Token hint,
does not authenticate the party that initiated the browser request.

The server pins a session visible at entry. The confirmation page also binds its
first display to the current browser session and subject, or explicitly to no
active session. A changed session requires a
fresh logout request. Confirm and Cancel require the same browser binding and
an exact same-origin POST, and only one decision can consume the transaction.
The form uses `Referrer-Policy: same-origin` so browser POSTs retain their
Origin while cross-origin referrers remain suppressed. Missing, null, foreign
and duplicate Origin headers are rejected.
Cancel leaves the sessions unchanged and returns a local cancellation page.
Confirm ends only the presented browser session and its associated OIDC session
and RP set. A hint for another subject cannot select that subject's sessions.
No current session means an idempotent no-op; it never triggers user-wide logout.
HEAD does not end a session or create a new confirmation transaction.

The signed ID Token hint identifies the relying party through its audience.
A single client can be encoded as a string or a one-element array. If the
hint supplies an authorized party (`azp`), that value must be an audience.
Two or more audience entries require an explicit authorized party. Any
`client_id` in the logout request must agree. These checks identify the
client for the interactive confirmation. [OpenID Connect Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)
and [RP-Initiated Logout §2](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout).

The server checks a supplied hint, including expiry and leeway, at entry.
The verified form remains usable until its own deadline. Before a decision
the server checks current policy, the browser session, the immutable client
registration and the exact registered return URI. The row holds a versioned
encrypted continuation bound to the Environment, issuer and transaction.
The browser cookie supplies the secret for decryption. The continuation
contains the hint verification result and time, applicable registration and
return data, selected language and a reference to an entry session when present.
It excludes the original ID Token and its mapped claims.

After confirmation, return-target and
upstream-relay preparation precede OIDC session termination and browser-session
deletion. Existing backchannel dispatch remains best-effort before the success
redirect. These stores and remote recipients do not share a transaction: a
backend error after approval returns unavailable, and some local steps may have
completed. Start a fresh logout request after recovery; the consumed decision
cannot be replayed. This flow does not promise atomic remote logout or delivery
retries. Only the relevant browser and confirmation cookies are cleared.

### Upgrade, restore and rollback

For a maintenance window, close both logout routes, drain the old pool and
disable its restart before applying the migration. Run the finalizer below on
each primary, verify both constraints, start the new pool and reopen traffic.
This sequence removes the old snapshots before the first new request.

For a rolling handoff, the new pool can handle fresh confirmations while the
previously stored snapshots are being removed. The transition completes after
the finalizer has validated both constraints on every affected primary. A backup
or point-in-time recovery image from before validation can contain plaintext
legacy snapshots, including snapshots created during the handoff. Record the
validation time per primary so recovery operators can identify those images.
Apply the restore procedure below before returning a restored primary to service.

1. Keep the serving pool available while applying
   `20261204020000_minimal_logout_confirmations.sql`. The migration adds a
   nullable continuation and admits both row formats. The short metadata lock
   has a one-second wait limit. If it times out, let the blocking transaction
   finish and retry Atlas. Existing confirmations keep their deadlines.
2. Start the new pool on the expanded schema. Check a fresh logout confirmation
   and cancel it on a new replica. Direct both logout routes to the new pool,
   drain in-flight requests on the old pool and remove the old writer from
   restart and scale-out configuration. An old form opened on a new replica
   requires a fresh logout request. New requests store only the sealed
   continuation. An old binary cannot cold-start on the expanded schema.
3. Run the [logout confirmation finalizer](../../scripts/operations/finalize-logout-confirmations.sql)
   against each selected writable primary. Use the table owner's connection
   and normal psql autocommit. The new pool can serve both routes throughout.

   ```sh
   psql -X -f scripts/operations/finalize-logout-confirmations.sql
   ```

   The first transaction fences further snapshot writes. Each scrub transaction
   clears at most 128 legacy snapshots and their session and subject fields.
   The marker retains the original row, admission charge and expiry. The final
   transaction validates both storage constraints. A lock timeout or a row held
   by another transaction can leave batches committed. Rerun the same command
   after the lock clears.
4. Verify that both `logout_confirmations_representation` and
   `logout_confirmations_sealed_only` are validated. A fresh confirmation and
   its cancellation must work on each serving version.

A rollback on the expanded primary requires a package that can start against
its Atlas revision. After finalization it must also write sealed continuations.
To restore a primary from before finalization, complete schema and generation
recovery, run the finalizer on that primary, and verify both constraints before
reopening its traffic. Restoring pre-migration application binaries requires a
coordinated recovery point with the matching schema. Apply the normal retention
policy to existing backups and WAL.

The new PostgreSQL table uses the existing per-environment, per-table
`AEGAEON_AUTHORIZATION_TRANSACTION_CAPACITY` and
`AEGAEON_AUTHORIZATION_TRANSACTIONS_PER_MINUTE` limits. Completed decisions remain
counted until expiry. Admission and bounded expiry pruning use the same
transaction/advisory-lock pattern as login and consent; background cleanup also
prunes expired logout confirmations in batches of 512. Initial logout requests
share `AEGAEON_AUTHORIZATION_REQUESTS_PER_SOURCE_MINUTE` with authorization
requests using the transport-validated source and shared Redis bucket. There is
no new environment setting.

Expiry cleanup for login, consent and logout materializes each batch of at most
512 candidate IDs before deletion. Without that fixed candidate set, PostgreSQL
can rescan a locking subquery in a nested-loop plan and delete more rows than
its `LIMIT` specifies. Cleanup continues to skip rows locked by other requests
and preserves live records and other environments.

## Mandatory upstream authorization request modes

Aegaeon's upstream OIDC client sends ordinary authorization-code requests. If
ordinary Discovery or the selected Federation OP metadata sets
`require_pushed_authorization_requests` or `require_signed_request_object` to
`true`, new authorization returns HTTP 502 `server_error` before storing state
or returning an authorization redirect. The description identifies the required
mode. Correct the upstream connection's request-mode compatibility before
retrying; this client does not implement upstream PAR or signed Request Objects.

Successfully parsed metadata remains cached until its normal expiry even when
these flags require an unsupported mode. Repeated rejected authorization attempts
do not evict the cache or force new Discovery requests.

Missing flags and explicit `false` allow the existing flow. Optional Request
Object support, algorithm lists and PAR endpoint presence alone do not require
those modes. Both recognized flags must be JSON Booleans when present: `null`,
strings, numbers, arrays and objects are refused, as are duplicate JSON members.
This stricter parsing also applies to shared metadata consumers. A `true` flag
alone does not block completion of an already issued code, refresh or logout.

RFC 9126 section 5 and RFC 9101 section 10.5 define these Boolean advertisements
and omission defaults. The latter's rejection MUST addresses the remote
authorization server. Aegaeon's refusal is a local compatibility policy; it does
not assert a universal requirement for clients to implement PAR or JAR.

The public Rust `OidcDiscovery` struct adds
`require_signed_request_object: Option<bool>`; callers using struct literals must
initialize it, normally to `None`. Aegaeon's Discovery producer initializes it
to `None` and preserves its existing PAR advertisement. This change adds no
runtime setting or storage migration.

## Signed introspection recipients

A selected JWT introspection response discloses active token claims only to an
eligible authenticated recipient. For an ordinary token, stored metadata must
identify that requester by exact audience equality. This is Aegaeon's local
direct-identifier convention; OAuth does not generally require a resource
indicator to equal a resource server's client identifier.

For a client-credentials token, the requester must be an explicit reader retained
in that token's grant, and the existing current policy, context and registration
identity checks must succeed. A mapped reader may have a client identifier that
differs from the token's resource audience. Audience equality alone does not add
a client-credentials reader, and those mappings do not apply to other grants.

Token ownership alone and missing metadata do not establish signed recipient
authority. Such requests receive a signed response addressed to the authenticated
requester with `token_introspection` exactly `{"active":false}`. The early denial
precedes later protected grant, application and access-signature checks. Eligible
readers retain existing state and signature checks and operational errors; an
inactive response can itself fail if signing is unavailable. The introspector
does not present the original sender's DPoP or mTLS proof.

Upgrade signed-response consumers that previously relied only on token ownership
to the supported recipient configuration. For client credentials, an owner may be
explicitly configured as a reader before issuance. No storage rewrite or migration
is required. Plain JSON visibility is unchanged for requests selecting JSON.
The representation negotiation below determines whether JSON or JWT is selected;
a disabled JWT capability cannot satisfy a JWT-only request.

This implements a bounded signed-recipient check from RFC 9701 §§3 and 5.
Plain JSON resource-server entitlement, failed-authentication
status interpretation, scope narrowing, data-release privacy and negotiated
response protection remain separate obligations. Finite tests do not establish
full RFC 7662/RFC 9701 or product assurance.

## Introspection response negotiation

After existing request admission, authentication, profile checks and required
`token` admission, `/introspect` selects a representation once, before observing
token state. The same decision controls signed-recipient authorization and
response construction. Negotiation errors perform no token observation or signing
and do not count as successful introspections. Authentication errors retain their
existing status and challenge even when `Accept` is malformed.

A missing `Accept` selects JSON. Wildcard-only requests also select JSON:
Aegaeon requires an explicit matching `application/token-introspection+jwt` range
to opt into JWT responses, together with `jwtIntrospectionEnabled=true`.
Media types match exactly and case-insensitively; a suffix such as `+jwt-extra`
does not request JWT introspection. Only exact `*/*` and `type/*` forms act as
wildcards; other token values containing `*`, such as `application/*+jwt` or
`*/json`, are valid unsupported types rather than glob patterns or syntax errors.
Repeated fields are combined, and quoted
commas and escapes are parsed as parameter contents. Empty list elements and
empty semicolon parameters are ignored as allowed by RFC 9110.

Quality values follow RFC 9110 §§12.4.2 and 12.5.1, including `q=0` exclusion,
three fractional digits at most and a default of 1. The most specific matching
range determines each representation's quality: exact type, then `application/*`,
then `*/*`. An exact exclusion overrides a positive wildcard. Non-`q` parameters
constrain a range and cannot match the parameterless JSON/JWT representations;
valid unrelated ranges remain allowed. Equal-specificity duplicate ranges use
the lowest quality as Aegaeon's conservative local rule. The higher-quality
available representation wins; a tie selects explicitly requested JWT.

Malformed syntax returns HTTP 400 JSON `invalid_request`; when no available
representation is acceptable, Aegaeon chooses HTTP 406 JSON `invalid_request`,
one of RFC 9110 §12.4.1's permitted responses. These protocol-error envelopes
include the issuer and no-cache headers, without reflecting header or token
contents. A present empty `Accept` therefore returns 406. Signing failures remain
errors and do not fall back to JSON.

This changes compatibility for callers that relied on prefix matching, ignored
quality values or unconditional JSON fallback when JWT was disabled. Consumers
should send preferences they can actually process, for example:

| Accept | Enabled JWT capability | Result |
| --- | --- | --- |
| `application/json` | Either | JSON |
| `application/token-introspection+jwt` | Yes | JWT |
| `application/token-introspection+jwt` | No | 406 |
| `application/token-introspection+jwt, application/json;q=0.5` | Yes / No | JWT / JSON |
| `application/json;q=1, application/token-introspection+jwt;q=0.5` | Yes | JSON |
| `application/json;q=0, */*` | Either | 406; wildcard alone does not opt into JWT |

No database migration or new configuration is needed for this negotiation change.
Explicit JWT opt-in, duplicate/tie handling, and the 400/406 error choices are
implementation policy, not newly asserted RFC MUST requirements. Per-recipient
signing metadata, algorithm/key provisioning, encryption, wrapper lifetime and
privacy/scope obligations remain separate; this does not establish full RFC 9701
conformance or resolve the remaining plain JSON entitlement interpretation.

## Introspection subject claims

Active JSON responses and the signed response's inner `token_introspection`
object expose the exact stored token subject in `sub` and omit `username`.
Readable, opaque and Unicode subject identifiers retain their exact value;
client-credentials tokens retain their existing machine subject. No subject
normalization, username inference or additional user lookup is performed.

RFC 7662 §2.2 makes both fields optional: `username` identifies the resource owner
in human-readable form, while `sub` is the token subject. Aegaeon's stored token
records have no dedicated introspection username source, so this implementation
chooses to omit `username`. The standard does not universally require omission
or forbid a legitimate username and subject from being equal.

This is a compatibility correction for the public
`TokenValidator::introspect_token` helper: its former `username` field is replaced
by `sub`. Consumers that read the token subject from `username` must migrate to
`sub`. HTTP consumers already receive `sub` and should use that field for the
subject. No database migration, token rewrite or additional disclosure permission
is introduced. Inactive responses still contain only `{"active":false}`.

The local helper remains a stored-token-status API without online client or
resource-server authorization. It still refuses client-credentials records;
use the authenticated HTTP endpoint for current-policy evaluation. This scoped
field correction does not establish complete response privacy or protocol
assurance.

## Saved permissions

At `/auth/permissions`, a signed-in user can review an application's identifier,
resource, scopes, privileges and expiration time. Organization approvals also
identify the organization and registered audience. Selecting a permission opens
a confirmation page. Confirming the withdrawal invalidates that approval ID.
It leaves independent grants alone. Both pages support English and Japanese.
The issuer checks that the browser session is still active when it applies a
withdrawal. For a federated sign-in it also checks the original account link
and its revision. A provider may omit the optional authentication time. A user
whose older session contains neither that evidence nor a captured account link
must sign in again to manage their permissions.

The issuer stores each explicit decision in PostgreSQL. A new approval for
the same subject, registration, grant kind, resource, audience and organization
replaces the previous decision. Its scopes and privileges form one ceiling.
Expiry is absolute and can be at most 30 days after approval. There can be
64 live approvals per user and registration, and 100,000 retained decisions per
Environment. Admission is serialized in the issuance transaction. A caller that
reaches capacity must ask the user to confirm a one-time grant before issuing it.

Expired approvals are collected in batches of up to 128 on admission. Offline
grant consumers must cap their own lifetime at the approval deadline. For online
Organizations approvals the issuer also retains the decision through the longest
possible pending invitation issued before expiry. Replacing or withdrawing a
decision never transfers its authority to a new ID.

Apply the Atlas migration and provision runtime permissions before starting the
updated server. A process restart preserves saved decisions. For point-in-time
recovery, restore the decisions with the database and follow the ordinary
runtime-generation recovery procedure for sessions and issued credentials.
Check the supported catalog revision of any rollback binary before restarting
it. Installing the shared store does not enable offline approval reuse for a client.

### Remembering offline access for a managed web application

A team administrator can enable remembered offline consent for one registered
confidential web client and one exact resource. Ordinary OIDC UserInfo and
single-organization access have separate policies. For Organizations, specify
both the token resource and the registered audience in the authorization
details. The operator must own and trust the server-side application. The
feature is disabled for every new or existing registration until enabled.

Use the managed client's `offline-consent-policies` endpoint. Read the resource
with `GET` and the parameters `grantKind`, `resource` and, for Organizations,
`audience`. The response includes the current registration revisions, policy
and whether it is effective. Submit a `PUT` on the same client with
`baseConfigurationVersionId`, `target`, `expectedPolicyRevision` (zero on
creation) and `change`. To enable, send `action=enable`, `firstParty=true`,
the exact `expectedRegistration` returned by the read and the `conditions`.
Record a reference and description of the basis for processing offline,
the allowed scopes and privileges, and the lifetime in seconds. Use at most
2,592,000 seconds (30 days). Read again after a revision conflict. Withdrawing
uses `action=withdraw` with the current policy ID and expected revision.

The client must authenticate at PAR, supply a DPoP proof for that endpoint
and submit a new S256 PKCE challenge. Redeem the code with the same client,
redirect URI, PKCE verifier and proof from that authorization's key. Each new
sign-in can use a fresh key. An existing code, refresh family or access token
continues to require its original key. Register HTTPS web redirect URIs and
enable DPoP, refresh sender binding and retained refresh lineage before opting
in. Dynamic registrations, hosted invitation clients, delegated privileges,
support access and multi-organization requests use their existing flow.

The first interactive request shows the resource and permissions. The user can
decline, approve this request, or explicitly select the checkbox to remember
approval. A later authorization can reuse one approval for the same account,
registration and resource when it covers every requested scope and privilege.
An explicit `prompt=consent` always shows the form. The organization picker
still requires an explicit selection when the request did not supply one.
Users can review, replace and withdraw saved authorizations. Withdrawal stops
the dependent refresh families and the issuer's online use of their tokens.
A one-time approval under the policy survives withdrawal of a separate saved
approval. Withdrawing the operator policy also stops those one-time families.

Apply the database migration and deploy every reader and writer before enabling
a policy. Keep older instances out of service, including automated restarts.
Policy-bound codes, access-token metadata and refresh tokens use a versioned
authority field. Pre-policy readers reject that field. Ordinary credentials keep
their existing representation. The upstream identity provider's refresh endpoint
is outside the managed offline profile. A federated grant requires its original
account link and active connection on every dependent use.

**Rollback.** Stop new policy grants, withdraw the enabled policies, and drain
the serving generation. Withdrawal leaves stored credential records in both
token backends. Before admitting any older binary, invalidate the issuing
runtime generation if policy-bound credentials can still be live or if their
absence cannot be established. Include unredeemed codes, refresh families, access
tokens and exchange descendants. An empty policy or approval list is insufficient.
Keep traffic stopped until the activation receipt identifies the new generation,
SQL rejects connections configured for the predecessor, and the replacement tasks
use the new generation's browser, code and token namespaces on every backend.
Use a binary compatible with the recorded Atlas migration history. An older
database backup requires the restore procedure below.

**Restore.** Fence traffic and writers, restore the primary and select a fresh
runtime generation. Compare the restored policy IDs and revisions and the saved
approval IDs with independently retained records of withdrawals and replacements
after the backup. Use the control-plane policy audit events and a retained
post-backup source for user decisions. The approval row records the user's
withdrawal timestamp. A backup taken earlier cannot supply that later decision.
Reapply those withdrawals on the restored primary before
admitting traffic. If the records are incomplete, withdraw every affected policy
and revoke its affected saved approvals before reopening. Require a fresh operator
opt-in and explicit user approval to resume reuse. Verify the restored policy
revision and the rejection of a previously withdrawn approval. Record the restore
point, reconciliation interval, generation receipt and results in the recovery
record. A generation change invalidates issued credentials while saved approvals
remain at the database restore point.

External resource servers that validate a JWT locally can observe revocation
through online introspection. Local signature validation alone can continue to
accept the JWT until expiry.
