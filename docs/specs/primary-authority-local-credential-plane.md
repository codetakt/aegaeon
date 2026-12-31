# Primary Authority Local Credential Plane Specification

Last updated: 2026-12-30

Status: current implementation baseline

Owner: Product / Engineering

Audience: implementers, reviewers

This document defines the **A2 local credential plane** used when Aegaeon operates as the
**system of truth (SoT)** or **primary authority** for end users. The broader current
primary-authority specification lives in `primary-authority-user-management.md`; this file is the
credential-plane detail reference.

The goal of A2 is to let Aegaeon authenticate local end users **without upstream federation** while
preserving the current separation between:

- the **management plane** (`administrators`, management session, admin console SPA)
- the **issuer/auth plane** (`end_users`, end-user authentication session, downstream OIDC RP flows)

This document is intentionally scoped to the local credential plane. It does **not** widen the
current released verification claim by itself.

## Design decision

The local credential plane is **server-handled** (server-terminated).

That means:

- the current `aegaeon-admin-console` remains a first-party **control-plane SPA**
- end-user credential submission lives on a separate **issuer-plane auth surface** (for example
  `/auth/*`)
- raw end-user credentials are not handled by admin-console application logic
- browser JavaScript may still participate where platform APIs require it (for example WebAuthn
  ceremonies), but credential verification, token redemption, MFA checks, and session issuance are
  server-owned

This split is required to keep the management-plane and issuer-plane threat models separate.

## Existing primitives to reuse

The current implementation already provides the following building blocks:

- `end_users` as issuer-plane identities
- `AuthSessionStore` plus the `aegaeon_auth_session` cookie for end-user auth sessions
- management-plane bootstrap and management sessions for administrators
- audit infrastructure for management mutations

A2 should reuse those primitives instead of collapsing management-plane and issuer-plane identity
handling into one surface.

## Non-goals

A2 does not include:

- replacing the admin-console management-session flow with OIDC
- merging `administrators` and `end_users`
- moving local end-user credential collection into the admin SPA
- broadening the current formal server claim to cover password/MFA/WebAuthn internals
- full profile/claim-source management (Phase A3)
- consent/session/token inventory UI (Phase A4)
- import/SCIM/bulk onboarding (Phase A5)

## Minimal capability set

A2 capability expansion follows this order:

1. password credential
2. activation / reset token issuance and redemption
3. passkey / WebAuthn
4. TOTP / MFA

The current delivered A2 baseline covers the first two items. Passkey / WebAuthn and TOTP / MFA are
future credential-family extensions unless a separate implementation record promotes them.

## Data model

### End-user lifecycle state

A2 assumes A1 will finish the richer lifecycle states for `end_users`:

- `INVITED`
- `ACTIVE`
- `SUSPENDED`
- `DELETED`

Credential issuance and authentication policy MUST respect those lifecycle states.

### Credential records

Credentials SHOULD NOT be stored directly on `end_users`.

Add dedicated issuer-plane tables instead, for example:

- `end_user_password_credentials`
- `end_user_recovery_tokens`
- `end_user_webauthn_credentials`
- `end_user_totp_factors` and `end_user_totp_replay_state`

Common principles:

- one table per credential family
- all rows reference `end_users(id)`
- credential state is auditable and revocable
- keep password and code verifiers, public keys and encrypted TOTP seeds only
- one-time tokens are time-bounded and single-use

### End-user WebAuthn challenges

The [PostgreSQL adapter](../../crates/server/src/local_credentials/challenges.rs)
stores short-lived challenges separately from credentials and management step-up state.
No browser route consumes this adapter yet. Each issuance requires a fresh server-side
browser transaction ID and the serving pool for the selected Environment and generation.
An outstanding transaction cannot be replaced. The adapter generates 32 random bytes
and returns them after the insert commits. The issuing flow must enforce canonical
issuer settings and separation from the management RP.

Recover the transaction from authenticated browser state before processing the response.
A finish attempt deletes the corresponding row and waits for commit before passing
a claim to the verifier. Missing, expired or foreign transactions cannot reach the verifier.
Parsing or verification failure consumes the attempt. An uncertain commit yields no
result. Start a fresh transaction after a failure. A later implementation must check
the live binding, credential, signature and account policy before granting authority.
The cleanup method removes a bounded batch of expired rows. Schedule it before
enabling the routes. Correctness does not depend on timely cleanup.

#### Upgrade and recovery

1. Stop intake, prevent automatic restarts, and drain all affected writers.
   Retain a consistent, restorable backup of the selected
   database, its protected catalog and Atlas history before applying
   `20261217000000_webauthn_challenges`.
2. Apply the migration and repeat [role provisioning](../../scripts/operations/provision-runtime.sql)
   with the primary runtime identity. For a separate management writer set
   `authority_runtime_role` to the primary runtime. Check that only the end-user
   runtime has `SELECT`, `INSERT` and `DELETE` among serving roles. Validate the
   catalog against the matching binaries on every replica before allowing writes.
3. To roll back before accepting writes, keep writers stopped and restore the full
   previous backup into an isolated database. Check the previous revisions,
   protected catalog and retained records with the matching previous binaries.
   Never edit revision rows or downgrade the checker in place. After writes resume,
   reconcile intervening state before any restore. Follow the
   [restore runbook](../design/organizations/restore-runbook.md) and activate a
   fresh generation so that restored challenges cannot be replayed.

### End-user factor storage

The [account repository](../../crates/server/src/local_credentials/factors.rs)
serializes changes on the active account in the selected primary database.
A successful response follows commit. An uncertain commit cannot establish
authentication. Start a fresh ceremony and inspect current state before
retrying a write. No endpoint issues a session or token from these methods.
The caller must establish tenant and Environment scope, current policy, a
trusted clock, verified contacts and authorization to enroll or replace a
factor. A recovery session grants no application privileges.

- Allocate a stable random 32-byte user handle before registration. The
  [WebAuthn adapter](../../crates/server/src/local_auth_verifier/storage.rs)
  checks the account or discoverable handle, RP, credential and signature.
  After a verified assertion only zero to zero or a strict increase below
  `u32::MAX` may commit with the new backup state. Backup eligibility cannot
  change. Keep exhausted counters distinct from suspected clones. Preserve
  hardware receipts including the original DER chain, model, requested
  conveyance and registration time. Require current offline trust inputs
  and recheck hardware policy and revocation on hardware use. Connection to
  a consumed challenge, trusted configuration and provider qualification
  remain activation requirements.
- TOTP defaults to SHA-256 with at least 32 seed bytes. SHA-1 requires both
  compatibility approvals and at least 20 bytes. A dedicated wrapping key
  protects each seed using AES-256-GCM with a fresh nonce. Authenticate the
  TOTP domain, Environment, user, factor ID, algorithm, envelope version
  and wrapping-key ID
  as individually length-prefixed fields. A wrong key fails closed. Keep
  a uniquely identified active wrapping key and a decryption keyring with
  previous keys. Distribute the same ring to all replicas before selecting
  a new active key. Rewrap each seed under its account lock, preserving the
  factor ID, security revision, replay floor and lockout state. Repeat the
  operation safely after interruptions. Confirm all rows use the new key
  before removing the old decryption key from every replica. An unknown ID,
  duplicate ID or wrong key fails closed. Keep retired keys available for
  retained encrypted backups under the restoration policy.
  Confirmation and verification both advance the account's replay floor.
  Lockout and failure state survive factor rotation, revocation and removal.
- A public lookup ID selects at most one individually salted Argon2id
  verifier for a random 32-byte recovery secret. Redemption and request
  creation commit together. Track active password-verified and unauthenticated
  requests separately. The caller verifies the password for the reserved
  quota. Sessions expire within 15 minutes to 72 hours. Record delivery to
  a verified contact or explicitly record that no verified contact exists.
  Approval checks that exemption again and cannot invent a delivery.
  Operators look up an exact request ID and never receive browser-session
  identifiers. The actor and management evidence reference are retained.
  Both approval and replacement write an attributable audit event within
  the same transaction. An audit failure rolls back the entire mutation.
  Verify submitted recovery codes before taking account locks, using one
  indexed verifier or a dummy verification. Under the lock, recheck that
  exact verifier and atomically consume the code with request creation.
  The public caller still enforces the common attempt limits.
  A permit binds the account, request, recovery session and enrollment purpose.
  It expires at the earlier of the approval deadline and session expiry.
  Replacement spends the permit, closes outstanding requests, invalidates
  all WebAuthn and TOTP factors and unused codes, advances both account fields and installs
  the new factor in one transaction. The caller must independently authorize
  approval. A code alone cannot authorize replacement.

#### Factor catalog cutover and rollback

1. Rehearse on Staging with PostgreSQL 18.6. Stop intake and drain every
   writer, including invitation, recovery, management and maintenance jobs.
   Fence restarts. Back up the entire predecessor database, Atlas history
   and protected catalog. Verify restoration separately before proceeding.
2. Apply [the factor migration](../../db/migrations/20261225000000_local_factor_storage.sql)
   after the challenge migration. Existing passwords start at revision 1
   with their original IDs. Repeat runtime provisioning for each role.
   Only the primary runtime may read encrypted seeds and code verifiers,
   create factors or update assertion and replay state. A separate management
   role may read metadata, revoke factors, close requests and insert approval
   records. It cannot read seeds, verifiers or attestation chains. Preserve
   separate maintenance authority. Apply provisioning for the primary first,
   then each management identity with authority_runtime_role set to the
   primary identity. Verify grants, trigger behavior,
   protected catalog and data preservation against the matching binaries
   on every replica before reopening traffic. Reject old checkers and
   legacy writers. Never mix generations or remove the broad password
   invalidation trigger during this cutover.
3. Before reopening, rollback requires a full restore into another database
   and the matching previous binary and role set. Verify retained data,
   history and catalog before switching all replicas together. Never edit
   Atlas history or bypass a guard. For forward recovery, reapply the same
   migration and grants and verify repeat application converges.
4. After reopening, a backup alone can rewind counters and resurrect codes
   or revoked credentials. Fence traffic, follow the restore runbook and
   activate a fresh challenge generation. Reconcile every intervening
   change against authoritative evidence before serving. Where that is
   impossible, keep affected accounts blocked, retire restored requests,
   permits and codes, and require trusted recovery and new factors.
   A new challenge generation alone cannot restore factor freshness.

### Password credential record

The database rejects owner reassignment and revision regression. Every password,
WebAuthn and TOTP factor UUID is claimed on creation in the `PRIMARY KEY`-backed
`aegaeon.end_user_retired_factor_ids` incarnation ledger via
`aegaeon_subject_owner`-owned `SECURITY DEFINER` triggers (`runtime_role` holds
read-only `SELECT` only). A change to the password hash or reactivation of a
revoked row requires a new UUID and a higher `security_revision`, and sets
`retired_at` on the old UUID (also set on direct factor row deletion while the
owning `end_users` row exists), globally serializing concurrent transactions so
no active or retired factor UUID can ever be reused while `end_users` exists.
Revisions saturate at `i64::MAX`;
at that boundary replacement still requires a new UUID and revocation
remains possible without overflowing. Ordinary use timestamps do not rotate
the credential. With [the two-axis authority migration](../../db/migrations/20261229000000_local_authority_two_axis.sql),
password mutations no longer advance `end_users.organization_identity_revision`
or `end_users.organization_reauthentication_after`; instead,
[LocalCredentialAuthority v2](../../crates/server/src/local_credentials/authority.rs)
binds the account identity revision, achieved `LocalAuthProfile`, verified RFC
8176 `amr`, and `1..=2` contributing `(kind, factor_id, security_revision)`
entries across browser sessions, authorization codes, ID Tokens, JWT/opaque
access tokens, token introspection, refresh tokens,
device grants, remembered/offline consents, Organizations grants/invitations,
hosted entry, contact verifications, and recovery budgets as cataloged in the
[identity lifecycle inventory](../design/organizations/identity-lifecycle.md).
Password-reset token issuance and redemption both require and `UPDATE` only an
existing `ACTIVE` password row (never inserting or reactivating a password on
passkey-only, all-WebAuthn-revoked, federated-only, or `REVOKED`-password
accounts). Apply
`20261229000000_local_authority_two_axis.sql` under the same writer-drain,
role-provisioning and full-backup rollback discipline as
`20261225000000_local_factor_storage.sql`, and verify zero unexpired
`ambiguous_sessions` or `unupgraded_local_sessions` rows (empty query output for
each serving PostgreSQL `namespace`) via
[inventory-browser-session-origins.sql](../../scripts/operations/inventory-browser-session-origins.sql)—plus
separate Redis/process-local session drain—before multi-factor profile
activation.

Minimum fields:

- `id`
- `end_user_id`
- `password_hash`
- `security_revision` (positive, initially 1)
- `status` (`ACTIVE`, `REVOKED`)
- `created_at`
- `updated_at`
- `last_used_at` (optional)
- `created_by_administrator_id` (nullable)
- `revoked_by_administrator_id` (nullable)

### Activation / reset token record

Minimum fields:

- `id`
- `end_user_id`
- `token_hash`
- `purpose` (`activation`, `password_reset`)
- `expires_at`
- `redeemed_at`
- `created_at`
- `created_by_administrator_id` (nullable)

Rules:

- store a hash, not the raw token
- token may be redeemed exactly once
- expiry is mandatory
- redemption must atomically invalidate the token
- browser delivery may carry the raw one-time token in the `/auth/activate?token=...` or
  `/auth/password/reset?token=...` request URI only for this server-handled credential surface
- any response that renders or re-renders the token must send no-cache headers, HTML-escape the
  value, and keep the token non-recoverable from storage after issuance

## API surfaces

### Management API (control plane)

The management API remains the operator surface. It manages credential lifecycle but does **not**
accept raw end-user passwords except where an operator deliberately sets an initial temporary
credential.

Minimum A2 additions:

- `POST /users/{userId}/activation-tokens`
- `POST /users/{userId}/password-reset-tokens`
- `POST /users/{userId}/credentials/password:set-temporary` (optional for first cut)
- `POST /users/{userId}/credentials/password:revoke`
- `GET /users/{userId}/credentials`

Rules:

- responses must never return reusable raw credential material after issuance
- if a token or temporary password must be shown once, it is returned **only** in the creation
  response and never recoverable afterwards
- every mutation emits an audit event

### Issuer/auth API (server-handled surface)

The issuer/auth surface is the browser-visible end-user auth flow.

Minimum A2 additions:

- `GET /auth/login`
- `POST /auth/login`
- `GET /auth/activate`
- `POST /auth/activate`
- `GET /auth/password/reset`
- `POST /auth/password/reset`
- `POST /auth/logout`

Rules:

- `POST /auth/login` authenticates against local credential state for `end_users`
- successful authentication issues the existing issuer-plane auth session cookie
  (`aegaeon_auth_session`)
- successful login or activation POST with a validated `return_to`
  returns a `200` HTML continuation page instead of a `303` redirect. A fresh
  nonce authorizes a static script to navigate to the exact escaped destination;
  the Continue link also works with JavaScript disabled. HTTP clients must follow
  that link rather than expect a `Location` header. Without `return_to`, the
  existing success page remains.
- password reset replaces the credential. Redemption issues no browser session, cookie or
  authentication context. With a validated `return_to`, the `200` continuation leads to
  local sign-in and preserves the original destination for after authentication. Without
  `return_to`, the completion page links to local sign-in.
- a successful consent POST with a query-mode authorization redirect likewise
  returns a `200` continuation page. The registered OAuth client destination and
  authorization result remain unchanged. Direct authorization GET redirects and
  `form_post` responses retain their existing behavior. Authentication forms
  continue to enforce `form-action 'self'` and `script-src 'none'`.
- the consent form alone uses `Referrer-Policy: same-origin` so its browser POST
  supplies the exact issuer Origin required by consent validation. Cross-origin
  referrers remain suppressed. Continuation pages and other authentication forms
  retain `Referrer-Policy: no-referrer`; null, missing, foreign, or ambiguous
  consent Origins remain rejected.
- activation and reset redemption are one-time and server-terminated
- `/auth/activate` and `/auth/password/reset` are the only local credential routes allowed to
  accept the `token` query parameter; all other credential-like query keys remain rejected by the
  request-admission guard
- error handling must be fail-closed and not leak whether an account exists beyond policy

## Session model

A2 does not introduce a new browser token model.

The intended model is:

- end-user credentials are validated on the server
- the server issues the existing issuer-plane auth session
- downstream OIDC authorisation continues from that issuer-plane session

This keeps browser handling aligned with the current `AuthSessionStore` model rather than creating
an additional browser-held bearer-token layer.

## Local credential dependencies and upgrade

Successful password verification captures the issuer, Environment, immutable user
and credential identifiers, subject and the owning identity revision. The database
advances that revision on password insertion, replacement, revocation or deletion
and relevant identity changes. Authentication-method labels and the current
presence of a password cannot reconstruct this captured dependency.

Browser sessions preserve the dependency through authorization codes, access and
refresh grants, token exchange and device approval. PostgreSQL publication checks
it while holding the identity and credential locks in the same transaction as
session, code or token storage. Device polling observes the approved dependency;
atomic redemption rechecks both the exact approval row and current credential.
A caller cannot omit or substitute the dependency when redeeming a code or device
approval, rotating a refresh grant or publishing an exchanged token.

After a credential change, Aegaeon's session and token reads reject the old local
dependency. A verification or device approval completed before the change cannot
publish a new grant afterwards. Restoring an earlier password hash does not
restore its old revision. Suspension also refuses the dependency. Newly created
nonlocal grants explicitly record that no local password was involved; adding or
changing a local password does not by itself make those grants local.

This is current-state validation inside Aegaeon. It cannot recall a JWT already
accepted by an external resource server using only offline signature validation.
The resource server's existing current-state and token-lifetime contract remains
necessary. A successful read is an observation, not a lock held over a subsequent
external action.

For the `20261204010000_verified_contact_recovery` cutover, drain older server
processes, apply the additive migration and validate the current schema before
starting the new version. Do not run older writers alongside the new version:
they omit the authentication dependency. Existing browser sessions, authorization
codes and token metadata without the explicit field become inactive, including
records whose original local/nonlocal origin is unknown. Clients must restart
authentication and authorization; do not backfill from ACR, email verification or
current credential state.

Pending device requests remain pending. Historical approved requests retain a
NULL approval payload and cannot issue tokens; begin a new device request and
approve it after current authentication. The migration preserves their existing
rows instead of inventing authentication provenance. New approval payloads have
bounded storage, an explicit version and an explicit nullable local dependency.

The administrator-issued activation/reset flow retains its existing successful
session-creation behavior using the newly committed credential revision. This
change does not add invitation-independent password recovery, a public recovery
request endpoint or verified-contact enrollment.

## Audit requirements

A2 must emit audit events for at least:

- credential issued
- credential revoked
- activation token issued
- activation token redeemed
- password reset token issued
- password reset token redeemed
- successful local login
- failed local login (policy-controlled detail)
- MFA factor enrolled / revoked (when added)
- WebAuthn credential enrolled / revoked (when added)

Management-plane and issuer-plane events must remain distinguishable.

## Admin-console role

The admin console is **not** the credential UI.

It may:

- create users
- issue activation or reset links/tokens
- inspect credential state
- revoke credentials or factors
- view audit evidence

It must not:

- become the browser endpoint that owns end-user password submission
- hand-roll end-user auth/session handling
- bypass the `management_session` boundary already defined in
  `../aegaeon-admin-console/spec/admin-auth-boundary.current.json`

## Initial implementation sequence

Recommended order:

1. add password credential and activation/reset token tables
2. add management API issuance/revocation endpoints
3. add server-handled `/auth/login`, `/auth/activate`, `/auth/password/reset`
4. bind those flows to the existing issuer auth session
5. add admin-console control-plane affordances
6. add WebAuthn and MFA after password/reset is stable

## Shared verified-contact storage foundation — 2026-11-17

The shared `contact_primitives` module distinguishes delivery-address syntax from
verified contact facts. Its storage records an exact issuer, Environment, immutable
subject owner, contact revision, verification purpose/proof identifier and time,
configuration and runtime generation, purpose eligibility and revocation. Contact proofs and outgoing mail retain the verified spelling. Address lookup trims
surrounding whitespace and folds ASCII case across the whole address. Tags remain
significant. A unique partial index reserves each current verified key within its
Environment. Another account's reserved login or verified profile address makes a
recovery lookup ambiguous, including when that account is suspended. Subject-specific
lookups retain that exact subject;
neither lookup adopts another identity or reads verification from profile attributes.

The additive migration creates empty contact tables. Existing email attributes,
including `email_verified`, remain unchanged and do not become verification evidence.
The authenticated writer below adds INSERT and column-specific state grants; immutable
owner, destination and proof bindings cannot be rewritten by the checked runtime role.
Synthetic storage fixtures remain distinct from tests of the proof-producing writer.

`FreshLocalAuthentication` performs a new password check against the exact captured
credential and subject, including subjects shaped like email addresses. The resulting
process-local evidence expires after 60 seconds measured from before verification and
cannot be restored from a serialized session. A transaction must recheck currentness
and retain credential locks through its protected operation. This evidence establishes
only a recent local-password check: it does not establish address possession, satisfy
an additional factor requirement, or authorize a contact mutation by itself.

`contact_primitives::verification` implements the internal authenticated contact-change
transaction. An optional top-level `contactVerification` configuration enables it
independently of signup and recovery. Version 1 requires the exact Environment UUID,
`authentication: "local_password"`, `proofTtlSeconds` between 60 and 900, and the shared
`environmentNotificationDelivery` route with a pinned Environment-scoped public encryption key. Absent
configuration disables it. A default ACR that the configured local-password method
cannot satisfy is refused; the method does not bypass or implement stronger factors.

At issuance the selected key must support sealing through the last valid
confirmation second and opening the resulting 24-hour change notice. If the
remaining key lifetime falls short, the request leaves the issuance budget
and the outbox untouched.

A new exact password check is required at issuance and completion. One stable operation
ID reconciles issuance without rotating its proof, message or expiry. An explicit new
ID retires the previous pending proof. The 32-byte random proof is purpose-bound to the
exact credential/identity revision, contact revision, issuer, active configuration ID
and document digest, and selected runtime generation. Plaintext appears only in the
encrypted delivery payload. Configuration disablement, replacement or restoration
revokes pending proofs; restoring old configuration bytes does not revive them.

Completion consumes the live proof, advances the contact revision, revokes the old
contact, and records audit plus old/new contact notices in one transaction. Queue or
key failure rolls the whole transaction back. The first enrollment sends the new
contact notice; replacements also notify an eligible old contact. Notices describe a
completed event and never contain a reset/login capability. Worker routing checks the
configured transport credential before consuming an attempt, and purpose admission
reconstructs immutable bindings under current authority before decrypting.

The internal API accepts at most five new verification operations per owner per hour
and retains at most 512 operation receipts per owner. Replays do not spend a new send
budget. Exhaustion refuses contact changes without locking ordinary authentication.
Receipt retention/collection, public recovery budgets and enumeration resistance are
separate unfinished work. After response loss, `inspect_change` reads the committed
result under fresh current authority; callers must not create another operation ID
or repeat password mutation automatically.

The authenticated browser routes `/auth/contact`, `/auth/contact/verify` and
`/auth/contact/status` expose enrollment, confirmation and committed-result lookup.
Each mutation requires the exact issuer Origin, a single-use session/action-bound
CSRF form, and a new current password check. Codes and passwords travel only in
bounded POST bodies. The PostgreSQL session that requested the proof must remain
current through issuance, confirmation and worker admission; another session cannot
redeem that proof. Contact transactions retain the original session lock through
commit. Result lookup can use a new current local session for the same owner.
These routes never create a login session or reset a password.

Browser attempts share a durable ten-per-minute owner budget across sessions and
generations. Forms retain at most one slot per session/action and 1,024 slots per
Environment across generations, expire after five minutes and replace previous
forms. Retained-capacity exhaustion refuses allocation. Single-use consumption,
bounded expiry cleanup and allocation run against the selected PostgreSQL store.

Public request integration with the independent recovery policy and budgets, atomic password recovery
without autologin, and full delivery/browser/interruption qualification remain
required before exposing standalone recovery or claiming its acceptance.

## Independent recovery policy and durable attempt budgets

The optional `passwordRecovery` configuration is independent of
`contactVerification`, invitation policy and signup. Version 1 binds the
Environment, a 60–900 second proof lifetime, the shared Environment delivery
route and `budgetKeySha256`, the lowercase SHA256 pin of a distinct private
32-byte random budget key. It does not contain that secret. Unsupported stronger
local authentication policies fail closed. The budget API is an internal
foundation; no standalone public recovery endpoint or password reset is enabled
by this component alone.

The first admitted attempt registers an immutable Environment/key pin in
PostgreSQL. Process restart, configuration revision and runtime-generation change
do not replenish counters. A different private key is refused even if a new
configuration names it; automatic key rotation is unsupported and cannot be
used to reset attempts. Deployment key custody/loading and a separately reviewed
rotation procedure remain prerequisites for the public workflow.

Every phase has an aggregate, keyed source and keyed address budget; delivery
also requires a current local-account fact and an account budget. Verification
can charge a current account after resolving a valid proof, while the public
request phase never looks up an account. Limits are:

| Phase | Window | Aggregate | Source | Address | Current account |
| --- | --- | --- | --- | --- | --- |
| Request | 60 seconds | 1,000 | 30 | 10 | No lookup |
| Delivery | 3,600 seconds | 200 | 10 | 5 | 3 |
| Verification | 600 seconds | 1,000 | 30 | 10 | 10 when resolved |

HMAC-SHA256 maps exact normalized addresses and trusted peer addresses to 4,096
fixed slots each, per Environment and phase. Collisions can conservatively refuse
an attempt; they cannot grant extra allowance. IPv4 and IPv4-mapped IPv6 share a
source identity. The budget table retains slot identities, not addresses, peer
addresses or full address HMACs. Attacker-selected inputs cannot create more than
8,193 public budget rows per phase. Only actual current accounts can create
account buckets; expired historical account buckets still require the separate
retention cleanup contract. These are operational bounds, not performance
qualification.

All applicable charges use one admitted PostgreSQL transaction and fixed lock
order. Saturation rolls back every charge in that attempt. Storage errors,
cancellation and response loss never automatically retry the charge. Budget
admission is not authority to send a proof or change a password. The future
public path must process lookup/eligibility asynchronously, preserve uniform
bounded responses through saturation and failure, and complete the encrypted
proof, atomic reset and actual browser/mail acceptance contracts.

Migration `20261204010000_verified_contact_recovery.sql` adds the immutable key-pin
table and successor catalog without changing predecessor migrations or inventing
verified contacts. Drain serving processes and reapply the documented runtime
provisioning before restart. Runtime receives SELECT/INSERT only for the pin;
UPDATE/DELETE and maintenance access are rejected by the catalog contract.

### Withdrawal and verified contacts

Suspension and reversible deletion retain the verified address reservation. After deletion,
management withdrawal finalization releases the address in the same transaction as credential
revocation and registration-generation advancement. It also cancels outstanding contact proofs
and their undelivered mail. A repeated finalization preserves subsequent registration proofs.
Restoring the previous user preserves its subject and does not reclaim the released addresses.

## Definition of done for A2

A2 is complete when all of the following are true:

- Aegaeon can authenticate local end users without upstream federation
- activation and reset flows are single-use and time-bounded
- the admin console can issue and revoke credential-plane artefacts without handling raw end-user
  credential submission
- the issuer/auth surface owns local credential submission and session issuance
- all credential lifecycle mutations are auditable

## Claim boundary note

This design improves product completeness for the primary-authority posture, but it does not change
current claim wording by itself.

Any future claim change would require:

- explicit policy updates
- fresh evidence
- updated compatibility wording
- a separate decision on whether any credential-plane internals are promoted into a stronger claim
