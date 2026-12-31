# Organizations identity lifecycle

Last updated: 2026-12-31

Status: active plan

Owner: Engineering

Audience: implementers, operators and security reviewers

This contract implements ORG-R05/R06/R10/R14, ORG-G05/G07/G09 and
ORG-P04/P05/P06/P07/P13. It does not discharge a composite proof obligation.

Every original Organizations approval captures the permanent user UUID, exact
subject, positive identity revision and original authentication time. Primary
checks require the same active identity revision and authentication strictly
after its reauthentication cutoff. Exchange, introspection, the own resource
server, retained delegated invitations and recipient acceptance use this check.
A new grant after recovery requires actual new authentication; exchanging a
parent or refreshing a token never advances authentication time.

Forward migration adds `organization_identity_revision` (initially 1) and
`organization_reauthentication_after` to users. New users begin with cutoff 0;
existing users receive the migration cutoff, requiring later authentication
before their first Organizations approval. Database triggers monotonically advance the account revision and cutoff on
account-wide status or subject changes and lost-factor recovery, while password,
WebAuthn and TOTP creation, replacement, revocation or removal stay on the
factor axis (`id`, `security_revision`, active status, and globally serialized
factor UUID incarnation/retirement records in
`aegaeon.end_user_retired_factor_ids`) without invalidating
sessions or grants backed exclusively by unaffected factors. Changing password
use timestamps does not rotate credentials or advance account counters.
Credential ownership cannot be reassigned. The `aegaeon_subject_owner`-owned
`SECURITY DEFINER` factor incarnation triggers claim every factor UUID on
`INSERT` or ID-rotating `UPDATE` via the `end_user_retired_factor_ids` primary
key and record `retired_at` on rotation or `DELETE` (cascading only when the
owning `end_users` row is deleted), so concurrent transactions cannot reuse any
active or retired `(factor_id, security_revision)` and `runtime_role` requires
read-only `SELECT` visibility with no direct ledger mutation privilege. Existing identities, subject ownership and memberships
remain intact; status restoration does not restore previous authority.

The cutoff is the primary database clock rounded down to epoch seconds. Since
OIDC authentication time uses seconds, authentication in the same second is
conservatively refused; authenticate again in a later second. Clock rollback
cannot lower the cutoff. A cutoff or revision update cannot decrease either
value. Revision saturation at signed 64-bit maximum is terminal for Organizations
authority; suspension and deletion still work. A higher revision or cutoff alone
can only revoke. No runtime can disable the triggers or replace their functions.
The physical catalog, compiled function definitions and migration hashes cover
these enforcement objects. Installer and privileged restore premises remain
separate from normal runtime checks.

For an active identity with a usable revision, an interactive stale picker or
Organization grant returns the browser to sign-in with the validated request,
including its original PAR reservation, callback, PKCE challenge and DPoP key.
A stale selection or consent is retired when the login takes over. The user
chooses again after fresh authentication. At equality, a local login offers a
user-initiated retry within the existing deadline. A verified federated identity
returns to its active upstream connection with `prompt=login` and requests the
essential ID Token claim `auth_time`. The signed time must follow the previous
sign-in and be at or after the start of this upstream request. Completion also
checks the expected connection and linked subject. New browser sessions record
the authentication origin even when the provider omits optional claims.

At upgrade, drain old session readers and writers before routing traffic to
the new replicas. A stored session with no origin, original authentication
evidence, upstream logout context or upstream claim policy is signed out on
its next use, even before a password-change cutoff. Interactive authorization
starts the normal sign-in flow with the validated request. Silent authorization
returns `login_required`. An old session with upstream context retains its
existing limits on freshness. The PostgreSQL row can remain until its normal
expiry and cleanup. Before rollback, keep old readers fenced until all
unexpired ambiguous rows in the serving namespace have expired or been
revoked. Run the [session origin inventory](../../../scripts/operations/inventory-browser-session-origins.sql)
with `psql -X -f` against the selected primary. It reports the count and last
expiry for each namespace with unexpired ambiguous sessions. Keep old readers
out of traffic for each affected serving namespace until a successful recheck
returns no row for it. Keep old writers stopped throughout the check and
cutover. After restoring a database, repeat the inventory on the restored
primary before routing traffic and follow the [runtime generation activation
procedure](runtime-generation.md).

If the cutoff advances after successful reauthentication, a later selection or
approval can initiate a new sign-in with the original provider.
Retiring a connection, failing to establish fresh authentication or prohibiting
interaction ends that attempt. A terminal identity revision remains an authority
denial.

Completed local-login receipts are distinct from live browser authority.
A binding-only read validates the unexpired stored session envelope and row
bindings, then returns only the snapshot used to match the completed receipt.
It does not return an authorizing `AuthSession` or `LocalCredentialAuthority`.
If the account cutoff, a factor change or the active policy invalidates that
session, an interactive Organization code/consent request can restart local
sign-in only when the current policy permits that method. The existing receipt
is rotated by compare-and-swap, preserving the validated request and original
expiry; only one concurrent request obtains the replacement handles.
`LocalLoginCompletion::Restart` carries only the locale, while `Ready` requires
live authority and the matching receipt binding before the step-up adapter can
run. Receipt metadata cannot issue a code, token or step-up completion. Missing,
expired or malformed session rows are rejected, and federated receipts retain
their provider-specific path.

The account-axis SQL trigger functions execute with the caller's permissions and
fixed `pg_catalog, pg_temp` search path, while
`subject_history_password_incarnation_guard` and `subject_history_factor_guard`
execute as `aegaeon_subject_owner` `SECURITY DEFINER` triggers with fixed
`pg_catalog, pg_temp` search path and zero `PUBLIC`/`runtime` `EXECUTE`
grants so `aegaeon.end_user_retired_factor_ids` remains unmodifiable by
runtime DML. Trigger installation needs table TRIGGER and function
EXECUTE privileges as specified by the
[PostgreSQL 18 CREATE TRIGGER contract](https://www.postgresql.org/docs/18/sql-createtrigger.html).
The restricted-runtime integration test must exercise actual firing after
installation, including rollback attempts and counter saturation.

Original snapshots lacking the revision refuse decoding. Before deploying this
unreleased Organizations format, drain the affected browser approvals, token
records and invitation challenges; never populate missing authority fields with
current values. This is an Aegaeon profile requirement, not a new OIDC claim.
Identity recovery cannot activate a suspended identity or restore an old grant.
Restoring a historical database requires the separate nonrollback restore epoch
contract; identity counters alone do not establish restore safety.

## Identity revision and reauthentication cutoff consumers

`20261229000000_local_authority_two_axis.sql` removes the account-wide bump from
`organization_identity_credential_guard` now that every Group A path preserves
and rechecks `LocalCredentialAuthority` v2 (`achieved_profile`, verified `amr`,
and `1..=2` `(kind, factor_id, security_revision)` entries) alongside the
account check. The two account columns in this inventory remain
`organization_identity_revision` and `organization_reauthentication_after`.
Ambiguous pre-v2 remembered consents (`origin_kind = 'ambiguous'`), pre-#580
`"origin": "local"` offline dependencies (`Origin::LegacyUnboundLocal`, which
decodes without `503` storage errors and deterministically returns
`invalid_grant` / inactive), pre-#580 `organizations::consent::Consent`
(`version == 2`) and `invitations::Recipient` (`version == 0`) records on live
evaluation (while remaining valid for historical snapshot custody), v1 contact
verification bindings, pending invitation password-recovery rows without
`(target_credential_id, target_credential_revision)`, and unbound local sessions
fail closed, while valid tagged v1 `LocalCredentialAuthority` payloads remain
readable strictly as `PasswordOnly` (`["pwd"]`) against live password UUID
rotation during rolling drain. Before applying
`20261229000000_local_authority_two_axis.sql`, stop old writers, drain old
readers, and verify [the session origin inventory](../../../scripts/operations/inventory-browser-session-origins.sql)
returns no row (meaning zero `ambiguous_sessions` and zero
`unupgraded_local_sessions`) for each serving PostgreSQL `namespace`—and drain
or expire any Redis (`auth_session:*` keyspace) or process-local browser
sessions separately—before multi-factor profile activation. Because new v2
`LocalCredentialAuthority`, `Origin::Local(...)`, `Consent` v3, `Recipient` v1,
and device approval payloads cannot be parsed by pre-#580 binaries, rollback
after new writers open requires stopping all writers and restoring the pre-cutover
full database backup onto a fresh database together with clearing external
Redis/process-local session and token stores.
Group B relies on account events or independent upstream evidence. An
upstream-only proof must still check its connection, link and subject.
The classification applies to each use, even where the implementation
shares an account lookup.

Paths below are relative to `crates/server/src`.

| Group | Reader | Obligation |
| --- | --- | --- |
| A | `local_credentials/authentication.rs` | Capture the verified password incarnation and identity together in `LocalCredentialAuthority` v2 and compare them again when recording use. |
| A | `local_credentials/authority.rs`, `local_credentials/mutation.rs`, `local_credentials/fresh.rs` | Compare every contributing live factor `(kind, factor_id, security_revision)`, non-retirement in `end_user_retired_factor_ids`, and active `LocalAuthPolicy`, and issue replacement dependencies from committed factor writes. Require and update only an existing `ACTIVE` password row on password-reset issuance and redemption (refusing passkey-only, all-WebAuthn-revoked, federated-only, and `REVOKED`-password accounts). Preserve typed v2 authority and verified `amr` through session, code, ID Token, JWT Access Token, introspection, device, refresh and recovery paths across PostgreSQL, Redis and process-local stores. |
| A | `web/authorize_endpoint/consent/offline.rs`, `offline_consent/dependency.rs`, `remembered_consent/store.rs`, `web/saved_permissions.rs` | Bind `Origin::Local(Box<LocalCredentialAuthority>)` and `remembered_consents.(origin_kind, local_authentication)` at approval and recheck both live factors and active `LocalAuthPolicy` at `/authorize` silent reuse, `/auth/permissions` overview/detail listing, and HTTP offline token publication (`offline_permission::hold`). Decode legacy `"origin": "local"` payloads as `Origin::LegacyUnboundLocal` (always inactive / `invalid_grant`). |
| A | `web/auth_session.rs`, `web/auth_session/postgres/reads.rs`, `web/authorize_endpoint/session.rs` | Require bound local authority and saved authentication time at live reuse, including the account cutoff, factor currentness and active policy. Receipt-only snapshots are continuation metadata and can only bind or restart authentication; they cannot authorize a grant. |
| A | `web/hosted/authority.rs` | Gate existing local session reuse at hosted entry on both the account cutoff and live `LocalCredentialAuthority` + active `LocalAuthPolicy`, including invitation subject and verified address selection. |
| A | `organizations/identity.rs`, `organizations/consent.rs`, `organizations/selected.rs`, `organizations/invitations.rs` | Capture `local_authentication` on locally authorized `Consent` v3 and `invitations::Recipient` v1 records (failing closed on live evaluation of ambiguous pre-#580 `Consent` v2 or `Recipient` v0) and recheck live factor + account liveness through exchange, introspection, resource access, retained delegated invitations and recipient challenge delivery/acceptance, with active `LocalAuthPolicy` enforced at consent capture, selected-authority reuse, retained delegated invitation checks, recipient challenge delivery/acceptance, `/authorize`, and token publication boundaries. Historical custody validation does not establish live authority. Upstream-only callers retain the account check. |
| A | `organizations/invitations/enrollment.rs`, `organizations/invitations/enrollment/durable.rs` | Capture `(target_user_id, target_identity_revision, target_credential_id, target_credential_revision)` and recheck the exact password incarnation before durable delivery. |
| A | `organizations/invitations/enrollment/completion.rs` | Validate and atomically update the exact prior active password incarnation (`Purpose::PasswordRecovery`), record `(credential_id, credential_security_revision)` on `CompletionResult`, and bind replay to the committed password result. |
| A | `contact_primitives/verification/requests.rs`, `completion.rs`, `messages.rs`, `delivery.rs`, `browser.rs` | Persist and recheck `Binding` v2 with v2 `LocalCredentialAuthority` and active `LocalAuthPolicy`, record `verified_contacts.(local_credential_id, local_authority)`, and preserve notification authority bindings. |
| A | `password_recovery/budgets.rs` | Its retained attempt can contain `LocalCredentialAuthority`. Recheck the exact account and all contributing factors before spending or replaying an attempt. |
| B | `web/upstream_callback/authentication.rs`, `organizations/authentication/upstream_owner.rs` | Capture and recheck the linked upstream owner, including original authentication time at reuse. |
| B | `organizations/operators/mutations/support_policy/current.rs` | Revalidate independent provider evidence, current account link and account cutoff for support actions. |
| B | `organizations/snapshot/sections.rs`, `organizations/snapshot/staging/contracts.rs` | Export and type-check identity fields for reconciliation. A snapshot cannot authenticate a user. |
| B | `organizations/witness/creation/primary/record.rs` | Bind a creation receipt to the identity at append time. Keep the recorded revision immutable. |
| B | `local_credentials/factors/recovery.rs` | Successful lost-factor recovery advances both account fields in the same transaction as replacement. This remains an account event after #580. |

In the protected SQL catalog, `organization_creation_record_v1` and
`organization_import_target_v1` are B, matching the witness and snapshot
readers. The monotonicity and profile triggers are B. Retain the A dependency
on `organization_identity_credential_guard` throughout the transition.
The physical catalog manifests describe these objects without deciding
authorization.

Regression coverage follows the same boundary.

- A includes `web/token_exchange/tests/organizations/resource/browser/discovery/stale_session.rs`
  and its sibling `offline_consent.rs` (cutoff, saturation and consent timing),
  `organizations/repository_tests/identity.rs` and
  `tests/organizations/catalog_upgrade.py` (password invalidation), plus
  `tests/organizations/restore_content.py` (offline authority).
- B includes `organizations/repository_tests/import/target.rs` (snapshot
  comparison), `local_credentials/factors/tests.rs` (account recovery) and
  the identity-state observations in `tests/organizations/production_runtime.py`.
  The cutoff waits in that file, `current_issuer.py` and `hosted_journey.py`
  exercise A wherever the issuing session is local.

The F* local state model and Kani local authentication harnesses cover
counter, challenge, flag and code decisions. They do not model these SQL
triggers or account consumers. No Tamarin lemma or compliance entry directly
proves the password trigger transition. Retain the existing recovery history
and upstream creation claim boundaries. The two-axis cutover needs its own
consumer and evidence review.
