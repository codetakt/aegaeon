# Organizations identity lifecycle

Last updated: 2026-12-25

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
before their first Organizations approval. Database
triggers monotonically advance the revision and cutoff on status or subject
changes and password credential creation, replacement, revocation or removal.
Changing password use timestamps does not advance them. Credential ownership
cannot be reassigned. The password incarnation guard applies to UPDATE.
DELETE and INSERT still advance the account-wide identity revision. The
individual factor transition in #580 must also fence reuse of retired IDs. Existing identities, subject ownership and memberships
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

The SQL trigger functions execute with the caller's permissions and fixed
`pg_catalog, pg_temp` search path. They have no public executable entry or new
security-definer authority. Trigger installation needs table TRIGGER and function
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

The password incarnation migration keeps the existing account-wide password
trigger. The two columns in this inventory are `organization_identity_revision`
and `organization_reauthentication_after`. Group A includes any path capable
of carrying a local authentication dependency. Before changing the trigger in
Issue #580, preserve and recheck the exact factor ID and security revision on those
paths in addition to the account check. Invalidate ambiguous old records.
Group B relies on account events or independent upstream evidence. An
upstream-only proof must still check its connection, link and subject.
The classification applies to each use, even where the implementation
shares an account lookup.

Paths below are relative to `crates/server/src`.

| Group | Reader | Obligation |
| --- | --- | --- |
| A | `local_credentials/authentication.rs` | Capture the verified password incarnation and identity together and compare them again when recording use. |
| A | `local_credentials/authority.rs`, `local_credentials/mutation.rs`, `local_credentials/fresh.rs` | Compare the live dependency and issue the replacement dependency from the committed password write. Preserve it through session, code, token, device, refresh and recovery paths. |
| A | `web/authorize_endpoint/consent/offline.rs`, `offline_consent/dependency.rs` | Capture at approval and recheck before offline use, including remembered consent and Organizations grants. A current account alone cannot renew a password-bound approval. |
| A | `web/hosted/authority.rs` | Gate existing session reuse at hosted entry, including invitation subject and verified address selection. |
| A | `organizations/identity.rs` | The shared revision and cutoff check covers locally authorized approvals and their descendants. Bind local evidence through exchange, introspection, resource access and delegated invitation acceptance. Upstream-only callers retain the account check. |
| A | `organizations/invitations/enrollment.rs`, `organizations/invitations/enrollment/durable.rs` | Capture and recheck the password recovery target before durable delivery. Preserve the exact target incarnation through pending requests. |
| A | `organizations/invitations/enrollment/completion.rs` | Validate the prior target, capture the newly issued credential and bind replay to the actual password result. A new registration has no prior credential. |
| A | contact_primitives/verification/requests.rs, completion.rs, messages.rs, delivery.rs, browser.rs | Persist and recheck the typed local authority in contact_verifications.binding. Migrate its JSON version and the single verified_contacts.local_credential_id before accepting passwordless proofs. Preserve the notification authority revision binding. |
| A | password_recovery/budgets.rs | Its retained attempt can contain LocalCredentialAuthority. Recheck the exact account and contributing factors before spending or replaying an attempt. |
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
