# Invitation-linked registration and recovery

Last updated: 2026-11-20

Status: active plan

Owner: Engineering

Audience: implementers, operators and security reviewers

This implements ORG-R14, ORG-G04/G09 and ORG-P05/P06/P07/P13/P15. This design
records the next implementation boundary; it does not assert delivery or proof.

Environment policy defaults to disabled. A current human Team owner with an
explicit domain configure grant can set independent registration and password
recovery flags and select the `uuid` subject format. Policy reads and changes
use authenticated management HTTP, a strong Environment policy version,
idempotency key and reason. Changes advance a monotonic policy revision;
requests captured under an older revision cannot resume after re-enablement.
Disabling has reserved admission capacity and never grants business access.

The initial self-service profile is invitation-linked. An unauthenticated browser
can request registration or recovery only with a currently live invitation
capability and fresh CSRF token. The capability permits an address proof request,
not login or membership. Recheck current inviter/root authority, organization,
delivery revision, policy and expiration at request, send and completion. An
expired or revoked invitation cannot authorize identity changes. The recipient
address comes from the invitation; request fields cannot redirect delivery.

Each request has an opaque UUID, a 256-bit secret stored only as a scoped hash,
a fixed 600-second expiry bounded by the invitation, five delivery attempts and
at least 60 seconds between attempts. Limit five requests per invitation and
10,000 retained requests per Environment. Retain delivery uncertainty before
network I/O, recheck admission immediately before sending, and condition late
completion on the exact attempt. A configured HTTPS transport receives a fixed
identity-registration or identity-recovery template, exact address, issuer,
request UUID, proof and expiry. It receives no password or membership authority.
Use the existing finite TLS/DNS/SSRF/response limits and scoped credential check.

GET displays a form only. Proofs and passwords enter POST bodies, not server URL
queries. The browser binds a fresh CSRF token, request UUID and proof. Completion
requires matching password confirmation and the existing password policy/KDF,
with bounded owned blocking work. Never persist a plaintext password, proof,
access token or DPoP key. A transaction commits the identity/credential change,
request consumption and audit/outbox together. A repeated completion cannot
change credentials again. It returns a consumed result only under the same proof
and current authority; it never opens a session or accepts the invitation.

A consumed completion binds the resulting user UUID, credential UUID and identity
revision. Replay verifies the supplied password against that exact current
Argon2 credential, with the same bounded worker and admission ownership as initial
hashing. A changed password or identity revision refuses replay. No fast password
digest, plaintext or email-secret-derived password verifier is retained. Database
locks cover the verification and commit; disconnected HTTP callers do not release
the worker's capacity early. The public result includes the UUID subject used for
ordinary login, so an ambiguous legacy email alias is never required for login.

Registration creates a new random UUID user and UUID subject, preserving all
existing identities. It refuses an existing login email rather than attaching
that account. For login and collision checks, fold ASCII A–Z to a–z on both
the supplied address and the stored alias, independently of the database locale.
All other bytes remain significant. The legacy lowercase email is a login alias.
Retain the exact verified delivery address separately. Set the standard email
verified flag only if the stored email exactly equals that address; uppercase
local parts are never silently attested as another mailbox. The actual password
login still authenticates the selected account. After validating the invitation,
the hosted flow can use its bound recipient as the recovery login identifier.
It also offers manual entry for another sign-in identifier. The independent
identity endpoint requires a supplied identifier.
Both paths require a unique active local-password identity and exact agreement
between the invitation recipient and its verified address (or a legacy email
that matches exactly and has its verification flag set). Ambiguous, suspended,
deleted or unverified identities cannot be recovered through this path. No email-based account linking occurs.

A deleted or suspended identity still reserves its login and verified addresses. An operator can
release those addresses through the management withdrawal finalization after soft deletion. Under the
Environment enrollment lock, finalization advances each released address's registration generation,
revokes the verified contact, clears the old login and profile addresses, and revokes local credentials.
It cancels the user's pending contact proofs and supersedes queued contact mail, including notices
for earlier addresses. A send already accepted by the adapter can still arrive. An unconfirmed
change request does not reserve its proposed address or advance that address's generation. Request, delivery and completion check the
same generation. An already mailed link and a pending delivery both lose authority at release.
An idempotent finalization retry leaves proofs issued to the new owner usable.

The generation record uses a digest of the Environment UUID and ASCII-case-folded address and
survives restoration of the old user. Retain it in database backups alongside identity requests.
Fresh registration produces a new subject without transferring the previous user's access.

## Upgrading and rolling back withdrawal finalization

1. Keep finalization unavailable to operators. Drain incoming enrollment and management writes,
   stop the old server replicas, notification workers and reissue or one-shot delivery jobs, and
   wait for their in-flight transactions and sends to finish. Record their image digests and the
   deployment and job templates that could restart them. Update those templates before resuming.
2. Apply the release Atlas migrations, including `20261126110000_registration_after_withdrawal`,
   and the matching runtime grants. Start the generation-aware release. Check its primary catalog
   preflight and record the image digest of each serving replica and worker. Resume finalization
   only after the operator has accounted for every process that issues, sends or consumes a proof.
3. Qualify the change with a disposable account before allowing real withdrawals. Issue a proof
   before release, finalize the deleted account, and verify that the old link is refused and an
   unsent registration proof for the same address cannot be dispatched. A fresh proof must create
   a distinct subject. Keep the outcomes and revision identifiers in the rollout record.

If the rollout is interrupted, keep enrollment and finalization closed and leave the database on
the migrated schema. Resume with a generation-aware package. The predecessor's startup check rejects
the newer Atlas head. After a release has occurred, a binary that ignores address generations
cannot safely resume enrollment just because a previous image was available.

For recovery, stop issuance, completion and delivery before measuring outstanding work. On the
affected primary, count registration requests with `purpose = 'registration'` and a future
`expires_at` in `aegaeon.organization_identity_requests`, including already mailed requests.
Also check registration messages and outstanding leases in `aegaeon.notification_messages`.
Use database time and let the original proof deadlines elapse with issuance fenced. Preserve
the generation ledger, identities, reservations, audit history and subjects together. If restoring
a backup would discard a committed withdrawal, keep the enrollment routes closed while reconciling
those releases under the documented restore procedure. Reopen on a package that passes preflight
and enforces the restored generations.

Changing the login email or verified address also advances the identity revision
and cutoff; restoring an earlier address never restores pending recovery authority.

Recovery replaces the existing password under the identity lock and advances the
nonrollback identity revision/cutoff. Other pending recovery requests bound to
the old revision refuse. Signup and recovery do not grant roles, extend an OAuth
ceiling or activate a suspended identity. After completion the user performs a
new ordinary authentication in a later second, obtains a fresh DPoP recipient
token, then completes the separate invitation address challenge and acceptance.

Public request responses do not reveal whether a login exists. Request progress
and completion require the scoped proof; errors contain no address, token or
password. The protected audit records purpose, request UUID, identity UUID when
established and before/after authority revisions. Export omits proof hashes and
password material. Historical request cleanup follows the separate audited
retention/export contract; reaching a limit fails closed, never drops evidence.

## Hosted invitation entry

The Aegaeon invitation landing page handles the registration and recovery mail
templates in the browser that opened the original invitation. Identifiers in a
link do not select a new account, mailbox, or browser session. The encrypted
pending record identifies the request and purpose. The primary store must agree
on the domain, invitation, delivery revisions, request, proof and expiry. The
recipient explicitly requests the message and later submits the new password.
Both actions enter the same policy, admission, witness and credential
transactions as the identity form. Neither submission opens an issuer session.
At the next OAuth callback the BFF requires the returned identity subject and an
authentication time in a later second than the completed credential change.
