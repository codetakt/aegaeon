# Invitation enrollment and the decision to join

Last updated: 2026-12-04

Status: draft

> **Status note:** Proposed for joint review by the identity and Organizations maintainers.

Owner: Engineering

Audience: identity and Organizations maintainers, recipient client implementers

The ordinary journey proposed in #441 uses the invitation email and one explicit
decision to join the named organization. Identity and Organizations maintainers
should review the account identifier, proof modes, authority before the decision,
and first-administrator policy together. The Japanese invitation release uses
the existing [recipient protocol](invitation-flow.md#recipient-http-credential-profile).
Adoption and implementation of this proposal can follow that release.

## Recipient journeys

Count the invitation as the first email. Count deliberate actions to create or
recover credentials, sign in, request a challenge, and join. Opening links,
entering form fields and returning to the application are separate navigation
steps. The counts below assume a live invitation, successful delivery and no retries.

| Recipient | Emails | Actions and result |
| --- | --- | --- |
| New local account, ordinary member invitation | 1 | Save a password, sign in with the assigned account identifier, then choose Join. These three actions create one account and one offered membership. |
| Signed-in account with an eligible verified contact | 1 | One action, Join, after reviewing the organization, roles and account. Fresh sign-in adds one action when required. |
| Existing account with a different, absent or unverified contact | 2 | Two actions after sign-in. Request a challenge to the invitation address, open that mail, then choose Join. This proves control for this invitation only. |
| Existing account recovering a password | 2 or 3 | Four actions with an eligible contact. Request recovery and open its independent mail, save the password, sign in again and choose Join. Requesting a separate address challenge adds one action and a third email. |
| Federated account | 1 with an eligible verified contact, otherwise 2 | Authenticate with the configured provider as required and follow the corresponding existing-account route. The issuer's verified contact must belong to that subject. |
| First administrator | Existing challenge-based journey | Keep explicit sign-in, grant consent, the fresh address challenge and Join. An existing user receives at least 2 emails including the invitation. New registration adds its own proof email. The membership and transition from provisioning to active commit together. |

Switching accounts discards the prior account's preview and authority. Switching
itself sends no email. Recalculate the route and display the selected account
before offering Join. Expiry allows zero further joins and sends no automatic
replacement. An authorized inviter may issue a fresh invitation.

### Account identity and contact evidence

For invitation-only registration, assign the existing random UUID subject as
the local sign-in identifier. Show it on the saved screen with a copy action
and tell the recipient to retain it. In a fresh browser they can use the
identifier and password at ordinary sign-in. Reserve redemption for the same
subject and invitation so retries converge and a second recipient cannot
create another account from the same redemption. Keep the invitation eligible
for that subject's later explicit join until its original deadline.

Commit the account, credential and invitation reservation atomically. After a
lost response, verify the original bound enrollment flow and password before
returning the same identifier. Opening the invitation link alone creates neither
an account nor a reservation. Keep the delivery address on the invitation.
Create the account with
`end_users.email` and `verified_delivery_address` null and `email_verified`
false. Export no email claims on this evidence. A forwarder may obtain this
specific role offer. The independent owner of the mailbox can still register
that address. Adding an address later requires independent verification and
an atomic ownership check under #322. Keep accounts with different subjects
distinct. Before independent address verification, invitation possession
provides no password recovery for the new account. [Local credential identity](../../../crates/server/src/local_credentials/identity.rs)

For contact reuse, read the current primary record for the authenticated
issuer, Environment and immutable subject. Require an active contact eligible
for this purpose, independently verified provenance and its current revision.
Compare addresses with the existing ASCII mailbox parser. Preserve the
local part byte for byte, including case, dots and plus tags. Lowercase the
ASCII DNS domain. For example, `Dev+team@EXAMPLE.test` matches
`Dev+team@example.test`. Both `dev+team@example.test` and `Dev@example.test`
identify different mailboxes under this policy. Apply the parser to ASCII DNS
labels including accepted
`xn--` labels. Reject unsupported Unicode input and ambiguous records.
Login alias folding does not establish contact equality.
[Mailbox contract](invitation-flow.md#recipient-and-acceptance)

The invitation can live for up to 86,400 seconds. The existing enrollment or
recovery proof lasts at most 600 seconds and the recipient challenge at most
300 seconds, each capped by its applicable parent deadline. Invitation age
cannot establish recent control for password recovery or contact verification.
[Identity enrollment](identity-enrollment.md) ·
[Invitation lifetimes](invitation-flow.md#delivery-bounds-and-recovery)

## Authority before and at Join

| Alternative | Authority before the decision | Consent, lifetime and refusal |
| --- | --- | --- |
| Existing hosted grant | Fresh sign-in and explicit consent authorize the dedicated client to exchange for a sender-bound recipient credential. Status and allocation need the invitation. Preview also needs the fresh challenge proof. | The refresh family is bounded by the original flow deadline. Grant refusal creates no membership. Join remains a later POST. |
| Session-bound online root in #325 | Prior explicit consent or an eligible remembered approval authorizes the dedicated recipient client, exact invitation audience, scope and sender key. Check the live session and current grant for each operation. Use the same invitation and proof checks on reads. | No refresh family. Root expiry is capped by the session deadline and configured finite lifetime. Forced consent or a missing approval prompts before the first authorized read. Denial creates no membership. |
| Recorded join for the ordinary journey, proposed | Authenticate the dedicated hosted client and check its sender binding, invitation capability, live subject session and current eligibility. Before recipient proof, return only generic next actions. Authorize status or a user-requested fallback challenge separately. Release the named organization, roles and account only after the bound new-account redemption, matching contact or fresh challenge is verified. | The issuer retains a single-use preview bound to that session, client, sender, invitation and proof mode. Cap it at five minutes and all earlier applicable deadlines. Explicit Join consumes it and writes the decision. It grants no offline access, invitation-issuance authority or reusable operation at another resource. |

Use the recorded join as the proposal for new hosted clients. Keep the existing
protocol for legacy and custom clients until they explicitly adopt the new
version. Public entry and registration choices must be identical for known
and unknown addresses. Leaving clears the local browser flow without changing
the invitation. Decline is a separate explicit authenticated POST available
only after independent address control, with the same subject, invitation,
preview and current authority checks. Invitation-only redemption by itself
may only leave or join. A committed decline makes that invitation terminal,
audits the actor and time, and exposes the outcome to the authorized inviter
without disclosing the recipient's contact record. Redelivery cannot reverse
it. A subsequent invitation requires new issuance and a new capability.

## Recipient API, retries and withdrawal

Select the new protocol explicitly on versioned preview, accept and decline
routes under `/organization-invitations/v2/{domain}/{invitation}`. Bind the
permitted proof modes and policy revision at issuance. Recheck the active
policy at redemption and commit. Disabling or tightening a mode stops its
pending uses. A rollback cannot add eligibility to older invitations. Continue
to offer the existing challenge route when the invitation and current policy
permit it.

The new preview and acceptance requests carry the invitation capability and a
strict `proofMode` discriminator. The challenge variant requires its challenge
ID and capability. The verified-contact variant resolves the current subject's
contact on the issuer. The invitation-only variant resolves the server-recorded
redemption for the same new subject. Each variant rejects fields belonging to
another mode. Return a bounded preview, the chosen mode, its exclusive deadline
and a specific strong ETag. Retain the [existing display and role bindings](invitation-flow.md#recipient-http-credential-profile)
and add the protocol version, proof mode and evidence identity/revision to
the validator. Use the existing acceptance response fields for organization,
subject, membership incarnation and revision.

Require one strong `If-Match` and a valid request-specific sender proof.
Check authority and evidence before disclosing precondition status. A missing
validator returns 428 and a stale validator returns 412. Recheck the offer,
inviter, client, sender, session, subject, display and evidence in the membership
transaction. Serialize against withdrawal, replacement and reverification of
the contact. Withdrawal first invalidates the preview. Acceptance first records
the justified membership. Later withdrawal changes eligibility for subsequent
joins. Keep the original decision and contact revision in the audit record.

Commit the membership, any activation, audit event and replay receipt together.
A retry by the same authenticated client, subject and sender with the original
mode, evidence and validator can return the retained result while the original
authority and exact membership are current. A different version, client,
proof mode, expired authority or changed membership cannot replay it. Legacy
requests and receipts keep their existing representation. Publish the versioned
OpenAPI request variants, responses and errors alongside the implementation.
[Current recipient API](../../../crates/server/src/openapi/organizations/invitations.rs)

## Evidence for adoption

- Exercise every journey in the table on the packaged issuer, hosted client and
  mailbox. Record email purpose/count, account used, displayed offer, grant
  prompts, joins and resulting membership. Exercise denial, cancellation and
  switching before and after a preview.
- With a shared or forwarded mailbox, complete new registration and sign in
  from another browser using the assigned identifier. Independently register
  or verify the mailbox for a different account, including concurrent
  completions. Check the OIDC claims at a second relying application and the
  verified-contact requirement at a second organization.
- Check both commit orders for contact withdrawal, replacement and renewed
  verification. Include local-part/DNS case, plus tags, ASCII DNS labels,
  unsupported internationalized forms, and opposite outcomes for two subjects.
- Exercise version negotiation, mixed-version readers, policy tightening and
  rollback, and response loss after commit. The original client recovers one
  receipt and one membership. Cross-mode proofs and validators cannot authorize
  a join or a replay. Qualify the explicit decline and first-admin transitions.
- Update ORG-R13/R14/R15/R16/R21 and their mapped ORG-G04/G09/G11/G13 and
  ORG-P02/P05/P06/P07/P13/P14/P15 entries for each adopted mode. Model
  pre-join reads, account creation without general address ownership,
  concurrent revocation and single-effect acceptance. Reassess the external
  proof recovery and token exchange models against the selected authority
  profile. Keep the existing OAuth/OIDC consent and exchange conformance
  entries for the current client. Record any changes for the new client
  before enabling it. [Assurance mapping](invitation-flow.md#first-party-browser-assurance-scope)
