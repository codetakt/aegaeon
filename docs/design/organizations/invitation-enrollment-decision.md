# Invitation enrollment and the decision to join

Last updated: 2026-12-06

Status: draft

> **Status note:** Proposed for joint review by the identity and Organizations maintainers.

Owner: Engineering

Audience: identity and Organizations maintainers, recipient client implementers

A recipient who registers through an invitation must be able to close the mail,
open a fresh browser and sign in with the invited email address and password.
The ordinary journey should use one invitation email when the issuer already
has independent proof of that address. New local registration may use a second
email for that proof. The subject UUID stays inside the system.

## Recipient journeys

Count the invitation as the first email. Count deliberate actions to create or
recover credentials, sign in, request a challenge, and join. Opening links,
entering form fields and returning to the application are separate navigation
steps. The counts below assume a live invitation, successful delivery and no retries.

| Recipient | Emails | Actions and result |
| --- | --- | --- |
| New local account, ordinary member invitation | 2 | Continue from the offer, choose account creation, open the registration email in the bound flow, set a password, sign in with the invited address and confirm Join. Reuse that verified contact for this invitation. |
| Signed-in account with an eligible verified contact | 1 | Continue from the offer, sign in and authorize the hosted client as required, review the organization, roles and account, then choose Join. |
| Existing account with a different, absent or unverified contact | 2 | Two actions after sign-in. Request a challenge to the invitation address, open that mail, then choose Join. This proves control for this invitation only. |
| Existing account recovering a password | 2 or 3 | Four actions with an eligible contact. Request recovery and open its independent mail, save the password, sign in again and choose Join. Requesting a separate address challenge adds one action and a third email. |
| Federated account | 1 with an eligible verified contact, otherwise 2 | Authenticate with the configured provider as required and follow the corresponding existing-account route. The issuer's verified contact must belong to that subject. |
| First administrator | Existing challenge-based journey | Keep explicit sign-in, grant consent, the fresh address challenge and Join. An existing user receives at least 2 emails including the invitation. New registration adds its own proof email. The membership and transition from provisioning to active commit together. |

Switching accounts discards the prior account's preview and authority. Switching
itself sends no email. Recalculate the route and display the selected account
before offering Join. Expiry allows zero further joins and sends no automatic
replacement. An authorized inviter may issue a fresh invitation.

### Account identity and contact evidence

Before showing any account choices, show the organization name, the labels of
the offered roles and who invited the recipient. Use the inviter's validated
display name when available. Otherwise show a localized label identifying a
delegated member or an administrator. An empty role set has an explicit label.
Offer **Continue to join** and **Not now**. Continuing records intent in the
browser. Leaving ends this browser procedure and preserves the invitation.

The signed-out landing GET serves the page without disclosing offer details.
On import or resume, the hosted client handles the same-origin POST using the
browser's bound cookie and CSRF token. On the issuer's primary store, verify
the invitation capability for its Environment, domain, invitation, purpose
and delivery revision. Require a pending, unexpired invitation, its current
delivery profile and pinned hosted client registration, and the inviter's
current authority for the offered roles. Recheck these bindings on resume.
If a check fails or required display metadata is unavailable, withhold the
offer and account choices.

Return only the organization and role labels and the inviter display described
above as offer data, with `Cache-Control: no-store`. Keep the address used for
registration, internal identifiers and capabilities out of that offer. This
read establishes no recipient identity, spends no challenge slot and creates
no membership or acceptance receipt. The account-bound `POST /preview`
requires authenticated recipient evidence. Confirming the current organization,
roles and account in that flow is the action that authorizes membership.

Before the issuer can identify the recipient, show the same account choices for
every address: **Create an account** and **I have an account**. Put password
recovery in the sign-in choice. A current, eligible session can go directly to
sign-in. Show a switch notice only when the issuer has evidence of a different
active account. Display no other account's identity. A different device, a
forwarded invitation or opening a link by GET cannot establish mailbox control.

The issuer supplies the address from the bound invitation. For new registration,
complete the independent registration proof before creating the credential or
reserving the email alias. Keep the subject and the email login alias distinct.
A conflicting existing registration cannot be linked or overwritten. A successful
save returns the recipient to the same invitation. Password recovery always
requires its own fresh proof. [Local credential identity](../../../crates/server/src/local_credentials/identity.rs)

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

Use the existing dedicated hosted client, fresh issuer sign-in, explicit consent
and sender-bound recipient token for this change. Returning from consent allows
the recipient to review the offer. Only the final authenticated Join authorizes
membership. #325 tracks remembered consent separately. A future terminal
decline would need its own authenticated, independently verified and audited
decision. “Not now” closes the browser procedure and allows a later return.

### Recipient authorization alternatives

The interactive grant above is the profile selected for this delivery. Two
alternatives considered for #441 would change who authorizes the recipient
API calls that occur before Join.

- **Interactive grant.** The dedicated hosted client requests fresh sign-in
  and explicit consent to the exchange and offline scope. The resulting
  sender-bound recipient token authorizes challenge status, a requested mail
  challenge and the account-bound preview. The code, exchange root and
  refresh family share the original flow deadline. The recipient token lasts
  at most 300 seconds and can expire sooner. Refusing consent ends this
  authorization attempt. Leaving the offer keeps the invitation pending.
  [Hosted grant and revocation](invitation-flow.md#hosted-browser-authorization)
- **Session-bound online root proposed in #325.** The same dedicated client
  would need an approved online ceiling for the recipient audience and scope.
  A still-valid remembered approval could cover an unchanged request if both
  client policy and user choice allowed reuse. An explicit consent prompt or
  fresh-authentication requirement would still require interaction. Challenge
  status, mail requests and the account-bound preview would use the online
  recipient token. Each operation would check its sender, live session, root
  and current approval. The root would expire at the earlier of the captured
  session deadline and its configured finite lifetime. An exchanged token
  would also keep the 300-second recipient limit. This profile would issue no
  refresh family. Refusal would leave the invitation pending and issue no new
  root. [Online authorization proposal](https://github.com/codetakt/aegaeon/issues/325)
- **Invitation-specific Join.** A separate recipient protocol could authorize
  the hosted client and invitation capability to read the limited offer.
  Reading challenge status, requesting mail and displaying an account-bound
  preview would require separate preliminary authority bound to the signed-in
  recipient, client and invitation. The later Join could never authorize
  those earlier operations. In this alternative the visible decision would
  authorize one membership for the displayed account, organization and roles.
  Its authority would end on use or at the earliest applicable invitation,
  flow, recipient-evidence or session deadline. It would grant no offline
  access. A retry could read only the committed outcome under its original
  bindings. Leaving before Join would record no membership or terminal
  decline. This alternative would require new preliminary-read and decision
  contracts and their assurance review.

For all three profiles, declining an OAuth consent request, closing the
browser procedure and declining the invitation are distinct actions. The
first two leave the inviter's offer available. The selected profile has no
terminal recipient-decline operation or inviter notification for leaving.
An inviter can revoke or reissue through the existing management flow.
Invitation issuance with member-management privileges is a separate grant.

## Recipient API, retries and withdrawal

Pin eligibility for contact reuse when issuing a new delegated invitation to
the issuer's registered hosted client. Previously issued invitations, custom
recipients and first administrators continue to use the mailed challenge.
After sign-in, the existing challenge-status endpoint may advertise
`verifiedContactAvailable: true` for the current credential, invitation and
address. An absent field selects the existing mailed-challenge path.

Use the existing preview and accept endpoints. The verified-contact request
contains exactly `invitationCapability`, `proofMode: "verified_contact_v1"` and
a non-nil `decisionId` selected by the hosted client for that decision.
The mailed form retains its challenge ID and capability. Each variant rejects
fields from the other. Bind the validator to the proof mode, decision ID,
identity revision and the revision of the verified contact used for preview.
For profile-backed evidence, this is the profile row’s `profile_version`.
The invitation, recipient credential and hosted flow bound the deadline. Preview is read-only. Confirming Join commits
one scoped decision record with no mail capability or notification.

Every acceptance requires a valid request-specific sender proof. Require one
strong `If-Match` for verified-contact acceptance and for a mailed challenge
on a hosted invitation pinned at issuance. Legacy and custom mailed-challenge
clients may accept without the header or opt in with their preview ETag.
Check authority and evidence before disclosing precondition status. Return
428 when a required header is absent, 400 for an invalid header and 412 for
a stale validator. Recheck the offer,
inviter, client, sender, session, subject, display and evidence in the membership
transaction. Compare the current verified-contact revision with the preview
revision while holding the locks that order contact changes and membership
creation. A different revision requires a fresh preview and decision, including
when the same address is verified again. Withdrawal first invalidates the preview. Acceptance first records
the justified membership. Later withdrawal changes eligibility for subsequent
joins. Keep the original decision and contact revision in the audit record.

Commit the membership, any activation, audit event and replay receipt together.
A retry by the same authenticated client, subject and sender with the original
mode, evidence and validator can return the retained result while the original
authority and exact membership are current. A different version, client,
proof mode, expired authority or changed membership cannot replay it. A legacy
unconditional receipt replays without the header under the existing proof and
membership checks. A conditional receipt requires its original validator.
[Acceptance and replay rules](invitation-flow.md#preview-confirmation-and-response-loss)

Publish the two
OpenAPI request variants, responses and errors alongside the implementation.
[Current recipient API](../../../crates/server/src/openapi/organizations/invitations.rs)

## Evidence for adoption

- Exercise every journey in the table on the packaged issuer, hosted client and
  mailbox. Record email purpose/count, account used, displayed offer, grant
  prompts, joins and resulting membership. Exercise denial, cancellation and
  switching before and after a preview.
- In English and Japanese, create an ordinary account with the invited address
  and the independent registration proof, count the two messages, and complete
  the membership. Close the invitation, open a clean browser and sign in by
  email and password. Exercise a verified existing account with one message.
  A forwarded invitation alone cannot reserve an address, verify an OIDC
  email claim, attach an existing identity or reset a password. Check concurrent
  completion and delivery to an independently verified address.
- Check both commit orders for contact withdrawal, replacement and renewed
  verification. Include local-part/DNS case, plus tags, ASCII DNS labels,
  unsupported internationalized forms, and opposite outcomes for two subjects.
- Exercise mode selection, mixed-version readers, contact withdrawal and
  rollback, and response loss after commit. The original client recovers one
  receipt and one membership. Cross-mode proofs and validators cannot authorize
  a join or a replay. Qualify first-admin transitions. A future terminal decline needs its own review.
- Update ORG-R13/R14/R15/R16/R21 and their mapped ORG-G04/G09/G11/G13 and
  ORG-P02/P05/P06/P07/P13/P14/P15 entries for each adopted mode. Model
  pre-join reads, account creation after independent address proof,
  concurrent revocation and single-effect acceptance. Reassess the external
  proof recovery and token exchange models against the selected authority
  profile. Keep the existing OAuth/OIDC consent and exchange conformance
  entries for the current client. Record any changes for the new client
  before enabling it. [Assurance mapping](invitation-flow.md#first-party-browser-assurance-scope)
