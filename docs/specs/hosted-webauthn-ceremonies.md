# Hosted WebAuthn ceremonies

Status: draft
Status note: Awaiting independent review and deployment qualification.
Last updated: 2027-01-01
Owner: Authentication maintainers
Audience: Contributors and operators

## Installation and isolation

The installation needs an active local policy, a canonical HTTPS issuer,
separate management and user RP IDs, shared one-time CSRF storage and the
primary PostgreSQL authority. The RP ID is the issuer host. The expected origin
includes the scheme and effective port. A new host requires re-enrollment.
Never remap a stored credential to another RP.

Supply `AEGAEON_WEBAUTHN_CEREMONY_KEYS` through the installation secret store
on each replica. The JSON object contains a random 32-byte `key` in unpadded
base64url, `deploymentId` and `generation` UUIDs for the active restore fence,
and an optional `qualifiedModels` array. Each model pairs an `aaguid` UUID with
a `snapshotSha256` array of 32 octets. An independent qualification of hardware
non-exportability for that exact signed snapshot and model must precede each
pin. Missing pins preclude hardware assurance. Keep this material identical on
all serving replicas. Rotate the key and generation together on full restore.
Absence of the installation secret disables the route.

## Browser contract

The HTML login page offers a link to `GET /auth/webauthn`. The dedicated
Presentation shell alone carries a fresh nonce for the static script.
The page blocks embedding, limits connections and forms to the same origin,
and disables caching. Script-disabled users see an explicit requirement.
Login, reset and TOTP forms retain `script-src 'none'`. Conditional mediation
and explicit selection both request the same passkey assurance.

The server compares the exact HTTP Origin, binds the encrypted HttpOnly
host cookie to the installation, active configuration and issuer, and checks
one-time CSRF tokens. `POST /auth/webauthn/start` binds a discoverable request
or a freshly checked password to a pending transaction. Password attempts
share the local login budget. `POST /auth/webauthn/finish` durably consumes
the browser-bound challenge before interpreting the credential response.
A failed response needs a fresh challenge. The signed client data must carry
the expected challenge, ceremony type and origin and exclude cross-origin use.

## Profiles and self-service

- Discoverable passkeys request resident keys, user verification and no
  attestation. A 32-byte random handle resolves the account within the
  Environment. The server requires presence and verification, checks the
  configured algorithm set and rejects changes to backup eligibility.
- Password plus security key binds the password incarnation and the verified
  key. The pending password proof alone grants no session.
- Hardware requests direct packed attestation. Verification uses the model
  extension or an exclusive anchor, the current model allowlist with deny
  precedence, a qualified model, and a non-backup-eligible credential.
  Registration checks the chain at enrollment. Subsequent assertions use
  stored registration time for the batch certificate and recheck current
  offline metadata and revocation evidence. Expiry of the batch leaf alone
  does not invalidate an enrolled credential.

The server derives `amr` with `derive_local_amr`. For either passwordless
mode it requires UV at both registration and assertion. The registration
transaction records `discoverable_uv` only for a discoverable ceremony with
verified UP and UV. It uses the new factor UUID as the registration event's
request ID for indexed lookup within five minutes of registration in either
direction. [Retain the receipt](../architecture/database.md) for the life
of the credential.
A missing receipt, including after pruning or restoration, or enrollment in
a password-paired mode prevents passwordless use. The password-paired modes
still require a current password and a signed assertion with user presence.
Authentication time is sampled before password verification at start or
before assertion verification at finish for passwordless sign-in. The same
instant is checked against the locked account cutoff. The session lifetime
starts at issuance after verification, even when the primary proof is older.

When the minimum admits `PasswordOnly`, `manage_first` is trust on first use
(TOFU). A password holder can enroll even a qualified hardware key. The server
cannot distinguish the owner from someone using a stolen password. To exclude
TOFU, raise `minimumProfile` and require an invitation or recovery permit.
This page cannot redeem permits or bootstrap from TOTP alone.

Factor management starts with fresh proof. Password bootstrap only applies to
an eligible account without prior additional factors. The management page
lists factor IDs and posts add, replace or revoke to `/auth/webauthn/change`.
Registration and replacement terminate without granting a session. Replacement
inserts and retires atomically. A second key preserves sessions backed by the
first. Revocation invalidates proofs bound to the retired incarnation.
When the two-authenticator policy applies to an account without an active
password, management can add a second key before sign-in. Under the account
lock, revocation and replacement also lock the selected Environment version
and its policy projection. A surviving route must satisfy both the running
policy and the active policy. A missing document uses the running policy.
A missing or mismatched projection blocks the operation. A policy refusal
rolls back the change without reporting a failed authenticator check.
Passwordless accounts must keep one usable discoverable key, or two
when required. An active password counts
alone only if its profile is accepted. Otherwise an eligible second factor or
an independent passwordless route must remain. These checks cannot establish
that the owner still physically possesses a listed authenticator. Physical
device independence requires operational verification. The
`disallowBackupEligible` setting applies to the password-paired `SecurityKey`
mode as well as passwordless passkeys. Backup eligibility restrictions also
include active organization membership roles. Changes to role assignments
are a separate #581 boundary.

The account transaction binds factor versions, counter and backup-state
publication, and successful audit records. A failed assertion cannot advance
the counter. Clone suspicion and exhaustion have distinct failure events.
Only a consumed challenge can produce a finish failure event. A signed
counter rejection records the account and internal factor UUID for
investigation.
Reject that assertion and preserve the prior counter. Review suspected clones
before revoking the factor to avoid automatic account lockout.
Session publication follows commit and uses the normal session authority check.

## Evidence boundaries

The mixed PostgreSQL and Redis tests use an isolated TLS issuer, Chromium's
virtual authenticators and a synthetic batch certificate. The fixture cannot
qualify an authenticator or an external metadata supplier. The
`LocalAuth.WebAuthnCeremony` module models ceremony decisions under explicit
provider and transaction assumptions. Parsing, cryptographic implementation,
browser behavior, deployment and full runtime correspondence remain separate
obligations. The assurance rows remain partial.
