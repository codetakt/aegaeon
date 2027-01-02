# Durable step-up challenges

Last updated: 2027-01-01

Status: current implementation baseline

Owner: Engineering

Audience: implementers, reviewers, operators

This implements S16 of the [storage migration](recovery-storage-migration.md).
PostgreSQL stores the current pending or completed challenge for an
Environment/flow and request binding. Consuming the completed challenge removes
that row. These are domain states, not a state-transition journal or audit replay.

## Binding and transitions

The primary key contains the namespace and SHA-256 of three independently framed
fields: client, session and request. Each UTF-8 field has an unsigned 64-bit
big-endian byte-length prefix. Separator ambiguity cannot alias two bindings;
the session bearer identifier is not stored or written to diagnostic logs.

Issuing replaces the current challenge for that binding, including any completion.
Completion conditionally updates an uncompleted row once. Consumption deletes a
completed row once. Competing operations use PostgreSQL row concurrency, with no
independent operation journal. Missing, expired, incomplete or mismatched bindings
cannot satisfy step-up. The existing authorization gate separately checks the
current session's ACR and authentication age; challenge completion cannot bypass
those requirements.

Application epoch bounds and the database clock both constrain acceptance.
Completion and consumption check expiry after acquiring the row lock, and again
against the application clock after owned connection cleanup. Timestamp conversion
is checked and uses a UTC string rather than floating-point epoch arithmetic.
Clock synchronization remains an operational assumption, not a proven property.

Local login uses asynchronous SQL for the original completion and the successor
challenge associated with the new session. Failure at any of these steps cannot
produce a completed successor. The current flow can leave an unused original
completion or pending successor; their expiry and the authorization gate bound
their use. HTTP delivery is not exactly once. Diagnostics retain request/challenge
correlation and fixed error categories without bearer IDs or opaque backend errors.

## Local ceremony conditions (#581)

A local sign-in transfers a bound completion only when the new authentication
satisfies the request under `stepup_completion_accepted`: the achieved profile
meets the Environment policy and selected ACR, the session's primary-factor
`auth_time` meets a positive `max_age`, and the subject's server-resolved role
assurance still holds. A multi-factor sign-in keeps the first factor's time as
`auth_time`; `max_age=0` remains enforced by the gate's fresh re-authentication
marker. Withholding a transfer never issues a session ACR; the gate rechecks
and `prompt=none` still returns `login_required`.

`localAuthentication.passkey.roleDisallowBackupEligible` is enforced from
server state only. During a hosted WebAuthn ceremony, after a ceremony, when
an existing local session is rechecked at `/authorize`, and at the step-up gate
the role keys come from the subject's non-removed memberships; at selected
Organizations issuance and use they come from the server-computed decision. A
listed role refuses a WebAuthn authority whose live credential row is `BE=1`,
missing or revoked. A role granted after sign-in or after a challenge was
issued is therefore refused at completion and again at use: the live-session
recheck drops such a session before any step-up decision, so a plain request,
`prompt=none` (`login_required`), `acr_values` and `max_age` step-up all
require a fresh sign-in that the ceremony itself refuses for a `BE=1` key. An
empty list performs no extra query.

Migration note: with the #581 guard, password recovery and contact
verification admit an extended local-authentication policy only through a
mounted completion ceremony, and a document whose local policy cannot be
converted is refused. A previously accepted configuration with
`minimumProfile` above `passwordOnly` and `defaultAcr` equal to
`localPasswordAcr` is now refused, because no completion can satisfy both
after a reset. Correct `defaultAcr` or the minimum before upgrading. TOTP is
mounted for password reset only when `AEGAEON_TOTP_WRAPPING_KEYS` is present
at startup, and password plus security key only when
`AEGAEON_WEBAUTHN_CEREMONY_KEYS` is present; processes started without the
corresponding keys keep refusing such policies.

## Resources and recovery

Request handling performs no global expiry scan. Bounded background cleanup uses
the shared expiry index, batch/time limits and backlog metrics. Reads and writes
use asynchronous pooled connections and five-second operation deadlines; owned
connection cleanup has its separate bound. This is not a p99 or throughput result.

Apply migrations through `20261105021000_runtime_security_catalog` and stop old
workers before moving this family from Redis. Existing challenges may be discarded
and users repeat the flow. `AEGAEON_STEPUP_REDIS_URL` cannot select the production
backend; its legacy implementation is test-only. Eight other Redis families remain after the management-session migration.
PITR activation, fresh generations and old-writer exclusion are REC-T06/T08 and
remain incomplete. No later credential change is replayed from audit data.

## Required evidence

Current-PR checks cover binding isolation, concurrent completion/consumption,
replacement, exact expiry boundaries, expiry after row-lock waits, rollback,
backend failure, asynchronous login transfer and current-session age enforcement.
Thirty affected native checks and five PostgreSQL/HTTP checks pass, including
GET/POST positive-age continuation. Initial build failures (hash import and a
stale environment-inventory tuple) were corrected. A wrong filter selected zero
tests; its corrected inventory check initially used the wrong working directory.
The corrected source-bound inventory check passes. These failures and the
immutable artifact sources are kept.

The finite security model requires at most one successful consumption per current
completed challenge and no acceptance from missing or expired state. Actual SQL
and HTTP checks establish implementation behavior within their tested conditions.
Task 1b/3 retain strict SQL/Rust refinement, whole-product composition and qualified
provider/load evidence. No new product proof discharge follows from these checks.
