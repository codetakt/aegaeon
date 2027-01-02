# Serving replicas and offline local-authentication trust

Last updated: 2027-01-01

Status: current implementation baseline

Owner: Product / Engineering

Audience: implementers, reviewers, operators

This contract covers the offline trust consumer used by the serving runtime.
It prepares inputs for WebAuthn ceremonies; it does not mount those ceremonies
or activate the management WebAuthn step-up provider.

## Installation data

The same parser and runtime code apply to every installation. Configure these
values through the canonical service inventory, with no environment-name
branches:

| Variable | Contract |
| --- | --- |
| `AEGAEON_LOCAL_AUTH_REPLICA_ID` | A stable, unique serving-replica identity, using 1–128 ASCII letters, digits, dots, underscores or dashes. Keep it across process restarts. |
| `AEGAEON_LOCAL_AUTH_EXPECTED_REPLICA_IDS` | A JSON array containing the complete expected serving inventory, including this replica. All peers use the same inventory; at most 256 distinct identities are accepted. |
| `AEGAEON_LOCAL_AUTH_TRUST_RECEIPT` | An absolute path to a pre-provisioned private persistent receipt, in an existing private directory writable by the service identity. |

Replica IDs and physical receipt locations are identity/storage parameters.
They do not change policy or verification behavior. An absent expected inventory
never establishes agreement. An installation with no serving identity/receipt
can inspect management status but cannot obtain trust-bearing serving inputs.
Hardware trust requirements fail closed when serving trust is unconfigured.

End-user RP boundaries and the installation's RC-8 SHA-1 confirmation are
checked by the same validator at API activation and actual runtime startup.
The running monitor also checks those conditions. Configuration changes use the
existing graceful restart path and pass the startup checks again; a saved
policy does not bypass an installation change.

## Explicit receipt genesis and storage boundary

Provision a receipt only for a genuinely new replica identity, as an explicit
operator action. First create its private directory with the service's owner
and mode `0700`, then use the versioned CLI:

```sh
python3 scripts/operations/provision_local_auth_trust_receipt.py \
  --receipt /var/lib/aegaeon/local-auth-trust/receipt.json \
  --replica-id serving-a \
  --initialize-new-identity
```

The CLI creates a mode `0600` file exclusively and synchronizes the file and
directory. It refuses an existing file or symlink. It never resets, repairs or
automatically initializes a missing receipt at runtime. A separate writer lock
prevents two local processes from owning the same receipt concurrently.

The receipt must have a **different rollback lifecycle from the database**.
Retain it across process restarts and database restores. Exclude it from the
procedure that restores the database to an older point. Never restore the
receipt alongside the database, replace it with an empty file, reuse an old
identity after losing its receipt, or use the genesis CLI as a recovery reset.
Missing, malformed, identity-mismatched or unexpectedly changed live receipts
fail closed. Integrity and rollback protection after restart rely on the trusted
independent-storage contract.
Recovery requires an operator-reviewed requalification of the identity and
current trust state, rather than an automatic lower-watermark bootstrap.

This is an explicit trusted local-storage and operator contract, not proof of
nonrollback storage. A database-only high-water row cannot detect a whole
rollback of that database. If both the database and its independent receipt are
rolled back, or the trusted operator resets the receipt, the guarantee does not
hold. Storage/provider qualification and restore rehearsals remain separate.

## Persisted CRL refresh contract

Every accepted v2 CRL requires a nonnegative `crlNumber`, encoded as a canonical
DER INTEGER with at most 20 content octets. Storage normalizes it to a fixed
20-byte representation for comparison; the API returns `crlNumber` as a decimal
string to preserve its full range. For each Environment, purpose and issuer,
refresh requires a strictly greater number and a nondecreasing `thisUpdate`.
Superseding or retiring active material does not erase the durable high-water
mark.

The supplied issuer chain is retained with the CRL: at most six certificates,
each containing 1–16384 DER bytes. Reload and replica synchronization
reauthenticate signatures, stored metadata and the issuer path against current
anchors, including authoritative parent-CRL coverage for intermediate CAs.
Unknown critical certificate, CRL and CRL-entry extensions are rejected.
A structurally valid or previously accepted stored blob is insufficient for
current trust.

## Startup, synchronization and trust consumption

A configured replica reads a single consistent database bundle, reauthenticates
its stored signatures, issuer chains, fields and MDS serial/digest bindings, and
checks the current active policy's hardware pins. It compares the bundle with
both durable database observation high-water marks and the independent receipt.

The retained MDS maximum and the active MDS maximum are compared separately.
Staging advances the retained maximum, and serials are unique within an
Environment. Activating a staged snapshot compares its serial with the current
active serial; staging a newer snapshot does not make the existing active
snapshot a rollback or prevent the staged snapshot's own activation. The receipt also
retains trust revision/fingerprint, active-serial digest bindings and CRL-number
high-water marks for previously seen issuers, including retired material. A
lower generation or a conflicting equal-generation artifact is rejected.

After verification each replica advances its receipt and records its own
observation. It publishes a cache entry only when every expected replica
reports the same revision, trust fingerprint, MDS serial and digest, and
CRL set digest within the freshness window. A pending peer leaves the local
positive observation available for convergence. Failed synchronization
evicts cached trust. Invalid evidence also marks the local observation
unsuccessful when the database is available.

For required hardware trust, transient database failures, pending peers
and expired or missing material close authentication and readiness. The
monitor retries in place. Liveness and the authorized management API remain
available for recovery. Integrity, receipt, rollback and pin errors still
reject startup or request a graceful restart. Optional trust failures block
trust-dependent inputs while unrelated sign-ins remain available.

To repair simultaneous expirations, upload fresh signed CRLs in issuer
order, starting with the MDS chain and parents. Refresh stale MDS metadata
once its signing chain is current. This restores roots needed to verify
dependent attestation lists. Each repair requires a signed, monotone
successor. Keep configured pins valid throughout. A successful
individual upload does not establish readiness. Policy activation still
requires complete trust and serving also requires fresh peer agreement.

Retirement checks issuer and signature dependencies independently
of freshness so an expired root can be removed during an outage. By default
an orphaned CRL, or an active or pending MDS snapshot that needs the signing
anchor, causes HTTP 409 `trust_anchor_in_use`. Unrelated stale inputs do
not establish a dependency. With strong step-up, `retireDependentCrls: true`
also supersedes dependent CRLs of either purpose in the retirement transaction.
An active or staged signing dependency always prevents MDS anchor retirement.
Issuer number and thisUpdate high-water marks survive. Active hardware pins
and readiness must still hold or the entire transaction rolls back.

A blocked or removed model or a vendor root change can leave an attestation
CRL without a path to any eligible model root or active configured anchor.
After structural and metadata checks, a conclusively unreachable CRL stays in
the inventory and rollback history. Replicas exclude it from trust, issuer
validation, expiry deadlines and pin matches. Any remaining path or uncertain
linkage requires full verification. Both direct and staged MDS activation
validate the resulting bundle before commit, even when hardware is optional.
During the recovery sequence above, expired attestation lists can remain
pending while a stale MDS snapshot is replaced. The service revalidates
the current subset and refuses serving trust until full validation passes.

If `hardware.crlDigests` explicitly pins an excluded CRL, a hardware-required
environment fails closed with `HardwarePinMismatch`. Recover by updating the
configuration to remove the stale pin or providing a valid, reachable CRL
and updating the pin to its digest. All other required inputs must be valid.

For configured serving trust, the runtime monitor uses a maximum scheduled
polling interval of 15 seconds. This scheduling policy is not a real-time
execution guarantee. Metadata cache entries have a 30-second monotonic lease,
bounded by material expiry and the oldest agreeing observation.
Getters reject expired entries and clock rollback. The agreement endpoint
also requires the complete expected inventory and observations younger than
90 seconds. Historical observations from retired replicas do not count.
Expired material cannot establish healthy agreement.

`AppState::local_auth_trust_inputs` performs a fresh database synchronization
for each trust-bearing consumer. Its owned result rechecks the lease, current
time and signatures inside a borrow-bound callback:

- `with_verified_hardware_trust` requires an authenticated MDS `Snapshot`.
  `with_verified_trust` retains that hardware-only contract for existing callers.
- `with_verified_attestation_trust` accepts an optional MDS snapshot, allowing
  ordinary WebAuthn validation with custom attestation anchors and offline CRLs
  alone. Only models with effective reports and no effective blocking status
  contribute roots at snapshot verification. Revocation, verification bypass,
  attestation-key compromise and remote or physical user-key compromise are
  excluded from both general attestation and CRL trust. Independent custom
  pins and roots also supplied by eligible models retain their own scope.

Temporary borrowed trust cannot escape the callback. Holding an old owned object
does not bypass expiration or a requested runtime restart. These inputs do not
replace challenge consumption, current credential/policy checks, provider
qualification or live ceremony verification.

When renewing an intermediate CA's CRL, each issuer-chain hop requires a current
CRL signed by that hop's parent. An unrelated intermediate's expired CRL cannot
block renewal. Serving still requires verification of the complete active
bundle, so renewing only one of two expired CRLs does not restore trust.
