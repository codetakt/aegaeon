# Durable notification delivery

Last updated: 2026-12-07

Status: current implementation baseline

Owner: Engineering

Audience: implementers and operators

This extends the invitation delivery contract
for explicitly configured durable delivery; it does not qualify a mail provider
or complete account recovery or public registration.

## Message and attempt identity

A business transaction creates one logical message, one purpose-bound proof and
one encrypted outbox row together with its ordinary audit event. Its random
message UUID, exact payload, recipient, purpose, template version, authority and
contact revisions, original deadline and runtime generation remain fixed.
Retries use that message UUID as the adapter idempotency key and never regenerate
the proof. An explicit authorized resend creates a different logical message and
retires the preceding proof and pending message in the same transaction.

Each claim has a distinct attempt UUID and monotonically increasing fencing
number. PostgreSQL selects bounded batches with `FOR UPDATE SKIP LOCKED`, finite
leases and a finite total attempt count. Claiming is bookkeeping, not permission
to send. After a known successful claim commit, a purpose handler obtains its
normal authority locks and rechecks current issuer, account, Organization,
membership or grant ancestry, contact, configuration, deadline, runtime
generation and the exact live attempt. Only then may the worker decrypt and
send. No database transaction spans HTTP. Revocation after send admission cannot
recall an in-flight request; the recipient action still requires current
authority.

Completion changes only the exact current attempt while its lease is live.
An expired owner cannot acknowledge a newer attempt or revive retired work.
Lost replies, timeouts, process loss and lease expiry retain an uncertain
transport observation. Exhaustion and expiry remain separate terminal reasons;
they never assert that an uncertain request was not delivered.

A definite current-authority refusal completes the unadmitted attempt as
`not_admitted` and retires its message as `authority_changed`, clearing ciphertext
and releasing active capacity in the same transaction. Earlier uncertain transport
observations remain unchanged. The worker continues the batch without sending
HTTP or reporting this expected refusal as unavailable. Database/supplier errors,
failed commits and unknown results retain the finite lease/retry path instead.

## Custody and transport

The existing internal notification JWE profile seals the full secret payload
with an explicitly selected public key and exact authenticated context. Producer
configuration contains public SPKI, fingerprint, version, scope and bounded
validity only. Worker private PKCS#8 bytes are separately provisioned and erased
on drop. A small exact-version key ring can open retained ciphertext under its
original context. Send admission also requires the current delivery configuration
revision. Changing the configured public key fences preceding messages; explicitly
reissue still-authorized work under the new configuration. Retain old private keys
only for the declared recovery window. Retiring a required key prevents decryption.
Automatic wrapping-key replacement is not implemented.

The [version 2 adapter contract](notification-adapter-v2.md) defines a fixed schema
and template, exact destination,
message UUID, expiry and purpose payload. Its documented deduplication window
must cover the message retry lifetime. Aegaeon cannot promise exactly-once
delivery if the adapter lacks durable deduplication. HTTP 204 with an empty body
means adapter acceptance, not inbox delivery.

The configured HTTPS origin and actual connection address remain checked with
the existing non-routable DNS resolver, certificate validation, disabled proxies
and redirects, and bounded request, response and time budgets. Only configured
origins are eligible; message contents never select an endpoint. Retry-After is
a lower bound, combined with persisted bounded jitter, the attempt limit and
the original expiry. Provider bodies, addresses, proofs, credentials and private
keys are excluded from operational logs.

## Lifecycle and upgrade

The selected runtime generation fences new claims and every send admission.
Before restoring a database, stop the workers, disable supervisor restarts and
block the old workers' access to the restored database before selecting a new
generation. If the adapter spool was also restored, complete the
[spool reconciliation](../../../examples/notification-adapter/README.md#restoring-an-older-spool)
before resuming delivery.
Old-generation actionable messages cannot be delivered or accepted.

Pending and leased messages consume a separate bounded queue allowance. Retiring
work frees active capacity without deleting audit facts or changing authority
receipt retention. Expired payload ciphertext is removed while bounded minimal
delivery facts remain available for diagnosis. Restrictive operations do not
depend on acquiring new delivery capacity.

Each Environment admits up to 10,000 active and 100,000 retained messages.
Public registration and recovery share an allowance of 2,000 active and
20,000 retained messages within those totals. The producer sets the purpose
from the authorized operation. Only authenticated contact verification and its
change notices use the two reserved Environment purposes, `contact_verification`
and `contact_changed`. A public operation keeps its public purpose on follow-up
mail, even when it uses a similar template. Domain messages and authenticated
contact changes may use any remaining physical capacity. Terminal rows count
toward the public retained limit until normal collection. The same capacity row
tracks physical and public occupancy. Enqueue reserves both in one conditional
update. Terminalization releases the active slot and collection releases the
retained slot in the transaction that changes the message. The migration checks
physical occupancy against stored messages and initializes the public counts
while producers and workers are stopped.

Before upgrading the notification wire format, run the
[legacy wire-format inventory](../../../scripts/operations/inventory-notification-wire-formats.sql)
with `psql -X -f` on each selected primary after draining its writers. It counts
Organization invitation v2 and Environment contact v3 rows across all queue
states. An unclassified row stops the inventory with a nonzero exit. Investigate
its original producer and template contract before migrating. The report contains
counts only.

For migration `20261208050000_notification_wire_formats`, disable automatic
restarts of the server, notification worker and reissue process. Stop new
production and reissues, drain in-flight transactions and deliveries, and
confirm that the old processes have disconnected from the selected primary.
Apply Atlas and run the inventory again. The migration assigns version 2 to
the four known Organization notification contracts and version 3 to the two
known Environment contact contracts. It preserves ciphertext, expiry,
delivery attempts, receipts and the shared queue limits. If classification
fails, Atlas rolls back the transaction. Reconcile the unclassified records
before retrying.

Start the matching server and workers with legacy output. Verify that both
existing routes can deliver a retained notification using the original keys,
route credentials and runtime generation. The forward schema reserves version
4 for a later producer. The delivery worker claims versions 2 and 3. A
predecessor server, worker or reissue binary refuses the forward catalog at
startup, including with an empty queue. For a return to an older catalog, use
the [coordinated restore procedure](restore-runbook.md) and reconcile delivery
receipts before reopening the routes.

Drain and stop all affected servers and workers for the migration and runtime
grants. Resume them after the catalog and grant checks succeed. Additive
migrations preserve populated installations. Existing hash-only
invitation records have no recoverable plaintext proof. While their channel is
legacy, its one-shot interface remains available. Enabling channel encryption
disables that interface and does not synthesize pending ciphertext. Explicitly
reissue eligible legacy work to create a durable message and invalidate the old
proof. Durable retries never call the legacy proof-rotation function.

## Explicit reissue

The separate `aegaeon-notification-reissue` command requires the independently
selected Environment runtime and the current private delivery credential. It is
an operator-controlled service action; the initiating invitation principal and
the service executor are both retained in its audit provenance. Current inviter,
recipient or identity-policy authority is checked again. A delivery credential
cannot extend that authority, select another recipient or extend the original
expiry. The existing five-proof limit and 60-second interval still apply.

Supply `--key-file`, `--domain-id`, `--invitation-id`,
`--expected-delivery-revision` and a fresh `--operation-id` UUID. For a child
purpose, supply either `--challenge-id` or `--identity-request-id`. The command
atomically replaces the proof, retires the predecessor's encrypted payload,
queues a different message UUID and records its audit/idempotency receipt. It
sends no HTTP itself. The ordinary worker handles the new message.

Keep the operation UUID and exact command arguments when reconciling an uncertain
result. Operation UUIDs are unique across all principals and domains within an
Environment. A transaction lock serializes the operation, and a unique database
index enforces that namespace independently of the invitation's original actor.
Repeating the arguments returns the recorded result while the purpose remains
authorized; changing them with the same operation UUID is refused. Output contains
only the new message UUID, proof revision and original expiry. Authorization
receipts remain separate from transport-record retention. A restored generation
requires new issuance under the selected authority when the original purpose's
generation no longer applies.

## Worker operation and observations

Configure the selected Environment runtime with
`AEGAEON_ORGANIZATION_RUNTIME_CONFIG` and `AEGAEON_RUNTIME_ISSUER_HOST`, using the
same version 2 runtime profile and restricted database credential as the serving
runtime. Configure an HTTPS delivery channel and its public `encryption` key
before issuing durable work. The private worker key file is separate from the
server's public configuration. Its version 1 JSON document contains `credential`
and one to sixteen `keys`; each key declares `version`, `deployment_id`, explicit
Environment/Domain/Organization `scope`, `not_before`, `seal_until`, `open_until`,
canonical base64url `spki_sha256` and private DER PKCS#8 `pkcs8`. Load it from an
absolute owner-only regular file with no final symlink or hard links. Key version,
scope, deployment and fingerprint must match the public configuration.
Before recording a domain lease or spending an attempt, the worker presents
the route credential digest and the public metadata of the private keys it
currently holds. A key must cover the queued version, domain, any narrower
organization binding, and the message deadline. Its fingerprint must match the
key recorded in the queued envelope. For the current version it must also match
the configured route. Other workers leave the message available to a worker
with the required key.
Run a worker for each distinct route credential. A worker missing the queued
key skips that message. If the entire pool lacks the key, the message stays
pending until an eligible worker claims it or it expires. Check key coverage
when the queue grows despite healthy idle cycles.

Before rotating the configured public key, provision the new private key on
the workers and drain pending deliveries under the old configuration. Activating
the new public key changes the delivery configuration revision. A worker with the
old private key can still claim an old message, but send admission ends it with
`authority_changed` before contacting the adapter. If the queue could not drain
before rotation, [explicitly reissue](#explicit-reissue) each still-eligible
delivery under the new configuration. Retain older private keys for the declared
recovery window.

### Preparing the worker RSA private key

The `pkcs8` field contains the unencrypted PKCS#8 DER wrapper around an RSA
private key, encoded as canonical unpadded base64url. Raw PKCS#1 RSA DER and
PEM text are rejected. In a new owner-only directory, generate a key and
explicitly select the PKCS#8 output format:

```sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out delivery.pem
openssl pkcs8 -topk8 -nocrypt -inform PEM -in delivery.pem -outform DER -out delivery.pk8
```

For an existing raw RSA DER key, use `-inform DER -in existing-rsa.der` in the
second command. Encode the DER into a private file for the secret store:

```sh
python3 -c 'import base64, pathlib; print(base64.urlsafe_b64encode(pathlib.Path("delivery.pk8").read_bytes()).decode().rstrip("="), end="")' > delivery.pkcs8.b64url
```

A startup refusal names only the failing check. `rsa_pkcs8` identifies an
unsupported RSA key or DER container, `key_base64url` the private-key encoding,
and `spki_sha256` the public fingerprint format or pin mismatch. `key_file`
covers path, access, file type, permissions and size. `key_document`,
`credential`, `key_scope` and `key_metadata` cover the remaining file checks.

### Contact mail for an Environment with no domains

Select the Environment and its active PostgreSQL generation through the absolute
`AEGAEON_ORGANIZATION_RUNTIME_CONFIG` path. Configure the authenticated
`contactVerification` purpose and its shared `environmentNotificationDelivery`
route in the active Environment configuration. Public signup and recovery can
remain disabled. Put the HTTPS endpoint, transport credential digest and pinned
public encryption key in the route. Supply the matching credential and the
Environment-scoped private key in the worker's owner-only key file.

Start a reference adapter with the issuer and `--environment-id` for this
Environment. Configure its TLS trust and the matching transport credential.
Run the delivery worker with the selected issuer host and key file. A contact
verification sends a code to the proposed address. Completing that verification
sends a security notice. An idle worker with pending work warrants checking
the selected generation, route credential, scope, and key validity window.

### Rolling out or rolling back Environment delivery

Keep Environment message producers disabled during the schema upgrade. Stop
writers that use the old schema, including the old notification workers. After
the migration, start the matching server, workers and outbox maintenance
processes and resume domain delivery. Pin the compatible worker version for
restart and scale-out before enabling Environment producers.

The queue inspection below establishes whether Environment deliveries have
drained. Record the Aegaeon release or commit of each server and notification
worker package, including any rollback package. Compare the migration version
and checksum expected by each package with the migration history on the
primary. In the packaged tests for #470, the server at `a1b4d484b` restarted
after
`20261204010000_verified_contact_recovery`. The pre-migration servers at
`15a363da3` and `db77f1e1b` both exited with status 78 on the upgraded primary.
The pre-migration worker also refused startup with an empty Environment queue.
Keep schema-compatible server and worker packages for restarts and scale-out.
To return to the pre-migration packages, stop writes and use the [coordinated restore procedure](restore-runbook.md) with
a recovery point before the migration. Verify the restored schema against the
rollback package and activate a fresh runtime generation before reopening
traffic. The restored stores lose writes committed after the chosen point.
Previously delivered email remains in recipients’ mailboxes.

The forward migration preserves pending delegated Organization invitations and
their original deadlines. After signing in again, the recipient can use the
original invitation email while it is still valid. If its domain-scoped
message is still queued at cutover, a schema-compatible worker can deliver it
with the original route and opening key. A restore before an
acceptance also removes the membership and acceptance event created after the
recovery point. An invitation already issued at that point returns to its
then-current state and keeps its original expiry.

Before rolling back, stop new Environment enqueues and wait for producer
transactions already in flight. Keep the compatible delivery route, workers
and keys available to finish queued work. On the primary database, run the
[queue inspection query](../../../scripts/operations/inspect_environment_notification_queue.sql)
for each affected Environment.

```sh
psql -X -v ON_ERROR_STOP=1 -v environment_id="$ENVIRONMENT_ID" \
  -f scripts/operations/inspect_environment_notification_queue.sql
```

The query opens a read-only transaction on the selected primary and refuses a
standby or a row-security policy that would filter the counts. It counts
Environment-scoped messages across all generations. A
positive `pending` or `leased` count requires compatible workers to continue
delivery or normal retirement. This includes a lease held by a stopped worker.
Keep its original expiry, retry schedule and attempt history. Once both counts
reach zero, `terminal` shows the rows still awaiting normal collection. Keep
compatible maintenance until collection completes if the older version cannot
account for those rows. Domain messages keep their own delivery path.

The two public counters include only the public partition. Contact verification
and contact-change notices also appear in the queue counts. An unknown
Environment produces no result row. An Environment without a capacity record
has null counters. Check the Environment ID and investigate any missing
capacity record for a nonempty queue before handing it over. Repeat the query
after draining and before switching versions, with producers still stopped.

### Checking keys before activation or rotation

1. List every delivery domain served by a given credential and every worker
   that can claim with it, including standby replicas. For each domain use the
   intended public delivery configuration and its Environment and domain IDs.
2. On **each** worker, compare the domain's public `encryption` settings with
   one entry in the private file's `keys[]`. Compare `version` to the entry's
   `version` (the outer file version is the format version), `spkiSha256` to
   `spki_sha256`, and `deploymentId` to `deployment_id`. The pin is unpadded
   base64url SHA-256 of the DER public SPKI. Check `scope.kind = domain` and
   both scope IDs against the selected domain. Match `notBefore`, `sealUntil`
   and `openUntil` to their snake_case counterparts. Check on the worker or
   inside its secret store and record only public key metadata and coverage.
   Keep `pkcs8` and the delivery credential out of shell arguments and logs.
3. Keep the pool stopped if any worker lacks a required entry, its pin differs
   or the key is outside its intended validity window. Complete distribution
   before enabling issuance or restarting the pool. At load time the worker
   derives the public pin from each private key and checks it against the file.
   The inventory comparison supplies the separate check for domain coverage.

### Running and observing workers

Lease and proof deadlines use worker wall-clock seconds. Maintain synchronized
clocks and the documented [runtime-generation clock bounds](runtime-generation.md)
on old workers, replacement workers and the database. Clock faults are not detected
or repaired by the notification queue; skew may expire a lease early and permit a
duplicate transport attempt. Fencing still prevents an old owner from completing a
replacement attempt, and proof use independently checks current authority.

Run `aegaeon-notification-worker --key-file /run/credentials/notification-keys`
under a supervisor. Add `--once` to finish when idle or after at most sixteen
claims. Each process polls once per second and processes one claim at a time.
SIGINT/SIGTERM requests finish the current bounded cycle before closing owned
connections. A configuration or generation change requires an explicit restart.
Use the [adapter example](../../../examples/notification-adapter/README.md) or an
implementation of the same versioned acceptance contract.

Operational events use fixed names and bounded values. A
`notification_attempt_claimed` event follows a confirmed claim commit and contains
only attempt ordinal and whether an expired lease was recovered.
`notification_transport_observed` records an HTTP outcome; it does not imply a
successful completion commit. `notification_cycle_completed` records that
commit's outcome (including `not_admitted`) and retry status (including
`authority_changed`), retirement counts by expiry/exhaustion/generation,
collection count, pending/leased backlog and
oldest age in seconds. Backlog is an observation from before the cycle's claim,
so concurrent workers and later completion may already have changed it. Idle
observations appear every thirty polling cycles; activity produces an observation
immediately. An incomplete cycle logs `unavailable` and a fixed processing-stage
name; it never logs the source error.

Collect these structured events into bounded counter/gauge series. Keep process
restart identity in the collector's deployment metadata, never in message labels.
Alert on missing observations, growing oldest age, repeated unavailable outcomes,
retry exhaustion and recovered leases. Claim, transport and committed-completion
counts intentionally describe different events; process loss can separate them.
No event contains message UUIDs, addresses, URLs, proofs, credentials or key bytes.

### Stopping a pool during an outage

Five attempts include the initial claim. Without a longer `Retry-After`, four
scheduled waits starting at 60, 120, 240 and 480 seconds total 15–29 minutes
with jitter. A message already partway through this budget or near expiry can
have much less time left. [Issue #365](https://github.com/codetakt/aegaeon/issues/365)
tracks the retry policy for unattended outages.

1. Use the deployment's monitoring to evaluate each credential-sharing worker
   pool at least once a minute. As initial stop thresholds, trigger on **one**
   `notification_cycle_refused` with `stage=open`, a confirmed adapter outage,
   or **two** `notification_cycle_completed` events with `outcome=retryable` or
   `outcome=uncertain` within five minutes. An open-stage failure warrants a
   key check even if the adapter saw no HTTP request. Connect the alert to the
   supervisor's stop action for unattended periods and notify the operator.
2. Suspend restarts and scheduled one-shot launches, send SIGTERM to every
   affected worker and wait for the supervisor to report that all have exited.
   A bounded cycle already in flight may finish. Stopping prevents further
   claims by the drained pool. Attempts already consumed stay consumed, and
   the original expiry continues to run.
3. Resolve the fault, verify the keys on every replica and confirm adapter
   readiness and deduplication continuity. Start one worker. If work is
   pending, confirm a successful completion before scaling back up. For an
   empty queue, confirm healthy idle observations and monitor the first new
   delivery when it arrives. For exhausted messages, check eligibility
   per target and use [explicit reissue](#explicit-reissue) within its limits.

One-batch and supervised continuous workers use the same admission and attempt
state machine, bounded concurrency and graceful cancellation. Purpose handlers
for contact verification, account recovery and public registration own their
identity and proof contracts independently. Enabling delivery does not enable
any of those flows or grant Organization membership.
