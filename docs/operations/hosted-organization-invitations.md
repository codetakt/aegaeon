# Hosted Organization invitations

Last updated: 2026-11-30

Status: active plan

Owner: Engineering

Audience: deployment operators and security reviewers

The first-party browser, its confidential OAuth client and the organization
recipient API are part of Aegaeon. The deployment supplies the HTTPS notification
adapter and its mail provider. Existing custom recipient applications can keep
their own adapter and recipient contract.

## Prepare the installation

1. During the stopped upgrade, follow [Primary database migration](#primary-database-migration)
   and apply the ordinary serving grants. Give the domain's provision operator an organization name to publish.
   The configure operator sets labels for every offered role. The management
   resources, ETags and writer grants are specified in [role policy](../design/organizations/role-policy.md).
2. Create a dedicated PostgreSQL database and a dedicated serving login for the
   BFF. As its separate schema owner run
   `psql -X -v serving_role=HOSTED_LOGIN -f db/hosted-invitations/setup.sql` in
   that database. Use a verified TLS connection for a remote database. Replicas
   of the same Environment must use the same writable primary. The same command
   upgrades a populated installation created by the original setup script.
   It verifies the PostgreSQL 18 flow and cleanup catalogs before adopting them,
   then records the ordered migration file checksums in
   `hosted_invitation.schema_migrations`. Live handles, sealed flows and queued
   revocations keep their original values and deadlines. The serving login
   needs read access to the ledger and a separate owner performs all migrations.
   Apply the same read-only limit to individual ledger columns and to every
   role the serving login can select with `SET ROLE`.

   Keep every issuer replica that serves hosted invitations stopped until both
   databases are ready. You can apply the issuer Atlas migrations first and
   then update the hosted database, or update the hosted database first and
   then apply Atlas to the issuer. The hosted command serializes concurrent
   owners and commits its schema and ledger together. If it is interrupted,
   rerun it against the same primary. If a catalog or checksum is unknown,
   investigate it against the backup and the released migration files before
   restarting. Never edit the ledger to force a replica to start.
3. Register the Environment/domain confidential client through team client
   creation with `hostedInvitationDomainId`. Set the fixed HTTPS callback to
   `{issuer}/organization-invitations/hosted/callback`. The source resource is
   `{issuer}/userinfo` and the code scopes are `openid read offline_access`.
   Configure the sole exchange to `{issuer}/organization-invitations` for
   `organization.invitation.accept` from `read`. Enable explicit consent, DPoP,
   public subject identifiers and retained refresh-family revocation. The issuer
   must be reachable by HTTPS from each server. A deployment with a private CA
   can supply the PEM bundle in `AEGAEON_HOSTED_INVITATION_CA_FILE`. The hosted
   client loads this bundle at startup and reuses its HTTPS client for token
   exchange, invitation operations and revocation. Restart each replica to
   load a rotated CA bundle. Invalid or unreadable bundles prevent startup
   of a replica configured for hosted invitations.
4. On each server, point `AEGAEON_HOSTED_INVITATION_CONFIG_FILE` to the same
   private configuration, readable only by the service account (mode 0600 or
   0400). Supply a fresh random 32-byte flow key in unpadded base64url. Keep the
   OAuth client secret, flow key, issuer signing keys and adapter dispatch
   credential separate. The file has this shape, with placeholder values.

   ```json
   {
     "database_url": "postgresql://HOSTED_LOGIN@db.example/hosted?sslmode=verify-full",
     "key": "FLOW_KEY",
     "clients": {"DOMAIN_UUID": "DEDICATED_OAUTH_CLIENT_SECRET"}
   }
   ```

5. Run a dedicated v2 adapter with its fixed recipient UI at
   `{issuer}/organization-invitations/hosted`. Retain each existing custom
   adapter endpoint and its original destination. Register the domain delivery
   catalog, pinned client registration UUID, encryption key and optional exact
   HTTPS application return destination. Install the matching worker key and
   credential for each enabled route. The selection and upgrade rules are in
   [invitation delivery](../design/organizations/invitation-delivery.md).
6. Before selecting hosted for production issuance, send a first-admin invitation
   and a delegated invitation through the intended adapter and a test mailbox.
   Open the mail links in a real browser. Register or sign in, confirm the
   source and purpose on consent, explicitly request the address check, open the
   second message in the same browser profile, and verify the account, issuer,
   organization UUID and roles before accepting. Check the actual membership,
   the single acceptance event and the new application's authorization. Exercise
   password recovery separately. Record the deployment, generation, browser,
   mail provider, result and delivery times without storing proof-bearing URLs.

A landing GET issues a browser-bound nonce valid for five minutes. Importing
a mail link spends it once across all replicas. The import checks the mail
expiry, and the receipt commits with the flow. After an expired nonce, a
duplicate submission or an interrupted response, reopen the original email.
The new landing can resume the same invitation without allocating a challenge.
A flow-specific resume token cannot import mail. Taking a fresh runtime
generation invalidates predecessor landing tokens. During the stopped upgrade,
also stop replicas running the previous 30-minute landing protocol before
applying hosted migration 003.

After sign-in, the callback gives the matched invitation a new flow handle and
its own authenticated cookie. An already open tab for another invitation keeps
its anonymous handle. If the authenticated cookie is lost, the anonymous
browser binding alone cannot reopen the signed-in flow.

A new browser can start a flow while fewer than 16 flow identities belong to
the invitation and fewer than 10,000 belong to the Environment. An open flow,
a terminal receipt and pending revocations for the same flow count once.
Revocation work continues to count after the flow row expires. Each flow has
two slots for outstanding revocations. If both are occupied, a callback returns
HTTP 503 before redeeming its authorization code. The issuer acknowledgement
or expiry of a queued revocation frees the slot. An already issued grant can
still finish and submit its revocation at either flow limit.

Each Environment can retain 10,000 landing import receipts for five minutes.
Original invitation links can use up to 8,000 of those receipts. One invitation
can use 128 receipts, including at most 64 for its original link. This reserves
space for registration, recovery and recipient challenge mail. A full budget
returns HTTP 503 for the affected import. Signed-in actions do not require an
import receipt. Receipts record the nonce, expiry, Environment, domain,
invitation and whether the link was an original invitation. Expiry removes up
to 128 receipts per batch.

During the stopped upgrade, apply hosted migration 004 before serving traffic.
Existing flows and terminal rows already identify their invitation. Historical
revocations and import receipts with no recorded invitation count against the
Environment total until acknowledged or expired. An import receipt with an
unknown mail purpose also counts against the original-link limit until expiry,
preserving room for follow-up mail. Existing over-limit invitations can finish
while new flow admissions wait for space.

## Primary database migration

Stop all primary database writers, including servers and delivery workers, and
take a recoverable backup. Use the release migration owner and the selected
primary. Keep the BFF database and its separate schema owner out of this step.

On a fresh primary, use the release's normal linear Atlas migration. On an
upgrade, inspect the ledger before applying any SQL. The display revision is
`20261120000000`. A primary already running the hosted candidate may have
applied it. Continue linearly when it is present and verified, or when all
applied versions precede it. A primary that already has a later revision from
the logout or notification changes may be missing the display revision.

For this last case, rehearse the following procedure on a restored copy first.
Keep the release files, the previously deployed migration directory and its
authenticated manifest available throughout the upgrade.

1. Read `version, hash, applied, total, error` from
   `public.atlas_schema_revisions` on the writable primary. Verify a complete
   match of versions and hashes against the previously deployed manifest. Each
   row must be complete (`applied = total > 0`) and free of errors. Compare the
   bytes of every previously deployed SQL file with its counterpart in the
   release. Stop for reconciliation if the history or files differ. Preserve
   the original ledger and the backup.
2. Copy the previously deployed SQL files into a private empty directory and
   add only `20261120000000_organization_display.sql` from the release. Run
   `atlas migrate hash --dir "file://$DISPLAY_UPGRADE_DIR"` there and verify
   that the display revision is the **only** revision in that directory missing
   from the ledger. An earlier applied row's recorded hash can differ from its
   new cumulative Atlas prefix after inserting an older file. Use the original
   manifest when verifying the existing rows.
3. Apply that one version using the deployment's Atlas connection settings.
   For example, from the project root, with the migration owner's connection
   supplied through the existing `local` environment:

   ```sh
   atlas migrate apply 1 --env local --dir "file://$DISPLAY_UPGRADE_DIR" \
     --revisions-schema public --exec-order non-linear
   ```

4. Read the ledger again. The only addition must be the complete display
   revision with its expected hash. All previously recorded versions and
   hashes must match the pre-upgrade record. Resume the ordinary linear
   migration from the complete release directory, apply the serving grants,
   and run the catalog and startup checks before returning traffic. Retain
   both ledger snapshots and the catalog check result with the release record.

### Verified contact for member invitations

Before enabling `verified_contact` issuance, upgrade the serving replicas,
notification workers and snapshot tools that read invitation authority. An
invitation issued by the earlier stage still requires the recipient's mailed
challenge. Both stages use the same database schema for this change.

A rollback must preserve the reader for the **accepted decision** as well as
the invitation. Keep requests for invitations issued with verified-contact
proof, including retries after a lost Join response, on a version that checks
the contact revision and understands the stored receipt. The earlier reader
(`259e84a7a`) understands the issuance flag, but returns HTTP 403 when asked
to confirm a revision-bound decision committed by `272690a19`. The hosted
page reports an unconfirmed outcome. The original membership and acceptance
event remain recorded once. Reconcile that outcome against the organization
membership before inviting the recipient again.

If routing cannot distinguish those invitations, keep the current invitation
handlers serving them during rollback. Resume the earlier handlers only when
the affected pending invitations and resumable decisions have drained or
expired. Restoring a snapshot can reintroduce those records. Use a reader
qualified for the restored schema and receipt format before resuming traffic.

## Operation

The landing page chooses English or Japanese from the browser's language preferences and the
Environment's configured default. A new invitation flow stores its selected language. Subsequent
mail links, sign-in, confirmation and completion reuse it, including on another replica. Flows
created before this setting use English. Update all BFF replicas together before relying on
language continuity across the entire invitation journey.

Serve the landing URL directly, including for signed-out users. A proxy must
preserve the 200 response and its CSP, no-store and no-referrer headers. Exclude
the hosted paths, authorization query strings, cookies, request bodies and
provider mail content from access logs, analytics, caching and tracing.
During an issuer restart or a flow-store outage, the landing page clears the
fragment and asks the recipient to reopen the email link after service returns.
Forward this HTML response to the browser so it can clear the link.
Configure no redirect or tracking wrapper around a proof-bearing mail link.
See the [adapter contract](../design/organizations/notification-adapter-v2.md).

When checking step 6, look up the durable message for the relevant Environment,
invitation and delivery revision in `aegaeon.notification_messages`. Adapter
acceptance records `state=terminal`, `terminal_reason=accepted` and
`last_outcome=accepted`. The invitation's legacy `delivery_outcome` can still
read `uncertain`. Use the provider's delivery event and the actual mailbox to
confirm receipt.

For `organization.identity_requested` and `organization.identity_completed`,
the event's top-level `actor_kind` and `client_id` identify the original
inviter. In `data.authorityBasis`, `originatingPrincipal` records that
principal and `executor.kind` identifies the proof used for the operation.
The request uses `invitation_capability` and completion uses
`recipient_identity_proof`. The later `organization.recipient_challenge_requested`
event identifies the authenticated recipient and client.

An address challenge costs one of five shared slots and can last at most five
minutes. A retry of the same send after a lost response keeps its key. When the
parent access token expires the recipient signs in and consents again before
requesting a replacement. No refresh-token redemption occurs in the BFF.
A different browser can start from the original invitation and explicitly
request its own challenge. Opening an already delivered child link in that
browser cannot establish the original flow.

On a revocation outage, restore issuer connectivity and the dedicated client
credential. Each server processes the durable cleanup queue. An acknowledged
revoke removes the cleanup handle. Issuer family deadlines bound authority even
during outages. Monitor `hosted invitation cleanup unavailable` and the count
and oldest retry time in `hosted_invitation.cleanup`; restrict access to the
encrypted payloads. If the hosted database alone is restored to an earlier point,
stop hosted traffic, select a fresh issuer runtime generation, and restart every
replica with that selection before reopening traffic. Check that a restored
predecessor handle is refused and a new flow can proceed. Rotating the flow key
alone cannot invalidate issuer-side authority. If the backup lost a revocation
handle, its issuer-enforced family deadline is at most 1,800 seconds from the
original flow start, shortened by any earlier expiry. Retrying the restore or
resuming a flow does not extend that deadline.
Successful historical confirmation is limited to the established BFF session
and five minutes. If the BFF could not confirm a response before expiry, check
membership through an independently authorized application.
