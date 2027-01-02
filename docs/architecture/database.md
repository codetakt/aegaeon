# Database retention for WebAuthn registration receipts

Last updated: 2027-01-01

Status: active plan

Owner: Architecture

Audience: operators, maintainers

A successful WebAuthn registration event is also a credential receipt. Keep
it queryable in `aegaeon.audit_events` for the lifetime of the corresponding
unrevoked row in `aegaeon.end_user_webauthn_credentials`. This exception to
age-based deletion applies to the configurable 90-day SaaS default and to
operator-defined retention. An external archive alone cannot serve this lookup.
After revocation the ordinary retention and legal hold rules apply.

## Monthly partition maintenance

1. Stop writers and take a restorable backup. Use the maintenance authority
   in one transaction. Lock the audit parent and affected partition against
   concurrent changes and keep credentials stable until verification completes.
2. Before any `DETACH PARTITION` or `DROP`, inspect the outgoing partition
   and extract complete rows into transaction-local storage. Select
   `event_type = 'auth.local.webauthn.registered.v1'` and `outcome = 'success'`.
   Match unrevoked credentials by environment and factor UUID in `request_id`.
   Verify the end-user target and `data.factor_id`. Preserve both values of
   `discoverable_uv`. Stop on inconsistent or missing evidence.
3. Confirm the default partition is attached. Use transactional
   `DETACH PARTITION` and reinsert the extracted rows through
   `aegaeon.audit_events`, preserving every column including the original
   `id` and `occurred_at`. The uncovered month now routes to
   `aegaeon.audit_events_default`. Never reset the event time or synthesize
   a new receipt. Apply the same exception to cleanup of the default partition.
4. Compare the extracted and restored rows in both directions, including their
   counts and identities. Verify the destination partition and the parent
   lookup for each active credential. Roll back on a mismatch. Commit only
   after verification, then resume writers. Drop the detached table only after
   required archival and verification. Move retained rows into any replacement
   partition transactionally before reattaching that month.

The passwordless lookup requires a matching successful discoverable UV
receipt within five minutes either side of `registered_at`. A missing or
out-of-window receipt prevents passwordless use. This time window bounds
lookup work and never shortens retention. Include the receipts in full
backup and restore comparisons before activating a restored database.

See the [audit policy](../policies/audit-policy.md) and
[operations specification](../specs/management-plane/operations.md).
