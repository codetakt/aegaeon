-- Sessions that need to expire or be revoked before old readers serve this namespace.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL row_security = off;

DO $$
BEGIN
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'run the session origin inventory on the selected primary';
    END IF;
END
$$;

SELECT
    s.namespace,
    count(*) FILTER (
        WHERE evidence.origin IS NULL
          AND evidence.original_authentication IS NULL
          AND evidence.claim_release_policy IS NULL
          AND evidence.upstream_logout IS NULL
    ) AS ambiguous_sessions,
    count(*) FILTER (
        WHERE (evidence.origin->>'kind') = 'local'
          AND (
              evidence.local_authentication IS NULL
              OR jsonb_typeof(evidence.local_authentication) <> 'object'
              OR (evidence.local_authentication->>'version') IS DISTINCT FROM '2'
          )
    ) AS unupgraded_local_sessions,
    max(s.expires_at) AS last_expiry
FROM aegaeon.runtime_browser_sessions AS s
CROSS JOIN LATERAL jsonb_to_record(s.payload::jsonb) AS evidence(
    origin jsonb,
    local_authentication jsonb,
    original_authentication jsonb,
    claim_release_policy jsonb,
    upstream_logout jsonb
)
WHERE s.expires_at > statement_timestamp()
  AND (
      (
          evidence.origin IS NULL
          AND evidence.original_authentication IS NULL
          AND evidence.claim_release_policy IS NULL
          AND evidence.upstream_logout IS NULL
      )
      OR (
          (evidence.origin->>'kind') = 'local'
          AND (
              evidence.local_authentication IS NULL
              OR jsonb_typeof(evidence.local_authentication) <> 'object'
              OR (evidence.local_authentication->>'version') IS DISTINCT FROM '2'
          )
      )
  )
GROUP BY s.namespace
ORDER BY s.namespace;

COMMIT;
