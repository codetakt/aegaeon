-- Run this on each selected primary before migrating the legacy notification queue.
-- Include every state. Terminal rows can retain context after ciphertext removal.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL row_security = off;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

DO $primary$
BEGIN
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'inspect notification wire formats on the selected primary';
    END IF;
END
$primary$;

WITH legacy AS (
    SELECT CASE
        WHEN NOT (context ? 'adapter_wire_version')
         AND context->>'purpose' = purpose AND context->>'template' = purpose
         AND jsonb_typeof(context->'template_version') = 'number'
        THEN CASE
            WHEN domain_id IS NOT NULL AND organization_id IS NOT NULL
             AND context->'scope' = jsonb_build_object('kind','organization',
                 'environment_id',environment_id,'domain_id',domain_id,'organization_id',organization_id)
             AND purpose IN ('organization_invitation', 'organization_recipient_challenge',
                             'organization_identity_registration', 'organization_identity_recovery')
             AND context->>'template_version' = '2' THEN 2
            WHEN domain_id IS NULL AND organization_id IS NULL
             AND context->'scope' = jsonb_build_object('kind','environment','environment_id',environment_id)
             AND purpose IN ('contact_verification', 'contact_changed')
             AND context->>'template_version' = '1' THEN 3
        END
    END AS wire_version
    FROM aegaeon.notification_messages
)
SELECT count(*) FILTER (WHERE wire_version = 2) AS organization_v2,
       count(*) FILTER (WHERE wire_version = 3) AS environment_v3,
       count(*) FILTER (WHERE wire_version IS NULL) AS unclassified,
       count(*) FILTER (WHERE wire_version IS NULL) = 0 AS ready
  FROM legacy
\gset
\echo organization_v2=:organization_v2 environment_v3=:environment_v3 unclassified=:unclassified

\if :ready
    COMMIT;
\else
    ROLLBACK;
    DO $refuse$
    BEGIN
        RAISE EXCEPTION 'notification queue contains unclassified legacy records';
    END
    $refuse$;
\endif
