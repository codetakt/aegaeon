-- Supply the Environment UUID with psql -v environment_id=...
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL row_security = off;

DO $$
BEGIN
    IF pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'inspect the Environment notification queue on the selected primary';
    END IF;
END
$$;

SELECT e.id AS environment_id,
       q.pending, q.leased, q.terminal,
       c.public_active_messages, c.public_retained_messages
FROM aegaeon.environments AS e
CROSS JOIN LATERAL (
    SELECT count(*) FILTER (WHERE m.state = 'pending') AS pending,
           count(*) FILTER (WHERE m.state = 'leased') AS leased,
           count(*) FILTER (WHERE m.state = 'terminal') AS terminal
    FROM aegaeon.notification_messages AS m
    WHERE m.environment_id = e.id AND m.domain_id IS NULL
) AS q
LEFT JOIN aegaeon.notification_queue_capacity AS c ON c.environment_id = e.id
WHERE e.id = :'environment_id'::uuid;

COMMIT;
