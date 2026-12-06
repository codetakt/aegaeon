-- Run with psql on the selected primary after draining the legacy writers.
-- Use psql's normal autocommit so each scrub batch releases its row locks.
\set ON_ERROR_STOP on
SET search_path TO pg_catalog;

BEGIN;
SET LOCAL lock_timeout = '1s';
LOCK TABLE aegaeon.logout_confirmations IN ACCESS EXCLUSIVE MODE;
DO $fence$
DECLARE
    installed text;
BEGIN
    SELECT pg_get_expr(conbin, conrelid) INTO installed
      FROM pg_constraint
     WHERE conrelid = 'aegaeon.logout_confirmations'::regclass
       AND conname = 'logout_confirmations_sealed_only' AND contype = 'c';
    IF installed IS NULL THEN
        ALTER TABLE aegaeon.logout_confirmations
            ADD CONSTRAINT logout_confirmations_sealed_only
            CHECK (request_snapshot IS NULL AND verified_continuation IS NOT NULL) NOT VALID;
    ELSIF installed <> '((request_snapshot IS NULL) AND (verified_continuation IS NOT NULL))' THEN
        RAISE EXCEPTION 'unexpected logout confirmation storage constraint';
    END IF;
END
$fence$;
COMMIT;

DO $scrub$
DECLARE
    last_id uuid := '00000000-0000-0000-0000-000000000000';
BEGIN
    LOOP
        WITH batch AS (
            SELECT id FROM aegaeon.logout_confirmations
             WHERE id >= last_id AND request_snapshot IS NOT NULL
             ORDER BY id
             LIMIT 128 FOR UPDATE SKIP LOCKED
        ), scrubbed AS (
            UPDATE aegaeon.logout_confirmations AS confirmation
               SET request_snapshot = NULL, verified_continuation = decode('00', 'hex'),
                   session_sha256 = NULL, subject = NULL
              FROM batch WHERE confirmation.id = batch.id
            RETURNING confirmation.id
        )
        SELECT id INTO last_id FROM scrubbed ORDER BY id DESC LIMIT 1;
        IF last_id IS NULL THEN
            IF EXISTS (SELECT FROM aegaeon.logout_confirmations WHERE request_snapshot IS NOT NULL) THEN
                RAISE EXCEPTION 'legacy logout confirmations are locked; retry finalization';
            END IF;
            EXIT;
        END IF;
        COMMIT;
    END LOOP;
END
$scrub$;

BEGIN;
SET LOCAL lock_timeout = '1s';
ALTER TABLE aegaeon.logout_confirmations
    VALIDATE CONSTRAINT logout_confirmations_representation,
    VALIDATE CONSTRAINT logout_confirmations_sealed_only;
COMMIT;
