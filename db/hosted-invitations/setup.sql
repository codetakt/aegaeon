-- Run as the dedicated owner while all hosted replicas are stopped. Run again
-- after interruption. Each revision is SHA-256 over the exact migration file.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '30s';
SELECT pg_advisory_xact_lock(1752134516, 1718382455);

SELECT to_regnamespace('hosted_invitation') IS NULL AS fresh \gset
\if :fresh
    \ir migrations/001_flows.sql
\endif

LOCK TABLE hosted_invitation.flow, hosted_invitation.cleanup IN SHARE MODE;
\ir verify-catalog.sql
CREATE TEMP TABLE expected_hosted_revisions (version integer PRIMARY KEY, checksum bytea NOT NULL) ON COMMIT DROP;
INSERT INTO pg_temp.expected_hosted_revisions VALUES
    (1, decode('84e34ae12cb70d4a12c546af64e82fc81ecbf19b7ae3352a422befeb081ef530', 'hex')),
    (2, decode('256afbfad20b0be70a5e27543ccaafe4f0826c60d9c31369c200bacff5b9d4a6', 'hex')),
    (3, decode('26a4d9519d21b036141f88a9d08d50c0746b65c78123db51d30c1739cefaa651', 'hex')),
    (4, decode('06e62bb9df4bab98fde2d27c214f8989be95d8335121ab94c59e15caf6584bbc', 'hex'));

SELECT to_regclass('hosted_invitation.schema_migrations') IS NULL AS adopt \gset
\if :adopt
    \ir migrations/002_version_ledger.sql
    INSERT INTO hosted_invitation.schema_migrations SELECT version, checksum FROM pg_temp.expected_hosted_revisions WHERE version <= 2;
\endif
LOCK TABLE hosted_invitation.schema_migrations IN SHARE MODE;
SELECT to_regclass('hosted_invitation.landing_import') IS NULL AS add_import_receipts \gset
\if :add_import_receipts
    DO $baseline$
    BEGIN
        IF EXISTS (
            SELECT 1 FROM (SELECT * FROM pg_temp.expected_hosted_revisions WHERE version <= 2) e
            FULL JOIN hosted_invitation.schema_migrations m USING (version)
            WHERE e.checksum IS DISTINCT FROM m.checksum
        ) THEN
            RAISE EXCEPTION 'unsupported hosted invitation migration history';
        END IF;
    END
    $baseline$;
    \ir migrations/003_landing_imports.sql
    INSERT INTO hosted_invitation.schema_migrations SELECT version, checksum FROM pg_temp.expected_hosted_revisions WHERE version = 3;
\endif
SELECT to_regclass('hosted_invitation.cleanup_scope') IS NULL AS add_cleanup_scope \gset
\if :add_cleanup_scope
    DO $predecessor$
    BEGIN
        IF EXISTS (
            SELECT 1 FROM (SELECT * FROM pg_temp.expected_hosted_revisions WHERE version <= 3) e
            FULL JOIN hosted_invitation.schema_migrations m USING (version)
            WHERE e.checksum IS DISTINCT FROM m.checksum
        ) THEN
            RAISE EXCEPTION 'unsupported hosted invitation migration history';
        END IF;
    END
    $predecessor$;
    \ir migrations/004_cleanup_scope.sql
    INSERT INTO hosted_invitation.schema_migrations SELECT version, checksum FROM pg_temp.expected_hosted_revisions WHERE version = 4;
\endif
\ir verify-catalog.sql
DO $history$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_temp.expected_hosted_revisions e FULL JOIN hosted_invitation.schema_migrations m USING (version)
        WHERE e.checksum IS DISTINCT FROM m.checksum
    ) THEN
        RAISE EXCEPTION 'unsupported hosted invitation migration history';
    END IF;
END
$history$;
GRANT USAGE ON SCHEMA hosted_invitation TO :"serving_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON hosted_invitation.flow, hosted_invitation.cleanup TO :"serving_role";
GRANT SELECT, INSERT, DELETE ON hosted_invitation.landing_import TO :"serving_role";
GRANT SELECT, INSERT ON hosted_invitation.cleanup_scope TO :"serving_role";
REVOKE ALL ON hosted_invitation.schema_migrations FROM :"serving_role";
GRANT SELECT ON hosted_invitation.schema_migrations TO :"serving_role";
COMMIT;
