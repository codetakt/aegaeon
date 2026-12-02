-- Run with search_path=pg_catalog. The owner and serving binary use the same
-- PG18 catalog projection. Never inspect or fingerprint encrypted flow data.
DO $catalog$
DECLARE
    fingerprint text;
    expected text;
BEGIN
    WITH relations AS (
        SELECT c.* FROM pg_class c
        WHERE c.relnamespace = 'hosted_invitation'::regnamespace
    ), objects(kind, relation, name, definition) AS (
        SELECT 'relation', c.relname::text, '', jsonb_build_array(c.relkind, c.relpersistence,
            c.relrowsecurity, c.relforcerowsecurity, c.relispartition, c.relhassubclass,
            c.relreplident, c.reloptions)
        FROM relations c
        UNION ALL
        SELECT 'column', c.relname, a.attname, jsonb_build_array(a.attnum,
            format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attidentity, a.attgenerated,
            a.attinhcount, a.attcollation::regcollation::text, pg_get_expr(d.adbin, d.adrelid))
        FROM relations c JOIN pg_attribute a ON a.attrelid = c.oid
        LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
        WHERE c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
        UNION ALL
        SELECT 'constraint', c.relname, k.conname, jsonb_build_array(pg_get_constraintdef(k.oid),
            k.convalidated, k.conenforced)
        FROM relations c JOIN pg_constraint k ON k.conrelid = c.oid
        UNION ALL
        SELECT 'index', c.relname, i.relname, jsonb_build_array(pg_get_indexdef(i.oid),
            ix.indisvalid, ix.indisready, ix.indislive)
        FROM relations c JOIN pg_index ix ON ix.indrelid = c.oid JOIN pg_class i ON i.oid = ix.indexrelid
        UNION ALL
        SELECT 'trigger', c.relname, t.tgname, jsonb_build_array(pg_get_triggerdef(t.oid), t.tgenabled)
        FROM relations c JOIN pg_trigger t ON t.tgrelid = c.oid WHERE NOT t.tgisinternal
        UNION ALL
        SELECT 'rule', c.relname, r.rulename, jsonb_build_array(pg_get_ruledef(r.oid), r.ev_enabled)
        FROM relations c JOIN pg_rewrite r ON r.ev_class = c.oid
        UNION ALL
        SELECT 'policy', c.relname, p.polname, to_jsonb(p.polcmd)
        FROM relations c JOIN pg_policy p ON p.polrelid = c.oid
    )
    SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(kind, relation, name, definition)
        ORDER BY kind COLLATE "C", relation COLLATE "C", name COLLATE "C")::text, 'UTF8')), 'hex')
    INTO fingerprint FROM objects;

    expected := CASE WHEN to_regclass('hosted_invitation.schema_migrations') IS NULL
        THEN '96e35d87342a0c29bf8233dfa3f7060138c5a91279e38682e8f3dc363a29396b'
        WHEN to_regclass('hosted_invitation.landing_import') IS NULL THEN '286d657c3697e4d56ff69c28fbdf809b58fc4185e2448da79557d62d9011472d'
        WHEN to_regclass('hosted_invitation.cleanup_scope') IS NULL THEN 'bd93955877860f75898b0bec78b72c3509690a9c19ebbf535f9c3746a439fae5'
        ELSE 'c1f379aacdc264e420372a284599f2def1a97d3bf9e49e7859907f669b510f6b' END;
    IF fingerprint IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'unsupported hosted invitation catalog (%)', fingerprint;
    END IF;
END
$catalog$;
