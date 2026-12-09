-- Run on the selected primary with the verified Environment and active configuration.
-- Supply the deployment and generation, or explicitly select an empty lifecycle.
-- The default is a dry run.
\set ON_ERROR_STOP on
\if :{?empty_lifecycle}
\else
  \set empty_lifecycle false
\endif
\if :{?previous_renderers_drained}
\else
  \set previous_renderers_drained false
\endif
\if :{?commit}
\else
  \set commit false
\endif
-- The read following the lifecycle lock must see a just-committed activation.
BEGIN ISOLATION LEVEL READ COMMITTED;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';
-- Each lookup returns exactly one row, or psql stops with an error at \gset.
\if :empty_lifecycle
  \set collect_web_pins false
  -- Use the same database-local lock as activate_v1. A separate statement
  -- then reads the committed selection while generation installation is fenced.
  SELECT true AS checked WHERE pg_try_advisory_xact_lock_shared(1095189836, 1) \gset
  SELECT true AS checked WHERE NOT pg_is_in_recovery()
    AND NOT EXISTS (SELECT FROM aegaeon_lifecycle.current)
    AND NOT :'previous_renderers_drained'::boolean
    AND NOT :{?deployment_id} AND NOT :{?generation} \gset
\else
  \set collect_web_pins true
  SELECT true AS checked FROM aegaeon_lifecycle.current
   WHERE singleton AND NOT pg_is_in_recovery()
     AND deployment_id=:'deployment_id'::uuid AND generation=:'generation'::uuid
   FOR SHARE \gset
\endif
SELECT true AS checked FROM aegaeon.environments
 WHERE id=:'environment_id'::uuid AND active_configuration_version_id=:'configuration_version_id'::uuid
 FOR UPDATE \gset
INSERT INTO aegaeon.hosted_brand_asset_capacity(environment_id)
 VALUES (:'environment_id'::uuid) ON CONFLICT DO NOTHING;
SELECT true AS checked FROM aegaeon.hosted_brand_asset_capacity
 WHERE environment_id=:'environment_id'::uuid FOR UPDATE \gset

-- Empty lifecycles preserve every web pin, including pins restored from a former generation.
\if :collect_web_pins
\if :previous_renderers_drained
  -- Start the full 86,400 seconds on primary confirmation. Repeat confirmations
  -- in this generation preserve the first deadline. Reactivation resets it.
  UPDATE aegaeon.hosted_brand_web_pins
     SET render_until=statement_timestamp()+interval '86400 seconds',
         drained_deployment=:'deployment_id'::uuid, drained_generation=:'generation'::uuid
   WHERE environment_id=:'environment_id'::uuid AND NOT active
     AND (drained_deployment,drained_generation) IS DISTINCT FROM (:'deployment_id'::uuid,:'generation'::uuid);
\endif

DELETE FROM aegaeon.hosted_brand_web_pins
 WHERE environment_id=:'environment_id'::uuid AND NOT active AND NOT rollback
   AND drained_deployment=:'deployment_id'::uuid AND drained_generation=:'generation'::uuid
   AND render_until<=statement_timestamp();
\endif
DELETE FROM aegaeon.hosted_brand_assets b
 WHERE b.environment_id=:'environment_id'::uuid
   AND b.staged_at+interval '86400 seconds'<=statement_timestamp()
   AND NOT EXISTS (SELECT FROM aegaeon.hosted_brand_web_pins p
                    WHERE (p.environment_id,p.digest)=(b.environment_id,b.digest))
   AND NOT EXISTS (SELECT FROM aegaeon.configuration_versions v
                    WHERE v.environment_id=b.environment_id
                      AND (:'empty_lifecycle'::boolean OR v.status='DRAFT')
                      AND b.digest IN (v.configuration_document#>>'{presentation,assets,lightLogo}',
                                       v.configuration_document#>>'{presentation,assets,darkLogo}',
                                       v.configuration_document#>>'{presentation,assets,favicon}'));
\if :commit
  COMMIT;
\else
  ROLLBACK;
\endif
