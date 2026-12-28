"""Actual full primary backup/restore and current revocation comparison."""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest
from catalog_upgrade import SEED, seed_lti


def run(*args):
    result = subprocess.run(  # noqa: S603 — fixed test tools and owned paths
        args, capture_output=True, text=True, check=False, timeout=60
    )
    assert result.returncode == 0, result.stderr
    return result


def seed_offline_policy(source):
    source.execute("""
        UPDATE aegaeon.environments e SET active_configuration_version_id=v.id
        FROM aegaeon.configuration_versions v WHERE v.environment_id=e.id;
        INSERT INTO aegaeon.environment_policies(
            environment_id,configuration_version_id,pkce_required,dcr_enabled,
            allowed_signing_algorithms,allowed_grant_types,access_token_time_to_live_seconds,
            refresh_token_time_to_live_seconds,authorization_code_time_to_live_seconds,
            id_token_time_to_live_seconds,sender_constrained,enforce_refresh_sender_binding,
            retain_refresh_chain,oidc_enabled)
        SELECT environment_id,id,true,false,ARRAY['RS256'],
            ARRAY['authorization_code','refresh_token'],
            300,1800,60,300,'DPOP',true,true,true FROM aegaeon.configuration_versions;
        INSERT INTO aegaeon.oauth_profiles(
            environment_id,configuration_version_id,name,profile_type,is_default,
            allowed_grant_types,token_endpoint_auth_methods_allowed)
        SELECT environment_id,id,'Web','DOWNSTREAM',true,
            ARRAY['authorization_code','refresh_token'],
            ARRAY['client_secret_basic'] FROM aegaeon.configuration_versions;
        INSERT INTO aegaeon.clients(
            environment_id,configuration_version_id,client_identifier,name,client_type,
            redirect_uris,allowed_grant_types,allowed_scopes,token_endpoint_authentication_method,
            oauth_profile_id,dpop_bound_access_tokens)
        SELECT environment_id,configuration_version_id,'offline-web','Web','CONFIDENTIAL',
            ARRAY['https://client.example/callback'],ARRAY['authorization_code','refresh_token'],
            ARRAY['offline_access','openid'],'client_secret_basic',id,true
        FROM aegaeon.oauth_profiles;
    """)
    return source.execute("""
        INSERT INTO aegaeon.offline_consent_policies(
            environment_id,configuration_version_id,configuration_revision,selection_revision,
            client_registration_id,client_revision,profile_id,profile_revision,environment_revision,
            grant_kind,token_resource,resource_hash,condition_reference,condition_description,
            allowed_scopes,allowed_privileges,lifetime_seconds,enabled)
        SELECT c.environment_id,c.configuration_version_id,v.offline_consent_revision,
            e.offline_consent_revision,c.id,c.offline_consent_revision,p.id,p.offline_consent_revision,
            ep.offline_consent_revision,'oidc_offline','https://issuer.example/userinfo',
            sha256(convert_to('https://issuer.example/userinfo','UTF8')),'restore-fixture',
            'Offline UserInfo access',c.allowed_scopes,ARRAY[]::text[],3600,true
        FROM aegaeon.clients c JOIN aegaeon.oauth_profiles p ON p.id=c.oauth_profile_id
        JOIN aegaeon.configuration_versions v ON v.id=c.configuration_version_id
        JOIN aegaeon.environments e ON e.id=c.environment_id
        JOIN aegaeon.environment_policies ep ON ep.environment_id=e.id
        WHERE c.client_identifier='offline-web' RETURNING id
    """).fetchone()[0]


def main():  # noqa: PLR0915 — finite backup and mutation acceptance
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--operator", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    sys.path.insert(0, str(args.operator / "share/aegaeon/scripts/operations"))
    import organization_restore_content as content  # noqa: PLC0415

    with psycopg.connect(dbname="postgres", autocommit=True) as administrator:
        administrator.execute(
            "CREATE ROLE aegaeon_subject_owner; CREATE ROLE aegaeon_subject_maintenance; "
            "CREATE ROLE aegaeon_management_authority_owner NOLOGIN NOSUPERUSER "
            "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; "
            "CREATE ROLE aegaeon_management_bootstrap NOLOGIN NOSUPERUSER "
            "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
        )
    for name in ("restore_source", "restore_stale", "restore_current"):
        run("createdb", name)
    run("psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "restore_source", "-f", str(args.schema))
    with psycopg.connect(dbname="restore_source", autocommit=True) as source:
        source.execute(SEED)
        seed_lti("restore_source")
        policy_id = seed_offline_policy(source)
        grant_id = source.execute(
            """
            INSERT INTO aegaeon.remembered_consents (
                environment_id, end_user_id, client_registration_id, grant_kind, token_resource,
                identity_revision, client_revision, profile_revision, policy_id, policy_revision,
                scopes, privileges, approved_at, expires_at, resource_hash
            )
            SELECT c.environment_id, u.id, c.id, 'oidc_offline', 'https://issuer.example/userinfo',
                u.organization_identity_revision, c.offline_consent_revision, 1,
                %s, 1,
                ARRAY['openid','offline_access'], ARRAY[]::text[], now(), now()+interval '1 hour',
                sha256(convert_to('https://issuer.example/userinfo','UTF8'))
            FROM aegaeon.clients c JOIN aegaeon.end_users u ON u.environment_id=c.environment_id
            WHERE c.client_identifier='offline-web'
              AND u.id='00000000-0000-0000-0000-000000000004'
            RETURNING id
            """,
            (policy_id,),
        ).fetchone()[0]
        source.execute("""
          CREATE SEQUENCE public.retained_sequence;
          SELECT nextval('public.retained_sequence');
          CREATE TABLE public.retained_duplicates(payload text NOT NULL);
          INSERT INTO public.retained_duplicates VALUES('same'),('same');
          INSERT INTO aegaeon.authorization_domains(id,environment_id,name,enabled)
          VALUES('00000000-0000-0000-0000-000000000020',
            '00000000-0000-0000-0000-000000000003','Domain',true);
          INSERT INTO aegaeon.application_organizations(
            id,environment_id,domain_id,external_id,state)
          SELECT gen_random_uuid(),'00000000-0000-0000-0000-000000000003',
            '00000000-0000-0000-0000-000000000020',name,'active'
          FROM unnest(ARRAY['Acme','acme','é','é','講義']) name;
          INSERT INTO aegaeon.organization_memberships(environment_id,domain_id,organization_id,
            end_user_id,incarnation,state,roles)
          SELECT environment_id,domain_id,id,'00000000-0000-0000-0000-000000000004',
            gen_random_uuid(),'active','["reader"]' FROM aegaeon.application_organizations
          WHERE external_id='Acme';
          UPDATE aegaeon.end_user_password_credentials
            SET id=gen_random_uuid(),security_revision=security_revision+1,
                password_hash='private-fixture-hash'
          WHERE end_user_id='00000000-0000-0000-0000-000000000004';
        """)
        run("pg_dump", "-Fc", "-f", str(args.output / "old.dump"), "restore_source")
        source.execute(
            "UPDATE aegaeon.remembered_consents SET revoked_at=clock_timestamp() WHERE id=%s",
            (grant_id,),
        )
        source.execute(
            "UPDATE aegaeon.offline_consent_policies SET revision=revision+1,enabled=false "
            "WHERE id=%s",
            (policy_id,),
        )
        source.execute("""
          UPDATE aegaeon.organization_memberships
            SET state='removed',revision=2,grant_generation=2;
          UPDATE aegaeon.end_user_password_credentials
            SET security_revision=security_revision+1,status='REVOKED';
        """)
        run("pg_dump", "-Fc", "-f", str(args.output / "final.dump"), "restore_source")
        for target, backup in (("restore_stale", "old.dump"), ("restore_current", "final.dump")):
            run(
                "pg_restore",
                "--exit-on-error",
                "--single-transaction",
                "-d",
                target,
                str(args.output / backup),
            )
        with (
            psycopg.connect(dbname="restore_current", autocommit=True) as target,
            psycopg.connect(dbname="restore_stale", autocommit=True) as stale,
        ):
            result = content.compare(source, target)
            assert result["rows"] > 20
            assert result["activationAuthorized"] is False
            decision = (
                "SELECT revoked_at IS NULL, scopes, expires_at "
                "FROM aegaeon.remembered_consents WHERE id=%s"
            )
            older = stale.execute(decision, (grant_id,)).fetchone()
            current = target.execute(decision, (grant_id,)).fetchone()
            assert older is not None
            assert current is not None
            assert older[0]
            assert not current[0]
            assert older[1:] == current[1:]
            policy_state = (
                "SELECT p.enabled,p.revision,a.policy_revision "
                "FROM aegaeon.offline_consent_policies p "
                "JOIN aegaeon.remembered_consents a ON a.policy_id=p.id WHERE p.id=%s AND a.id=%s"
            )
            assert stale.execute(policy_state, (policy_id, grant_id)).fetchone() == (True, 1, 1)
            assert target.execute(policy_state, (policy_id, grant_id)).fetchone() == (False, 2, 1)
            assert "private-fixture-hash" not in json.dumps(result)
            assert (
                source.execute(
                    "SELECT external_id FROM aegaeon.application_organizations "
                    'ORDER BY external_id COLLATE "C"'
                ).fetchall()
                == target.execute(
                    "SELECT external_id FROM aegaeon.application_organizations "
                    'ORDER BY external_id COLLATE "C"'
                ).fetchall()
            )
            with pytest.raises(Exception, match="differs from current source"):
                content.compare(source, stale)
            # Identical mismatch assertion must detect a removed equality guard.
            original = Path(content.__file__).read_text()
            guard = (
                'require(before == after, "restored primary content differs from current source")'
            )
            assert original.count(guard) == 1
            mutation = args.output / "comparison-removed.py"
            mutation.write_text(original.replace(guard, "# injected guard removal"))
            spec = importlib.util.spec_from_file_location("restore_mutant", mutation)
            mutant = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mutant)
            with (
                pytest.raises(pytest.fail.Exception, match="DID NOT RAISE"),
                pytest.raises(Exception, match="differs from current source"),
            ):
                mutant.compare(source, stale)
            conditions = [
                "final full backup equality",
                "saved approval and subsequent withdrawal match their respective restore points",
                "enabled policy and later withdrawal restored with matching approval provenance",
                "old revoked membership/password backup refused",
                "same mismatch assertion detects removed comparison",
            ]
            # This manifest is from the later source. Reconcile only the restored
            # IDs and revisions, before the isolated target can serve requests.
            with stale.transaction():
                policies = stale.execute(
                    "UPDATE aegaeon.offline_consent_policies SET enabled=false,revision=revision+1 "
                    "WHERE id=%s AND revision=1 AND enabled",
                    (policy_id,),
                )
                approvals = stale.execute(
                    "UPDATE aegaeon.remembered_consents SET revoked_at=clock_timestamp() "
                    "WHERE id=%s AND policy_id=%s AND revoked_at IS NULL",
                    (grant_id, policy_id),
                )
                assert policies.rowcount == 1
                assert approvals.rowcount == 1
            assert stale.execute(policy_state, (policy_id, grant_id)).fetchone() == (False, 2, 1)
            assert stale.execute(decision, (grant_id,)).fetchone() == current
            conditions.append("withdrawn policy and approval reconciled before reopening")
            cases = [
                (
                    "UPDATE aegaeon.user_attribute_sources SET attribute_values='{}'",
                    (
                        "UPDATE aegaeon.user_attribute_sources SET attribute_values="
                        '\'{"name":"保存値","number":18446744073709551615,"nested":{"__proto__":null}}\''
                    ),
                    "attribute value",
                ),
                (
                    (
                        "DELETE FROM public.retained_duplicates WHERE ctid IN "
                        "(SELECT ctid FROM public.retained_duplicates LIMIT 1)"
                    ),
                    "INSERT INTO public.retained_duplicates VALUES('same')",
                    "duplicate row loss",
                ),
                (
                    "SELECT setval('public.retained_sequence',1,false)",
                    "SELECT setval('public.retained_sequence',1,true)",
                    "sequence is-called rewind",
                ),
                (
                    (
                        "UPDATE management_authority.action_registry SET introduced_version=2 "
                        "WHERE action_id='inventory.teams.read'"
                    ),
                    (
                        "UPDATE management_authority.action_registry SET introduced_version=1 "
                        "WHERE action_id='inventory.teams.read'"
                    ),
                    "management action registry",
                ),
                ("CREATE TABLE public.extra(id bigint)", "DROP TABLE public.extra", "extra table"),
            ]
            for change, undo, label in cases:
                target.execute(change)
                with pytest.raises(Exception, match="differs from current source"):
                    content.compare(source, target)
                target.execute(undo)
                conditions.append(label + " refused")
            for setup, cleanup, message in [
                ("CREATE SCHEMA unknown", "DROP SCHEMA unknown", "unsupported schema"),
                (
                    "CREATE UNLOGGED TABLE public.unsafe(id int)",
                    "DROP TABLE public.unsafe",
                    "unsupported primary relation",
                ),
                (
                    "SELECT lo_create(0)",
                    "SELECT lo_unlink(oid) FROM pg_largeobject_metadata",
                    "large object",
                ),
            ]:
                target.execute(setup)
                with pytest.raises(Exception, match=message):
                    content.observe(target)
                target.execute(cleanup)
                conditions.append(message + " refused")
            for field, value, message in [
                ("MAX_ROWS", 0, "row count budget"),
                ("MAX_ROW_BYTES", 1, "row byte budget"),
                ("MAX_DATABASE_BYTES", 1, "database byte budget"),
                ("MAX_RELATIONS", 1, "relation budget"),
            ]:
                saved = getattr(content, field)
                setattr(content, field, value)
                try:
                    with pytest.raises(Exception, match=message):
                        content.observe(source)
                finally:
                    setattr(content, field, saved)
                conditions.append(message + " refused")
            assert content.compare(source, target) == result
            (args.output / "result.json").write_text(
                json.dumps(
                    {
                        "status": "passed",
                        "result": result,
                        "conditions": conditions,
                        "newCompositeDischarges": 0,
                        "scope": (
                            "actual primary data component; no operator/control supplier acceptance"
                        ),
                    },
                    indent=2,
                )
                + "\n"
            )
    # Backups contain fixture credentials; do not publish their contents as receipts.
    for file in ("old.dump", "final.dump"):
        (args.output / file).unlink()


if __name__ == "__main__":
    main()
