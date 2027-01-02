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


def seed_active_passkey(source):
    source.execute("""
        INSERT INTO aegaeon.end_user_webauthn_handles(environment_id,end_user_id,user_handle)
        SELECT environment_id,id,sha256(uuid_send(id)) FROM aegaeon.end_users
        WHERE id='00000000-0000-0000-0000-000000000004';
        WITH credential AS (
            INSERT INTO aegaeon.end_user_webauthn_credentials(
                environment_id,end_user_id,credential_id,cose_algorithm,public_key,
                sign_count,backup_eligible,backup_state,aaguid,rp_id_hash,
                requested_conveyance,registered_at)
            SELECT environment_id,end_user_id,uuid_send(gen_random_uuid()),-7,
                decode('a5010203262001215820' ||
                    '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296' ||
                    '2258204fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5','hex'),
                0,false,false,uuid_send(gen_random_uuid()),sha256('issuer.example'::bytea),
                'none',979516800 FROM aegaeon.end_user_webauthn_handles
            WHERE end_user_id='00000000-0000-0000-0000-000000000004'
            RETURNING *
        )
        INSERT INTO aegaeon.audit_events(
            team_id,tenant_id,environment_id,event_type,category,outcome,severity,occurred_at,
            actor_type,actor_id,target_type,target_id,request_id,data)
        SELECT t.team_id,t.id,c.environment_id,'auth.local.webauthn.registered.v1',
            'authentication','success','info',to_timestamp(c.registered_at),
            'end_user',c.end_user_id::text,'end_user',c.end_user_id::text,c.id::text,
            jsonb_build_object('factor','webauthn','factor_id',c.id,'discoverable_uv',true)
        FROM credential c JOIN aegaeon.environments e ON e.id=c.environment_id
        JOIN aegaeon.tenants t ON t.id=e.tenant_id;
    """)


def active_receipts(db):
    return db.execute("""
        SELECT a.id,a.occurred_at,c.id,a.data
        FROM aegaeon.end_user_webauthn_credentials c
        JOIN aegaeon.audit_events a ON a.environment_id=c.environment_id
          AND a.request_id=c.id::text AND a.target_id=c.end_user_id::text
          AND a.target_type='end_user' AND a.data->>'factor_id'=c.id::text
          AND a.occurred_at=to_timestamp(c.registered_at)
        WHERE c.revoked_at IS NULL AND a.event_type='auth.local.webauthn.registered.v1'
          AND a.outcome='success' AND a.data->'discoverable_uv'='true'::jsonb
        ORDER BY a.id
    """).fetchall()


def seed_trust_history(source):
    """Seed SQL shape/history fixtures, not cryptographically qualified inputs."""
    source.execute("""
      INSERT INTO aegaeon.environment_local_auth_mds_snapshots
        (environment_id,sha256_digest,serial,next_update_epoch_secs,model_count,compact_jws,active)
      VALUES('00000000-0000-0000-0000-000000000003',
        encode(sha256(convert_to('SQL MDS fixture 1','UTF8')),'hex'),1,2000000000,1,
        convert_to('SQL MDS fixture 1','UTF8'),true);
      INSERT INTO aegaeon.environment_local_auth_trust_state
        (environment_id,mds_max_serial,active_mds_digest,active_mds_serial)
      VALUES('00000000-0000-0000-0000-000000000003',1,
        encode(sha256(convert_to('SQL MDS fixture 1','UTF8')),'hex'),1);
      INSERT INTO aegaeon.environment_local_auth_trust_anchors
        (environment_id,purpose,label,sha256_digest,certificate_der,subject_der_sha256,
         spki_der_sha256,not_before_epoch_secs,not_after_epoch_secs)
      VALUES('00000000-0000-0000-0000-000000000003','mds','SQL fixture',
        encode(sha256(convert_to('SQL anchor fixture','UTF8')),'hex'),
        convert_to('SQL anchor fixture','UTF8'),repeat('1',64),repeat('2',64),0,2000000000);
      INSERT INTO aegaeon.environment_local_auth_crls
        (environment_id,purpose,issuer_der_sha256,issuer_display,sha256_digest,crl_der,
         crl_number,issuer_chain_der,this_update_epoch_secs,next_update_epoch_secs)
      VALUES('00000000-0000-0000-0000-000000000003','mds',repeat('1',64),'SQL fixture',
        encode(sha256(convert_to('SQL CRL fixture 1','UTF8')),'hex'),
        convert_to('SQL CRL fixture 1','UTF8'),decode(repeat('00',19)||'01','hex'),
        ARRAY[]::bytea[],100,2000000000);
      INSERT INTO aegaeon.environment_local_auth_replica_observations
        (environment_id,replica_id,observed_revision,observed_trust_fingerprint,
         observed_mds_serial,observed_mds_digest,observed_crl_set_digest,verified_ok,
         high_water_mds_serial,high_water_active_mds_serial,high_water_revision)
      VALUES('00000000-0000-0000-0000-000000000003','SQL fixture',1,repeat('3',64),1,
        encode(sha256(convert_to('SQL MDS fixture 1','UTF8')),'hex'),repeat('4',64),true,1,1,1);
    """)


def advance_trust_history(source):
    source.execute("""
      UPDATE aegaeon.environment_local_auth_mds_snapshots SET active=false;
      INSERT INTO aegaeon.environment_local_auth_mds_snapshots
        (environment_id,sha256_digest,serial,next_update_epoch_secs,model_count,compact_jws,active)
      VALUES('00000000-0000-0000-0000-000000000003',
        encode(sha256(convert_to('SQL MDS fixture 2','UTF8')),'hex'),2,2000000000,1,
        convert_to('SQL MDS fixture 2','UTF8'),true);
      UPDATE aegaeon.environment_local_auth_trust_state SET revision=2,mds_max_serial=2,
        active_mds_serial=2,active_mds_digest=
          encode(sha256(convert_to('SQL MDS fixture 2','UTF8')),'hex');
      UPDATE aegaeon.environment_local_auth_trust_anchors
        SET status='RETIRED',retired_at=clock_timestamp();
      UPDATE aegaeon.environment_local_auth_crls SET active=false,superseded_at=clock_timestamp();
      INSERT INTO aegaeon.environment_local_auth_crls
        (environment_id,purpose,issuer_der_sha256,issuer_display,sha256_digest,crl_der,
         crl_number,issuer_chain_der,this_update_epoch_secs,next_update_epoch_secs)
      VALUES('00000000-0000-0000-0000-000000000003','mds',repeat('1',64),'SQL fixture',
        encode(sha256(convert_to('SQL CRL fixture 2','UTF8')),'hex'),
        convert_to('SQL CRL fixture 2','UTF8'),decode(repeat('00',19)||'02','hex'),
        ARRAY[]::bytea[],101,2000000000);
      UPDATE aegaeon.environment_local_auth_replica_observations
        SET observed_revision=2,observed_mds_serial=2,high_water_mds_serial=2,
          high_water_active_mds_serial=2,high_water_revision=2,observed_mds_digest=
          encode(sha256(convert_to('SQL MDS fixture 2','UTF8')),'hex');
    """)


def trust_highwater(source):
    return source.execute("""
      SELECT encode(w.crl_number,'hex'),w.this_update_epoch_secs,
        s.revision,s.mds_max_serial,s.active_mds_serial,
        o.high_water_mds_serial,o.high_water_active_mds_serial,o.high_water_revision
      FROM aegaeon.environment_local_auth_crl_highwater w
      JOIN aegaeon.environment_local_auth_trust_state s USING(environment_id)
      JOIN aegaeon.environment_local_auth_replica_observations o USING(environment_id)
    """).fetchone()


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
    for name in ("restore_source", "restore_stale", "restore_current", "restore_highwater"):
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
        seed_active_passkey(source)
        seed_trust_history(source)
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
        advance_trust_history(source)
        run("pg_dump", "-Fc", "-f", str(args.output / "final.dump"), "restore_source")
        for target, backup in (
            ("restore_stale", "old.dump"),
            ("restore_current", "final.dump"),
            ("restore_highwater", "final.dump"),
        ):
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
            receipts = active_receipts(source)
            assert len(receipts) == 1
            assert active_receipts(target) == active_receipts(stale) == receipts
            assert trust_highwater(source) == trust_highwater(target)
            assert trust_highwater(target) == ("00" * 19 + "02", 101, 2, 2, 2, 2, 2, 2)
            assert trust_highwater(stale) == ("00" * 19 + "01", 100, 1, 1, 1, 1, 1, 1)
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
                "both backups preserve active passkey registration IDs, timestamps and UV evidence",
                "saved approval and subsequent withdrawal match their respective restore points",
                "enabled policy and later withdrawal restored with matching approval provenance",
                "old revoked membership/password backup refused",
                "same mismatch assertion detects removed comparison",
                "all six trust tables and durable high waters retain their exact restore points",
            ]
            # The comparison owns its repeatable-read transaction. Use an
            # independent fully restored database for this irreversible marker
            # rather than nesting it inside an already-written transaction.
            with psycopg.connect(dbname="restore_highwater", autocommit=True) as highwater:
                highwater.execute("""UPDATE aegaeon.environment_local_auth_crl_highwater
                    SET crl_number=decode(repeat('00',19)||'03','hex')""")
                with pytest.raises(Exception, match="differs from current source"):
                    content.compare(source, highwater)
            conditions.append("independent CRL high-water mismatch refused")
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
