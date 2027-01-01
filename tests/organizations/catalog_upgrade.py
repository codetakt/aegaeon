"""Real PostgreSQL upgrade and catalog-composition regression; no serving claim."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg

SEED = """
        INSERT INTO aegaeon.teams(id,name,slug) VALUES
          ('00000000-0000-0000-0000-000000000001','Fixture','fixture');
        INSERT INTO aegaeon.tenants(id,team_id,slug,name,region) VALUES
          ('00000000-0000-0000-0000-000000000002','00000000-0000-0000-0000-000000000001','tenant','Tenant','local');
        INSERT INTO aegaeon.environments(id,tenant_id,name,slug,issuer_host) VALUES
          ('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000002','Environment','environment','issuer.example');
        INSERT INTO aegaeon.end_users(id,environment_id,subject,status) VALUES
          ('00000000-0000-0000-0000-000000000004','00000000-0000-0000-0000-000000000003','persistent-owner','ACTIVE');
        INSERT INTO aegaeon.end_user_password_credentials(end_user_id,password_hash,status)
          VALUES('00000000-0000-0000-0000-000000000004','unusable-retained-fixture-hash','ACTIVE');
        INSERT INTO aegaeon.user_attribute_sources(environment_id,end_user_id,source_namespace,
          source_kind,source_authority,source_revision,observed_at,attribute_values,revision) VALUES
          ('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000004',
           'local','LOCAL','administrator:fixture','17',1,
           '{"name":"保存値", "number":18446744073709551615,"nested":{"__proto__":null}}',17);
    """
PRESERVED = """SELECT jsonb_build_object(
        'attributes',(SELECT jsonb_agg(to_jsonb(a)) FROM aegaeon.user_attribute_sources a),
        'owners',(SELECT jsonb_agg(to_jsonb(o)) FROM aegaeon.end_user_identity_owners o),
        'subjects',(SELECT jsonb_agg(to_jsonb(s)) FROM aegaeon.end_user_subject_reservations s),
        'passwords',(SELECT jsonb_agg('{"security_revision":1}'::jsonb || to_jsonb(p))
                     FROM aegaeon.end_user_password_credentials p),
        'identity',(SELECT jsonb_agg(jsonb_build_array(
            id,environment_id,subject,status,created_at,updated_at)) FROM aegaeon.end_users))::text
"""
PREFLIGHT = "SELECT aegaeon.subject_history_preflight('catalog_runtime')"
PHYSICAL = "SELECT aegaeon.subject_history_observed_physical()"
REVISIONS = "SELECT version,hash FROM public.atlas_schema_revisions ORDER BY version"
DISCOVERY_IMPORT_AUTHORITY = """SELECT jsonb_agg(jsonb_build_object(
  'signature',p.oid::regprocedure::text,'owner',pg_get_userbyid(p.proowner),
  'definition',pg_get_functiondef(p.oid),
  'acl',(SELECT jsonb_agg(jsonb_build_object(
    'grantee',coalesce(r.rolname,'PUBLIC'),'privilege',a.privilege_type,
    'grantable',a.is_grantable) ORDER BY coalesce(r.rolname,'PUBLIC'),a.privilege_type)
    FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    LEFT JOIN pg_roles r ON r.oid=a.grantee)) ORDER BY p.proname)
  FROM pg_proc p WHERE p.oid IN (
    'aegaeon.organization_import_row_v1(uuid,text,jsonb)'::regprocedure,
    'aegaeon.organization_import_prepared_rows_v1(uuid,uuid,uuid,text,text,text,integer)'::regprocedure)
"""
RUNTIME_SHAPE = """SELECT jsonb_build_object(
  'columns',(SELECT jsonb_agg(jsonb_build_array(table_schema,table_name,column_name,
    data_type,udt_name,is_nullable,column_default)
    ORDER BY table_schema,table_name,ordinal_position)
    FROM information_schema.columns WHERE table_schema='aegaeon_lifecycle'
      OR (table_schema='aegaeon' AND table_name LIKE 'runtime_%')),
  'constraints',(SELECT jsonb_agg(jsonb_build_array(n.nspname,c.relname,k.conname,
    pg_get_constraintdef(k.oid,false)) ORDER BY n.nspname,c.relname,k.conname)
    FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
    JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='aegaeon_lifecycle' OR (n.nspname='aegaeon' AND c.relname LIKE 'runtime_%')),
  'indexes',(SELECT jsonb_agg(jsonb_build_array(schemaname,tablename,indexname,indexdef)
    ORDER BY schemaname,tablename,indexname) FROM pg_indexes WHERE schemaname='aegaeon_lifecycle'
    OR (schemaname='aegaeon' AND tablename LIKE 'runtime_%')),
  'functions',(SELECT jsonb_agg(jsonb_build_array(
    n.nspname,p.proname,p.prosrc,p.proconfig,p.prosecdef)
    ORDER BY n.nspname,p.proname) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='aegaeon_lifecycle'
    OR (n.nspname='aegaeon' AND p.proname='consume_runtime_security_budget')))
"""
ORGANIZATIONS = "20261105000000_organizations.sql"
MANAGEMENT = "20261106010000_management_authority.sql"
DISCOVERY = "20261106020000_organization_discovery.sql"
NOTIFICATIONS = "20261112000000_notification_outbox.sql"
DISPLAY = "20261120000000_organization_display.sql"
LOGOUT = "20261126020000_managed_post_logout_redirects.sql"
CAPACITY = "20261126100000_public_notification_capacity.sql"
WITHDRAWAL = "20261126110000_registration_after_withdrawal.sql"
HOSTED = "20261130100000_hosted_catalog_convergence.sql"
CONTACT = "20261204010000_verified_contact_recovery.sql"
MINIMAL_LOGOUT = "20261204020000_minimal_logout_confirmations.sql"
REMEMBERED = "20261208010000_remembered_consents.sql"
OFFLINE_CONSENT = "20261208020000_offline_consent_policies.sql"
PALETTE = "20261208030000_hosted_palette_acknowledgment.sql"
BRAND_ASSETS = "20261208040000_hosted_brand_assets.sql"
NOTIFICATION_WIRE = "20261208050000_notification_wire_formats.sql"
CHALLENGES = "20261217000000_webauthn_challenges.sql"
LOCAL_FACTORS = "20261225000000_local_factor_storage.sql"
LOCAL_AUTHORITY_TWO_AXIS = "20261229000000_local_authority_two_axis.sql"
FINAL = "20261230000000_local_auth_management.sql"
CORRUPTIONS = [
    "DROP INDEX aegaeon.environment_local_auth_mds_one_active_idx",
    "DROP INDEX aegaeon.environment_local_auth_crls_active_issuer_idx",
    "DROP TRIGGER local_auth_crl_history_guard ON aegaeon.environment_local_auth_crls",
    "DROP TRIGGER local_auth_crl_highwater_guard ON aegaeon.environment_local_auth_crl_highwater",
    (
        "DROP TRIGGER local_auth_replica_highwater_guard "
        "ON aegaeon.environment_local_auth_replica_observations"
    ),
    "ALTER TABLE aegaeon.environment_local_auth_trust_anchors OWNER TO catalog_runtime",
    "ALTER TABLE aegaeon.environment_local_auth_mds_snapshots ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE aegaeon.environment_local_auth_crls DROP COLUMN issuer_chain_der",
    "GRANT INSERT ON aegaeon.environment_local_auth_crl_highwater TO catalog_runtime",
    "GRANT UPDATE(crl_number) ON aegaeon.environment_local_auth_crls TO catalog_runtime",
    "GRANT SELECT ON aegaeon.environment_local_auth_crl_highwater TO catalog_maintenance",
    "GRANT EXECUTE ON FUNCTION aegaeon.enforce_local_auth_crl_history() TO catalog_runtime",
    (
        "DROP FUNCTION aegaeon.issue_local_factor_recovery_permit"
        "(uuid,uuid,uuid,text,bigint,bigint,uuid,uuid)"
    ),
    "DROP TRIGGER retired_factor_guard ON aegaeon.end_user_retired_factor_ids",
    "ALTER TABLE aegaeon.end_user_retired_factor_ids ENABLE ROW LEVEL SECURITY",
    "GRANT INSERT ON aegaeon.end_user_retired_factor_ids TO catalog_runtime",
    "GRANT UPDATE ON aegaeon.end_user_retired_factor_ids TO catalog_runtime",
    "GRANT DELETE ON aegaeon.end_user_retired_factor_ids TO catalog_runtime",
    "GRANT SELECT ON aegaeon.end_user_retired_factor_ids TO catalog_maintenance",
    "ALTER TABLE aegaeon.end_user_totp_factors OWNER TO catalog_runtime",
    "ALTER TABLE aegaeon.end_user_recovery_requests OWNER TO catalog_runtime",
    "DROP TRIGGER password_incarnation_guard ON aegaeon.end_user_password_credentials",
    (
        "CREATE OR REPLACE TRIGGER webauthn_counter_guard BEFORE UPDATE OF credential_id "
        "ON aegaeon.end_user_webauthn_credentials FOR EACH ROW "
        "EXECUTE FUNCTION aegaeon.subject_history_factor_guard()"
    ),
    "ALTER TABLE aegaeon.end_user_webauthn_credentials DISABLE TRIGGER factor_state_guard",
    "ALTER TABLE aegaeon.end_user_totp_factors ENABLE ROW LEVEL SECURITY",
    "GRANT DELETE ON aegaeon.end_user_totp_replay_state TO catalog_runtime",
    "GRANT UPDATE(backup_eligible) ON aegaeon.end_user_webauthn_credentials TO catalog_runtime",
    "GRANT UPDATE(algorithm) ON aegaeon.end_user_totp_factors TO catalog_runtime",
    "GRANT SELECT ON aegaeon.end_user_recovery_codes TO catalog_maintenance",
    "ALTER TABLE aegaeon.runtime_webauthn_challenges DROP CONSTRAINT webauthn_lifetime",
    "ALTER TABLE aegaeon.runtime_webauthn_challenges ENABLE ROW LEVEL SECURITY",
    "GRANT UPDATE(challenge) ON aegaeon.runtime_webauthn_challenges TO catalog_runtime",
    "GRANT TRUNCATE ON aegaeon.runtime_webauthn_challenges TO catalog_runtime",
    "GRANT SELECT ON aegaeon.runtime_webauthn_challenges TO catalog_maintenance",
    "ALTER TABLE aegaeon.notification_messages DROP CONSTRAINT notification_messages_wire_contract",
    "ALTER TABLE aegaeon.notification_queue_capacity DROP COLUMN public_active_messages CASCADE",
    "DELETE FROM public.atlas_schema_revisions WHERE version='20261126020000'",
    "ALTER TABLE aegaeon.application_organizations DROP COLUMN display_revision",
    "ALTER TABLE aegaeon.organization_role_definitions DROP COLUMN display_label",
    "GRANT UPDATE(key_digest) ON aegaeon.password_recovery_budget_keys TO catalog_runtime",
    "GRANT DELETE ON aegaeon.password_recovery_budget_keys TO catalog_runtime",
    "GRANT SELECT ON aegaeon.password_recovery_budget_keys TO catalog_maintenance",
    "ALTER TABLE aegaeon.password_recovery_budget_keys ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE aegaeon.password_recovery_budget_keys OWNER TO catalog_runtime",
    "GRANT SELECT ON aegaeon.password_recovery_budget_keys TO PUBLIC",
    "DROP TRIGGER contact_configuration_revoke ON aegaeon.configuration_versions",
    "DROP TRIGGER contact_configuration_revoke ON aegaeon.environments",
    (
        "GRANT EXECUTE ON FUNCTION aegaeon.subject_history_contact_configuration_guard() "
        "TO catalog_runtime"
    ),
    "GRANT UPDATE(binding) ON aegaeon.contact_verifications TO catalog_runtime",
    "GRANT UPDATE(binding) ON aegaeon.contact_change_notices TO catalog_runtime",
    "GRANT DELETE ON aegaeon.contact_verifications TO catalog_runtime",
    "DROP INDEX aegaeon.contact_verifications_pending_owner",
    "GRANT SELECT ON aegaeon.contact_verifications TO catalog_maintenance",
    "ALTER TABLE aegaeon.verified_contacts DROP COLUMN proof_id",
    "ALTER TABLE aegaeon.verified_contacts ENABLE ROW LEVEL SECURITY",
    "DROP INDEX aegaeon.verified_contacts_active_owner",
    "GRANT UPDATE(address) ON aegaeon.verified_contacts TO catalog_runtime",
    "GRANT UPDATE(proof_id) ON aegaeon.verified_contacts TO catalog_runtime",
    "GRANT UPDATE(issuer) ON aegaeon.verified_contact_states TO catalog_runtime",
    "GRANT SELECT ON aegaeon.verified_contacts TO catalog_maintenance",
    "GRANT MAINTAIN ON aegaeon.verified_contacts TO catalog_runtime",
    "ALTER TABLE aegaeon.runtime_device_codes DROP COLUMN approval_authentication",
    (
        "ALTER TABLE aegaeon.runtime_device_codes "
        "DROP CONSTRAINT runtime_device_approval_authentication_bound"
    ),
    "ALTER TABLE aegaeon.runtime_device_codes ENABLE ROW LEVEL SECURITY",
    "GRANT TRUNCATE ON aegaeon.runtime_device_codes TO catalog_runtime",
    "GRANT REFERENCES(approval_authentication) ON aegaeon.runtime_device_codes TO catalog_runtime",
    "GRANT SELECT ON aegaeon.runtime_device_codes TO catalog_maintenance",
    "ALTER TABLE aegaeon.authorization_domain_targets DROP COLUMN membership_discovery CASCADE",
    "DROP INDEX aegaeon.organization_memberships_subject_page",
    (
        "ALTER TABLE aegaeon.user_attribute_sources DROP CONSTRAINT "
        "user_attribute_sources_environment_id_end_user_id_fkey"
    ),
    "ALTER TABLE aegaeon.user_attribute_sources ENABLE ROW LEVEL SECURITY",
    (
        "ALTER TABLE aegaeon.organization_memberships DROP CONSTRAINT "
        "organization_memberships_end_user_id_environment_id_fkey"
    ),
    "DROP INDEX aegaeon.authorization_domains_one_default",
    "DROP INDEX aegaeon.lti_launch_intents_admission_idx",
    "ALTER TABLE aegaeon.lti_identifiers DISABLE TRIGGER lti_identifier_immutable",
    "ALTER FUNCTION aegaeon.lti_immutable_record() RESET search_path",
    "GRANT SELECT ON aegaeon.lti_registrations TO catalog_maintenance",
    "ALTER TABLE aegaeon.lti_launch_intents ENABLE ROW LEVEL SECURITY",
    "GRANT TRIGGER ON aegaeon.user_attribute_sources TO catalog_runtime",
    "GRANT SELECT ON aegaeon.user_attribute_sources TO catalog_maintenance",
    (
        "UPDATE public.atlas_schema_revisions SET hash=repeat('x',43)||'=' "
        "WHERE version='20261101090000'"
    ),
    "DELETE FROM public.atlas_schema_revisions WHERE version='20261105000000'",
    "ALTER TABLE management_authority.grants ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE management_authority.installation OWNER TO catalog_migration",
    "ALTER TABLE management_authority.selector_members DROP CONSTRAINT selector_members_pkey",
    "ALTER TABLE management_authority.grants DISABLE TRIGGER ALL",
    "ALTER TABLE aegaeon.teams DISABLE TRIGGER management_resource_identity",
    "DROP TRIGGER management_resource_identity ON aegaeon.teams",
    "ALTER TABLE aegaeon.tenants DISABLE TRIGGER management_resource_identity",
    "DROP TRIGGER management_resource_identity ON aegaeon.tenants",
    "ALTER TABLE aegaeon.administrators DISABLE TRIGGER management_principal_identity",
    "DROP TRIGGER management_principal_identity ON aegaeon.administrators",
    "ALTER FUNCTION management_authority.inventory_v1(jsonb) RESET search_path",
    "GRANT SELECT ON management_authority.installation TO catalog_runtime",
    "GRANT EXECUTE ON FUNCTION management_authority.bootstrap_v1(jsonb) TO catalog_runtime",
    "DROP FUNCTION management_authority.check_restricted_role_v1(text,boolean)",
    "ALTER FUNCTION management_authority.check_restricted_role_v1(text,boolean) RESET search_path",
    (
        "ALTER FUNCTION management_authority.check_restricted_role_v1(text,boolean) "
        "OWNER TO catalog_migration"
    ),
    (
        "GRANT EXECUTE ON FUNCTION management_authority.check_restricted_role_v1(text,boolean) "
        "TO catalog_runtime"
    ),
    "DELETE FROM public.atlas_schema_revisions WHERE version='20261106010000'",
    "DELETE FROM public.atlas_schema_revisions WHERE version='20261106020000'",
    "DELETE FROM public.atlas_schema_revisions WHERE version='20261112000000'",
    "DROP INDEX aegaeon.notification_messages_ready",
    "ALTER TABLE aegaeon.notification_messages ENABLE ROW LEVEL SECURITY",
    "GRANT UPDATE(context) ON aegaeon.notification_messages TO catalog_runtime",
    "GRANT DELETE ON aegaeon.notification_queue_capacity TO catalog_runtime",
    "GRANT SELECT ON aegaeon.notification_messages TO catalog_maintenance",
]


def sql(database, statement, parameters=None):
    with (
        psycopg.connect(dbname=database, autocommit=True) as connection,
        connection.cursor() as cursor,
    ):
        cursor.execute(statement, parameters)
        return cursor.fetchall() if cursor.description else None


def expect_factor_refusal(statement, reason):
    try:
        sql("factor_shapes", statement)
    except psycopg.errors.RaiseException as error:
        message = str(error)
    else:
        message = "unexpected factor mutation"
        raise AssertionError(message)
    assert reason in message


def check_factor_definitions(identity):
    for statement in (
        "UPDATE aegaeon.end_user_webauthn_credentials SET credential_id=decode('cafe','hex')",
        "UPDATE aegaeon.end_user_webauthn_credentials SET cose_algorithm=-7",
        "UPDATE aegaeon.end_user_webauthn_credentials SET public_key=decode('02','hex')",
        "UPDATE aegaeon.end_user_webauthn_credentials SET aaguid=decode(repeat('02',16),'hex')",
        "UPDATE aegaeon.end_user_webauthn_credentials SET rp_id_hash=decode(repeat('cd',32),'hex')",
        "UPDATE aegaeon.end_user_webauthn_credentials SET x5c=NULL",
        "UPDATE aegaeon.end_user_webauthn_credentials SET requested_conveyance='none',x5c=NULL",
        "UPDATE aegaeon.end_user_webauthn_credentials SET registered_at=2",
    ):
        expect_factor_refusal(
            statement,
            "immutable WebAuthn definition",
        )
    sql(
        "factor_shapes",
        "INSERT INTO aegaeon.end_user_totp_replay_state (environment_id,end_user_id) "
        "VALUES (%s,%s) ON CONFLICT DO NOTHING",
        identity,
    )
    sql(
        "factor_shapes",
        """INSERT INTO aegaeon.end_user_totp_factors
        (environment_id,end_user_id,id,envelope_version,wrapping_key_id,encrypted_seed)
        VALUES (%s,%s,gen_random_uuid(),1,gen_random_uuid(),decode(repeat('01',60),'hex'))""",
        identity,
    )
    expect_factor_refusal(
        "UPDATE aegaeon.end_user_totp_factors SET algorithm='SHA1',security_revision=2",
        "immutable TOTP definition",
    )
    expect_factor_refusal(
        "UPDATE aegaeon.end_user_totp_factors SET wrapping_key_id=gen_random_uuid()",
        "incomplete TOTP rewrap",
    )
    expect_factor_refusal(
        "UPDATE aegaeon.end_user_totp_factors SET encrypted_seed=decode(repeat('02',60),'hex')",
        "incomplete TOTP rewrap",
    )
    assert sql(
        "factor_shapes",
        """UPDATE aegaeon.end_user_totp_factors SET wrapping_key_id=gen_random_uuid(),
        encrypted_seed=decode(repeat('02',60),'hex') RETURNING security_revision""",
    ) == [(1,)]


def check_factor_shape_restore(fixture):
    sql("postgres", "CREATE DATABASE factor_shapes TEMPLATE upgraded")
    identity = sql(
        "factor_shapes", "SELECT environment_id,id FROM aegaeon.end_users ORDER BY id LIMIT 1"
    )[0]
    sql(
        "factor_shapes",
        """INSERT INTO aegaeon.end_user_webauthn_handles
        (environment_id,end_user_id,user_handle) VALUES (%s,%s,decode(repeat('ab',32),'hex'))
        ON CONFLICT DO NOTHING""",
        identity,
    )
    statement = """INSERT INTO aegaeon.end_user_webauthn_credentials
        (environment_id,end_user_id,credential_id,cose_algorithm,public_key,sign_count,
         backup_eligible,backup_state,aaguid,rp_id_hash,x5c,requested_conveyance,registered_at)
        VALUES (%s,%s,decode('abcd','hex'),-8,decode('01','hex'),0,false,false,
                decode(repeat('01',16),'hex'),decode(repeat('ab',32),'hex'),%s,'direct',1)"""
    for chain in ([b""], [b"x" * 16385], [b"x" * 50000], [b"x" * 150000], [b"x"] * 7, [None], []):
        try:
            sql("factor_shapes", statement, (*identity, chain))
        except psycopg.errors.CheckViolation:
            pass
        else:
            message = "invalid certificate length or array accepted"
            raise AssertionError(message)
    # A maximally bounded, compressible value must round-trip through COPY.
    chain = [bytes([i]) * 16384 for i in range(6)]
    sql("factor_shapes", statement, (*identity, chain))
    check_factor_definitions(identity)
    sql("factor_shapes", "UPDATE aegaeon.end_user_webauthn_credentials SET sign_count=1")
    try:
        sql("factor_shapes", "UPDATE aegaeon.end_user_webauthn_credentials SET sign_count=1")
    except psycopg.errors.RaiseException as error:
        message = str(error)
    else:
        message = "nonzero counter reused by a direct writer"
        raise AssertionError(message)
    assert "WebAuthn counter did not advance" in message
    # Metadata revocation must remain available without changing the count.
    sql(
        "factor_shapes",
        "UPDATE aegaeon.end_user_webauthn_credentials SET revoked_at=1,security_revision=2",
    )
    restore_factor_shapes(fixture, chain)


def restore_factor_shapes(fixture, chain):
    dump = fixture.args.output / "factor-shapes.dump"
    fixture.run(["pg_dump", "-Fc", "-f", str(dump), "factor_shapes"])
    sql("postgres", "CREATE DATABASE factor_shapes_restored")
    fixture.run(
        [
            "pg_restore",
            "--exit-on-error",
            "--single-transaction",
            "--dbname=factor_shapes_restored",
            str(dump),
        ]
    )
    observed = sql(
        "factor_shapes_restored",
        "SELECT x5c FROM aegaeon.end_user_webauthn_credentials "
        "WHERE credential_id=decode('abcd','hex')",
    )
    assert len(observed) == 1
    assert observed[0][0] == chain
    assert sql("factor_shapes", PHYSICAL) == sql("factor_shapes_restored", PHYSICAL)


def check_password_incarnation():
    # Roll back the positive controls too. The restored catalog must retain
    # the exact predecessor identity and all credential content.
    with psycopg.connect(dbname="upgraded") as db:
        db.execute("SET LOCAL ROLE catalog_runtime")
        user = "00000000-0000-0000-0000-000000000004"
        row = db.execute(
            "SELECT id, security_revision FROM aegaeon.end_user_password_credentials "
            "WHERE end_user_id=%s",
            (user,),
        ).fetchone()
        assert row
        assert row[1] == 1
        for change in (
            "password_hash='legacy'",
            "password_hash='legacy', id=gen_random_uuid()",
            "password_hash='legacy', security_revision=2",
            "status='REVOKED'",
            "end_user_id=gen_random_uuid()",
        ):
            try:
                with db.transaction():
                    query = psycopg.sql.SQL(
                        "UPDATE aegaeon.end_user_password_credentials SET {} WHERE end_user_id=%s"
                    ).format(psycopg.sql.SQL(change))
                    db.execute(query, (user,))
            except psycopg.errors.RaiseException as error:
                message = str(error)
            else:
                raise AssertionError(change)
            assert "invalid password credential incarnation" in message
        check_password_reset_and_revoke(db, user, row)


def check_password_reset_and_revoke(db, user, row):
    before = db.execute(
        "SELECT organization_identity_revision, organization_reauthentication_after "
        "FROM aegaeon.end_users WHERE id=%s",
        (user,),
    ).fetchone()
    changed = db.execute(
        "UPDATE aegaeon.end_user_password_credentials SET password_hash='replacement', "
        "id=gen_random_uuid(), security_revision=security_revision+1 "
        "WHERE end_user_id=%s RETURNING id, security_revision",
        (user,),
    ).fetchone()
    assert changed[0] != row[0]
    assert changed[1] == 2
    assert db.execute(
        "SELECT factor_kind, retired_at IS NOT NULL "
        "FROM aegaeon.end_user_retired_factor_ids WHERE factor_id=%s",
        (row[0],),
    ).fetchone() == ("password", True)
    assert db.execute(
        "SELECT factor_kind, retired_at IS NULL "
        "FROM aegaeon.end_user_retired_factor_ids WHERE factor_id=%s",
        (changed[0],),
    ).fetchone() == ("password", True)
    for forbidden in (
        (
            (
                "UPDATE aegaeon.end_user_password_credentials SET security_revision=1 "
                "WHERE end_user_id=%s"
            ),
            (user,),
        ),
        (
            (
                "UPDATE aegaeon.end_user_password_credentials SET password_hash='reused-id', "
                "id=%s, security_revision=security_revision+1 WHERE end_user_id=%s"
            ),
            (row[0], user),
        ),
    ):
        try:
            with db.transaction():
                db.execute(forbidden[0], forbidden[1])
        except psycopg.errors.RaiseException as error:
            message = str(error)
        else:
            message = f"forbidden password update accepted: {forbidden[0]}"
            raise AssertionError(message)
        assert "invalid password credential incarnation" in message
    check_retired_password_ids(db, user, row, changed)
    current = db.execute(
        "SELECT organization_identity_revision, organization_reauthentication_after "
        "FROM aegaeon.end_users WHERE id=%s",
        (user,),
    ).fetchone()
    assert current == before
    db.rollback()


def check_retired_password_ids(db, user, row, changed):
    db.execute(
        "UPDATE aegaeon.end_user_password_credentials SET status='REVOKED', "
        "security_revision=security_revision+1 WHERE end_user_id=%s",
        (user,),
    )
    try:
        with db.transaction():
            db.execute(
                "UPDATE aegaeon.end_user_password_credentials SET status='ACTIVE', "
                "security_revision=security_revision+1 WHERE end_user_id=%s",
                (user,),
            )
    except psycopg.errors.RaiseException as error:
        message = str(error)
    else:
        msg = "reactivation without rotating password id accepted"
        raise AssertionError(msg)
    assert "invalid password credential incarnation" in message
    db.execute("DELETE FROM aegaeon.end_user_password_credentials WHERE end_user_id=%s", (user,))
    for reused in (row[0], changed[0]):
        try:
            with db.transaction():
                db.execute(
                    "INSERT INTO aegaeon.end_user_password_credentials"
                    "(id, end_user_id, password_hash, status) "
                    "VALUES (%s, %s, 'reinsert', 'ACTIVE')",
                    (reused, user),
                )
        except psycopg.errors.RaiseException as error:
            message = str(error)
        else:
            msg = "retired password id reinsertion accepted"
            raise AssertionError(msg)
        assert "invalid password credential incarnation" in message


def check_contact_and_logout_revisions(database, previous):
    expected_tail = sql("fresh", REVISIONS)[-11:]
    assert [version for version, _ in expected_tail] == [
        migration.split("_", 1)[0]
        for migration in (
            CONTACT,
            MINIMAL_LOGOUT,
            REMEMBERED,
            OFFLINE_CONSENT,
            PALETTE,
            BRAND_ASSETS,
            NOTIFICATION_WIRE,
            CHALLENGES,
            LOCAL_FACTORS,
            LOCAL_AUTHORITY_TWO_AXIS,
            FINAL,
        )
    ]
    assert sql(database, REVISIONS) == [*previous, *expected_tail]


def connection_reader_privileges(database):
    # Import dependency inspection needs these non-secret columns. Compare
    # effective column rights, including inherited/table-wide grants, so a
    # missing grant and accidental exposure of encrypted credentials both fail.
    columns = {
        "id",
        "environment_id",
        "configuration_version_id",
        "connection_identifier",
        "connection_type",
        "issuer_url",
        "client_id",
        "client_auth_method",
        "status",
        "deleted_at",
    }
    observed = sql(
        database,
        """
        SELECT role_name, a.attname,
          has_column_privilege(role_name, a.attrelid, a.attnum, 'SELECT')
        FROM pg_attribute a CROSS JOIN
          unnest(ARRAY['aegaeon_subject_owner','catalog_maintenance']) role_name
        WHERE a.attrelid='aegaeon.connections'::regclass
          AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY role_name, a.attname
    """,
    )
    assert {
        column for role, column, allowed in observed if role == "aegaeon_subject_owner" and allowed
    } == columns
    assert not any(allowed for role, _, allowed in observed if role == "catalog_maintenance")
    return observed


def seed_lti(database):
    if not sql(database, "SELECT to_regclass('aegaeon.lti_registrations') IS NOT NULL")[0][0]:
        return
    sql(
        database,
        """
      INSERT INTO aegaeon.configuration_versions(id,environment_id,version_number,
        configuration_hash,configuration_document)
      VALUES('00000000-0000-0000-0000-000000000010','00000000-0000-0000-0000-000000000003',1,'fixture','{}');
      INSERT INTO aegaeon.clients(id,environment_id,configuration_version_id,
        client_identifier,name,client_type,
        redirect_uris,allowed_grant_types,allowed_scopes,token_endpoint_authentication_method)
      VALUES('00000000-0000-0000-0000-000000000011','00000000-0000-0000-0000-000000000003',
        '00000000-0000-0000-0000-000000000010','tool','Tool','PUBLIC','{https://tool.example/launch}','{authorization_code}','{openid}','none');
      INSERT INTO aegaeon.administrators(id,email,password_hash)
      VALUES('00000000-0000-0000-0000-000000000012','catalog@example.com','unusable');
      INSERT INTO aegaeon.lti_registrations(id,environment_id,client_record_id,client_id,revision)
      VALUES('00000000-0000-0000-0000-000000000013','00000000-0000-0000-0000-000000000003',
        '00000000-0000-0000-0000-000000000011','tool',1);
      INSERT INTO aegaeon.lti_registration_revisions(registration_id,revision,document,author_id)
      VALUES('00000000-0000-0000-0000-000000000013',1,'{"status":"disabled","name":"保存値"}',
        '00000000-0000-0000-0000-000000000012');
      INSERT INTO aegaeon.lti_identifiers(environment_id,kind,identifier,
        registration_id,deployment_id)
      SELECT '00000000-0000-0000-0000-000000000003','deployment',id,
        '00000000-0000-0000-0000-000000000013',id FROM unnest(ARRAY['Course','course','講義']) id;
      INSERT INTO aegaeon.lti_launch_intents(environment_id,registration_id,revision,
        runtime_revision,
        runtime_fingerprint,owner_id,subject,producer_client_id,producer_token_digest,producer_metadata,
        deployment_id,resource_link_id,roles,ticket_hash,status,created_at,expires_at)
      VALUES('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000013',1,
        '00000000-0000-0000-0000-000000000014','fixture','00000000-0000-0000-0000-000000000004',
        'persistent-owner','producer','unusable','{}','講義','resource','[]','unusable','cancelled',1,301);
    """,
    )


def preserved(database):
    core = sql(database, PRESERVED)
    available = sql(database, "SELECT to_regclass('aegaeon.lti_registrations') IS NOT NULL")[0][0]
    lti = {}
    for table in [
        "lti_registrations",
        "lti_registration_revisions",
        "lti_identifiers",
        "lti_launch_intents",
    ]:
        query = psycopg.sql.SQL(
            'SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text COLLATE "C") FROM {} t'
        ).format(psycopg.sql.Identifier("aegaeon", table))
        lti[table] = sql(database, query)[0][0] if available else None
    return {"core": core, "lti": lti}


def verify_initial_display_metadata(database):
    assert sql(
        database,
        "SELECT display_name,display_revision,revision,grant_generation "
        "FROM aegaeon.application_organizations WHERE external_id='legacy'",
    ) == [(None, 0, 1, 1)]
    assert sql(
        database,
        "SELECT display_label,display_revision,version "
        "FROM aegaeon.organization_role_definitions WHERE role_key='reader'",
    ) == [(None, 0, 7)]
    assert sql(database, "SELECT role_display_revision FROM aegaeon.authorization_domains") == [
        (0,)
    ]


class Fixture:
    def __init__(self, args, log):
        self.args = args
        self.log = log
        self.inventory = json.loads(args.baseline.read_text())

    def run(self, command, *, env=None, succeeds=True):
        # Fixed test tools/arguments; paths are supplied by the Nix derivation.
        result = subprocess.run(  # noqa: S603
            command, env=env, capture_output=True, text=True, timeout=60, check=False
        )
        self.log.write(result.stdout + result.stderr)
        self.log.flush()
        assert (result.returncode == 0) == succeeds, (command[0], result.returncode)
        return result.stdout + result.stderr

    def provision(self, database):
        self.run(
            [
                "psql",
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-v",
                "runtime_role=catalog_runtime",
                "-v",
                "migration_role=catalog_migration",
                "-v",
                "maintenance_role=catalog_maintenance",
                "-v",
                "commit=true",
                "-f",
                str(self.args.provision),
            ],
            env=os.environ | {"PGDATABASE": database},
        )
        self.run(
            [
                "psql",
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-v",
                "serving_role=catalog_runtime",
                "-v",
                "migration_role=catalog_migration",
                "-v",
                "bootstrap_role=catalog_bootstrap",
                "-v",
                "commit=true",
                "-f",
                str(self.args.management_provision),
            ],
            env=os.environ | {"PGDATABASE": database},
        )

    def migrate(self, database, directory, *, non_linear=False, succeeds=True):
        url = (
            f"postgresql://catalog_migration@/{database}?host={os.environ['PGHOST']}"
            "&sslmode=disable"
        )
        command = [
            "atlas",
            "migrate",
            "apply",
            "--url",
            url,
            "--dir",
            f"file://{directory}",
            "--revisions-schema",
            "public",
            "--lock-timeout",
            "5s",
        ]
        if non_linear:
            command += ["--exec-order", "non-linear"]
        return self.run(command, succeeds=succeeds)

    def setup(self):
        baseline_names = {item["name"] for item in self.inventory["files"]}
        candidate_names = {path.name for path in self.args.migrations.glob("*.sql")}
        assert candidate_names - baseline_names == {
            ORGANIZATIONS,
            MANAGEMENT,
            DISCOVERY,
            NOTIFICATIONS,
            DISPLAY,
            LOGOUT,
            CAPACITY,
            WITHDRAWAL,
            HOSTED,
            CONTACT,
            MINIMAL_LOGOUT,
            REMEMBERED,
            OFFLINE_CONSENT,
            PALETTE,
            BRAND_ASSETS,
            NOTIFICATION_WIRE,
            CHALLENGES,
            LOCAL_FACTORS,
            LOCAL_AUTHORITY_TWO_AXIS,
            FINAL,
        }
        assert baseline_names <= candidate_names
        baseline = Path(os.environ["TMPDIR"]) / "baseline-migrations"
        baseline.mkdir()
        for item in self.inventory["files"]:
            source = self.args.migrations / item["name"]
            assert hashlib.sha256(source.read_bytes()).hexdigest() == item["sha256"]
            shutil.copyfile(source, baseline / item["name"])
        sql(
            "postgres",
            "CREATE ROLE catalog_migration LOGIN; "
            "CREATE ROLE catalog_runtime LOGIN; CREATE ROLE catalog_maintenance LOGIN; "
            "CREATE ROLE catalog_bootstrap LOGIN;",
        )
        # Nix's Unix-trust supplier needs no password. An explicitly supplied
        # TCP/SCRAM fixture password also authenticates its disposable logins.
        if password := os.environ.get("PGPASSWORD"):
            with psycopg.connect(dbname="postgres", autocommit=True) as db:
                for role in (
                    "catalog_migration",
                    "catalog_runtime",
                    "catalog_maintenance",
                    "catalog_bootstrap",
                ):
                    db.execute(
                        psycopg.sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                            psycopg.sql.Identifier(role), psycopg.sql.Literal(password)
                        )
                    )
        for name in ["upgraded", "fresh", "from_schema"]:
            sql("postgres", f"CREATE DATABASE {name} OWNER catalog_migration")
            self.provision(name)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{baseline}"])
        self.migrate("upgraded", baseline)
        self.provision("upgraded")
        sql("upgraded", SEED)
        seed_lti("upgraded")

    def upgrade(self):
        before = preserved("upgraded")
        revisions = sql("upgraded", REVISIONS)
        # Fail after the Organizations DDL has run, with the exact candidate SQL.
        # Removing the test-only fault must allow ordinary Atlas retry, without
        # patching the revision ledger or accepting a partially applied schema.
        sql(
            "upgraded",
            """
          CREATE FUNCTION public.reject_runtime_fixture() RETURNS event_trigger
          LANGUAGE plpgsql AS $$ BEGIN
            IF current_query() LIKE '%CREATE TABLE aegaeon.runtime_security_budgets%' THEN
              RAISE EXCEPTION 'injected runtime table installation failure';
            END IF;
          END $$;
          CREATE EVENT TRIGGER reject_runtime_fixture ON ddl_command_start
            WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION public.reject_runtime_fixture();
        """,
        )
        failed = self.migrate("upgraded", self.args.migrations, succeeds=False)
        assert "injected runtime table installation failure" in failed
        assert preserved("upgraded") == before
        assert sql("upgraded", REVISIONS) == revisions
        assert sql("upgraded", "SELECT to_regclass('aegaeon.authorization_domains')")[0][0] is None
        sql(
            "upgraded",
            "DROP EVENT TRIGGER reject_runtime_fixture; "
            "DROP FUNCTION public.reject_runtime_fixture()",
        )
        self.migrate_with_open_confirmation()
        observed_revisions = dict(sql("upgraded", REVISIONS))
        assert all(observed_revisions[version] == digest for version, digest in revisions)
        assert preserved("upgraded") == before
        assert sql(
            "upgraded", "SELECT security_revision FROM aegaeon.end_user_password_credentials"
        ) == [(1,)]
        # The client and its ordinary login redirect predate this migration.
        assert sql(
            "upgraded",
            """SELECT redirect_uris,managed_post_logout_redirect_uris
          FROM aegaeon.clients WHERE client_identifier='tool'""",
        ) == [(["https://tool.example/launch"], [])]
        self.provision("upgraded")
        self.migrate("fresh", self.args.migrations)
        self.provision("fresh")
        for database in ("upgraded", "fresh"):
            check_inventory_locks(database)
        assert connection_reader_privileges("upgraded") == connection_reader_privileges("fresh")
        assert sql("upgraded", PHYSICAL) == sql("fresh", PHYSICAL)
        assert sql("upgraded", RUNTIME_SHAPE) == sql("fresh", RUNTIME_SHAPE)
        assert sql("upgraded", PREFLIGHT) == sql("fresh", PREFLIGHT)
        return before

    def migrate_with_open_confirmation(self):
        # The in-flight writer runs on the last schema the previous server used.
        previous = Path(os.environ["TMPDIR"]) / "previous-logout-migrations"
        previous.mkdir()
        for migration in self.args.migrations.glob("*.sql"):
            if migration.name < MINIMAL_LOGOUT:
                shutil.copyfile(migration, previous / migration.name)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{previous}"])
        self.migrate("upgraded", previous)
        insert = """
            INSERT INTO aegaeon.logout_confirmations
                (environment_id,issuer,token_sha256,browser_sha256,request_snapshot,
                 presented_at,session_sha256,subject,expires_at)
            VALUES ('00000000-0000-0000-0000-000000000003','test-logout',
                    %s,'test-browser','{"state":"old-opaque-state"}',
                    now(),'old-session','old-subject',now() + %s::interval)
        """
        sql("upgraded", insert, ("expired", "-1 minute"))
        sql("upgraded", insert, ("pending", "5 minutes"))
        with ThreadPoolExecutor(max_workers=1) as executor:
            with psycopg.connect(dbname="upgraded") as legacy:
                legacy.execute(insert, ("in-flight", "5 minutes"))
                migrate = executor.submit(self.migrate, "upgraded", self.args.migrations)
                end = time.monotonic() + 50
                while not sql(
                    "upgraded",
                    """SELECT 1 FROM pg_locks
                       WHERE relation='aegaeon.logout_confirmations'::regclass
                         AND mode='AccessExclusiveLock' AND NOT granted
                         AND %s=ANY(pg_blocking_pids(pid))""",
                    (legacy.info.backend_pid,),
                ):
                    if migrate.done():
                        migrate.result()
                        message = "cutover finished with the legacy write open"
                        raise AssertionError(message)
                    if time.monotonic() >= end:
                        message = "logout migration did not reach the in-flight write"
                        raise TimeoutError(message)
                    time.sleep(0.05)
            migrate.result()
        self.check_logout_finalization(insert)

    def check_logout_finalization(self, insert):
        # Both formats are admitted during the handoff. Preserve admission
        # charges and absolute expiry for every original and overlapping write.
        sql("upgraded", insert, ("after-expand", "5 minutes"))
        sql(
            "upgraded",
            """INSERT INTO aegaeon.logout_confirmations
                   (environment_id,issuer,token_sha256,browser_sha256,request_snapshot,
                    presented_at,session_sha256,subject,expires_at)
               SELECT environment_id,'test-batch','batch-' || n,browser_sha256,request_snapshot,
                      presented_at,session_sha256,subject,expires_at
               FROM aegaeon.logout_confirmations CROSS JOIN generate_series(1,257) AS n
               WHERE issuer='test-logout' AND token_sha256='after-expand'""",
        )
        identities = (
            "SELECT id,expires_at FROM aegaeon.logout_confirmations "
            "WHERE issuer IN ('test-logout','test-batch') ORDER BY id"
        )
        original = sql("upgraded", identities)
        assert len(original) == 261
        self.finalize_confirmations("upgraded")
        self.check_scrubbed_confirmations("upgraded")
        assert sql("upgraded", identities) == original
        assert sql(
            "upgraded",
            """SELECT count(*) FROM aegaeon.logout_confirmations
               WHERE issuer='test-batch' AND request_snapshot IS NULL
                 AND verified_continuation=decode('00','hex')
                 AND session_sha256 IS NULL AND subject IS NULL""",
        ) == [(257,)]
        with psycopg.connect(dbname="upgraded", autocommit=True) as database:
            rejected_by = None
            try:
                database.execute(insert, ("late-legacy", "5 minutes"))
            except psycopg.errors.CheckViolation as error:
                rejected_by = error.diag.constraint_name
            assert rejected_by == "logout_confirmations_sealed_only"

    def finalize_confirmations(self, database):
        self.run(
            ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-f", str(self.args.logout_finalizer)],
            env=os.environ | {"PGDATABASE": database},
        )

    @staticmethod
    def check_scrubbed_confirmations(database):
        assert sql(
            database,
            """SELECT token_sha256, encode(verified_continuation,'hex'),
               request_snapshot IS NULL,session_sha256,subject
               FROM aegaeon.logout_confirmations
               WHERE issuer='test-logout' ORDER BY token_sha256""",
        ) == [
            (token, "00", True, None, None)
            for token in ("after-expand", "expired", "in-flight", "pending")
        ]
        assert sql(
            database,
            """SELECT conname,convalidated FROM pg_constraint
               WHERE conrelid='aegaeon.logout_confirmations'::regclass
               AND conname IN ('logout_confirmations_representation',
                               'logout_confirmations_sealed_only')
               ORDER BY conname""",
        ) == [
            ("logout_confirmations_representation", True),
            ("logout_confirmations_sealed_only", True),
        ]

    def challenge_grants(self):
        sql("postgres", "CREATE ROLE catalog_writer LOGIN")
        for database in ("fresh", "upgraded"):
            for role in ("catalog_runtime", "catalog_writer"):
                self.run(
                    [
                        "psql",
                        "-X",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-v",
                        f"runtime_role={role}",
                        "-v",
                        "authority_runtime_role=catalog_runtime",
                        "-v",
                        "management_runtime_role=catalog_writer",
                        "-v",
                        "commit=true",
                        "-f",
                        str(self.args.ordinary_provision),
                    ],
                    env=os.environ | {"PGDATABASE": database},
                )
            assert sql(
                database,
                """SELECT grantee,privilege_type FROM information_schema.role_table_grants
                   WHERE table_schema='aegaeon' AND table_name='runtime_webauthn_challenges'
                   AND grantee IN ('catalog_runtime','catalog_writer') ORDER BY privilege_type""",
            ) == [("catalog_runtime", action) for action in ("DELETE", "INSERT", "SELECT")]
            assert sql(
                database,
                """SELECT has_any_column_privilege('catalog_writer',
                   'aegaeon.runtime_webauthn_challenges','SELECT,INSERT,UPDATE,REFERENCES')""",
            ) == [(False,)]
            assert sql(database, PREFLIGHT)
        check_password_incarnation()

    def runtime_activation(self):
        # Actual product provisioning and operator SQL, without fixture-only grants.
        # The pre-PR application login already needs ordinary schema usage.
        sql("fresh", "GRANT USAGE ON SCHEMA aegaeon TO catalog_runtime")
        self.run(
            [
                "psql",
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-v",
                "runtime_role=catalog_runtime",
                "-v",
                "commit=true",
                "-f",
                str(self.args.runtime_provision),
            ],
            env=os.environ | {"PGDATABASE": "fresh"},
        )
        assert sql("fresh", PREFLIGHT)
        with psycopg.connect(dbname="fresh", user="catalog_runtime") as connection:
            connection.execute("SELECT * FROM aegaeon.end_user_identity_owners LIMIT 1")
            connection.execute("SELECT * FROM aegaeon.end_user_subject_reservations LIMIT 1")
            assert connection.execute("SELECT * FROM aegaeon_lifecycle.current").fetchall() == []
            assert not connection.execute(
                "SELECT has_function_privilege(current_user,"
                "'aegaeon_lifecycle.activate_v1(uuid,uuid,uuid,uuid,jsonb)','EXECUTE')"
            ).fetchone()[0]
        values = [
            "deployment_id=10000000-0000-0000-0000-000000000001",
            "previous_generation=",
            "generation=10000000-0000-0000-0000-000000000002",
            "operation_id=10000000-0000-0000-0000-000000000003",
        ]
        command = ["psql", "-X", "-v", "ON_ERROR_STOP=1"]
        for value in values:
            command += ["-v", value]
        environment = os.environ | {"PGDATABASE": "fresh", "PGUSER": "catalog_maintenance"}
        self.run([*command, "-f", str(self.args.activation)], env=environment)
        assert sql("fresh", "SELECT count(*) FROM aegaeon_lifecycle.current")[0][0] == 0
        self.run([*command, "-v", "commit=true", "-f", str(self.args.activation)], env=environment)
        assert sql("fresh", "SELECT count(*) FROM aegaeon_lifecycle.activations")[0][0] == 1
        # A lost-response retry cannot accidentally create another activation.
        self.run(
            [*command, "-v", "commit=true", "-f", str(self.args.activation)],
            env=environment,
            succeeds=False,
        )
        assert (
            sql("fresh", "SELECT actor FROM aegaeon_lifecycle.activations")[0][0]
            == "catalog_maintenance"
        )

    def predecessors(self):
        # Actual earlier checkers fail on the combined database; no simulated result.
        rejected = []
        predecessors = [
            "20261102103000_lti_admission_inventory.sql",
            ORGANIZATIONS,
            MANAGEMENT,
            DISCOVERY,
            NOTIFICATIONS,
            DISPLAY,
            LOGOUT,
            CAPACITY,
            WITHDRAWAL,
            HOSTED,
            CONTACT,
            MINIMAL_LOGOUT,
            REMEMBERED,
            OFFLINE_CONSENT,
            PALETTE,
            BRAND_ASSETS,
            NOTIFICATION_WIRE,
            CHALLENGES,
            LOCAL_FACTORS,
            LOCAL_AUTHORITY_TWO_AXIS,
        ]
        for name in [*predecessors, FINAL]:
            source = (self.args.migrations / name).read_text()
            definition = re.search(
                r"CREATE OR REPLACE FUNCTION aegaeon.subject_history_preflight\(.*?"
                r"AS \$(?P<tag>functionx?)\$.*?\$(?P=tag)\$;",
                source,
                re.DOTALL,
            ).group()
            sql("upgraded", definition)
            observed_error = None
            try:
                sql("upgraded", PREFLIGHT)
            except psycopg.errors.RaiseException as error:
                observed_error = str(error)
            if name == FINAL:
                assert observed_error is None
            else:
                assert observed_error is not None
                assert any(
                    message in observed_error
                    for message in [
                        "subject physical schema or trigger definition mismatch",
                        "unexpected or duplicate Atlas revision",
                    ]
                )
                rejected.append(name)
        assert rejected == predecessors
        return rejected

    def migration_prefix(self, name, first_excluded):
        directory = Path(os.environ["TMPDIR"]) / name
        directory.mkdir()
        for source in self.args.migrations.glob("*.sql"):
            if source.name < first_excluded:
                shutil.copyfile(source, directory / source.name)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        return directory

    def notification_upgrade(self):
        # Upgrade an already deployed Organizations database, preserving legacy
        # hashes rather than inventing sendable messages from unavailable proofs.
        directory = self.migration_prefix("notification-predecessor", NOTIFICATIONS)
        database = "notification_upgrade"
        sql("postgres", f"CREATE DATABASE {database} OWNER catalog_migration")
        self.provision(database)
        self.migrate(database, directory)
        self.provision(database)
        sql(database, SEED)
        sql(
            database,
            """
            INSERT INTO aegaeon.authorization_domains(id,environment_id,name)
            VALUES('20000000-0000-0000-0000-000000000001',
              '00000000-0000-0000-0000-000000000003','Legacy');
            INSERT INTO aegaeon.application_organizations(
              id,environment_id,domain_id,external_id,state)
            VALUES('20000000-0000-0000-0000-000000000002',
              '00000000-0000-0000-0000-000000000003',
              '20000000-0000-0000-0000-000000000001','legacy','provisioning');
            INSERT INTO aegaeon.organization_role_definitions(
              environment_id,domain_id,role_key,privileges,version)
            VALUES('00000000-0000-0000-0000-000000000003',
              '20000000-0000-0000-0000-000000000001','reader','["read"]',7);
            INSERT INTO aegaeon.organization_invitations(id,environment_id,domain_id,
              organization_id,recipient,authority,issued_at,expires_at,
              delivery_revision,delivered_at,capability_hash,delivery_outcome)
            VALUES('20000000-0000-0000-0000-000000000003',
              '00000000-0000-0000-0000-000000000003',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000002','legacy@example.test','{}',
              100,1000,1,101,decode(repeat('01',32),'hex'),'uncertain');
            INSERT INTO aegaeon.organization_invitation_challenges(id,environment_id,domain_id,
              invitation_id,invitation_delivery_revision,recipient_binding,request_key,
              issued_at,expires_at,delivery_revision,delivered_at,capability_hash,delivery_outcome)
            VALUES('20000000-0000-0000-0000-000000000004',
              '00000000-0000-0000-0000-000000000003',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000003',1,'{}','legacy-challenge',
              102,300,1,103,decode(repeat('02',32),'hex'),'uncertain');
            """,
        )
        query = """SELECT jsonb_build_object(
          'invitations',(SELECT jsonb_agg(to_jsonb(i)) FROM aegaeon.organization_invitations i),
          'challenges',(SELECT jsonb_agg(to_jsonb(c))
            FROM aegaeon.organization_invitation_challenges c))"""
        before = sql(database, query)
        revisions = sql(database, REVISIONS)
        sql(
            database,
            """
            CREATE FUNCTION public.reject_notification_fixture() RETURNS event_trigger
            LANGUAGE plpgsql AS $$ BEGIN
              IF current_query() LIKE '%CREATE INDEX notification_messages_retention%' THEN
                RAISE EXCEPTION 'injected notification installation failure';
              END IF;
            END $$;
            CREATE EVENT TRIGGER reject_notification_fixture ON ddl_command_start
              WHEN TAG IN ('CREATE INDEX') EXECUTE FUNCTION public.reject_notification_fixture();
            """,
        )
        failure = self.migrate(database, self.args.migrations, succeeds=False)
        assert "injected notification installation failure" in failure
        assert sql(database, REVISIONS) == revisions
        assert sql(database, query) == before
        assert sql(database, "SELECT to_regclass('aegaeon.notification_messages')")[0][0] is None
        sql(
            database,
            "DROP EVENT TRIGGER reject_notification_fixture; "
            "DROP FUNCTION public.reject_notification_fixture()",
        )
        for migration in (NOTIFICATIONS, DISPLAY, LOGOUT):
            shutil.copyfile(self.args.migrations / migration, directory / migration)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        self.migrate(database, directory)
        assert sql(database, "SELECT count(*) FROM aegaeon.notification_messages") == [(0,)]
        self.public_capacity_upgrade(database, directory)
        self.provision(database)
        assert sql(database, query) == before
        verify_initial_display_metadata(database)
        upgraded_revisions = sql(database, REVISIONS)
        assert upgraded_revisions[: len(revisions)] == revisions
        assert [version for version, _ in upgraded_revisions[len(revisions) :]] == [
            NOTIFICATIONS.split("_", 1)[0],
            DISPLAY.split("_", 1)[0],
            LOGOUT.split("_", 1)[0],
            CAPACITY.split("_", 1)[0],
            WITHDRAWAL.split("_", 1)[0],
            HOSTED.split("_", 1)[0],
            CONTACT.split("_", 1)[0],
            MINIMAL_LOGOUT.split("_", 1)[0],
            REMEMBERED.split("_", 1)[0],
            OFFLINE_CONSENT.split("_", 1)[0],
            PALETTE.split("_", 1)[0],
            BRAND_ASSETS.split("_", 1)[0],
            NOTIFICATION_WIRE.split("_", 1)[0],
            CHALLENGES.split("_", 1)[0],
            LOCAL_FACTORS.split("_", 1)[0],
            LOCAL_AUTHORITY_TWO_AXIS.split("_", 1)[0],
            FINAL.split("_", 1)[0],
        ]
        assert sql(database, PHYSICAL) == sql("fresh", PHYSICAL)

    def seed_legacy_notification_inventory(self, database):
        seed = """
          WITH fixture(purpose, scope, terminal) AS (VALUES
            ('public_registration', 'environment', false),
            ('password_recovery', 'environment', true),
            ('contact_verification', 'environment', false),
            ('contact_changed', 'environment', true),
            ('organization_invitation', 'organization', false)
          ), rows AS MATERIALIZED (
            SELECT gen_random_uuid() AS id, e.id AS environment_id, purpose, scope, terminal,
              CASE WHEN scope='organization' THEN d.id END AS domain_id,
              CASE WHEN scope='organization' THEN o.id END AS organization_id,
              gen_random_uuid() AS deployment_id, gen_random_uuid() AS generation
            FROM fixture CROSS JOIN aegaeon.environments e
            JOIN aegaeon.authorization_domains d ON d.environment_id=e.id
            JOIN aegaeon.application_organizations o ON o.domain_id=d.id
          )
          INSERT INTO aegaeon.notification_messages
            (id, environment_id, domain_id, organization_id, object_id, deployment_id,
             runtime_generation, purpose, key_version, context, encrypted_payload, created_at,
             expires_at, available_at, state, terminal_at, terminal_reason)
          SELECT id, environment_id, domain_id, organization_id, id, deployment_id, generation,
            purpose, 'fixture', jsonb_build_object('message_id',id,'purpose',purpose,
              'deployment_id',deployment_id,'runtime_generation',generation,'expires_at',200,
              'template',purpose,'template_version',
              CASE WHEN scope='organization' THEN 2 ELSE 1 END,
              'scope',jsonb_strip_nulls(jsonb_build_object('kind',scope,'environment_id',environment_id,
                'domain_id',domain_id,'organization_id',organization_id))),
            CASE WHEN NOT terminal THEN 'retained fixture' END, 100, 200, 100,
            CASE WHEN terminal THEN 'terminal' ELSE 'pending' END,
            CASE WHEN terminal THEN 105 END, CASE WHEN terminal THEN 'accepted' END FROM rows
          WHERE (purpose IN ('public_registration','password_recovery')) = %s
        """
        inventory_command = ["psql", "-X", "-f", str(self.args.notification_wire_inventory)]
        environment = os.environ | {"PGDATABASE": database}
        assert "organization_v2=0 environment_v3=0 unclassified=0" in self.run(
            inventory_command, env=environment
        )
        sql(database, seed, (False,))
        assert "organization_v2=1 environment_v3=2 unclassified=0" in self.run(
            inventory_command, env=environment
        )
        originals = sql(database, "SELECT id,context::text FROM aegaeon.notification_messages")
        sql(
            database,
            """UPDATE aegaeon.notification_messages SET context = CASE purpose
                WHEN 'organization_invitation' THEN jsonb_set(context,'{template_version}','"2"')
                WHEN 'contact_verification' THEN context || '{"adapter_wire_version":null}'
                ELSE jsonb_set(context,'{scope,unexpected}','true') END""",
        )
        assert "organization_v2=0 environment_v3=0 unclassified=3" in self.run(
            inventory_command, env=environment, succeeds=False
        )
        for message_id, context in originals:
            sql(
                database,
                "UPDATE aegaeon.notification_messages SET context=%s::jsonb WHERE id=%s",
                (context, message_id),
            )
        # The historical capacity fixture also reserves work for future public
        # producers. An Environment scope alone cannot give it a v3 contract.
        sql(database, seed, (True,))
        assert "organization_v2=1 environment_v3=2 unclassified=2" in self.run(
            inventory_command, env=environment, succeeds=False
        )

    def public_capacity_upgrade(self, database, directory):
        self.seed_legacy_notification_inventory(database)
        inventory = "SELECT to_jsonb(m) FROM aegaeon.notification_messages m ORDER BY id"
        columns = """SELECT attname FROM pg_attribute
          WHERE attrelid='aegaeon.notification_queue_capacity'::regclass
            AND attnum>0 AND NOT attisdropped ORDER BY attnum"""
        messages = sql(database, inventory)
        assert len(messages) == 5
        predecessor = sql(database, REVISIONS)
        original_columns = sql(database, columns)
        shutil.copyfile(self.args.migrations / CAPACITY, directory / CAPACITY)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        for damage in (
            None,  # Messages without a physical capacity row.
            (2, 5),  # The active count disagrees with the message states.
            (3, 4),  # The retained count omits one message.
        ):
            if damage is not None:
                sql(
                    database,
                    """INSERT INTO aegaeon.notification_queue_capacity
                       SELECT id,%s,%s FROM aegaeon.environments
                       ON CONFLICT (environment_id) DO UPDATE SET
                         active_messages=excluded.active_messages,
                         retained_messages=excluded.retained_messages""",
                    damage,
                )
            counts = "SELECT * FROM aegaeon.notification_queue_capacity ORDER BY environment_id"
            damaged = sql(database, counts)
            failure = self.migrate(database, directory, succeeds=False)
            assert "notification queue physical inventory mismatch" in failure
            assert sql(database, REVISIONS) == predecessor
            assert sql(database, columns) == original_columns
            assert sql(database, inventory) == messages
            assert sql(database, counts) == damaged

        sql(database, "UPDATE aegaeon.notification_queue_capacity SET retained_messages=5")
        self.migrate(database, directory)
        assert sql(database, inventory) == messages
        occupancy = """SELECT active_messages, retained_messages,
               public_active_messages, public_retained_messages
               FROM aegaeon.notification_queue_capacity"""
        assert sql(database, occupancy) == [(3, 5, 1, 2)]
        self.withdrawn_address_upgrade(database, directory)
        assert sql(database, inventory) == messages
        assert sql(database, occupancy) == [(3, 5, 1, 2)]
        self.notification_wire_upgrade(database, directory, inventory, occupancy)

    def notification_wire_upgrade(self, database, directory, inventory, occupancy):
        # The preceding capacity fixture includes two synthetic public messages
        # for which no legacy producer contract exists.
        revisions = sql(database, REVISIONS)
        original = sql(database, inventory)
        counts = sql(database, occupancy)
        shutil.copyfile(self.args.migrations / NOTIFICATION_WIRE, directory / NOTIFICATION_WIRE)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        failure = self.migrate(database, directory, succeeds=False)
        assert "unclassified notification wire format" in failure
        assert sql(database, REVISIONS) == revisions
        assert sql(database, inventory) == original
        assert sql(database, occupancy) == counts

        # Exercise a classifiable inventory on this disposable test database.
        # Keep every byte of each known message and its original delivery state.
        sql(
            database,
            """WITH removed AS (
                 DELETE FROM aegaeon.notification_messages
                 WHERE purpose IN ('public_registration','password_recovery')
                 RETURNING environment_id,state
               ), totals AS (
                 SELECT environment_id,count(*) AS retained,
                        count(*) FILTER (WHERE state <> 'terminal') AS active
                 FROM removed GROUP BY environment_id
               ) UPDATE aegaeon.notification_queue_capacity c
                    SET active_messages=active_messages-totals.active,
                        retained_messages=retained_messages-totals.retained,
                        public_active_messages=public_active_messages-totals.active,
                        public_retained_messages=public_retained_messages-totals.retained
                   FROM totals WHERE c.environment_id=totals.environment_id""",
        )
        preserved = (
            "SELECT to_jsonb(m)-'wire_version' FROM aegaeon.notification_messages m ORDER BY id"
        )
        known = sql(database, preserved)
        counts = sql(database, occupancy)
        assert len(known) == 3
        assert counts == [(2, 3, 0, 0)]
        self.migrate(database, directory)
        assert sql(database, preserved) == known
        assert sql(database, occupancy) == counts
        assert sql(database, REVISIONS)[:-1] == revisions
        versions = (
            "SELECT wire_version,count(*) FROM aegaeon.notification_messages GROUP BY 1 ORDER BY 1"
        )
        assert sql(database, versions) == [(2, 1), (3, 2)]

        self.challenge_upgrade(database, directory, preserved, occupancy)

    def challenge_upgrade(self, database, directory, preserved, occupancy):
        known = sql(database, preserved)
        counts = sql(database, occupancy)
        shutil.copyfile(self.args.migrations / CHALLENGES, directory / CHALLENGES)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        self.migrate(database, directory)
        assert sql(database, REVISIONS) == sql("fresh", REVISIONS)[:-3]
        assert sql(database, preserved) == known
        assert sql(database, occupancy) == counts

        self.factor_upgrade(database, directory, preserved, occupancy)

    def factor_upgrade(self, database, directory, preserved, occupancy):
        known = sql(database, preserved)
        counts = sql(database, occupancy)
        # Upgrade a populated predecessor with the original revision hashes.
        sql(
            database,
            """INSERT INTO aegaeon.runtime_webauthn_challenges
               (namespace,environment_id,browser_transaction_id,purpose,rp_id,origin,challenge,
                issued_at_epoch_secs,expires_at_epoch_secs,expires_at)
               SELECT 'fixture',id,gen_random_uuid(),'discoverable','issuer.example',
                      'https://issuer.example',decode(repeat('ab',32),'hex'),1,121,to_timestamp(121)
               FROM aegaeon.environments ORDER BY id LIMIT 1""",
        )
        challenges = "SELECT to_jsonb(c) FROM aegaeon.runtime_webauthn_challenges c"
        challenge = sql(database, challenges)
        assert len(challenge) == 1
        dump = self.args.output / "before-factors.dump"
        self.run(["pg_dump", "-Fc", "--file", str(dump), database])
        physical = sql(database, PHYSICAL)
        before = sql(database, REVISIONS)
        shutil.copyfile(self.args.migrations / LOCAL_FACTORS, directory / LOCAL_FACTORS)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        self.migrate(database, directory)
        assert sql(database, REVISIONS)[:-1] == before
        assert sql(database, REVISIONS) == sql("fresh", REVISIONS)[:-2]
        shutil.copyfile(
            self.args.migrations / LOCAL_AUTHORITY_TWO_AXIS, directory / LOCAL_AUTHORITY_TWO_AXIS
        )
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        self.migrate(database, directory)
        assert sql(database, REVISIONS)[:-2] == before
        assert sql(database, REVISIONS) == sql("fresh", REVISIONS)[:-1]
        shutil.copyfile(self.args.migrations / FINAL, directory / FINAL)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        self.migrate(database, directory)
        assert sql(database, REVISIONS)[:-3] == before
        assert sql(database, REVISIONS) == sql("fresh", REVISIONS)
        assert sql(database, PHYSICAL) == sql("fresh", PHYSICAL)
        assert sql(database, preserved) == known
        assert sql(database, occupancy) == counts

        assert sql(database, challenges) == challenge

        self.restore_factor_predecessor(
            directory,
            dump,
            {
                "physical": physical,
                "revisions": before,
                "preserved": (preserved, known),
                "occupancy": (occupancy, counts),
                "challenges": (challenges, challenge),
            },
        )

    def restore_factor_predecessor(self, directory, dump, snapshot):
        physical = snapshot["physical"]
        before = snapshot["revisions"]
        preserved, known = snapshot["preserved"]
        occupancy, counts = snapshot["occupancy"]
        challenges, challenge = snapshot["challenges"]
        # With writers still stopped, recover the complete previous generation
        # in a separate database. Never delete Atlas revision entries by hand.
        sql("postgres", "CREATE DATABASE predecessor OWNER catalog_migration")
        self.run(
            [
                "pg_restore",
                "--exit-on-error",
                "--single-transaction",
                "--dbname=predecessor",
                str(dump),
            ]
        )
        assert sql("predecessor", PHYSICAL) == physical
        assert sql("predecessor", REVISIONS) == before
        assert sql("predecessor", preserved) == known
        assert sql("predecessor", occupancy) == counts
        assert sql("predecessor", "SELECT to_regclass('aegaeon.end_user_totp_replay_state')") == [
            (None,)
        ]

        assert sql("predecessor", challenges) == challenge
        for _ in range(2):
            self.migrate("predecessor", directory)
            assert sql("predecessor", REVISIONS) == sql("fresh", REVISIONS)
            assert sql("predecessor", PHYSICAL) == sql("fresh", PHYSICAL)
            assert sql("predecessor", challenges) == challenge
            assert sql("predecessor", preserved) == known
            assert sql("predecessor", occupancy) == counts

    def withdrawn_address_upgrade(self, database, directory):
        shutil.copyfile(self.args.migrations / WITHDRAWAL, directory / WITHDRAWAL)
        self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
        self.migrate(database, directory)
        sql(
            database,
            """INSERT INTO aegaeon.end_user_registration_generations
               SELECT environment_id, decode(repeat('ab',32),'hex'), gen_random_uuid()
               FROM aegaeon.notification_queue_capacity""",
        )
        ledger = "SELECT * FROM aegaeon.end_user_registration_generations ORDER BY environment_id"
        released = sql(database, ledger)
        assert len(released) == 1
        for migration in (
            HOSTED,
            CONTACT,
            MINIMAL_LOGOUT,
            REMEMBERED,
            OFFLINE_CONSENT,
            PALETTE,
            BRAND_ASSETS,
        ):
            predecessor = sql(database, REVISIONS)
            shutil.copyfile(self.args.migrations / migration, directory / migration)
            self.run(["atlas", "migrate", "hash", "--dir", f"file://{directory}"])
            self.migrate(database, directory)
            revisions = sql(database, REVISIONS)
            assert revisions[:-1] == predecessor
            assert revisions[-1][0] == migration.split("_", 1)[0]
            assert sql(database, ledger) == released

    def device_approval_upgrade(self):
        directory = self.migration_prefix("device-approval-predecessor", CONTACT)
        database = "device_approval_upgrade"
        sql("postgres", f"CREATE DATABASE {database} OWNER catalog_migration")
        self.provision(database)
        self.migrate(database, directory)
        self.provision(database)
        sql(
            database,
            """
            INSERT INTO aegaeon.runtime_device_codes(namespace,device_digest,user_digest,
              client_id,status,subject,expires_us,interval_secs)
            SELECT 'legacy',decode(repeat((n+1)::text,64),'hex'),
              decode(repeat((n+1)::text,64),'hex'),'client',n,
              CASE WHEN n=1 THEN 'subject' END,9223372036854775807,5
            FROM generate_series(0,2) n;
        """,
        )
        query = """SELECT jsonb_agg(to_jsonb(d)-'approval_authentication'
          ORDER BY status) FROM aegaeon.runtime_device_codes d"""
        before = sql(database, query)
        revisions = sql(database, REVISIONS)
        sql(
            database,
            """
            CREATE FUNCTION public.reject_device_fixture() RETURNS event_trigger
            LANGUAGE plpgsql AS $$ BEGIN
              IF current_query() LIKE '%ADD COLUMN approval_authentication%' THEN
                RAISE EXCEPTION 'injected device approval installation failure';
              END IF;
            END $$;
            CREATE EVENT TRIGGER reject_device_fixture ON ddl_command_start
              WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION public.reject_device_fixture();
        """,
        )
        failure = self.migrate(database, self.args.migrations, succeeds=False)
        assert "injected device approval installation failure" in failure
        assert sql(database, REVISIONS) == revisions
        assert sql(database, query) == before
        assert (
            sql(
                database,
                """SELECT count(*) FROM information_schema.columns
          WHERE table_schema='aegaeon' AND table_name='runtime_device_codes'
            AND column_name='approval_authentication'""",
            )[0][0]
            == 0
        )
        sql(
            database,
            "DROP EVENT TRIGGER reject_device_fixture; "
            "DROP FUNCTION public.reject_device_fixture()",
        )
        self.migrate(database, self.args.migrations)
        self.provision(database)
        check_contact_and_logout_revisions(database, revisions)
        assert sql(database, query) == before
        assert (
            sql(
                database,
                "SELECT count(*) FROM aegaeon.runtime_device_codes "
                "WHERE approval_authentication IS NOT NULL",
            )[0][0]
            == 0
        )
        assert sql(database, PHYSICAL) == sql("fresh", PHYSICAL)
        assert sql(database, PREFLIGHT) == sql("fresh", PREFLIGHT)
        device_approval_bounds(database)

    def schema(self):
        # Physical shape only: never invent an Atlas history for the schema artifact.
        self.run(
            ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-f", str(self.args.schema)],
            env=os.environ | {"PGDATABASE": "from_schema"},
        )
        assert connection_reader_privileges("from_schema") == connection_reader_privileges("fresh")
        assert sql("from_schema", PHYSICAL) == sql("fresh", PHYSICAL)
        assert sql("from_schema", RUNTIME_SHAPE) == sql("fresh", RUNTIME_SHAPE)
        assert sql("from_schema", DISCOVERY_IMPORT_AUTHORITY) == sql(
            "fresh", DISCOVERY_IMPORT_AUTHORITY
        )

    def restore(self):
        # A real logical backup must preserve the strict observed shape, data
        # and immutable revision history in a newly allocated physical database.
        dump = self.args.output / "current.dump"
        self.run(["pg_dump", "-Fc", "--file", str(dump), "upgraded"])
        sql("postgres", "CREATE DATABASE restored OWNER catalog_migration")
        self.run(["pg_restore", "--exit-on-error", "--dbname=restored", str(dump)])
        self.finalize_confirmations("restored")
        self.check_scrubbed_confirmations("restored")
        assert connection_reader_privileges("restored") == connection_reader_privileges("upgraded")
        assert sql("restored", PHYSICAL) == sql("upgraded", PHYSICAL)
        assert sql("restored", RUNTIME_SHAPE) == sql("upgraded", RUNTIME_SHAPE)
        assert sql("restored", PREFLIGHT) == sql("upgraded", PREFLIGHT)
        assert sql("restored", REVISIONS) == sql("upgraded", REVISIONS)
        assert preserved("restored") == preserved("upgraded")
        check_inventory_locks("restored")
        # Same identifier contract: length and control rejection may not weaken.
        expression = sql("restored", PHYSICAL)[0][0]["constraints"]
        guard = next(
            row["definition"]
            for row in expression
            if row["name"] == "application_organizations_external_id_check"
        )
        for value, permitted in [
            ("", False),
            ("a", True),
            ("a" * 256, True),
            ("a" * 257, False),
            ("組織", True),
            ("あ" * 85 + "a", True),
            ("あ" * 86, False),
            ("a\n", False),
            ("A", True),
            ("a", True),
        ]:
            with psycopg.connect(dbname="restored") as connection:
                observed = connection.execute(
                    "SELECT "  # noqa: S608 — observed fixed constraint in owned fixture
                    + guard.removeprefix("CHECK ")
                    + " FROM (SELECT %s::text AS external_id) v",
                    (value,),
                ).fetchone()[0]
                assert observed is permitted
        dump.unlink()


def corruptions():
    for corruption in CORRUPTIONS:
        with psycopg.connect(dbname="upgraded") as connection:
            with connection.cursor() as cursor:
                cursor.execute(corruption)
                missing_helper = None
                try:
                    cursor.execute(PREFLIGHT)
                except psycopg.errors.UndefinedFunction as error:
                    missing_helper = (error.sqlstate, error.diag.message_primary)
                except (psycopg.errors.RaiseException, psycopg.errors.InsufficientPrivilege):
                    pass
                else:
                    raise AssertionError(corruption)
                if missing_helper is not None:
                    # The caller reaches this required helper before the catalog
                    # definition comparison; its absence must still fail closed.
                    assert corruption == (
                        "DROP FUNCTION management_authority.check_restricted_role_v1(text,boolean)"
                    )
                    assert missing_helper == (
                        "42883",
                        (
                            "function management_authority.check_restricted_role_v1(text, boolean) "
                            "does not exist"
                        ),
                    )
            connection.rollback()


def check_inventory_locks(database):
    relations = ["aegaeon.configuration_versions", "aegaeon.runtime_device_codes"]
    with psycopg.connect(dbname=database) as connection:
        connection.execute("SET LOCAL ROLE aegaeon_subject_owner")
        for (name,) in connection.execute(
            """SELECT rel FROM unnest(%s::text[]) AS rel
               WHERE has_table_privilege(current_user, rel, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
                  OR has_table_privilege('catalog_maintenance', rel, 'MAINTAIN')
                  OR has_table_privilege('catalog_runtime', rel, 'MAINTAIN')""",
            (relations,),
        ):
            message = f"unexpected inventory privileges on {name}"
            raise AssertionError(message)
        connection.execute("SELECT aegaeon.subject_history_lock()")
        locks = connection.execute(
            """SELECT relation::regclass::text FROM pg_locks WHERE pid=pg_backend_pid()
               AND granted AND mode='ShareRowExclusiveLock' AND relation=ANY(%s::regclass[])
               ORDER BY 1""",
            (relations,),
        ).fetchall()
        assert locks == [(name,) for name in relations]


def device_approval_bounds(database):
    for status, payload, permitted in [
        (1, '{"version":1,"local_authentication":null}', True),
        (0, '{"version":1,"local_authentication":null}', False),
        (2, '{"version":1,"local_authentication":null}', False),
        (1, "", False),
        (1, "x" * 16385, False),
    ]:
        with psycopg.connect(dbname=database) as connection:
            try:
                connection.execute(
                    "UPDATE aegaeon.runtime_device_codes "
                    "SET approval_authentication=%s WHERE status=%s",
                    (payload, status),
                )
            except psycopg.errors.CheckViolation:
                assert not permitted
            else:
                assert permitted
            connection.rollback()


def contact_upgrade(fixture):
    """A late failure anywhere in the shared migration must roll back the entire slice."""
    directory = fixture.migration_prefix("contact-predecessor", CONTACT)
    database = "contact_upgrade"
    sql("postgres", f"CREATE DATABASE {database} OWNER catalog_migration")
    fixture.provision(database)
    fixture.migrate(database, directory)
    fixture.provision(database)
    sql(database, SEED)
    sql(
        database,
        """UPDATE aegaeon.end_users SET email='legacy+case@example.test';
        UPDATE aegaeon.user_attribute_sources SET attribute_values=
          attribute_values || '{"email":"Legacy+Case@example.test","email_verified":true}';
        """,
    )
    legacy = "SELECT email FROM aegaeon.end_users ORDER BY id"
    before = preserved(database), sql(database, legacy)
    revisions = sql(database, REVISIONS)
    tables = [
        "verified_contact_states",
        "verified_contacts",
        "contact_verifications",
        "contact_change_notices",
        "password_recovery_budget_keys",
    ]
    for table in ["verified_contacts", "contact_verifications", "password_recovery_budget_keys"]:
        sql(
            database,
            f"""CREATE FUNCTION public.reject_contact_fixture() RETURNS event_trigger
            LANGUAGE plpgsql AS $$ BEGIN
              IF current_query() LIKE '%CREATE TABLE aegaeon.{table} (%' THEN
                RAISE EXCEPTION 'injected {table} installation failure';
              END IF;
            END $$;
            CREATE EVENT TRIGGER reject_contact_fixture ON ddl_command_start
              WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION public.reject_contact_fixture();
            """,
        )
        failure = fixture.migrate(database, fixture.args.migrations, succeeds=False)
        assert f"injected {table} installation failure" in failure
        assert sql(database, REVISIONS) == revisions
        assert (preserved(database), sql(database, legacy)) == before
        assert all(
            sql(database, "SELECT to_regclass(%s)", (f"aegaeon.{n}",)) == [(None,)] for n in tables
        )
        assert sql(
            database,
            "SELECT count(*) FROM pg_attribute WHERE attrelid="
            "'aegaeon.runtime_device_codes'::regclass AND attname='approval_authentication'",
        ) == [(0,)]
        sql(
            database,
            "DROP EVENT TRIGGER reject_contact_fixture; "
            "DROP FUNCTION public.reject_contact_fixture()",
        )
    fixture.migrate(database, fixture.args.migrations)
    fixture.provision(database)
    check_contact_and_logout_revisions(database, revisions)
    assert (preserved(database), sql(database, legacy)) == before
    for table in tables:
        relation = psycopg.sql.Identifier("aegaeon", table)
        assert sql(database, psycopg.sql.SQL("SELECT count(*) FROM {}").format(relation)) == [(0,)]
    assert sql(database, PHYSICAL) == sql("fresh", PHYSICAL)
    assert sql(database, PREFLIGHT) == sql("fresh", PREFLIGHT)


def check_local_auth_crl_races(database):  # noqa: PLR0915 — finite real-writer MVCC ceremony
    """Exercise SQL monotonicity with two real management transactions.

    Fixture DER bytes test storage shape/serialization only; cryptographic CRL
    authenticity is exercised by the independent verifier integration tests.
    """
    environment = uuid.uuid4()
    tenant = uuid.uuid4()
    team = uuid.uuid4()
    suffix = environment.hex
    insert = """INSERT INTO aegaeon.environment_local_auth_crls
        (environment_id,purpose,issuer_der_sha256,issuer_display,sha256_digest,
         crl_der,crl_number,issuer_chain_der,this_update_epoch_secs,next_update_epoch_secs)
        VALUES(%s,'mds',%s,'SQL concurrency fixture',%s,%s,%s,ARRAY[]::bytea[],100,200)"""
    with psycopg.connect(dbname=database, autocommit=True) as observer:
        observer.execute(
            "INSERT INTO aegaeon.teams(id,name,slug) VALUES(%s,'SQL fixture',%s)",
            (team, "race-" + suffix),
        )
        observer.execute(
            "INSERT INTO aegaeon.tenants(id,team_id,slug,name,region) "
            "VALUES(%s,%s,%s,'SQL fixture','local')",
            (tenant, team, "race-" + suffix),
        )
        observer.execute(
            "INSERT INTO aegaeon.environments(id,tenant_id,name,slug,issuer_host) "
            "VALUES(%s,%s,'SQL fixture',%s,%s)",
            (environment, tenant, "race-" + suffix, suffix + ".example"),
        )
        if password := os.environ.get("PGPASSWORD"):
            observer.execute(
                psycopg.sql.SQL("ALTER ROLE catalog_writer PASSWORD {}").format(
                    psycopg.sql.Literal(password)
                )
            )
        results = {}
        for label, candidate in (("older", 1), ("equal", 2)):
            issuer = hashlib.sha256((suffix + label).encode()).hexdigest()

            def params(number, issuer=issuer):
                der = f"SQL CRL fixture {number}".encode()
                return (
                    environment,
                    issuer,
                    hashlib.sha256(der).hexdigest(),
                    der,
                    number.to_bytes(20, "big"),
                )

            def competing_insert(candidate=candidate, params=params):
                with psycopg.connect(dbname=database, user="catalog_writer") as writer:
                    try:
                        writer.execute(insert, params(candidate))
                        writer.commit()
                    except psycopg.Error as error:
                        writer.rollback()
                        return error.sqlstate, error.diag.message_primary
                    return "success", "unexpected rollback acceptance"

            with psycopg.connect(dbname=database, user="catalog_writer") as first:
                holder = first.execute("SELECT pg_backend_pid()").fetchone()[0]
                first.execute(insert, params(2))
                with ThreadPoolExecutor(max_workers=1) as executor:
                    competing = executor.submit(competing_insert)
                    try:
                        deadline = time.monotonic() + 4
                        while True:
                            waiting = observer.execute(
                                "SELECT EXISTS(SELECT FROM pg_stat_activity "
                                "WHERE datname=current_database() "
                                "AND %s=ANY(pg_blocking_pids(pid)))",
                                (holder,),
                            ).fetchone()[0]
                            if waiting:
                                break
                            if time.monotonic() >= deadline:
                                message = "competing CRL insert did not wait for high-water commit"
                                raise AssertionError(message)
                            time.sleep(0.01)
                        assert observer.execute(
                            "SELECT count(*) FROM aegaeon.environment_local_auth_crl_highwater "
                            "WHERE environment_id=%s AND issuer_der_sha256=%s",
                            (environment, issuer),
                        ).fetchone() == (0,)
                    finally:
                        first.commit()
                    assert competing.result(timeout=5) == (
                        "P0001",
                        "local auth CRL rollback or replay rejected",
                    )
            assert observer.execute(
                "SELECT crl_number,this_update_epoch_secs "
                "FROM aegaeon.environment_local_auth_crl_highwater "
                "WHERE environment_id=%s AND issuer_der_sha256=%s",
                (environment, issuer),
            ).fetchone() == ((2).to_bytes(20, "big"), 100)
            assert observer.execute(
                "SELECT count(*) FROM aegaeon.environment_local_auth_crls "
                "WHERE environment_id=%s AND issuer_der_sha256=%s",
                (environment, issuer),
            ).fetchone() == (1,)
            results[label] = "waited for real writer commit; P0001; number and time retained"
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in [
        "migrations",
        "schema",
        "provision",
        "management-provision",
        "management-evaluator",
        "logout-finalizer",
        "notification-wire-inventory",
        "runtime-provision",
        "ordinary-provision",
        "activation",
        "baseline",
        "output",
    ]:
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    with (args.output / "operations.log").open("w") as log:
        fixture = Fixture(args, log)
        fixture.setup()
        before = fixture.upgrade()
        rejected = fixture.predecessors()
        fixture.run(
            ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-f", str(args.management_evaluator)],
            env=os.environ | {"PGDATABASE": "upgraded"},
        )
        corruptions()
        assert preserved("upgraded") == before
        fixture.schema()
        fixture.notification_upgrade()
        fixture.device_approval_upgrade()
        contact_upgrade(fixture)
        check_factor_shape_restore(fixture)
        fixture.restore()
        fixture.runtime_activation()
        fixture.challenge_grants()
        crl_races = check_local_auth_crl_races("fresh")
        result = {
            "local_auth_crl_highwater_concurrent_rollback_refusals": crl_races,
            "main_baseline": fixture.inventory["revision"],
            "main_migrations": len(fixture.inventory["files"]),
            "final_migrations": len(list(args.migrations.glob("*.sql"))),
            "fresh_and_upgrade_catalogs_equal": True,
            "logical_certificate_bounds_and_compressed_restore": True,
            "schema_physical_equal": True,
            "schema_discovery_import_function_bodies_owners_and_acls_equal": True,
            "actual_dump_restore_catalog_data_and_revisions_equal": True,
            "logout_cutover_scrubs_pending_expired_and_in_flight_rows": True,
            "legacy_logout_writes_rejected_after_cutover_and_restore": True,
            "external_identifier_predicate_preserved": True,
            "retained_attribute_provenance_and_identity": True,
            "retained_password_credentials": True,
            "durable_runtime_and_lifecycle_schema_equal": True,
            "linear_upgrade_preserves_old_ledger": True,
            "notification_upgrade_preserves_legacy_proofs_without_synthesizing_messages": True,
            "notification_installation_failure_rolls_back_before_same_source_retry": True,
            "device_upgrade_preserves_legacy_rows_without_inventing_approval_origin": True,
            "device_installation_failure_rolls_back_before_same_source_retry": True,
            "device_approval_storage_bounds_and_status_checks": True,
            "contact_upgrade_preserves_legacy_email_without_inventing_verification": True,
            "contact_installation_failure_rolls_back_before_same_source_retry": True,
            "populated_public_backfill_and_physical_mismatch_rollback": True,
            "contact_upgrade_preserves_capacity_and_queued_payloads": True,
            "contact_upgrade_preserves_released_address_generations": True,
            "contact_and_budget_installation_failures_roll_back_all_shared_changes": True,
            "actual_runtime_grants_and_maintenance_activation_script": True,
            "challenge_grants_fresh_and_upgraded": True,
            "challenge_predecessor_restored_with_ledger_and_data": True,
            "injected_late_failure_rolls_back_and_same_source_retry_succeeds": True,
            "predecessor_checkers_rejected": rejected,
            "corruptions_rejected": CORRUPTIONS,
            "scope": "PostgreSQL catalog/migration tests; not runtime or product assurance",
        }
        (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
