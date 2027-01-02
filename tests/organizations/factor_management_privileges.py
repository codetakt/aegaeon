"""Check the management factor boundary with the actual provisioning script."""

from __future__ import annotations

import subprocess

import psycopg
from psycopg import sql


def provision(fixture, names, url, role="management"):
    return subprocess.run(  # noqa: S603 - fixed repository script and fixture identities
        [  # noqa: S607 - pinned PostgreSQL fixture PATH
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            "commit=true",
            "-v",
            f"runtime_role={names[role]}",
            "-v",
            f"management_runtime_role={names['management']}",
            "-v",
            f"authority_runtime_role={names['runtime']}",
            "-f",
            str(fixture.ROOT / "scripts/operations/provision-runtime.sql"),
        ],
        env=fixture.postgres_environment(url),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def snapshot(db):
    return (
        db.execute("SELECT oid,relacl FROM pg_class ORDER BY oid").fetchall(),
        db.execute(
            "SELECT attrelid,attnum,attacl FROM pg_attribute "
            "WHERE attnum>0 ORDER BY attrelid,attnum"
        ).fetchall(),
        db.execute(
            "SELECT roleid,member,grantor,admin_option,inherit_option,set_option "
            "FROM pg_auth_members ORDER BY roleid,member,grantor"
        ).fetchall(),
    )


def cases():
    for table, column in (
        ("end_user_totp_factors", "encrypted_seed"),
        ("end_user_recovery_codes", "verifier"),
        ("end_user_webauthn_credentials", "x5c"),
        ("end_user_webauthn_credentials", "public_key"),
        ("end_user_recovery_requests", "recovery_session_id"),
        ("end_user_recovery_permits", "recovery_session_id"),
        ("end_user_recovery_permits", "recovery_session_expires_at"),
    ):
        for route in (
            "set",
            "set_then_inherit",
            "admin",
            "admin_bridge",
            "set_then_admin",
        ):
            yield f"{table}_{column}_{route}", table, f"SELECT({column})", route
    for table, column in (
        ("end_user_webauthn_credentials", "credential_id"),
        ("end_user_totp_factors", "encrypted_seed"),
        ("end_user_recovery_codes", "lookup_id"),
        ("end_user_recovery_requests", "request_id"),
        ("end_user_recovery_permits", "request_id"),
    ):
        for route in ("direct", "nested_set"):
            yield f"{table}_column_insert_{route}", table, f"INSERT({column})", route
    for table, column in (
        ("end_user_webauthn_credentials", "backup_state"),
        ("end_user_totp_factors", "wrapping_key_id"),
        ("end_user_recovery_codes", "redeemed_at"),
        ("end_user_recovery_requests", "notification_state"),
        ("end_user_recovery_requests", "notified_at"),
    ):
        for route in ("direct", "nested_set"):
            yield f"{table}_{column}_update_{route}", table, f"UPDATE({column})", route


def connect_roles(db, management, route):
    if route == "set_then_inherit":
        db.execute(
            "GRANT factor_boundary_reader TO factor_boundary_bridge WITH INHERIT TRUE, SET FALSE"
        )
    elif route in ("nested_set", "admin_bridge"):
        db.execute(
            "GRANT factor_boundary_reader TO factor_boundary_bridge WITH INHERIT FALSE, SET TRUE"
        )
    elif route == "set_then_admin":
        db.execute(
            "GRANT factor_boundary_reader TO factor_boundary_bridge "
            "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
        )
    role = (
        "factor_boundary_bridge"
        if route in ("set_then_inherit", "nested_set", "admin_bridge", "set_then_admin")
        else "factor_boundary_reader"
    )
    options = (
        "ADMIN TRUE, INHERIT FALSE, SET FALSE"
        if route in ("admin", "admin_bridge")
        else "ADMIN FALSE, INHERIT FALSE, SET TRUE"
    )
    db.execute(
        sql.SQL("GRANT {} TO {} WITH {}").format(
            sql.Identifier(role),
            sql.Identifier(management),
            sql.SQL(options),
        )
    )


def reset_case(db, management):
    for role in ("factor_boundary_reader", "factor_boundary_bridge"):
        db.execute(
            sql.SQL("REVOKE {} FROM {} CASCADE").format(
                sql.Identifier(role),
                sql.Identifier(management),
            )
        )
    db.execute("REVOKE factor_boundary_reader FROM factor_boundary_bridge CASCADE")
    db.execute("DROP OWNED BY factor_boundary_reader")


def verify_case(db, fixture, names, url, case):
    name, table, privilege, route = case
    recipient = names["management"] if route == "direct" else "factor_boundary_reader"
    grant = sql.SQL("GRANT {} ON aegaeon.{} TO {}").format(
        sql.SQL(privilege),
        sql.Identifier(table),
        sql.Identifier(recipient),
    )
    db.execute(grant)
    if route != "direct":
        connect_roles(db, names["management"], route)
    before = snapshot(db)
    try:
        result = provision(fixture, names, url)
        assert result.returncode != 0, (name, result.stdout, result.stderr)
        expected_errors = ("separate management role has excess factor authority",)
        if route in ("admin", "admin_bridge", "set_then_admin"):
            # The management-authority preflight can reject ADMIN before the
            # ordinary factor grants are considered. Both guards must roll back.
            expected_errors += ("management identity has administrative authority",)
        assert any(error in result.stderr for error in expected_errors), (
            name,
            result.stdout,
            result.stderr,
        )
        assert snapshot(db) == before, name
    finally:
        if route == "direct":
            db.execute(
                sql.SQL("REVOKE {} ON aegaeon.{} FROM {}").format(
                    sql.SQL(privilege),
                    sql.Identifier(table),
                    sql.Identifier(recipient),
                )
            )
        reset_case(db, names["management"])
    return name


def check_predecessor_upgrade(db, fixture, names, url):
    for role in ("runtime", "management"):
        db.execute(
            sql.SQL("GRANT SELECT, INSERT ON aegaeon.end_user_recovery_permits TO {}").format(
                sql.Identifier(names[role])
            )
        )
    db.execute(
        sql.SQL("GRANT SELECT ON aegaeon.end_user_recovery_requests TO {}").format(
            sql.Identifier(names["management"])
        )
    )
    for role in ("runtime", "management"):
        result = provision(fixture, names, url, role)
        assert result.returncode == 0, (role, result.stderr)
        assert not db.execute(
            "SELECT has_any_column_privilege(%s, 'aegaeon.end_user_recovery_permits', 'INSERT')",
            (names[role],),
        ).fetchone()[0]
    for table in ("end_user_recovery_requests", "end_user_recovery_permits"):
        assert db.execute(
            "SELECT has_column_privilege(%s,%s,'recovery_session_id','SELECT'),"
            "has_column_privilege(%s,%s,'request_id','SELECT')",
            (names["management"], "aegaeon." + table, names["management"], "aegaeon." + table),
        ).fetchone() == (False, True)


def verify_factor_management_privileges(fixture, names, url):
    failures = {}
    with psycopg.connect(url, autocommit=True) as db:
        check_predecessor_upgrade(db, fixture, names, url)
        for table in (
            "environment_local_auth_trust_state",
            "environment_local_auth_trust_anchors",
            "environment_local_auth_mds_snapshots",
            "environment_local_auth_crls",
        ):
            assert db.execute(
                "SELECT has_any_column_privilege(%s,%s,'INSERT,UPDATE,REFERENCES'),"
                "has_table_privilege(%s,%s,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')",
                (names["runtime"], "aegaeon." + table, names["runtime"], "aegaeon." + table),
            ).fetchone() == (False, False), table
            for privilege in ("SELECT", "INSERT"):
                assert db.execute(
                    "SELECT has_table_privilege(%s,%s,%s)",
                    (names["management"], "aegaeon." + table, privilege),
                ).fetchone() == (True,), (table, privilege)
        for role in (names["runtime"], names["management"]):
            assert db.execute(
                "SELECT has_any_column_privilege(%s,"
                "'aegaeon.environment_local_auth_crl_highwater','INSERT,UPDATE,REFERENCES'),"
                "has_table_privilege(%s,'aegaeon.environment_local_auth_crl_highwater',"
                "'DELETE,TRUNCATE,TRIGGER,MAINTAIN')",
                (role, role),
            ).fetchone() == (False, False), role
            assert db.execute(
                "SELECT has_function_privilege(%s,'aegaeon.issue_local_factor_recovery_permit"
                "(uuid,uuid,uuid,text,bigint,bigint,uuid,uuid)','EXECUTE')",
                (role,),
            ).fetchone() == (True,), role
        db.execute("CREATE ROLE factor_boundary_reader NOLOGIN")
        db.execute("CREATE ROLE factor_boundary_bridge NOLOGIN")
        for case in cases():
            name = verify_case(db, fixture, names, url, case)
            failures[name] = "provisioning refused; grants and memberships unchanged"
        # An inaccessible membership does not confer factor capability.
        db.execute(
            "GRANT SELECT(encrypted_seed) ON aegaeon.end_user_totp_factors "
            "TO factor_boundary_reader"
        )
        db.execute(
            sql.SQL("GRANT factor_boundary_reader TO {} WITH INHERIT FALSE, SET FALSE").format(
                sql.Identifier(names["management"]),
            )
        )
        for _ in range(2):
            result = provision(fixture, names, url)
            assert result.returncode == 0, (result.stdout, result.stderr)
        reset_case(db, names["management"])
        db.execute("DROP ROLE factor_boundary_reader, factor_boundary_bridge")
    failures["inaccessible_factor_membership"] = "allowed; repeated provisioning converges"
    return failures
