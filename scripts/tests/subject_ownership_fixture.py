#!/usr/bin/env python3
"""Own one disposable database and restricted logins for required server tests."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shlex
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[2]

# Disposable child databases repeatedly apply the same pinned migrations. Keep
# file identities, statement counts, timing and complete errors/check outcomes;
# printing every successful SQL body can exhaust the database lane log bound.
# Atlas still checks atlas.sum and its exit status still controls fixture setup.
ATLAS_APPLY_FORMAT = (
    '{{ printf "Migration attempt: current=%s target=%s pending=%d start=%s end=%s\\n" '
    ".Current .Target (len .Pending) .Start .End }}"
    '{{ range .Applied }}{{ printf "File %s: statements=%d skipped=%d\\n" '
    ".Name (len .Applied) .Skipped }}"
    "{{ range .Checks }}{{ println (json .) }}{{ end }}"
    "{{ with .Error }}{{ println (json .) }}{{ end }}{{ end }}"
    '{{ with .Error }}{{ println "Migration error:" . }}{{ end }}'
)


def execute(argv: list[str], *, data: str | None = None, env: dict[str, str] | None = None) -> None:
    # Callers use fixed pinned-shell tools and argument lists; no shell evaluation.
    subprocess.run(argv, cwd=ROOT, input=data, text=True, env=env, check=True)  # noqa: S603


def execute_private(argv: list[str], *, data: str, env: dict[str, str], log: Path) -> int:
    """Injectable private-output boundary for credential-bearing initial DDL."""
    with log.open("w") as stream:
        result = subprocess.run(  # noqa: S603 - fixed argv supplied by the fixture.
            argv,
            cwd=ROOT,
            input=data,
            text=True,
            stdout=stream,
            stderr=subprocess.STDOUT,
            env=env,
            check=False,
        )
    return result.returncode


def postgres_environment(url: str) -> dict[str, str]:
    # PGDATABASE alone treats a URI as a database name. Keep credentials out of
    # command arguments by supplying the individual libpq environment settings.
    parsed = urlsplit(url)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        message = "test database URL must be a PostgreSQL URL with a host"
        raise ValueError(message)
    values = {"PGHOST": parsed.hostname, "PGDATABASE": unquote(parsed.path.removeprefix("/"))}
    for name, value in (
        ("PGPORT", parsed.port),
        ("PGUSER", parsed.username),
        ("PGPASSWORD", parsed.password),
    ):
        if value is not None:
            values[name] = unquote(str(value))
    query_settings = {
        "host": "PGHOST",
        "port": "PGPORT",
        "sslmode": "PGSSLMODE",
        "sslcert": "PGSSLCERT",
        "sslkey": "PGSSLKEY",
        "sslrootcert": "PGSSLROOTCERT",
        "sslcrl": "PGSSLCRL",
        "connect_timeout": "PGCONNECT_TIMEOUT",
        "options": "PGOPTIONS",
        "application_name": "PGAPPNAME",
        "channel_binding": "PGCHANNELBINDING",
        "target_session_attrs": "PGTARGETSESSIONATTRS",
    }
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        if key in ("user", "password", "dbname"):
            message = "test database URL query must not override user, password or dbname"
            raise ValueError(message)
        if key not in query_settings:
            message = "unsupported test database URL query setting"
            raise ValueError(message)
        values[query_settings[key]] = value
    return os.environ | values


def psql(url: str, text: str) -> None:
    execute(["psql", "-X", "-v", "ON_ERROR_STOP=1"], data=text, env=postgres_environment(url))


def connection(admin: str, user: str, password: str, database: str) -> str:
    postgres_environment(admin)
    parsed = urlsplit(admin)
    if parsed.scheme not in ("postgres", "postgresql") or not parsed.hostname:
        message = "test administrator URL must be a PostgreSQL URL with a host"
        raise ValueError(message)
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    authority = f"{quote(user, safe='')}:{quote(password, safe='')}@{host}"
    if parsed.port:
        authority += f":{parsed.port}"
    return urlunsplit((parsed.scheme, authority, "/" + database, parsed.query, ""))


def atlas_connection(url: str) -> str:
    """Atlas's driver selects Unix sockets only when the authority host is empty."""
    postgres_environment(url)
    parsed = urlsplit(url)
    host = dict(parse_qsl(parsed.query)).get("host", "")
    if host.startswith("/"):
        credentials, separator, _ = parsed.netloc.rpartition("@")
        authority = credentials + separator
        return urlunsplit((parsed.scheme, authority, parsed.path, parsed.query, ""))
    return url


def prepare(directory: Path, admin: str) -> None:
    _prepare(directory, admin, required_test_preflight=True)


def prepare_runtime(directory: Path, admin: str) -> None:
    """Create a fresh operational fixture; this is not required test execution."""
    _prepare(directory, admin, required_test_preflight=False)


def _prepare(directory: Path, admin: str, *, required_test_preflight: bool) -> None:
    postgres_environment(admin)
    if not directory.is_dir() or any(directory.iterdir()):
        message = "fixture preparation requires a new empty private directory"
        raise ValueError(message)
    # The caller creates this new private directory. Save owned resource names
    # before DDL so failure cleanup never guesses or touches unrelated resources.
    suffix = secrets.token_hex(8)
    names = {
        kind: f"aegaeon_test_{kind}_{suffix}"
        for kind in ("database", "migration", "runtime", "management", "maintenance", "bootstrap")
    }
    (directory / "owned-resources.json").write_text(json.dumps(names) + "\n")
    passwords = {
        kind: secrets.token_urlsafe(32)
        for kind in ("migration", "runtime", "management", "maintenance", "bootstrap")
    }
    # Names and passwords are generated from fixed safe alphabets. Do not echo
    # credential-bearing DDL or command arguments to shared CI output.
    statements = [
        f"CREATE ROLE {names[kind]} LOGIN PASSWORD '{passwords[kind]}';" for kind in passwords
    ]
    # PostgreSQL 16+ gives a non-superuser creator ADMIN, but not SET/INHERIT.
    # Only a non-superuser needs an explicit grant of the database owner's schema
    # authority. A superuser already has it; adding membership would instead make
    # that administrator an unexpected descendant of the dedicated migration role.
    statements.append(
        f"""DO $fixture$ BEGIN
IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=CURRENT_USER) THEN
  GRANT {names["migration"]} TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;
END IF;
END $fixture$;""",  # noqa: S608 - migration is a fixture-generated role identifier
    )
    statements.append(f"CREATE DATABASE {names['database']} OWNER {names['migration']};")
    private_log = directory / "setup.log"
    returncode = execute_private(
        ["psql", "-X", "-v", "ON_ERROR_STOP=1"],
        data="\n".join(statements),
        env=postgres_environment(admin),
        log=private_log,
    )
    if returncode:
        message = f"disposable database creation failed; private log: {private_log}"
        raise RuntimeError(message)
    urls = {
        kind: connection(admin, names[kind], passwords[kind], names["database"])
        for kind in passwords
    }
    admin_db = urlsplit(admin)._replace(path="/" + names["database"]).geturl()
    (directory / "suppliers.json").write_text(json.dumps({"names": names, "urls": urls}) + "\n")
    (directory / "suppliers.json").chmod(0o600)
    configure_database(names, urls, admin_db, run_pre_migration_tests=required_test_preflight)
    env_file = directory / "runtime-env.sh"
    env_file.write_text(
        "export AEGAEON_DATABASE_URL=" + shlex.quote(urls["runtime"]) + "\n"
        "export DATABASE_URL=" + shlex.quote(urls["runtime"]) + "\n"
        "export AEGAEON_MANAGEMENT_DATABASE_URL=" + shlex.quote(urls["management"]) + "\n"
        "export AEGAEON_TEST_DATABASE_FIXTURE_DIRECTORY=" + shlex.quote(str(directory)) + "\n"
    )
    env_file.chmod(0o600)


def configure_database(
    names: dict[str, str], urls: dict[str, str], admin_db: str, *, run_pre_migration_tests: bool
) -> None:
    provision = [
        "psql",
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        f"runtime_role={names['runtime']}",
        "-v",
        f"migration_role={names['migration']}",
        "-v",
        f"maintenance_role={names['maintenance']}",
        "-v",
        "commit=true",
        "-f",
        "scripts/operations/provision-subject-ownership.sql",
    ]
    execute(provision, env=postgres_environment(admin_db))
    management_authority = [
        "psql",
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        f"serving_role={names['management']}",
        "-v",
        f"migration_role={names['migration']}",
        "-v",
        f"bootstrap_role={names['bootstrap']}",
        "-v",
        "commit=true",
        "-f",
        str(ROOT / "scripts/operations/provision-management-authority.sql"),
    ]
    execute(management_authority, env=postgres_environment(admin_db))
    migrations = sorted((ROOT / "db/migrations").glob("*.sql"))
    predecessor_count = next(
        i
        for i, path in enumerate(migrations)
        if path.name == "20261029050000_subject_ownership.sql"
    )
    atlas = [
        "atlas",
        "migrate",
        "apply",
        "--dir",
        "file://db/migrations",
        "--revisions-schema",
        "public",
        "--env",
        "local",
        "--format",
        ATLAS_APPLY_FORMAT,
    ]
    atlas_env = os.environ | {"DATABASE_URL": atlas_connection(urls["migration"])}
    execute([*atlas, str(predecessor_count)], env=atlas_env)
    if run_pre_migration_tests:
        execute(
            [
                "bash",
                "scripts/validation/run_required_cargo_test.sh",
                "-p",
                "aegaeon-server",
                "pre_migration_",
                "--lib",
                "--",
                "--ignored",
                "--test-threads=1",
            ],
            env=os.environ | {"AEGAEON_PRE_MIGRATION_DATABASE_URL": urls["migration"]},
        )
    execute(atlas, env=atlas_env)
    execute(management_authority, env=postgres_environment(admin_db))
    execute(provision, env=postgres_environment(admin_db))
    runtime = names["runtime"]
    management = names["management"]
    psql(
        admin_db,
        f"""
GRANT USAGE ON SCHEMA aegaeon TO {management};
DO $fixture$ DECLARE r record; BEGIN
FOR r IN SELECT c.relname,c.relkind,c.oid
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='aegaeon' AND c.relkind IN ('r','p','v')
AND c.relname NOT IN ('subject_ownership_namespaces','subject_ownership_adoptions',
'end_user_identity_owners','end_user_subject_reservations',
'authorization_domains','authorization_domain_targets','application_organizations',
'organization_role_definitions','organization_memberships','organization_authority_events',
'organization_authority_outbox','organization_authority_receipts',
'organization_operator_grants','organization_client_bindings',
'organization_invitations','organization_invitation_challenges',
'organization_identity_requests','organization_admin_access_grants',
'organization_import_operations','organization_creation_receipts','organization_store_continuity',
'subject_history_restorations','subject_history_restoration_pages',
'end_user_registration_generations','verified_contact_states','verified_contacts',
'contact_verifications','contact_change_notices','password_recovery_budget_keys',
'runtime_webauthn_challenges','end_user_webauthn_handles','end_user_webauthn_credentials',
'end_user_totp_factors','end_user_totp_replay_state','end_user_recovery_codes',
'end_user_recovery_requests','end_user_recovery_permits','end_user_retired_factor_ids',
'environment_local_auth_trust_state','environment_local_auth_trust_anchors',
'environment_local_auth_mds_snapshots','environment_local_auth_crls',
'environment_local_auth_replica_observations','environment_local_auth_crl_highwater',
'notification_messages','notification_attempts','notification_queue_capacity') LOOP
IF r.relkind='v' THEN
EXECUTE format('GRANT SELECT ON aegaeon.%I TO {management}',r.relname);
ELSIF r.oid IN (SELECT relid FROM pg_partition_tree('aegaeon.audit_events'::regclass)) THEN
EXECUTE format('GRANT SELECT,INSERT ON aegaeon.%I TO {management}',r.relname);
ELSE
EXECUTE format('GRANT SELECT,INSERT,UPDATE,DELETE ON aegaeon.%I TO {management}',
 r.relname);
END IF;
END LOOP; END $fixture$;
-- SELECT FOR SHARE on this joined view needs UPDATE on one view column.
GRANT UPDATE(configuration_version_id) ON aegaeon.active_runtime_environments
TO {management};
GRANT SELECT,INSERT,UPDATE(generation) ON aegaeon.end_user_registration_generations TO {management};
GRANT SELECT, UPDATE(revoked_at) ON aegaeon.verified_contacts TO {management};
GRANT SELECT, UPDATE(state) ON aegaeon.contact_verifications TO {management};
GRANT SELECT ON aegaeon.contact_change_notices TO {management};
GRANT SELECT, UPDATE(state,terminal_reason,terminal_at,encrypted_payload,last_outcome,
  attempt_id,worker_id,lease_until)
  ON aegaeon.notification_messages TO {management};
GRANT SELECT, UPDATE(completed_at,outcome) ON aegaeon.notification_attempts TO {management};
GRANT SELECT, UPDATE(active_messages,public_active_messages)
  ON aegaeon.notification_queue_capacity TO {management};
GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA aegaeon TO {management};
""",  # noqa: S608 - runtime is a fixture-generated role identifier
    )
    # Runtime uses the operator-facing allowlist, not the fixture's discovery
    # loop. Only the separate management test actor retains fixture grants.
    execute(
        [
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            f"runtime_role={runtime}",
            "-v",
            f"management_runtime_role={management}",
            "-v",
            "commit=true",
            "-f",
            str(ROOT / "scripts/operations/provision-runtime.sql"),
        ],
        env=postgres_environment(admin_db),
    )
    execute(
        [
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            f"runtime_role={management}",
            "-v",
            f"authority_runtime_role={runtime}",
            "-v",
            f"management_runtime_role={management}",
            "-v",
            "commit=true",
            "-f",
            str(ROOT / "scripts/operations/provision-runtime.sql"),
        ],
        env=postgres_environment(admin_db),
    )
    # Check final ordinary grants as well; adding application fixture permissions
    # must not widen permanent ownership or maintenance authority.
    execute(provision, env=postgres_environment(admin_db))

    execute(
        [
            "psql",
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            f"runtime_role={runtime}",
            "-v",
            "commit=true",
            "-f",
            str(ROOT / "scripts/operations/provision-organizations.sql"),
        ],
        env=postgres_environment(admin_db),
    )


def prepare_child(name: str, admin: str) -> None:
    postgres_environment(admin)
    if not name.startswith("initialization_") or not all(
        c.islower() or c.isdigit() or c == "_" for c in name
    ):
        message = "invalid owned initialization database name"
        raise ValueError(message)
    directory = Path(os.environ["AEGAEON_TEST_DATABASE_FIXTURE_DIRECTORY"])
    suppliers = json.loads((directory / "suppliers.json").read_text())
    names = suppliers["names"] | {"database": name}
    urls = {
        kind: urlsplit(url)._replace(path="/" + name).geturl()
        for kind, url in suppliers["urls"].items()
    }
    # Record ownership before DDL; parent cleanup covers setup/test failures.
    children = directory / "owned-children.json"
    recorded = json.loads(children.read_text()) if children.exists() else []
    if name in recorded:
        message = "child database name was already registered"
        raise ValueError(message)
    children.write_text(json.dumps([*recorded, name]) + "\n")
    psql(admin, f"CREATE DATABASE {name} OWNER {names['migration']};")
    admin_db = urlsplit(admin)._replace(path="/" + name).geturl()
    configure_database(names, urls, admin_db, run_pre_migration_tests=False)


def cleanup(directory: Path, admin: str) -> None:
    record = directory / "owned-resources.json"
    if not record.exists():
        return
    names = json.loads(record.read_text())
    # Only resources generated and recorded by this invocation are removed.
    for value in names.values():
        if not value.startswith("aegaeon_test_") or not all(
            c.islower() or c.isdigit() or c == "_" for c in value
        ):
            message = "invalid owned fixture identifier"
            raise ValueError(message)
    children = directory / "owned-children.json"
    for child in json.loads(children.read_text()) if children.exists() else []:
        if not child.startswith("initialization_") or not all(
            c.islower() or c.isdigit() or c == "_" for c in child
        ):
            message = "invalid owned child database identifier"
            raise ValueError(message)
        psql(admin, f"DROP DATABASE IF EXISTS {child} WITH (FORCE);")
    psql(admin, f"DROP DATABASE IF EXISTS {names['database']} WITH (FORCE);")
    for kind in ("runtime", "management", "maintenance", "bootstrap", "migration"):
        psql(admin, f"DROP ROLE IF EXISTS {names[kind]};")
    (directory / "runtime-env.sh").unlink(missing_ok=True)
    (directory / "suppliers.json").unlink(missing_ok=True)
    (directory / "disposition.json").write_text(
        json.dumps(
            {
                "database": "removed",
                "login_roles": "removed",
                "namespace_lifetime": "whole owned database",
            }
        )
        + "\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "operation", choices=("prepare", "prepare-runtime", "prepare-child", "cleanup")
    )
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    admin = os.environ["AEGAEON_TEST_ADMIN_DATABASE_URL"]
    if args.operation == "prepare":
        prepare(args.directory, admin)
    elif args.operation == "prepare-runtime":
        prepare_runtime(args.directory, admin)
    elif args.operation == "prepare-child":
        prepare_child(str(args.directory), admin)
    else:
        cleanup(args.directory, admin)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, RuntimeError, ValueError, KeyError) as error:
        # CalledProcessError can include credential-bearing environment/arguments;
        # expose fixed text and keep setup details in the private fixture directory.
        print(
            "Subject ownership test database fixture failed (" + type(error).__name__ + ").",
            file=sys.stderr,
        )
        sys.exit(1)
