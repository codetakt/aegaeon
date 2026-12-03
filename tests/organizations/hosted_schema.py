"""Exercise the dedicated hosted-store owner upgrade with the real psql entry point."""

from __future__ import annotations

import hashlib
import time
from uuid import uuid4

from current_database import connect
from delivery_journey import require


def stored_rows(db):
    return tuple(
        db.execute(query).fetchall()
        for query in (
            "SELECT to_jsonb(f) FROM hosted_invitation.flow f ORDER BY id",
            "SELECT to_jsonb(c) FROM hosted_invitation.cleanup c ORDER BY id",
        )
    )


def waiting_backend(db, name, blocker):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        row = db.execute(
            "SELECT pid FROM pg_stat_activity WHERE datname=current_database() "
            "AND application_name=%s AND wait_event='advisory' AND %s=ANY(pg_blocking_pids(pid))",
            (name, blocker),
        ).fetchone()
        if row:
            return row[0]
        time.sleep(0.02)
    message = f"{name} did not reach its expected lock"
    raise AssertionError(message)


def interrupted_upgrade(f, db, args):
    original = stored_rows(db)
    owner = db.execute("SELECT pg_backend_pid()").fetchone()[0]
    # Pause the first owner at its final GRANT, after copying the baseline.
    db.execute(
        "CREATE FUNCTION public.pause_hosted_grant() RETURNS event_trigger LANGUAGE plpgsql "
        "AS $$ BEGIN PERFORM pg_advisory_xact_lock(48192, 1); END $$"
    )
    db.execute(
        "CREATE EVENT TRIGGER pause_hosted_grant ON ddl_command_end WHEN TAG IN ('GRANT') "
        "EXECUTE FUNCTION public.pause_hosted_grant()"
    )
    db.execute("SELECT pg_advisory_lock(48192, 1)")

    def wait_for_second(_):
        first = waiting_backend(db, "hosted-first", owner)

        def interrupt_first(_):
            second = waiting_backend(db, "hosted-second", first)
            require(
                db.execute("SELECT pg_terminate_backend(%s, 5000)", (first,)).fetchone()[0],
                "interrupted owner",
            )
            require(
                waiting_backend(db, "hosted-second", owner) == second,
                "second owner retries after rollback",
            )
            require(
                db.execute("SELECT to_regclass('hosted_invitation.schema_migrations')").fetchone()
                == (None,)
                and stored_rows(db) == original,
                "interrupted migration rolled back completely",
            )
            db.execute("SELECT pg_advisory_unlock(48192, 1)")

        attempt = f.run(
            [
                *args,
                "-c",
                "SET application_name='hosted-second'",
                "-f",
                f.root / "db/hosted-invitations/setup.sql",
            ],
            before_wait=interrupt_first,
        )
        require(attempt.returncode == 0, "second owner completed serialized upgrade")

    try:
        first = f.run(
            [
                *args,
                "-c",
                "SET application_name='hosted-first'",
                "-f",
                f.root / "db/hosted-invitations/setup.sql",
            ],
            before_wait=wait_for_second,
        )
        require(
            first.returncode != 0 and stored_rows(db) == original,
            "populated upgrade preserves every row",
        )
    finally:
        db.execute("SELECT pg_advisory_unlock_all()")
        db.execute("DROP EVENT TRIGGER pause_hosted_grant")
        db.execute("DROP FUNCTION public.pause_hosted_grant()")


def refuse_unknown_legacy(f, db, args, schema):
    original = stored_rows(db)
    db.execute("ALTER TABLE hosted_invitation.cleanup ADD COLUMN unexpected text")
    attempt = f.run([*args, "-f", schema / "setup.sql"])
    require(
        attempt.returncode != 0 and "unsupported hosted invitation catalog" in attempt.stderr,
        "unknown original schema refused",
    )
    require(
        db.execute("SELECT to_regclass('hosted_invitation.schema_migrations')").fetchone()
        == (None,),
        "unknown schema has no baseline",
    )
    db.execute("ALTER TABLE hosted_invitation.cleanup DROP COLUMN unexpected")
    require(stored_rows(db) == original, "refused upgrade preserved legacy rows")


def install(f, admin, role, *, populated):
    schema = f.root / "db/hosted-invitations"
    args = ["psql", "-Xq", "-d", admin, "-v", "ON_ERROR_STOP=on", "-v", "serving_role=" + role]
    files = sorted((schema / "migrations").glob("*.sql"))
    expected = [(int(p.name.split("_")[0]), hashlib.sha256(p.read_bytes()).digest()) for p in files]
    with connect(admin) as db:
        if populated:
            require(f.run([*args, "-f", files[0]]).returncode == 0, "original hosted tables")
            db.execute(
                "INSERT INTO hosted_invitation.flow "
                "VALUES(%s,%s,'browser',%s,%s,%s,'oauth',12345,%s)",
                (uuid4(), uuid4(), uuid4(), uuid4(), uuid4(), b"retained sealed flow"),
            )
            db.execute(
                "INSERT INTO hosted_invitation.cleanup VALUES(%s,%s,12345,77,%s)",
                (uuid4(), uuid4(), b"retained cleanup"),
            )
            refuse_unknown_legacy(f, db, args, schema)
            interrupted_upgrade(f, db, args)
        require(f.run([*args, "-f", schema / "setup.sql"]).returncode == 0, "dedicated BFF schema")
        require(
            db.execute(
                "SELECT version,checksum FROM hosted_invitation.schema_migrations ORDER BY version"
            ).fetchall()
            == expected,
            "installed file checksums",
        )
