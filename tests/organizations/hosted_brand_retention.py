"""Verify the operator's sweep against the live fixture's selected primary."""

from __future__ import annotations

import hashlib
from uuid import uuid4

from current_database import connect, local_parameters
from delivery_journey import require


def verify_retention(fixture):
    params = local_parameters(fixture.admin)
    env = fixture.env | {
        "PG" + key.upper(): value for key, value in params.items() if key != "dbname"
    }
    env["PGDATABASE"] = params["dbname"]
    environment = fixture.receipt["environment"]
    with connect(fixture.admin) as db:
        deployment, generation, version = db.execute(
            "SELECT deployment_id,generation,e.active_configuration_version_id "
            "FROM aegaeon_lifecycle.current CROSS JOIN aegaeon.environments e WHERE e.id=%s",
            (environment,),
        ).fetchone()
        script = fixture.root / "scripts/operations/collect-hosted-brand-assets.sql"

        def sweep(*, record=False, commit=True, expected=version):
            values = {
                "deployment_id": deployment,
                "generation": generation,
                "configuration_version_id": expected,
                "environment_id": environment,
                "previous_renderers_drained": str(record).lower(),
                "commit": str(commit).lower(),
            }
            args = ["psql", "-X"]
            for key, value in values.items():
                args.extend(("-v", f"{key}={value}"))
            return fixture.run([*args, "-f", str(script)], environment=env, timeout=12).returncode

        data = b"retired asset fixture"
        digest = hashlib.sha256(data).hexdigest()
        receipt = (environment, digest)
        db.execute(
            "INSERT INTO aegaeon.hosted_brand_assets(environment_id,digest,png,staged_at) "
            "VALUES(%s,%s,%s,now()-interval '3 days')",
            (*receipt, data),
        )
        db.execute(
            "INSERT INTO aegaeon.hosted_brand_web_pins "
            "(environment_id,digest,rollback,render_until) "
            "VALUES(%s,%s,true,'infinity')",
            receipt,
        )
        selection = " FROM aegaeon.hosted_brand_web_pins WHERE environment_id=%s AND digest=%s"
        require(sweep(record=True, expected=uuid4()) != 0, "stale configuration accepted a drain")
        require(sweep(record=True, commit=False) == 0, "dry-run drain")
        require(
            db.execute("SELECT NOT isfinite(render_until)" + selection, receipt).fetchone()[0],
            "dry run committed",
        )
        require(sweep(record=True) == 0, "record retired renderer")
        deadline, seconds = db.execute(
            "SELECT render_until,extract(epoch FROM render_until-clock_timestamp()) "
            "FROM aegaeon.hosted_brand_web_pins WHERE environment_id=%s AND digest=%s",
            receipt,
        ).fetchone()
        require(86395 <= seconds <= 86400, "24-hour renderer retention")
        require(sweep(record=True) == 0, "idempotent drain")
        require(
            db.execute("SELECT render_until" + selection, receipt).fetchone()[0] == deadline,
            "drain extended",
        )
        check_boundary(db, receipt, generation, sweep)


def check_boundary(db, receipt, generation, sweep):
    where = " WHERE environment_id=%s AND digest=%s"

    def kept():
        return db.execute(
            "SELECT EXISTS (SELECT FROM aegaeon.hosted_brand_assets "
            "WHERE environment_id=%s AND digest=%s)",
            receipt,
        ).fetchone()[0]

    update = "UPDATE aegaeon.hosted_brand_web_pins SET "
    db.execute(update + "render_until=now()-interval '1 second'" + where, receipt)
    require(sweep() == 0 and kept(), "rollback pin lost")
    db.execute(update + "rollback=false, drained_generation=%s" + where, (uuid4(), *receipt))
    require(sweep() == 0 and kept(), "restored generation reused an old drain")
    db.execute(
        update + "drained_generation=%s, render_until=now()+interval '30 seconds'" + where,
        (generation, *receipt),
    )
    require(sweep() == 0 and kept(), "early sweep removed rendered image")
    db.execute(update + "render_until=now()-interval '1 microsecond'" + where, receipt)
    require(sweep() == 0 and not kept(), "eligible image kept after its final reference")
