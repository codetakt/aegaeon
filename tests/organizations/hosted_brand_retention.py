"""Verify the operator's sweep against the live fixture's selected primary."""

from __future__ import annotations

import hashlib
from uuid import uuid4

from current_database import connect, local_parameters
from current_issuer import Fixture
from delivery_journey import require


class HostedAssetFixture(Fixture):
    def prepare(self):
        verify_staged_collection(self)
        super().prepare()


def run_sweep(fixture, **values):
    params = local_parameters(fixture.admin)
    env = fixture.env | {
        "PG" + key.upper(): value for key, value in params.items() if key != "dbname"
    }
    env["PGDATABASE"] = params["dbname"]
    args = ["psql", "-X"]
    for key, value in values.items():
        args.extend(("-v", f"{key}={value}"))
    script = fixture.root / "scripts/operations/collect-hosted-brand-assets.sql"
    return fixture.run([*args, "-f", str(script)], environment=env, timeout=12).returncode


def seed_staging(db, environment, version):
    digests = {}
    for name, age in (("expired", 86460), ("recent", 86000), ("draft", 86460), ("pinned", 86460)):
        data = f"staged fixture {name}".encode()
        digest = hashlib.sha256(data).hexdigest()
        db.execute(
            "INSERT INTO aegaeon.hosted_brand_assets(environment_id,digest,png,staged_at) "
            "VALUES (%s,%s,%s,clock_timestamp()-make_interval(secs => %s))",
            (environment, digest, data, age),
        )
        digests[name] = digest
    draft = uuid4()
    db.execute(
        "INSERT INTO aegaeon.configuration_versions "
        "(id,environment_id,version_number,configuration_hash,base_configuration_version_id,"
        "configuration_document) SELECT %s,environment_id,version_number+1,%s,id,"
        "jsonb_build_object('presentation',jsonb_build_object('assets',"
        "jsonb_build_object('lightLogo',%s::text))) "
        "FROM aegaeon.configuration_versions WHERE id=%s",
        (draft, digests["draft"], digests["draft"], version),
    )
    db.execute(
        "INSERT INTO aegaeon.hosted_brand_web_pins (environment_id,digest,render_until,"
        "drained_deployment,drained_generation) VALUES(%s,%s,now()-interval '1 day',%s,%s)",
        (environment, digests["pinned"], uuid4(), uuid4()),
    )
    return digests, draft


def verify_staged_collection(fixture):
    environment = fixture.receipt["environment"]
    with connect(fixture.admin) as db:
        version = db.execute(
            "SELECT active_configuration_version_id FROM aegaeon.environments WHERE id=%s",
            (environment,),
        ).fetchone()[0]
        values = {
            "empty_lifecycle": "true",
            "environment_id": environment,
            "configuration_version_id": version,
        }
        digests, draft = seed_staging(db, environment, version)
        keys = (environment, list(digests.values()))

        def remaining():
            return {
                row[0]
                for row in db.execute(
                    "SELECT digest FROM aegaeon.hosted_brand_assets "
                    "WHERE environment_id=%s AND digest=ANY(%s)",
                    keys,
                )
            }

        for invalid in (
            {"previous_renderers_drained": "true"},
            {"deployment_id": uuid4()},
            {"generation": uuid4()},
            {"configuration_version_id": uuid4()},
        ):
            require(
                run_sweep(fixture, **(values | invalid), commit="true") != 0,
                "invalid empty collection",
            )
        with db.transaction():
            db.execute("SELECT pg_advisory_xact_lock(1095189836, 1)")
            require(
                run_sweep(fixture, **values, commit="true") != 0,
                "concurrent activation admitted a sweep",
            )
        require(
            run_sweep(fixture, **values) == 0 and remaining() == set(digests.values()),
            "staging dry run",
        )
        require(
            run_sweep(fixture, **values, commit="true") == 0, "could not sweep unpublished staging"
        )
        require(
            remaining() == {digests[k] for k in ("recent", "draft", "pinned")}, "staging retention"
        )
        db.execute("DELETE FROM aegaeon.configuration_versions WHERE id=%s", (draft,))
        db.execute(
            "DELETE FROM aegaeon.hosted_brand_web_pins WHERE environment_id=%s AND digest=ANY(%s)",
            keys,
        )
        db.execute(
            "DELETE FROM aegaeon.hosted_brand_assets WHERE environment_id=%s AND digest=ANY(%s)",
            keys,
        )


def verify_retention(fixture):
    environment = fixture.receipt["environment"]
    with connect(fixture.admin) as db:
        deployment, generation, version = db.execute(
            "SELECT deployment_id,generation,e.active_configuration_version_id "
            "FROM aegaeon_lifecycle.current CROSS JOIN aegaeon.environments e WHERE e.id=%s",
            (environment,),
        ).fetchone()

        def sweep(*, record=False, commit=True, expected=version):
            return run_sweep(
                fixture,
                deployment_id=deployment,
                generation=generation,
                configuration_version_id=expected,
                environment_id=environment,
                previous_renderers_drained=str(record).lower(),
                commit=str(commit).lower(),
            )

        require(
            run_sweep(
                fixture,
                empty_lifecycle="true",
                environment_id=environment,
                configuration_version_id=version,
                commit="true",
            )
            != 0,
            "empty-lifecycle sweep admitted with a selected generation",
        )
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
