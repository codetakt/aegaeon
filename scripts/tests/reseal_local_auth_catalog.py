#!/usr/bin/env python3
"""Seal the unpublished local-auth catalog from a migrated PostgreSQL supplier.

The database connection uses libpq environment settings, never a command-line
credential. This tool reads catalog metadata; it does not deploy or migrate SQL.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import psycopg

MIGRATION = "20261230000000_local_auth_management.sql"
LITERAL_PARTS = 3
SCHEMA_MARKER = "-- Environment configurationDocument localAuthentication policy storage,\n"
TRUST_RELATIONS = {
    "environment_local_auth_trust_state",
    "environment_local_auth_trust_anchors",
    "environment_local_auth_mds_snapshots",
    "environment_local_auth_crls",
    "environment_local_auth_replica_observations",
    "environment_local_auth_crl_highwater",
}
FUNCTION_METADATA = """
SELECT jsonb_build_object(
  'signature',p.oid::regprocedure::text,'owner',pg_get_userbyid(p.proowner),
  'security_definer',p.prosecdef,'volatility',p.provolatile::text,
  'language',l.lanname,'strict',p.proisstrict,
  'result',pg_get_function_result(p.oid),'defaults',pg_get_expr(p.proargdefaults,0),
  'body_sha256',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
  'settings',(SELECT jsonb_agg(lower(v) ORDER BY lower(v) COLLATE "C")
              FROM unnest(p.proconfig) settings(v)))
FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
WHERE p.oid=to_regprocedure(%s)
"""


def literal(source: str, tag: str) -> str:
    parts = source.split(f"${tag}$")
    if len(parts) != LITERAL_PARTS:
        message = f"expected one {tag} literal"
        raise ValueError(message)
    return parts[1]


def replace_literal(source: str, tag: str, value: object) -> str:
    literal(source, tag)
    before, _, after = source.split(f"${tag}$")
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return f"{before}${tag}${encoded}${tag}${after}"


def replace_schema_suffix(schema: str, migration: str) -> str:
    if schema.count(SCHEMA_MARKER) != 1 or not migration.startswith(SCHEMA_MARKER):
        message = "schema must contain exactly one local-auth migration suffix"
        raise ValueError(message)
    return schema.split(SCHEMA_MARKER, maxsplit=1)[0] + migration


def component_function_names(source: str) -> set[str]:
    component = source.split("-- BEGIN ORGANIZATIONS COMPONENT local_auth_management_catalog", 1)[1]
    end = "-- END ORGANIZATIONS COMPONENT local_auth_management_catalog"
    component = component.split(end, 1)[0]
    return set(re.findall(r"CREATE (?:OR REPLACE )?FUNCTION aegaeon\.([a-z_0-9]+)\(", component))


def read_contract(db: psycopg.Connection, source: str) -> tuple[object, list[dict]]:
    old_functions = json.loads(literal(source, "functions"))
    signatures = {item["signature"] for item in old_functions}
    for name in component_function_names(source) - {"subject_history_preflight"}:
        rows = db.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid=p.pronamespace "
            "WHERE n.nspname='aegaeon' AND p.proname=%s",
            (name,),
        ).fetchall()
        if len(rows) != 1:
            message = f"missing or overloaded compiled function: {name}"
            raise ValueError(message)
        signatures.add(rows[0][0])
    functions = []
    for signature in sorted(signatures):
        row = db.execute(FUNCTION_METADATA, (signature,)).fetchone()
        if row is None:
            message = f"missing protected function: {signature}"
            raise ValueError(message)
        functions.append(row[0])
    physical = db.execute("SELECT aegaeon.subject_history_observed_physical()").fetchone()[0]
    enrolled = {item["relation"] for item in physical["columns"] if item["schema"] == "aegaeon"}
    if not enrolled >= TRUST_RELATIONS:
        message = "observed physical catalog omits local-auth trust relations"
        raise ValueError(message)
    return physical, functions


def main() -> None:
    import psycopg  # noqa: PLC0415 — only the SQL-supplier entry point needs the driver.

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--migration", type=Path, required=True)
    parser.add_argument("--schema", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.migration.name != MIGRATION:
        parser.error("only the unpublished local-auth migration may be resealed")
    source = args.migration.read_text()
    with psycopg.connect(autocommit=True) as db:
        db.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        physical, functions = read_contract(db, source)
        db.execute("COMMIT")
    updated = replace_literal(replace_literal(source, "physical", physical), "functions", functions)
    schema = replace_schema_suffix(args.schema.read_text(), updated)
    args.migration.write_text(updated)
    args.schema.write_text(schema)
    args.output.write_text(
        json.dumps(
            {
                "migration": str(args.migration),
                "migration_sha256": hashlib.sha256(updated.encode()).hexdigest(),
                "schema_sha256": hashlib.sha256(schema.encode()).hexdigest(),
                "trust_relations": sorted(TRUST_RELATIONS),
                "protected_function_count": len(functions),
                "physical_categories": {
                    key: len(value) if value else 0 for key, value in physical.items()
                },
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
