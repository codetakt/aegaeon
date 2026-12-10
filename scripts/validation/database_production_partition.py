"""Join the production-runtime and database-lane evidence from one workflow attempt."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import database_execution as db


def bind_local_package(directory: Path) -> None:
    plan_path = directory / "plan.json"
    plan = db.load_plan(plan_path)
    package = Path(plan["package"])
    db.bind_package(plan, package)
    with (directory / "package-binding.json").open("x") as receipt:
        json.dump(
            {"plan_sha256": db.sha(plan_path), "build_sha256": db.sha(package / "build.json")},
            receipt,
        )


def produce(directory: Path) -> int:
    package = Path(
        subprocess.check_output(
            [
                "nix",
                "build",
                "--no-link",
                "--print-out-paths",
                "--max-jobs",
                "1",
                "--cores",
                "2",
                ".#database-tests",
            ],
            text=True,
        ).strip()
    )
    # A substituted production check can omit its build-time dependencies.
    # Realize the test package explicitly before reading both native executables.
    plan_path = directory / "plan.json"
    db.discover(package, plan_path)
    bind_local_package(directory)
    results = directory / "results"
    db.initialize_receipts(plan_path, results)
    plan = db.load_plan(plan_path)
    return db.execute(plan_path, results, "production", db.owned_command(plan, "production"))


def join(lanes: Path, production: Path, output: Path) -> None:
    plan_path = lanes / "plan.json"
    plan = db.load_plan(plan_path)
    if (
        not plan["context"]
        or plan["context"]["GITHUB_SHA"]
        != subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, timeout=30).strip()
    ):
        raise ValueError("database attempt does not match this checkout")
    if db.sha(production / "plan.json") != db.sha(plan_path):
        raise ValueError("database producers discovered different plans")
    expected_binding = {"plan_sha256": db.sha(plan_path), "build_sha256": plan["build_sha256"]}
    if any(db.read(p / "package-binding.json") != expected_binding for p in (lanes, production)):
        raise ValueError("database producer package binding differs")
    results = lanes / "results"
    pending = results / "production.json"
    if not db.is_not_started_receipt(db.read(pending), plan_path, plan, "production"):
        raise ValueError("production execution was also claimed by the database lanes")
    exported = production / "results"
    if {p.name for p in exported.iterdir()} != {"production.json", "production.log"}:
        raise ValueError("unexpected production partition inventory")
    if (results / "production.log").exists() or (lanes / "aggregate.json").exists():
        raise ValueError("duplicate database production evidence")
    # Recorded libtest commands refer to the original runner workspace path. Reassemble
    # that layout on the consumer and keep both downloaded artifacts intact for retries.
    output.mkdir()
    try:
        shutil.copytree(lanes, output, dirs_exist_ok=True)
        shutil.copyfile(exported / "production.log", output / "results/production.log")
        shutil.copyfile(exported / "production.json", output / "results/production.json")
        db.aggregate_receipts(
            output / "plan.json", plan, output / "results", output / "aggregate.json"
        )
    except BaseException:
        shutil.rmtree(output)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("produce", "bind-lanes", "join"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--production", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "produce":
            return produce(args.directory)
        if args.action == "bind-lanes":
            bind_local_package(args.directory)
        else:
            if (
                os.environ.get("DB_LANES_RESULT") != "success"
                or os.environ.get("DB_CORE_SHARDS_RESULT") != "success"
                or args.production is None
                or args.output is None
            ):
                raise ValueError("both database producers must succeed")
            join(args.directory, args.production, args.output)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"database partition rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    with db.cancellation_scope():
        status = main()
    raise SystemExit(status)
