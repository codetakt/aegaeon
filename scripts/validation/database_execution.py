#!/usr/bin/env python3
"""Bind complete database selections and execution occurrences to one CI attempt."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import selectors as io_selectors
import signal
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from database_test_package import validate

if TYPE_CHECKING:
    from collections.abc import Iterator

ROOT = Path(__file__).resolve().parents[2]
MIXED_LANES = ("mixed-other", "mixed-organizations")
LANES = ("redis", "postgres", *MIXED_LANES)
SUPPLIERS = {
    "redis": ("redis",),
    **dict.fromkeys(("postgres", *MIXED_LANES), ("postgres", "redis")),
}
ORGANIZATIONS_FILTER = "shared_redis_organizations_"
AUXILIARIES = ("fixture-guards", "models", "production", "recovery", "grant")
LANE_OBLIGATIONS = {
    "redis": ("redis",),
    "postgres": ("fixture-guards", "pre-migration", "postgres", "dcr"),
    **{lane: (lane,) for lane in MIXED_LANES},
}
IDENTITY = re.compile(r"[A-Za-z0-9_:]+")
LIBTEST_TIMING = ("-Z", "unstable-options", "--report-time")
# Retained successful PostgreSQL output is approximately 160 MB, including
# subprocess migration diagnostics. Keep that evidence with bounded headroom.
MAX_LOG_BYTES = 256 * 1024 * 1024
DRIVERS = (
    "ci/database-execution.json",
    "scripts/validation/database_execution.py",
    "scripts/validation/database_test_package.py",
    "scripts/validation/run_required_cargo_test.sh",
    "scripts/tests/run_server_container_integration.sh",
    "scripts/ci/run_database_lanes.py",
    "scripts/validation/database_production_partition.py",
    "scripts/ci/with_organization_userns.py",
    "scripts/validation/process_cleanup_receipts.py",
    "tests/organizations/current_runtime.py",
    "tests/organizations/current_process.py",
    "tests/organizations/current_postgres.py",
    "tests/organizations/current_outage.py",
    "scripts/tests/database_fixture_guards.sh",
    "scripts/tests/database_recovery_runner.sh",
    "scripts/tests/subject_ownership_fixture.py",
    "scripts/validation/test_client_jwks_cache.py",
    "scripts/validation/test_jwks_fingerprint_ledger.py",
    "tests/docker/docker-compose.yml",
)


def group_running(group: int) -> bool:
    """Inspect live members of our Linux group, excluding exited zombie members."""
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    proc = Path("/proc")
    if not proc.is_dir():
        raise RuntimeError("cannot confirm database process group cleanup without procfs")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text().rsplit(") ", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if int(fields[2]) == group and fields[0] not in ("Z", "X"):
            return True
    return False


_cancellation = threading.local()


def check_cancellation() -> None:
    """Propagate recorded cancellation only at an explicit work boundary."""
    pending = getattr(_cancellation, "pending", [])
    if pending:
        raise pending[0]


def stop_process_group(process: subprocess.Popen[bytes], *, grace: float = 2) -> None:
    _stop_process_group(process, grace=grace)


def _stop_process_group(process: subprocess.Popen[bytes], *, grace: float) -> None:
    # Auxiliary controllers get a shorter grace than the outer lane's ten
    # seconds, so they can finish cleanup before that owner escalates.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    deadline = time.monotonic() + grace
    try:
        while True:
            process.poll()
            if not group_running(process.pid) or time.monotonic() >= deadline:
                break
            time.sleep(0.02)
    finally:
        # An inspection failure must still stop the owned group, then propagate
        # as a failed execution instead of certifying successful cleanup.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=2)
    deadline = time.monotonic() + 2
    while group_running(process.pid):
        if time.monotonic() >= deadline:
            raise TimeoutError("database process group did not stop before cleanup")
        time.sleep(0.02)


@contextlib.contextmanager
def cancellation_scope() -> Iterator[None]:
    # A handler must never raise asynchronously: even the first instruction of
    # a finally block can otherwise be skipped before its guard is entered.
    previous_pending = getattr(_cancellation, "pending", None)
    pending: list[BaseException] = previous_pending if previous_pending is not None else []
    _cancellation.pending = pending

    def cancelled(signum: int, _frame: Any) -> None:
        if not pending:
            pending.append(SystemExit(128 + signum))

    previous = {sig: signal.signal(sig, cancelled) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
        check_cancellation()
    finally:
        # An existing work/cleanup error keeps precedence over cancellation.
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        _cancellation.pending = previous_pending


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def parse_json(text: str | bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, entry in pairs:
            if key in value:
                raise ValueError("duplicate database evidence field")
            value[key] = entry
        return value

    return json.loads(text, object_pairs_hook=unique)


def read(path: Path) -> Any:
    return parse_json(path.read_text())


def context() -> dict[str, str]:
    keys = (
        "GITHUB_REPOSITORY",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_SHA",
        "GITHUB_EVENT_NAME",
    )
    present = {key: os.environ[key] for key in keys if key in os.environ}
    if present and len(present) != len(keys):
        raise ValueError("incomplete database run context")
    return present


def skips() -> list[str]:
    config = read(ROOT / "ci/database-execution.json")
    if (
        config["version"] != 1
        or config["lanes"] != list(LANES)
        or config["max_workers"] != 3
        or config["suppliers"] != {name: list(services) for name, services in SUPPLIERS.items()}
    ):
        raise ValueError("unexpected database partition contract")
    values = config["namespace_skips"]
    if len(values) != len(set(values)) or not all(IDENTITY.fullmatch(x) for x in values):
        raise ValueError("invalid owned-runner exclusions")
    return [item for value in values for item in ("--skip", value)]


def selectors() -> dict[str, tuple[str, list[str]]]:
    serial = ["--ignored", "--test-threads=1"]
    excluded = skips()
    return {
        "redis": ("aegaeon_server", ["redis_", *serial, "--skip", "shared_redis_", *excluded]),
        "pre-migration": ("aegaeon_server", ["pre_migration_", *serial]),
        "postgres": (
            "aegaeon_server",
            [*serial, "--skip", "redis_", "--skip", "pre_migration_", *excluded],
        ),
        "dcr": ("dcr_database_test", serial),
        "mixed-other": (
            "aegaeon_server",
            ["shared_redis_", *serial, "--skip", ORGANIZATIONS_FILTER, *excluded],
        ),
        "mixed-organizations": ("aegaeon_server", [ORGANIZATIONS_FILTER, *serial, *excluded]),
        "jwks": (
            "aegaeon_server",
            [
                "client_registry::jwks_",
                "--include-ignored",
                "--skip",
                "client_registry::jwks_runtime_state::redis_kid::",
                "--skip",
                "::pg_",
                "--skip",
                "::shared_redis_",
                "--test-threads=1",
            ],
        ),
        "fingerprint": (
            "aegaeon_server",
            [
                "client_registry::jwks_runtime_state::redis_kid::",
                "--include-ignored",
                "--test-threads=1",
            ],
        ),
    }


def listing(text: str) -> list[str]:
    names = re.findall(r"^([A-Za-z0-9_:]+): test$", text, re.MULTILINE)
    totals = re.findall(r"^(\d+) tests?, 0 benchmarks?$", text, re.MULTILINE)
    if (
        len(totals) != 1
        or int(totals[0]) != len(names)
        or not names
        or len(set(names)) != len(names)
    ):
        raise ValueError("empty, duplicate or incomplete database discovery")
    return names


def discover(package: Path, destination: Path) -> None:
    validate(package)
    expected = subprocess.check_output(
        ["nix", "eval", "--raw", ".#database-tests.outPath"], cwd=ROOT, text=True, timeout=120
    ).strip()
    if str(package.resolve()) != expected:
        raise ValueError("database package is not the current source derivation")
    if destination.exists():
        raise ValueError("database plan already exists")
    suites = {}
    for name, (target, args) in selectors().items():
        output = subprocess.check_output(
            [str(package / "libexec" / target), *args, "--list"], text=True, timeout=60
        )
        suites[name] = {"target": target, "args": args, "tests": listing(output)}
    # Compare the two independent executions to the unpartitioned selector on the
    # same binary. A missing or duplicated occurrence must fail before services start.
    original_mixed = subprocess.check_output(
        [
            str(package / "libexec/aegaeon_server"),
            "shared_redis_",
            "--ignored",
            "--test-threads=1",
            *skips(),
            "--list",
        ],
        text=True,
        timeout=60,
    )
    mixed_cases = Counter(test for lane in MIXED_LANES for test in suites[lane]["tests"])
    if mixed_cases != Counter(listing(original_mixed)):
        raise ValueError("mixed database selections differ from the unpartitioned inventory")
    # Discovery records occurrences by suite: an intentional occurrence in a
    # different owned runner is never silently deduplicated.
    record = {
        "version": 1,
        "context": context(),
        "package": str(package.resolve()),
        "build_sha256": sha(package / "build.json"),
        "build": read(package / "build.json"),
        "partition_sha256": sha(ROOT / "ci/database-execution.json"),
        "drivers": {name: sha(ROOT / name) for name in DRIVERS},
        "suites": suites,
        "auxiliaries": list(AUXILIARIES),
        "lanes": list(LANES),
    }
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(record, indent=2) + "\n")


def load_plan(path: Path) -> dict[str, Any]:
    plan = read(path)
    if (
        plan["version"] != 1
        or plan["context"] != context()
        or set(plan["suites"]) != set(selectors())
        or plan["auxiliaries"] != list(AUXILIARIES)
        or plan["lanes"] != list(LANES)
        or plan["partition_sha256"] != sha(ROOT / "ci/database-execution.json")
        or plan["drivers"] != {name: sha(ROOT / name) for name in DRIVERS}
    ):
        raise ValueError("database plan differs from current attempt or partition")
    for name, (target, args) in selectors().items():
        suite = plan["suites"][name]
        if (
            suite["target"] != target
            or suite["args"] != args
            or not suite["tests"]
            or not all(IDENTITY.fullmatch(x) for x in suite["tests"])
            or len(suite["tests"]) != len(set(suite["tests"]))
        ):
            raise ValueError("database suite differs from discovery contract")
    return cast("dict[str, Any]", plan)


def bind_package(plan: dict[str, Any], package: Path) -> None:
    validate(package)
    if (
        str(package.resolve()) != plan["package"]
        or sha(package / "build.json") != plan["build_sha256"]
        or read(package / "build.json") != plan["build"]
    ):
        raise ValueError("database package/source/profile differs from discovery")


def not_started_receipt(plan_path: Path, plan: dict[str, Any], name: str) -> dict[str, Any]:
    return {
        "name": name,
        "context": plan["context"],
        "plan_sha256": sha(plan_path),
        "build_sha256": plan["build_sha256"],
        "execution_state": "not_started",
        "complete": False,
        "process_cleanup_confirmed": False,
    }


def is_not_started_receipt(
    row: dict[str, Any], plan_path: Path, plan: dict[str, Any], name: str
) -> bool:
    return (
        row.get("complete") is False
        and row.get("process_cleanup_confirmed") is False
        and row == not_started_receipt(plan_path, plan, name)
    )


def check_directory_identity(directory: Path, descriptor: int) -> None:
    expected, current = os.fstat(descriptor), directory.lstat()
    if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (
        expected.st_dev,
        expected.st_ino,
    ):
        raise ValueError("nested cleanup directory changed")


@contextlib.contextmanager
def locked_results(directory: Path, descriptor: int, *, starting: bool = False) -> Iterator[None]:
    # Concurrent lane starts can wait for another lane's durable receipt write.
    # Cleanup callers retain their shorter deadline even during cancellation.
    deadline = time.monotonic() + (10 if starting else 1)
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if starting:
                check_cancellation()
            if time.monotonic() >= deadline:
                raise TimeoutError("database receipt state lock unavailable") from None
            time.sleep(0.01)
    try:
        check_directory_identity(directory, descriptor)
        yield
        check_directory_identity(directory, descriptor)
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)


def read_cleanup_receipt(descriptor: int, name: str) -> dict[str, Any]:
    filename = f"{name}.json"
    try:
        metadata = os.stat(filename, dir_fd=descriptor, follow_symlinks=False)
    except FileNotFoundError:
        raise ValueError("nested execution has no cleanup receipt: " + name) from None
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 1024 * 1024:
        raise ValueError("invalid nested cleanup receipt: " + name)
    file_descriptor = os.open(
        filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor
    )
    with os.fdopen(file_descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("invalid nested cleanup receipt: " + name)
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("invalid nested cleanup receipt: " + name)
    row = parse_json(data)
    if not isinstance(row, dict):
        raise ValueError("invalid nested cleanup receipt: " + name)
    return cast("dict[str, Any]", row)


def replace_receipt(descriptor: int, name: str, row: dict[str, Any]) -> None:
    temporary = f".{name}-{uuid.uuid4().hex}.tmp"
    file_descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=descriptor
    )
    try:
        with os.fdopen(file_descriptor, "w") as stream:
            json.dump(row, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, f"{name}.json", src_dir_fd=descriptor, dst_dir_fd=descriptor)
        os.fsync(descriptor)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=descriptor)


def initialize_receipts(plan_path: Path, directory: Path) -> None:
    """Record all fixed obligations before any lane or auxiliary may start."""
    plan = load_plan(plan_path)
    directory.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with locked_results(directory, descriptor):
            if os.listdir(descriptor):
                raise FileExistsError("database results are not empty before initialization")
            for name in (*plan["suites"], *plan["auxiliaries"]):
                replace_receipt(descriptor, name, not_started_receipt(plan_path, plan, name))
    finally:
        os.close(descriptor)


def started_receipt(row: dict[str, Any]) -> bool:
    invocation = row.get("invocation_id")
    return (
        row.get("execution_state") == "started"
        and isinstance(invocation, str)
        and re.fullmatch(r"[a-f0-9]{32}", invocation) is not None
    )


@contextlib.contextmanager
def claim_receipt(
    plan_path: Path, plan: dict[str, Any], directory: Path, record: dict[str, Any]
) -> Iterator[int]:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with locked_results(directory, descriptor, starting=True):
            prior = read_cleanup_receipt(descriptor, record["name"])
            if not is_not_started_receipt(prior, plan_path, plan, record["name"]):
                raise FileExistsError("database obligation is already started or invalid")
            record.update(execution_state="started", invocation_id=uuid.uuid4().hex)
            replace_receipt(descriptor, record["name"], record)
        yield descriptor
    finally:
        os.close(descriptor)


def finish_receipt(directory: Path, descriptor: int, record: dict[str, Any]) -> None:
    with locked_results(directory, descriptor):
        prior = read_cleanup_receipt(descriptor, record["name"])
        keys = ("name", "context", "plan_sha256", "build_sha256", "invocation_id")
        if not started_receipt(prior) or any(prior.get(key) != record[key] for key in keys):
            raise ValueError("database started receipt changed")
        replace_receipt(descriptor, record["name"], record)


@contextlib.contextmanager
def pinned_results_directory(
    directory: Path, expected_identity: tuple[int, int] | None = None
) -> Iterator[tuple[int, int]]:
    """Keep the pre-execution directory inode alive until its owner finishes."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        identity = (metadata.st_dev, metadata.st_ino)
        if expected_identity is not None and identity != expected_identity:
            raise ValueError("nested cleanup directory changed")
        yield identity
    finally:
        os.close(descriptor)


def confirm_lane_cleanup(
    plan_path: Path,
    directory: Path,
    lane: str,
    *,
    require_all: bool = False,
    expected_identity: tuple[int, int] | None = None,
) -> None:
    """Refuse dependency teardown after any started nested owner lost confirmation."""
    if not require_all and expected_identity is None:
        raise ValueError("missing pre-execution cleanup directory identity")
    plan = load_plan(plan_path)
    names = (
        tuple(name for group in LANE_OBLIGATIONS.values() for name in group)
        if lane == "all"
        else (MIXED_LANES if lane == "mixed" else LANE_OBLIGATIONS[lane])
    )
    # Pin a real directory; a missing parent or symlink must never turn all
    # missing receipts into supposedly unstarted work.
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if (
            expected_identity is not None
            and (metadata.st_dev, metadata.st_ino) != expected_identity
        ):
            raise ValueError("nested cleanup directory changed")
        confirm_receipts(plan_path, plan, directory, descriptor, names, require_all=require_all)
        current = directory.lstat()
        if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (
            metadata.st_dev,
            metadata.st_ino,
        ):
            raise ValueError("nested cleanup directory changed")
    finally:
        os.close(descriptor)


def confirm_receipts(
    plan_path: Path,
    plan: dict[str, Any],
    directory: Path,
    descriptor: int,
    names: tuple[str, ...],
    *,
    require_all: bool,
) -> None:
    with locked_results(directory, descriptor):
        planned = set(plan["suites"]) | set(plan["auxiliaries"])
        actual = {
            name.removesuffix(".json") for name in os.listdir(descriptor) if name.endswith(".json")
        }
        if actual - planned - {f"lane-{lane}" for lane in LANES}:
            raise ValueError("unknown database cleanup receipt")
        for name in names:
            row = read_cleanup_receipt(descriptor, name)
            if is_not_started_receipt(row, plan_path, plan, name):
                if require_all:
                    raise ValueError("nested execution has no cleanup receipt: " + name)
                continue
            if (
                not started_receipt(row)
                or row.get("name") != name
                or row.get("context") != plan["context"]
                or row.get("plan_sha256") != sha(plan_path)
                or row.get("build_sha256") != plan["build_sha256"]
                or row.get("process_cleanup_confirmed") is not True
            ):
                raise ValueError("nested process cleanup is unconfirmed: " + name)


def successful_summary(output: str, count: int) -> bool:
    totals = re.findall(
        r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;",
        output,
        re.MULTILINE,
    )
    return totals == [("ok", str(count), "0", "0")]


def completed_tests(output: str, expected: list[str]) -> list[str]:
    results = []
    pending = None
    for original in output.splitlines():
        line = original
        start = re.fullmatch(r"test ([A-Za-z0-9_:]+) \.\.\. (.*)", line)
        if start:
            if pending is not None:
                raise ValueError("database test started before its predecessor completed")
            pending, line = start.groups()
        # Libtest captures Rust output, but child psql/Atlas processes can write
        # between the name and result. Serial execution gives one pending name.
        if re.fullmatch(r"ok|FAILED|ignored(?:,.*)?", line):
            if pending is None:
                raise ValueError("database test result has no matching start")
            results.append((pending, line))
            pending = None
    if (
        pending is not None
        or not successful_summary(output, len(expected))
        or any(status != "ok" for _, status in results)
        or Counter(name for name, _ in results) != Counter(expected)
    ):
        raise ValueError(
            "database execution omitted, duplicated, failed or skipped discovered tests"
        )
    return [name for name, _ in results]


def completed_test_durations(log: Path, console: str, expected: list[str]) -> dict[str, int | None]:
    """libtest owns this result file. Supplier subprocesses only share the console."""
    if log.stat().st_size > MAX_LOG_BYTES:
        raise ValueError("database test result log exceeds storage bound")
    results: dict[str, int | None] = {}
    for line in log.read_text().splitlines():
        status, _, rest = line.partition(" ")
        name, _, timing = rest.partition(" ")
        if status != "ok" or not IDENTITY.fullmatch(name) or name in results:
            raise ValueError("database execution omitted, duplicated, failed or skipped a test")
        duration = re.fullmatch(r"<([0-9]{1,12})\.([0-9]{3})s>", timing)
        results[name] = int(duration[1]) * 1000 + int(duration[2]) if duration else None
    if Counter(results.keys()) != Counter(expected) or not successful_summary(
        console, len(expected)
    ):
        raise ValueError(
            "database execution omitted, duplicated, failed or skipped discovered tests"
        )
    return results


def with_libtest_log(command: list[str], directory: Path, name: str) -> list[str]:
    if "--report-time" in command:
        return [*command, "--logfile", str((directory / f"{name}.libtest").absolute())]
    return command


def owned_cwd(name: str) -> Path:
    return (
        ROOT / "crates/server"
        if name in ("redis", "pre-migration", "postgres", "dcr", *MIXED_LANES)
        else ROOT
    )


def owned_command(plan: dict[str, Any], name: str) -> list[str]:
    if name in ("jwks", "fingerprint"):
        script = (
            "test_client_jwks_cache.py" if name == "jwks" else "test_jwks_fingerprint_ledger.py"
        )
        return [
            "nix",
            "develop",
            ".#ci",
            "--command",
            "python3",
            "scripts/validation/" + script,
            "--sudo-netns",
            "--compiled-package",
            plan["package"],
        ]
    if name in plan["suites"]:
        suite = plan["suites"][name]
        return [
            str(Path(plan["package"]) / "libexec" / suite["target"]),
            *suite["args"],
            *LIBTEST_TIMING,
        ]
    commands = {
        "fixture-guards": ["bash", "scripts/tests/database_fixture_guards.sh"],
        "models": [
            "nix",
            "build",
            "--no-link",
            *[
                f".#checks.x86_64-linux.organizations-{x}"
                for x in (
                    "catalog-upgrade",
                    "deployment-control",
                    "deployment-progress",
                    "maintenance-control",
                )
            ],
        ],
        "production": [
            "python3",
            "scripts/ci/with_organization_userns.py",
            "--report",
            "artifacts/organization-userns-db.json",
            "--",
            "nix",
            "build",
            ".#checks.x86_64-linux.organizations-production-runtime",
            "--no-link",
        ],
        "recovery": ["bash", "scripts/tests/database_recovery_runner.sh"],
        "grant": [
            "nix",
            "develop",
            ".#ci",
            "--command",
            "python3",
            "scripts/validation/check_authcode_redis_grant.py",
            "--out-dir",
            "artifacts/authcode-redis-correspondence",
        ],
    }
    return commands[name]


def execute(
    plan_path: Path, directory: Path, name: str, command: list[str], *, test_suite: bool = False
) -> int:
    with cancellation_scope():
        return execute_recorded(plan_path, directory, name, command, test_suite=test_suite)


def execute_recorded(
    plan_path: Path, directory: Path, name: str, command: list[str], *, test_suite: bool
) -> int:
    check_cancellation()
    plan = load_plan(plan_path)
    if name not in (plan["suites"] if test_suite else plan["auxiliaries"]):
        raise ValueError("unknown database obligation")
    if command != owned_command(plan, name):
        raise ValueError("database runner differs from its owned command")
    bind_package(plan, Path(plan["package"]))
    command = with_libtest_log(command, directory, name)
    record = {
        "name": name,
        "context": plan["context"],
        "plan_sha256": sha(plan_path),
        "build_sha256": plan["build_sha256"],
        "command": command,
        "cwd": str(owned_cwd(name)),
        "started_unix": time.time(),
        "complete": False,
        "process_cleanup_confirmed": False,
    }
    with claim_receipt(plan_path, plan, directory, record) as descriptor:
        started = time.monotonic()
        log = directory / f"{name}.log"
        status = 1
        # The namespace wrapper owns observer shutdown (15s grace + 2s wait + 2s
        # confirmation) and three policy operations (each 5s + 2s wait + 2s confirm).
        # Its 46s bound gets four seconds for reporting. Recovery can also be inside
        # an outage: HTTP probes (38s), PG
        # restart (25s), server drain/escalation (55s + 10s), then PG stop (25s).
        # Include nested command group confirmation and leave time for its receipt;
        # killing that controller after 35s can strand its separate PostgreSQL group.
        cleanup_grace = {"production": 50, "recovery": 180}.get(name, 2)
        result_log = directory / f"{name}.libtest"
        try:
            if "--logfile" in command:
                result_log.touch(exist_ok=False)
            with log.open("wb") as stream:
                process = None
                cleaned = False
                try:
                    check_cancellation()
                    process = subprocess.Popen(
                        command,
                        cwd=owned_cwd(name),
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
                    record["process_group"] = process.pid
                    check_cancellation()
                    output = process.stdout
                    assert output is not None
                    with output, io_selectors.DefaultSelector() as watcher:
                        watcher.register(output, io_selectors.EVENT_READ)
                        written = 0
                        while True:
                            check_cancellation()
                            # Descendants may retain the pipe after its leader exits.
                            # Poll independently of EOF, stop them, then drain bytes.
                            observed = process.poll()
                            if observed is not None:
                                record["returncode"] = observed
                            if observed is not None and not cleaned:
                                stop_process_group(process, grace=cleanup_grace)
                                cleaned = True
                                record["process_cleanup_confirmed"] = True
                            if not watcher.select(timeout=0.1):
                                continue
                            chunk = os.read(output.fileno(), 65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > MAX_LOG_BYTES:
                                raise ValueError("database execution log exceeds storage bound")
                            stream.write(chunk)
                            sys.stdout.buffer.write(chunk)
                            sys.stdout.buffer.flush()
                    while process.poll() is None:
                        check_cancellation()
                        time.sleep(0.05)
                    status = process.wait()
                    record["returncode"] = status
                finally:
                    if process is not None and not cleaned:
                        stop_process_group(process, grace=cleanup_grace)
                        record["process_cleanup_confirmed"] = True
            check_cancellation()
            if status == 0:
                if test_suite:
                    if log.stat().st_size > MAX_LOG_BYTES:
                        raise ValueError("database test log exceeds admission bound")
                    console = log.read_text(errors="replace")
                    expected = plan["suites"][name]["tests"]
                    if "--logfile" in command:
                        record["tests"] = list(
                            completed_test_durations(result_log, console, expected)
                        )
                        record["libtest_sha256"] = sha(result_log)
                    else:
                        record["tests"] = completed_tests(console, expected)
                record["complete"] = True
        finally:
            record["elapsed_seconds"] = time.monotonic() - started
            record["finished_unix"] = time.time()
            if log.exists():
                record["log_sha256"] = sha(log)
            finish_receipt(directory, descriptor, record)
        return status


def recorded_libtest(package: Path, target: str, args: list[str]) -> int:
    plan_path = Path(os.environ["AEGAEON_DATABASE_EXECUTION_PLAN"])
    plan = load_plan(plan_path)
    bind_package(plan, package)
    matches = [
        name
        for name, suite in plan["suites"].items()
        if suite["target"] == target and suite["args"] == args
    ]
    if len(matches) != 1:
        raise ValueError("unplanned database execution")
    return execute(
        plan_path,
        Path(os.environ["AEGAEON_DATABASE_EXECUTION_RESULTS"]),
        matches[0],
        [str(package.resolve() / "libexec" / target), *args, *LIBTEST_TIMING],
        test_suite=True,
    )


def aggregate(plan_path: Path, directory: Path, output: Path) -> None:
    plan = load_plan(plan_path)
    bind_package(plan, Path(plan["package"]))
    aggregate_receipts(plan_path, plan, directory, output)


def aggregate_receipts(
    plan_path: Path, plan: dict[str, Any], directory: Path, output: Path
) -> None:
    if output.exists():
        raise ValueError("database aggregate already exists")
    expected = set(plan["suites"]) | set(plan["auxiliaries"]) | {f"lane-{x}" for x in LANES}
    files = {p.stem: p for p in directory.glob("*.json")}
    if set(files) != expected:
        raise ValueError("missing or extra database execution receipts")
    rows = []
    test_elapsed_ms = {}
    projects: set[str] = set()
    containers: set[str] = set()
    for name in sorted(expected):
        row = read(files[name])
        if (
            row.get("name") != name
            or row.get("context") != plan["context"]
            or row.get("plan_sha256") != sha(plan_path)
            or row.get("build_sha256") != plan["build_sha256"]
            or row.get("complete") is not True
            or row.get("returncode") != 0
        ):
            raise ValueError("incomplete, failed or foreign database receipt: " + name)
        if name.startswith("lane-"):
            lane = name.removeprefix("lane-")
            services = set(SUPPLIERS[lane])
            suppliers = row.get("suppliers", {})
            project = row.get("project", "")
            if (
                row.get("cleanup") is not True
                or not re.fullmatch(r"aegaeon-db-[a-f0-9]{16}-" + lane, project)
                or project in projects
                or set(suppliers) != services
            ):
                raise ValueError("database supplier cleanup is unconfirmed")
            projects.add(project)
            for supplier in suppliers.values():
                container = supplier.get("container", "")
                if not re.fullmatch(r"[a-f0-9]{64}", container) or container in containers:
                    raise ValueError("database lanes share or omit a supplier")
                containers.add(container)
        else:
            if not started_receipt(row) or row.get("process_cleanup_confirmed") is not True:
                raise ValueError("database child cleanup is unconfirmed: " + name)
            command = with_libtest_log(owned_command(plan, name), directory, name)
            if row.get("command") != command or row.get("cwd") != str(owned_cwd(name)):
                raise ValueError("database runner receipt differs from owned command")
            log = directory / f"{name}.log"
            if log.stat().st_size > MAX_LOG_BYTES:
                raise ValueError("database execution log exceeds storage bound")
            if sha(log) != row.get("log_sha256"):
                raise ValueError("database execution log changed")
            if name in plan["suites"]:
                console = log.read_text(errors="replace")
                expected_tests = plan["suites"][name]["tests"]
                if "--logfile" in command:
                    result_log = directory / f"{name}.libtest"
                    if sha(result_log) != row.get("libtest_sha256"):
                        raise ValueError("database test result log changed")
                    timings = completed_test_durations(result_log, console, expected_tests)
                    test_elapsed_ms[name] = timings
                    observed = list(timings)
                else:
                    observed = completed_tests(console, expected_tests)
                if observed != row.get("tests"):
                    raise ValueError("database occurrence receipt changed")
        rows.append(row)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(
            {
                "version": 1,
                "context": plan["context"],
                "plan_sha256": sha(plan_path),
                "complete": True,
                "occurrences": sum(len(x["tests"]) for x in plan["suites"].values()),
                "results": rows,
                "test_elapsed_ms": test_elapsed_ms,
            },
            indent=2,
        )
        + "\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=("skips", "discover", "run", "aggregate", "confirm-cleanup")
    )
    parser.add_argument(
        "--plan", type=Path, default=os.environ.get("AEGAEON_DATABASE_EXECUTION_PLAN")
    )
    parser.add_argument("--package", type=Path)
    parser.add_argument(
        "--results", type=Path, default=os.environ.get("AEGAEON_DATABASE_EXECUTION_RESULTS")
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--name")
    parser.add_argument("--lane", choices=(*LANES, "mixed", "all"))
    parser.add_argument("--require-all", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "skips":
            print("\n".join(skips()))
        elif args.action == "discover":
            discover(args.package, args.plan)
        elif args.action == "aggregate":
            aggregate(args.plan, args.results, args.output)
        elif args.action == "confirm-cleanup":
            confirm_lane_cleanup(args.plan, args.results, args.lane, require_all=args.require_all)
        else:
            plan = load_plan(args.plan)
            return execute(
                args.plan,
                args.results,
                args.name,
                owned_command(plan, args.name),
                test_suite=args.name in plan["suites"],
            )
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"database execution rejected: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    with cancellation_scope():
        status = main()
    raise SystemExit(status)
