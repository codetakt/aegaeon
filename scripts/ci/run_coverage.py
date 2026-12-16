#!/usr/bin/env python3
"""Measure workspace and existing database tests in one fresh coverage attempt."""

from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any, BinaryIO

import yaml

ROOT = Path(__file__).resolve().parents[2]
DB_SCOPES = ("postgres", "mixed-organizations", "redis", "mixed-other")
DB_TIMEOUT = 3600
DB_COMMAND = """set -euo pipefail
coverage_environment=$(cargo llvm-cov show-env --export-prefix)
eval "$coverage_environment"
if [[ $1 != --no-run ]]; then
    # Retain llvm-cov's process and binary identifiers in the report directory.
    export LLVM_PROFILE_FILE="${LLVM_PROFILE_FILE%.profraw}-$1.profraw"
fi
exec bash scripts/tests/run_server_container_integration.sh "$1"
"""
DB_DRIVER = ("bash", "-c", DB_COMMAND, "coverage-database")


def group_running(group: int) -> bool:
    """Inspect live members of our Linux group, excluding exited zombie members."""
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    proc = Path("/proc")
    if not proc.is_dir():
        raise RuntimeError("cannot confirm coverage process group cleanup without procfs")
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


def stop_process_group(process: subprocess.Popen[bytes], *, grace: float) -> None:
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
            raise TimeoutError("coverage process group did not stop before cleanup")
        time.sleep(0.02)


def stop(process: subprocess.Popen[bytes]) -> None:
    stop_process_group(process, grace=10)


def command(
    argv: list[str],
    env: dict[str, str],
    cancelled: threading.Event,
    timeout: float,
    *,
    stdout: BinaryIO | None = None,
) -> None:
    if cancelled.is_set():
        raise InterruptedError("coverage execution cancelled")
    process = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=stdout, start_new_session=True)
    deadline = time.monotonic() + timeout
    try:
        while process.poll() is None:
            if cancelled.wait(0.2):
                raise InterruptedError("coverage execution cancelled")
            if time.monotonic() >= deadline:
                raise TimeoutError("coverage command exceeded its bound")
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, argv)
    finally:
        stop(process)


def configuration(ports: dict[str, int]) -> dict[str, Any]:
    original = yaml.safe_load((ROOT / "tests/docker/docker-compose.yml").read_text())
    services = {}
    for name, port in ports.items():
        service = copy.deepcopy(original["services"][name])
        service.pop("container_name", None)
        service["ports"] = [{"target": port, "host_ip": "127.0.0.1", "published": "0"}]
        service["logging"] = {
            "driver": "json-file",
            "options": {"max-size": "10m", "max-file": "2"},
        }
        services[name] = service
    return {
        "services": services,
        "networks": original["networks"],
        "volumes": {f"{name}-data": original["volumes"][f"{name}-data"] for name in ports},
    }


def capture(
    argv: list[str],
    env: dict[str, str],
    cancelled: threading.Event | None = None,
    timeout: float = 30,
) -> str:
    # Metadata commands use the same bounded group ownership as test commands.
    # A regular temporary file cannot leave us waiting for EOF on a pipe held
    # by a descendant after the command leader has exited.
    with tempfile.TemporaryFile() as output:
        command(
            argv,
            env,
            cancelled if cancelled is not None else threading.Event(),
            timeout,
            stdout=output,
        )
        output.seek(0)
        return output.read().decode().strip()


def configure_connections(env: dict[str, str], addresses: dict[str, str]) -> None:
    env["AEGAEON_TEST_REDIS_URL"] = f"redis://{addresses['redis']}/0"
    database_keys = ("AEGAEON_DATABASE_URL", "DATABASE_URL", "AEGAEON_TEST_ADMIN_DATABASE_URL")
    if "postgres" not in addresses:
        for key in database_keys:
            env.pop(key, None)
        return
    url = f"postgres://aegaeon:aegaeon@{addresses['postgres']}/aegaeon?sslmode=disable"
    env.update(dict.fromkeys(database_keys, url))


def database_lane(
    scope: str, env: dict[str, str], cancelled: threading.Event, directory: Path
) -> None:
    if cancelled.is_set():
        raise InterruptedError("coverage execution cancelled")
    directory.mkdir(mode=0o700)
    ports = {"redis": 6379} if scope == "redis" else {"postgres": 5432, "redis": 6379}
    config = directory / "compose.json"
    config.write_text(json.dumps(configuration(ports)))
    project = f"aegaeon-coverage-{scope}-{uuid.uuid4().hex}"
    env = {
        **env,
        "COMPOSE_PROJECT_NAME": project,
        "DEV_COMPOSE_FILE": str(config),
    }
    compose = ["docker", "compose", "--project-name", project, "-f", str(config)]
    try:
        command([*compose, "up", "-d"], env, cancelled, 300)
        addresses = {}
        for name, port in ports.items():
            address = capture([*compose, "port", name, str(port)], env, cancelled)
            if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", address):
                raise ValueError("coverage supplier lacks an owned loopback port")
            addresses[name] = address
        configure_connections(env, addresses)
        with (directory / "tests.log").open("xb") as output:
            command([*DB_DRIVER, scope], env, cancelled, DB_TIMEOUT, stdout=output)
        target = Path(env["CARGO_TARGET_DIR"])
        if not any(p.stat().st_size for p in target.glob(f"*-{scope}.profraw")):
            raise RuntimeError(f"missing instrumentation counters for {scope}")
    finally:
        # A failed or cancelled test must still tear down only its own suppliers.
        command(
            [*compose, "down", "--volumes", "--remove-orphans", "--timeout", "10"],
            env,
            threading.Event(),
            60,
        )
        for args in (("ps", "-aq"), ("volume", "ls", "-q"), ("network", "ls", "-q")):
            if capture(
                ["docker", *args, "--filter", f"label=com.docker.compose.project={project}"], env
            ):
                raise RuntimeError("coverage supplier cleanup is incomplete")


def database(env: dict[str, str], cancelled: threading.Event) -> None:
    env = {
        **env,
        "AEGAEON_SERVER_CONTAINER_SKIP_UP": "1",
        "AEGAEON_SERVER_CONTAINER_DOWN": "0",
        # show-env uses llvm-cov-target directly, llvm-cov appends it.
        "CARGO_TARGET_DIR": str(Path(env["CARGO_TARGET_DIR"]) / "llvm-cov-target"),
    }
    # Prepare both instrumented targets once before starting any services.
    command([*DB_DRIVER, "--no-run"], env, cancelled, 3600)
    work = ROOT / "artifacts/coverage" / ("suppliers-" + uuid.uuid4().hex)
    work.mkdir(parents=True, mode=0o700)
    try:
        run_database_lanes(env, cancelled, work)
    finally:
        shutil.rmtree(work)


def run_database_lanes(env: dict[str, str], cancelled: threading.Event, work: Path) -> None:
    errors: list[BaseException] = []
    with ThreadPoolExecutor(max_workers=3) as executor:
        jobs = {
            executor.submit(database_lane, scope, env, cancelled, work / scope): scope
            for scope in DB_SCOPES
        }
        # The queued scope shares the original hour. Teardown runs even after
        # cancellation, and all projects must finish before the partial report.
        done, pending = wait(jobs, timeout=DB_TIMEOUT, return_when=FIRST_EXCEPTION)
        if pending:
            cancelled.set()
            if not any(job.exception() for job in done):
                errors.append(TimeoutError("database coverage exceeded its bound"))
        for job, scope in jobs.items():
            error = job.exception()
            if error is not None:
                error.add_note(f"Coverage lane: {scope}")
                errors.append(error)
            # Keep libtest output together, including partial output on failure.
            log = work / scope / "tests.log"
            if log.exists():
                with log.open("rb") as output:
                    shutil.copyfileobj(output, sys.stdout.buffer)
                sys.stdout.buffer.flush()
    if errors:
        raise BaseExceptionGroup("database coverage failed", errors)


def measure(env: dict[str, str], cancelled: threading.Event) -> None:
    # --no-report accumulates counters by design. Start a new attempt with the
    # same workspace cleanup used by ordinary cargo-llvm-cov, retaining cached
    # dependencies. If cleanup fails, never report counters from an older run.
    command(["cargo", "llvm-cov", "clean", "--workspace"], env, cancelled, 300)
    execution_error: BaseException | None = None
    try:
        command(["cargo", "llvm-cov", "--workspace", "--no-report"], env, cancelled, 3600)
        database(env, cancelled)
    except BaseException as error:
        execution_error = error
        raise
    finally:
        # Preserve available counters after either test phase fails. A report
        # failure must not replace the original test/cancellation failure.
        try:
            command(
                ["cargo", "llvm-cov", "report", "--lcov", "--output-path", "lcov.info"],
                env,
                threading.Event(),
                300,
            )
        except BaseException as error:
            if execution_error is None:
                raise
            execution_error.add_note(f"Partial coverage report also failed: {error}")


def main() -> int:
    # An early configuration refusal must not preserve another attempt's report.
    (ROOT / "lcov.info").unlink(missing_ok=True)
    env = dict(os.environ)
    for name in (
        "AEGAEON_DATABASE_TEST_PACKAGE",
        "AEGAEON_RFC_TEST_PACKAGE",
        "JOSE_SERVER_TEST_PACKAGE",
    ):
        if env.get(name):
            raise ValueError("coverage cannot execute a separately compiled test package")
    for name in ("LLVM_PROFILE_FILE", "CARGO_LLVM_COV_TARGET_DIR", "CARGO_LLVM_COV_SHOW_ENV"):
        if env.get(name):
            raise ValueError("coverage cannot inherit another instrumentation attempt")
    env["CARGO_TARGET_DIR"] = str(
        Path(env.get("CARGO_TARGET_DIR", ROOT / "target/coverage")).resolve()
    )
    cancelled = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: cancelled.set())
    measure(env, cancelled)
    if cancelled.is_set():
        raise InterruptedError("coverage execution cancelled")
    if not (ROOT / "lcov.info").stat().st_size:
        raise ValueError("coverage report is empty")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
