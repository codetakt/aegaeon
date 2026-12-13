"""Reject incomplete or foreign DB executions without rerunning service tests."""

from __future__ import annotations

import inspect
import json
import os
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/validation"))
sys.path.insert(0, str(ROOT / "scripts/ci"))
import database_execution as execution  # noqa: E402
import database_production_partition as partition  # noqa: E402
import run_database_lanes as lanes  # noqa: E402
from build_observations import run_observed  # noqa: E402

EXIT_DIAGNOSTIC_CONTROLLER = r'''
import ctypes, json, os, signal, subprocess, sys, time
from pathlib import Path
root, plan_path, results = map(Path, sys.argv[1:4])
boundary, code = sys.argv[4], int(sys.argv[5])
sys.path.insert(0, str(root/'scripts/validation'))
import database_execution as execution
if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), 'subreaper setup failed')
folder = results.parent
ready, release = folder/'ready', folder/'release'
script = folder/'exit-child.py'
script.write_text("""
import os, sys, time
from pathlib import Path
ready, release, boundary, code = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], int(sys.argv[4])
if boundary == 'poll':
    child = os.fork()
    if child == 0:
        ready.write_text(str(os.getpid()))
        time.sleep(10)  # Retain stdout until the actual group cleanup stops us.
        os._exit(99)
    until = time.monotonic()+3
    while not ready.exists() and time.monotonic()<until: time.sleep(.005)
else:
    os.close(1); os.close(2)
    ready.write_text(str(os.getpid()))
    until = time.monotonic()+3
    while not release.exists() and time.monotonic()<until: time.sleep(.005)
    if not release.exists(): os._exit(98)
os._exit(code)
""")
command = [sys.executable, str(script), str(ready), str(release), boundary, str(code)]
original_command = execution.owned_command
execution.owned_command = lambda plan, name: (
    command if name == 'redis' else original_command(plan, name))
real_popen, real_read, real_stop = subprocess.Popen, os.read, execution.stop_process_group
children = []
record = {'boundary': boundary, 'expected_returncode': code, 'signals': 0, 'command': command}
def spawn(*args, **kwargs):
    child = real_popen(*args, **kwargs); children.append(child)
    if boundary == 'poll':
        if child.wait(timeout=4) != code: raise AssertionError('wrong actual child status')
    else:
        until = time.monotonic()+4
        while not ready.exists() and child.poll() is None and time.monotonic()<until:
            time.sleep(.005)
        if not ready.exists() or child.poll() is not None:
            raise AssertionError('child EOF barrier failed')
    return child
def read(fd, size):
    data = real_read(fd, size)
    if boundary == 'wait' and not data and children and fd == children[-1].stdout.fileno():
        release.write_text('release')
    return data
def stop(child, *, grace):
    record['observed_before_stop'] = child.poll()
    real_stop(child, grace=grace)
    record['signals'] += 1
    os.kill(os.getpid(), signal.SIGTERM)
subprocess.Popen, os.read, execution.stop_process_group = spawn, read, stop
try:
    execution.execute(plan_path, results, 'redis', command, test_suite=True)
except SystemExit as exc:
    record['cancelled_exit'] = exc.code
finally:
    subprocess.Popen, os.read, execution.stop_process_group = real_popen, real_read, real_stop
    record['child_pids'] = [child.pid for child in children]
    if ready.exists(): record['child_pids'].append(int(ready.read_text()))
    record['source_group_live'] = any(execution.group_running(child.pid) for child in children)
    for child in children:
        try: os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        child.wait(timeout=3)
    until = time.monotonic()+3
    while time.monotonic()<until:
        try: pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError: break
        if not pid: time.sleep(.005)
    record['remaining_pids'] = [pid for pid in record['child_pids']
                              if Path('/proc',str(pid)).exists()]
    record['receipt'] = json.loads((results/'redis.json').read_text())
    (folder/'exit-diagnostic.json').write_text(json.dumps(record))
'''


def check_cleanup_cancellation_keeps_exit(inventory, monkeypatch, boundary, code):
    path, _, results = inventory
    child = subprocess.run(  # noqa: S603 - fixed owned subreaper/controller, no shell.
        [
            sys.executable,
            "-c",
            EXIT_DIAGNOSTIC_CONTROLLER,
            str(ROOT),
            str(path),
            str(results),
            boundary,
            str(code),
        ],
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert child.returncode == 0, child.stderr.decode()
    record = json.loads((results.parent / "exit-diagnostic.json").read_text())
    assert record["remaining_pids"] == []
    assert record["source_group_live"] is False
    assert record["observed_before_stop"] == code
    assert record["signals"] == 1
    assert record["cancelled_exit"] == 143
    row = record["receipt"]
    assert row["returncode"] == code
    assert row["complete"] is False
    assert row["process_cleanup_confirmed"] is True
    log = (results / "redis.log").read_bytes()
    complete_receipts(inventory)
    (results / "redis.log").write_bytes(log)
    (results / "redis.json").write_text(json.dumps(row))
    original_command = execution.owned_command
    monkeypatch.setattr(
        execution,
        "owned_command",
        lambda plan, name: record["command"] if name == "redis" else original_command(plan, name),
    )
    with pytest.raises(ValueError, match="incomplete, failed or foreign database receipt: redis"):
        collect(inventory)


def successful_output(names, *, timed=False):
    suffix = " <0.125s>" if timed else ""
    return (
        "".join(f"test {name} ... ok{suffix}\n" for name in names)
        + f"test result: ok. {len(names)} passed; 0 failed; 0 ignored;\n"
    )


def make_inventory(tmp_path, monkeypatch, *, other_mixed=None):
    for key in list(os.environ):
        if key.startswith("GITHUB_"):
            monkeypatch.delenv(key)
    package = tmp_path / "package"
    (package / "libexec").mkdir(parents=True)
    cases = {
        name: [name.replace("-", "_") + "::first", name.replace("-", "_") + "::second"]
        for name in execution.selectors()
    }
    original_mixed = ["new_module::shared_redis_case", "web::shared_redis_organizations_case"]
    cases["mixed-organizations"] = original_mixed[1:]
    cases["mixed-other"] = original_mixed[:1] if other_mixed is None else other_mixed
    receipt = {
        "schema_version": 1,
        "scope": "database-test-compilation-v1",
        "build": {"source": "fixture"},
        "binaries": {},
    }
    for target, kind in (("aegaeon_server", "lib"), ("dcr_database_test", "test")):
        selections = {
            json.dumps(args): cases[name]
            for name, (selected_target, args) in execution.selectors().items()
            if target == selected_target
        }
        if target == "aegaeon_server":
            original = ["shared_redis_", "--ignored", "--test-threads=1", *execution.skips()]
            selections[json.dumps(original)] = original_mixed
        binary = package / "libexec" / target
        binary.write_text(
            f"#!{sys.executable}\n"
            f"SELECTIONS={selections!r}\n"
            """
import json,os,sys
args=sys.argv[1:]
listing='--list' in args
if listing: args.remove('--list')
else:
    assert args[-5:-1]==['-Z','unstable-options','--report-time','--logfile']
    logfile=args[-1]
    args=args[:-5]
names=SELECTIONS[json.dumps(args)]
if listing:
    print(''.join(name+': test\\n' for name in names)+f'{len(names)} tests, 0 benchmarks')
else:
    mode=os.environ.get('EXECUTION_FAULT','')
    if mode=='missing': names=names[:-1]
    if mode=='duplicate': names=[names[0],names[0]]
    if mode=='zero': names=[]
    with open(logfile, 'w') as results:
        for name in names:
            print('test '+name+' ... supplier output without a newlineok <0.125s>')
            print('ok '+name+' <0.125s>',file=results)
    print(f'test result: ok. {len(names)} passed; 0 failed; 0 ignored;')
    if mode=='failure': sys.exit(37)
"""
        )
        binary.chmod(0o755)
        receipt["binaries"][target] = {
            "kind": kind,
            "features": ["default", "telemetry"],
            "sha256": execution.sha(binary),
            "profile": {
                "test": True,
                "opt_level": "0",
                "debuginfo": 2,
                "debug_assertions": True,
                "overflow_checks": True,
            },
        }
    (package / "build.json").write_text(json.dumps(receipt))
    nix = tmp_path / "nix"
    nix.write_text(
        f"#!{sys.executable}\nimport os,sys\n"
        "assert sys.argv[1:]==['eval','--raw','.#database-tests.outPath']\n"
        "print(os.environ['EXPECTED_PACKAGE'])\n"
    )
    nix.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + ":" + os.environ["PATH"])
    monkeypatch.setenv("EXPECTED_PACKAGE", str(package))
    plan_path = tmp_path / "plan.json"
    execution.discover(package, plan_path)
    plan = execution.load_plan(plan_path)
    results = tmp_path / "results"
    results.mkdir()
    execution.initialize_receipts(plan_path, results)
    return plan_path, plan, results


def complete_receipts(inventory):
    path, plan, results = inventory
    common = {
        "context": plan["context"],
        "plan_sha256": execution.sha(path),
        "build_sha256": plan["build_sha256"],
        "complete": True,
        "returncode": 0,
    }
    for name in (*plan["suites"], *plan["auxiliaries"]):
        row = {
            **common,
            "name": name,
            "command": execution.with_libtest_log(
                execution.owned_command(plan, name), results, name
            ),
            "cwd": str(execution.owned_cwd(name)),
            "process_cleanup_confirmed": True,
            "execution_state": "started",
            "invocation_id": "a" * 32,
        }
        log = results / f"{name}.log"
        if name in plan["suites"]:
            row["tests"] = plan["suites"][name]["tests"]
            timed = "--report-time" in row["command"]
            log.write_text(successful_output(row["tests"], timed=timed))
            if timed:
                result_log = results / f"{name}.libtest"
                result_log.write_text("".join(f"ok {test} <0.125s>\n" for test in row["tests"]))
                row["libtest_sha256"] = execution.sha(result_log)
        else:
            log.write_text("owned runner completed\n")
        row["log_sha256"] = execution.sha(log)
        (results / f"{name}.json").write_text(json.dumps(row))
    for index, lane in enumerate(execution.LANES):
        services = lanes.configuration(lane)["services"]
        row = {
            **common,
            "name": "lane-" + lane,
            "project": "aegaeon-db-" + "a" * 16 + "-" + lane,
            "cleanup": True,
            "suppliers": {
                name: {"container": f"{index * 2 + j + 1:064x}"} for j, name in enumerate(services)
            },
        }
        (results / f"lane-{lane}.json").write_text(json.dumps(row))


def collect(inventory):
    path, _, results = inventory
    output = results.parent / "aggregate.json"
    execution.aggregate(path, results, output)
    return json.loads(output.read_text())


def check_exact_occurrences_and_auxiliaries_are_required(inventory):
    complete_receipts(inventory)
    result = collect(inventory)
    assert result["complete"] is True
    assert result["occurrences"] == 14
    assert len(result["results"]) == 17
    assert set(result["test_elapsed_ms"]) == {
        "redis",
        "pre-migration",
        "postgres",
        "dcr",
        *execution.MIXED_LANES,
    }
    for name, timings in result["test_elapsed_ms"].items():
        assert timings == dict.fromkeys(inventory[1]["suites"][name]["tests"], 125)
    with pytest.raises(ValueError, match="already exists"):
        collect(inventory)


def check_omission_fails_even_when_other_results_pass(inventory, missing):
    complete_receipts(inventory)
    (inventory[2] / f"{missing}.json").unlink()
    with pytest.raises(ValueError, match="missing or extra"):
        collect(inventory)


def check_duplicate_receipt_is_rejected(inventory):
    complete_receipts(inventory)
    (inventory[2] / "redis-copy.json").write_text((inventory[2] / "redis.json").read_text())
    with pytest.raises(ValueError, match="missing or extra"):
        collect(inventory)


def check_failed_cancelled_or_foreign_result_never_admits(inventory, field, value):
    complete_receipts(inventory)
    path = inventory[2] / "production.json"
    row = json.loads(path.read_text())
    row[field] = value
    path.write_text(json.dumps(row))
    with pytest.raises(ValueError, match=r"database|empty"):
        collect(inventory)


def check_isolation_and_cleanup_are_obligations(inventory, fault):
    complete_receipts(inventory)
    path = inventory[2] / "lane-mixed-other.json"
    row = json.loads(path.read_text())
    if fault == "cleanup":
        row["cleanup"] = False
    elif fault == "missing_supplier":
        del row["suppliers"]["postgres"]
    elif fault == "project":
        row["project"] = "unowned"
    else:
        row["suppliers"]["redis"]["container"] = f"{1:064x}"
    path.write_text(json.dumps(row))
    with pytest.raises(ValueError, match=r"database|empty"):
        collect(inventory)


def check_actual_child_cannot_report_a_partial_success(inventory, monkeypatch, fault):
    path, plan, results = inventory
    monkeypatch.setenv("EXECUTION_FAULT", fault)
    if fault == "failure":
        assert (
            execution.execute(
                path, results, "redis", execution.owned_command(plan, "redis"), test_suite=True
            )
            == 37
        )
    else:
        with pytest.raises(ValueError, match="omitted, duplicated"):
            execution.execute(
                path, results, "redis", execution.owned_command(plan, "redis"), test_suite=True
            )
    assert json.loads((results / "redis.json").read_text())["complete"] is False
    with pytest.raises(FileExistsError):
        execution.execute(
            path, results, "redis", execution.owned_command(plan, "redis"), test_suite=True
        )


def check_actual_child_completion_and_duplicate_guard(inventory):
    path, plan, results = inventory
    assert (
        execution.execute(
            path, results, "redis", execution.owned_command(plan, "redis"), test_suite=True
        )
        == 0
    )
    assert (
        json.loads((results / "redis.json").read_text())["tests"]
        == plan["suites"]["redis"]["tests"]
    )


def check_wrong_artifact_source_and_changed_log_are_rejected(inventory, monkeypatch):
    path, plan, results = inventory
    monkeypatch.setenv("EXPECTED_PACKAGE", "/other-source")
    with pytest.raises(ValueError, match="current source"):
        execution.discover(Path(plan["package"]), path.parent / "other.json")
    complete_receipts(inventory)
    (results / "redis.log").write_text("changed")
    with pytest.raises(ValueError, match="log changed"):
        collect(inventory)
    (Path(plan["package"]) / "libexec/aegaeon_server").write_text("changed")
    with pytest.raises(ValueError, match="does not match"):
        execution.bind_package(plan, Path(plan["package"]))


def check_empty_duplicated_or_incomplete_discovery_fails(text):
    with pytest.raises(ValueError, match=r"database|empty"):
        execution.listing(text)


def check_skipped_and_duplicated_runtime_occurrences_fail():
    for output in (
        "test x ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored;\n",
        successful_output(["x", "x"]),
        successful_output(["y"]),
    ):
        with pytest.raises(ValueError, match=r"database|empty"):
            execution.completed_tests(output, ["x"])


def check_supplier_specs_do_not_share_names_or_host_ports():
    for lane in execution.LANES:
        config = lanes.configuration(lane)
        for service in config["services"].values():
            assert "container_name" not in service
            assert service["ports"][0]["published"] == "0"
            assert service["ports"][0]["host_ip"] == "127.0.0.1"
        assert not any(value and "name" in value for value in config["volumes"].values())


def check_build_trace_keeps_failure_and_post_test_tail(tmp_path):
    log = tmp_path / "observations.jsonl"
    command = [
        sys.executable,
        "-c",
        (
            "import sys; print('nextest complete',file=sys.stderr); "
            "print('building release.drv',file=sys.stderr); sys.exit(37)"
        ),
    ]
    with pytest.raises(subprocess.CalledProcessError) as error:
        run_observed(command, log)
    assert error.value.returncode == 37
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert rows[0]["command"] == command
    assert rows[-1]["returncode"] == 37
    assert rows[-1]["truncated"] is False
    assert [x["text"] for x in rows if x["event"] == "output"] == [
        "nextest complete\n",
        "building release.drv\n",
    ]
    assert [x["elapsed_seconds"] for x in rows] == sorted(x["elapsed_seconds"] for x in rows)


def check_lane_lifecycle_keeps_cleanup_required(inventory, monkeypatch, fault):  # noqa: C901 - lifecycle fault matrix
    path, _, results = inventory
    cancelled = threading.Event()
    calls = []

    def fake_command(argv, env, log, event, *, timeout):  # noqa: PLR0911 - explicit fault outcomes
        calls.append(argv)
        if "up" in argv and fault == "startup":
            return 21
        if argv[0] == "bash":
            if fault == "cancelled":
                cancelled.set()
                raise InterruptedError
            if fault == "tests":
                return 37
        if "down" in argv:
            assert not event.is_set(), "teardown must survive cancellation"
            return 42 if fault == "cleanup" else 0
        return 0

    def fake_capture(argv, env, *, cancelled=None):  # noqa: PLR0911 - distinct supplier commands
        if "--filter" in argv:
            return ""
        if "ps" in argv:
            return "" if fault == "supplier" else ("a" if argv[-1] == "postgres" else "b") * 64
        if "port" in argv:
            return "127.0.0.1:15432"
        assert argv[:2] == ["docker", "inspect"]
        return json.dumps(
            [
                {
                    "Image": "owned-image",
                    "Config": {
                        "Labels": {
                            "com.docker.compose.project": env["COMPOSE_PROJECT_NAME"],
                            "com.docker.compose.service": "postgres"
                            if argv[-1] == "a" * 64
                            else "redis",
                        }
                    },
                }
            ]
        )

    monkeypatch.setattr(lanes, "command", fake_command)
    monkeypatch.setattr(lanes, "capture", fake_capture)
    assert lanes.lane_run("postgres", path, results, results.parent / "suppliers", cancelled) == (
        0 if fault is None else 1
    )
    assert len([x for x in calls if "down" in x]) == 1
    row = json.loads((results / "lane-postgres.json").read_text())
    assert row["complete"] is (fault is None)
    assert row["cleanup"] is (fault != "cleanup")
    if fault in ("startup", "supplier"):
        assert not any(x[0] == "bash" for x in calls)


def check_cancellation_stops_the_owned_process(tmp_path):
    cancelled = threading.Event()
    pid_file = tmp_path / "pid"
    errors = []

    def worker():
        try:
            with (tmp_path / "child.log").open("wb") as log:
                lanes.command(
                    [
                        sys.executable,
                        "-c",
                        "import os,time,pathlib; pathlib.Path("
                        + repr(str(pid_file))
                        + ").write_text(str(os.getpid())); time.sleep(120)",
                    ],
                    dict(os.environ),
                    log,
                    cancelled,
                    timeout=10,
                )
        except InterruptedError as error:
            errors.append(str(error))

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        deadline = time.monotonic() + 5
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert pid_file.exists()
    finally:
        cancelled.set()
        thread.join(timeout=15)
    assert not thread.is_alive()
    assert errors == ["database execution cancelled"]
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


class DatabaseExecutionTests(unittest.TestCase):
    def test_interleaved_child_output_keeps_exact_serial_completions(self):
        text = (
            "test a::first ... CREATE DATABASE\nSELECT 1\nok\n"
            "test a::second ... CREATE ROLE\nALTER ROLE\nok\n"
            "test result: ok. 2 passed; 0 failed; 0 ignored;\n"
        )
        assert execution.completed_tests(text, ["a::first", "a::second"]) == [
            "a::first",
            "a::second",
        ]
        for broken in (
            text.replace("SELECT 1\nok", "SELECT 1"),
            text.replace("ALTER ROLE\nok", "ALTER ROLE"),
            text.replace("SELECT 1\nok", "SELECT 1\nok\nok"),
        ):
            with self.subTest(broken=broken), pytest.raises(ValueError, match="database"):
                execution.completed_tests(broken, ["a::first", "a::second"])

    def test_libtest_result_log_separates_optional_times_from_execution(self):
        names = ["a::first", "a::second"]
        console = successful_output(names, timed=True).replace(" ... ok", " ... CREATE ROLEok")
        result_log = Path(self.enterContext(tempfile.TemporaryDirectory())) / "output.libtest"
        for suffix, elapsed in (
            (" <1.002s>", 1002),
            ("", None),
            (" <1.", None),
            (" <nan>", None),
            (" <-0.001s>", None),
            (" 125ms", None),
        ):
            with self.subTest(suffix=suffix):
                result_log.write_text(f"ok a::first{suffix}\nok a::second <0.000s>\n")
                assert execution.completed_test_durations(result_log, console, names) == {
                    "a::first": elapsed,
                    "a::second": 0,
                }
        for invalid in ("failed a::first", "ignored a::first", "ok a::second", "ok bad"):
            result_log.write_text(invalid + "\nok a::second\n")
            with self.subTest(invalid=invalid), pytest.raises(ValueError, match="database"):
                execution.completed_test_durations(result_log, console, names)
        result_log.write_text("ok a::first\nok a::second\n")
        with pytest.raises(ValueError, match="database"):
            execution.completed_test_durations(
                result_log, console.replace("2 passed", "1 passed"), names
            )

    def test_aggregate_keeps_unknown_durations_and_checks_result_log_digest(self):
        for tamper in (False, True):
            with self.subTest(tamper=tamper):
                directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
                inventory = make_inventory(
                    directory, self.enterContext(pytest.MonkeyPatch.context())
                )
                complete_receipts(inventory)
                results = inventory[2]
                result_log = results / "redis.libtest"
                result_log.write_text(result_log.read_text().replace(" <0.125s>", "", 1))
                if tamper:
                    with pytest.raises(ValueError, match="result log changed"):
                        collect(inventory)
                else:
                    receipt = results / "redis.json"
                    record = json.loads(receipt.read_text())
                    record["libtest_sha256"] = execution.sha(result_log)
                    receipt.write_text(json.dumps(record))
                    assert list(collect(inventory)["test_elapsed_ms"]["redis"].values()) == [
                        None,
                        125,
                    ]

    def run_case(self, case, **arguments):
        temporary = Path(self.enterContext(tempfile.TemporaryDirectory()))
        monkeypatch = self.enterContext(pytest.MonkeyPatch.context())
        parameters = inspect.signature(case).parameters
        available = {"tmp_path": temporary, "monkeypatch": monkeypatch, **arguments}
        if "inventory" in parameters:
            available["inventory"] = make_inventory(temporary, monkeypatch)
        case(**{name: available[name] for name in parameters})

    def partition_receipts(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        env = self.enterContext(pytest.MonkeyPatch.context())
        _, plan, results = make_inventory(root, env)
        checkout = "a" * 40
        git = root / "git"
        git.write_text(
            f"#!{sys.executable}\nimport sys\n"
            f"assert sys.argv[1:] == ['rev-parse', 'HEAD']\nprint({checkout!r})\n"
        )
        git.chmod(0o755)
        for name, value in {
            "GITHUB_REPOSITORY": "example/project",
            "GITHUB_RUN_ID": "12",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_EVENT_NAME": "merge_group",
            "GITHUB_SHA": checkout,
        }.items():
            env.setenv(name, value)
        output = root / "database-execution"
        output.mkdir()
        plan["context"] = execution.context()
        plan_path = output / "plan.json"
        plan_path.write_text(json.dumps(plan))
        results = results.rename(output / "results")
        complete_receipts((plan_path, plan, results))
        single = root / "single.json"
        execution.aggregate(plan_path, results, single)
        partition.bind_local_package(output)
        production = root / "production"
        exported = production / "results"
        exported.mkdir(parents=True)
        shutil.copyfile(plan_path, production / "plan.json")
        partition.bind_local_package(production)
        for filename in ("production.json", "production.log"):
            (results / filename).rename(exported / filename)
        placeholder = execution.not_started_receipt(plan_path, plan, "production")
        (results / "production.json").write_text(json.dumps(placeholder))
        downloaded = output.rename(root / "downloaded-lanes")

        return downloaded, production, output, single, placeholder

    def test_cross_runner_database_receipts(self):
        downloaded, production, output, single, placeholder = self.partition_receipts()
        exported = production / "results"
        for filename, contents in (
            (exported / "production.log", "changed"),
            (exported / "production.json", "{}"),
            (production / "plan.json", "{}"),
            (production / "package-binding.json", "{}"),
            (downloaded / "package-binding.json", "{}"),
            (downloaded / "results/production.json", (exported / "production.json").read_text()),
            (downloaded / "results/production.log", "duplicate"),
            (exported / "unexpected.json", "{}"),
            (downloaded / "results/lane-mixed-other.json", "{}"),
        ):
            with self.subTest(filename=filename):
                old = filename.read_bytes() if filename.exists() else None
                filename.write_text(contents)
                with pytest.raises(ValueError, match=r"database|production"):
                    partition.join(downloaded, production, output)
                assert not output.exists()
                if old is None:
                    filename.unlink()
                else:
                    filename.write_bytes(old)
        for variable in ("GITHUB_RUN_ATTEMPT", "GITHUB_SHA"):
            with self.subTest(variable=variable), pytest.MonkeyPatch.context() as patch:
                patch.setenv(variable, "other")
                with pytest.raises(ValueError, match=r"database|production"):
                    partition.join(downloaded, production, output)
        checkout = output.parent / "git"
        source = checkout.read_text()
        checkout.write_text(source.replace("a" * 40, "b" * 40))
        with pytest.raises(ValueError, match="checkout"):
            partition.join(downloaded, production, output)
        checkout.write_text(source)
        partition.join(downloaded, production, output)
        assert (output / "aggregate.json").read_bytes() == single.read_bytes()
        assert execution.read(downloaded / "results/production.json") == placeholder
        with pytest.raises(FileExistsError):
            partition.join(downloaded, production, output)

    def test_partition_cli_propagates_pending_termination(self):
        lanes_dir, production, output, _, _ = self.partition_receipts()
        (lanes_dir / "package-binding.json").unlink()
        load_plan = execution.load_plan

        def load_then_cancel(path):
            plan = load_plan(path)
            assert callable(signal.getsignal(signal.SIGTERM))
            signal.raise_signal(signal.SIGTERM)
            return plan

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(execution, "load_plan", load_then_cancel)
            patch.setenv("DB_LANES_RESULT", "success")
            patch.setenv("DB_CORE_SHARDS_RESULT", "success")
            for args in (
                ["bind-lanes", str(lanes_dir)],
                ["join", str(lanes_dir), "--production", str(production), "--output", str(output)],
            ):
                with self.subTest(action=args[0]):
                    patch.setattr(sys, "argv", [partition.__file__, *args])
                    with pytest.raises(SystemExit) as cancelled:
                        runpy.run_path(partition.__file__, run_name="__main__")
                    assert cancelled.value.code == 128 + signal.SIGTERM

    def test_exact_occurrences_and_auxiliaries_are_required(self):
        self.run_case(check_exact_occurrences_and_auxiliaries_are_required)

    def test_mixed_selections_must_match_the_unsplit_binary_listing(self):
        for other in (["unrelated"], ["web::shared_redis_organizations_case"]):
            with self.subTest(other=other), tempfile.TemporaryDirectory() as directory:
                with (
                    pytest.MonkeyPatch.context() as patch,
                    pytest.raises(ValueError, match="mixed database selections"),
                ):
                    make_inventory(Path(directory), patch, other_mixed=other)
                assert not (Path(directory) / "plan.json").exists()

    def test_omission_fails_even_when_other_results_pass(self):
        for missing in [
            *execution.selectors(),
            *execution.AUXILIARIES,
            *("lane-" + lane for lane in execution.LANES),
        ]:
            with self.subTest(missing=missing):
                self.run_case(check_omission_fails_even_when_other_results_pass, missing=missing)

    def test_duplicate_receipt_is_rejected(self):
        self.run_case(check_duplicate_receipt_is_rejected)

    def test_failed_cancelled_or_foreign_result_never_admits(self):
        for field, value in [
            ("returncode", 37),
            ("returncode", -15),
            ("complete", False),
            ("context", {"GITHUB_RUN_ATTEMPT": "other"}),
            ("build_sha256", "wrong"),
            ("plan_sha256", "wrong"),
            ("command", ["true"]),
            ("execution_state", "not_started"),
            ("execution_state", "unknown"),
            ("invocation_id", None),
            ("invocation_id", 123),
        ]:
            with self.subTest(field=field, value=value):
                self.run_case(
                    check_failed_cancelled_or_foreign_result_never_admits, field=field, value=value
                )

    def test_isolation_and_cleanup_are_obligations(self):
        for fault in ["cleanup", "missing_supplier", "shared_supplier", "project"]:
            with self.subTest(fault=fault):
                self.run_case(check_isolation_and_cleanup_are_obligations, fault=fault)

    def test_actual_child_cannot_report_a_partial_success(self):
        for fault in ["missing", "duplicate", "zero", "failure"]:
            with self.subTest(fault=fault):
                self.run_case(check_actual_child_cannot_report_a_partial_success, fault=fault)

    def test_actual_child_completion_and_duplicate_guard(self):
        self.run_case(check_actual_child_completion_and_duplicate_guard)

    def test_cleanup_cancellation_preserves_polled_exit_with_held_pipe(self):
        for code in (0, 37):
            with self.subTest(code=code):
                self.run_case(check_cleanup_cancellation_keeps_exit, boundary="poll", code=code)

    def test_cleanup_cancellation_preserves_waited_exit(self):
        for code in (0, 37):
            with self.subTest(code=code):
                self.run_case(check_cleanup_cancellation_keeps_exit, boundary="wait", code=code)

    def test_wrong_artifact_source_and_changed_log_are_rejected(self):
        self.run_case(check_wrong_artifact_source_and_changed_log_are_rejected)

    def test_empty_duplicated_or_incomplete_discovery_fails(self):
        for text in [
            "0 tests, 0 benchmarks\n",
            "x: test\nx: test\n2 tests, 0 benchmarks\n",
            "x: test\n2 tests, 0 benchmarks\n",
        ]:
            with self.subTest(text=text):
                self.run_case(check_empty_duplicated_or_incomplete_discovery_fails, text=text)

    def test_skipped_and_duplicated_runtime_occurrences_fail(self):
        self.run_case(check_skipped_and_duplicated_runtime_occurrences_fail)

    def test_supplier_specs_do_not_share_names_or_host_ports(self):
        self.run_case(check_supplier_specs_do_not_share_names_or_host_ports)

    def test_build_trace_keeps_failure_and_post_test_tail(self):
        self.run_case(check_build_trace_keeps_failure_and_post_test_tail)

    def test_lane_lifecycle_keeps_cleanup_required(self):
        for fault in [None, "startup", "supplier", "cancelled", "tests", "cleanup"]:
            with self.subTest(fault=fault):
                self.run_case(check_lane_lifecycle_keeps_cleanup_required, fault=fault)

    def test_cancellation_stops_the_owned_process(self):
        self.run_case(check_cancellation_stops_the_owned_process)
