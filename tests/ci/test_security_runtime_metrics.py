# ruff: noqa: PT009, PT027 - exercised through unittest discovery, including under -O
"""Exercise the connection boundary for the security suite's optional metrics scrape."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from email.message import Message
from http import HTTPStatus
from pathlib import Path
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "scrape_local_runtime_metrics", ROOT / "scripts/security/scrape_local_runtime_metrics.py"
)
assert SPEC is not None
assert SPEC.loader is not None
metrics = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(metrics)

FIXTURE_KEY = "aeg_fixture_only"
SERVER_PORT = 19180
CLIENT_PORT = 41234
PID = 23
COUNTER_TYPE = b"# TYPE oauth_resource_requests_total counter\n"
BEARER_REJECTION = b'oauth_resource_requests_total{mode="bearer",status="Invalid or expired token"}'


class RuntimeMetricsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = self.enterContext(patch.object(metrics, "HTTPConnection")).return_value
        self.connection.sock.getsockname.return_value = ("127.0.0.1", CLIENT_PORT)
        self.health = Mock(status=HTTPStatus.OK)
        self.health.read.return_value = b"OK"
        self.response = Mock(status=HTTPStatus.OK, headers=Message())
        self.response.headers["Content-Type"] = "text/plain; charset=utf-8"
        self.response.read.return_value = COUNTER_TYPE + BEARER_REJECTION + b" 1\n"
        self.connection.getresponse.side_effect = [self.health, self.response]
        self.enterContext(patch.object(metrics.shutil, "which", return_value="/fixture/bin/lsof"))
        self.endpoints = self.enterContext(patch.object(metrics.subprocess, "check_output"))
        self.endpoints.return_value = f"p{PID}\nn127.0.0.1:{SERVER_PORT}->127.0.0.1:{CLIENT_PORT}\n"

    def test_authenticated_read_uses_the_owned_health_connection(self) -> None:
        self.assertEqual(
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY), self.response.read.return_value
        )
        self.assertEqual(self.connection.auto_open, 0)
        self.connection.connect.assert_called_once_with()
        self.assertEqual(
            self.connection.request.call_args_list,
            [
                call("GET", "/health"),
                call(
                    "GET",
                    "/api/v1/operations/metrics",
                    headers={
                        "Authorization": "Bearer " + FIXTURE_KEY,
                        "Forwarded": "for=127.0.0.1;proto=https",
                    },
                ),
            ],
        )
        self.connection.close.assert_called_once_with()

    def test_other_connection_on_same_port_never_receives_key(self) -> None:
        self.endpoints.return_value = f"n127.0.0.1:{SERVER_PORT}->127.0.0.1:{CLIENT_PORT + 1}\n"
        with self.assertRaisesRegex(ValueError, "does not own"):
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY)
        self.connection.request.assert_called_once_with("GET", "/health")

    def test_closed_health_socket_never_reconnects_with_key(self) -> None:
        def close_after_health(_size: int) -> bytes:
            self.connection.sock = None
            return b"OK"

        self.health.read.side_effect = close_after_health
        with self.assertRaisesRegex(ValueError, "connection open"):
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY)
        self.connection.request.assert_called_once_with("GET", "/health")
        self.endpoints.assert_not_called()

    def test_authentication_failure_is_not_metrics(self) -> None:
        self.response.status = HTTPStatus.UNAUTHORIZED
        with self.assertRaisesRegex(ValueError, "HTTP 401"):
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY)
        self.response.read.assert_not_called()

    def test_unrelated_metrics_cannot_satisfy_resource_snapshot(self) -> None:
        self.response.read.return_value = b"# TYPE unrelated counter\nunrelated 1\n"
        with self.assertRaisesRegex(ValueError, "invalid Prometheus metrics"):
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY)

    def test_snapshot_requires_a_positive_finite_bearer_rejection(self) -> None:
        samples = [
            b"",
            BEARER_REJECTION + b" 0",
            BEARER_REJECTION + b" -1",
            BEARER_REJECTION + b" NaN",
            BEARER_REJECTION + b" +Inf",
            BEARER_REJECTION + b" 1e999",
            BEARER_REJECTION + b" 1_0",
            BEARER_REJECTION.replace(b'"bearer"', b'"mtls"') + b" 1",
            BEARER_REJECTION.replace(b'"Invalid or expired token"', b'"ok"') + b" 1",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.connection.getresponse.side_effect = [self.health, self.response]
                self.response.read.return_value = COUNTER_TYPE + sample + b"\n"
                with self.assertRaisesRegex(ValueError, "bearer rejection"):
                    metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY)

    def test_snapshot_accepts_reordered_labels_and_exponent(self) -> None:
        self.response.read.return_value = (
            COUNTER_TYPE + b'oauth_resource_requests_total{status="Invalid or expired token",'
            b'mode="bearer"} 2e0\n'
        )
        self.assertEqual(
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY), self.response.read.return_value
        )

    def test_invalid_key_rejected_before_opening_connection(self) -> None:
        with self.assertRaisesRegex(ValueError, "^invalid fixture management key$"):
            metrics.scrape(PID, SERVER_PORT, FIXTURE_KEY + "\r")
        self.connection.connect.assert_not_called()


class TestRuntimeReadiness(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bash = shutil.which("bash")
        assert self.bash
        self.calls = self.directory / "calls"
        self.tool("lsof", "exit 0")

    def tool(self, name: str, body: str) -> None:
        path = self.directory / name
        path.write_text(f"#!{self.bash}\nset -eu\n{body}\n")
        path.chmod(0o755)

    def probe(self, seconds: int) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed script, local fixture tools
            [
                self.bash,
                str(ROOT / "scripts/security/wait_runtime_health.sh"),
                str(os.getpid()),
                str(SERVER_PORT),
                str(seconds),
            ],
            cwd=self.directory,
            env=os.environ | {"PATH": str(self.directory) + os.pathsep + os.environ["PATH"]},
            capture_output=True,
            text=True,
            timeout=seconds + 5,
            check=False,
        )

    def test_retries_bound_listener_after_timeout_and_http_error(self) -> None:
        self.tool(
            "curl",
            "if [[ ! -e calls ]]; then echo timeout >calls; exit 28; fi\n"
            "if [[ ! -e unavailable ]]; then touch unavailable; echo 503; exit; fi\n"
            "echo ready >>calls; echo 200",
        )
        self.assertEqual(self.probe(15).returncode, 0)
        self.assertEqual(self.calls.read_text().splitlines(), ["timeout", "ready"])

    def test_bounds_probe_to_time_left_and_refuses_unhealthy_listener(self) -> None:
        self.tool(
            "curl",
            'while [[ $1 != --max-time ]]; do shift; done\necho "$2" >>calls; sleep "$2"; exit 28',
        )
        self.assertNotEqual(self.probe(2).returncode, 0)
        limits = [int(value) for value in self.calls.read_text().splitlines()]
        self.assertTrue(limits)
        self.assertTrue(all(0 < limit <= 2 for limit in limits))

    def test_probes_only_the_fixture_process_listener(self) -> None:
        self.tool("lsof", "exit 1")
        self.tool("curl", "touch calls; echo 200")
        self.assertNotEqual(self.probe(2).returncode, 0)
        self.assertFalse(self.calls.exists())


if __name__ == "__main__":
    unittest.main()
