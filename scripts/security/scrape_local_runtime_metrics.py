"""Scrape the managed metrics route over a connection owned by the test server."""

from __future__ import annotations

import argparse
import math
import re
import shutil
import subprocess
import sys
from contextlib import closing
from http import HTTPStatus
from http.client import HTTPConnection, HTTPException
from pathlib import Path

MAX_METRICS_BYTES = 16 * 1024 * 1024
BEARER_REJECTION_SAMPLE = re.compile(
    rb'^oauth_resource_requests_total\{(?:mode="bearer",status="Invalid or expired token"'
    rb'|status="Invalid or expired token",mode="bearer")\}[ \t]+'
    rb"([+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)[ \t]*\r?$",
    re.MULTILINE,
)


def verify_connection_owner(connection: HTTPConnection, pid: int, port: int) -> None:
    sock = connection.sock
    if sock is None:
        message = "failed to connect to the test listener"
        raise ValueError(message)
    client_port = sock.getsockname()[1]
    connection.request("GET", "/health")
    health = connection.getresponse()
    if health.status != HTTPStatus.OK or health.read(3) != b"OK" or connection.sock is not sock:
        message = "test server did not keep its health connection open"
        raise ValueError(message)
    lsof = shutil.which("lsof")
    if lsof is None:
        message = "lsof is required to identify the test server"
        raise ValueError(message)
    endpoints = subprocess.check_output(  # noqa: S603 - fixed Nix tool and numeric PID
        [lsof, "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:ESTABLISHED", "-Fn"],
        text=True,
        timeout=5,
    ).splitlines()
    if f"n127.0.0.1:{port}->127.0.0.1:{client_port}" not in endpoints:
        message = "test server does not own the scrape connection"
        raise ValueError(message)


def scrape(pid: int, port: int, key: str) -> bytes:
    if not key.startswith("aeg_") or not key.isascii() or not key.isprintable() or " " in key:
        message = "invalid fixture management key"
        raise ValueError(message)
    with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
        # Reconnecting could send the fixture key to a different listener.
        connection.auto_open = 0
        connection.connect()
        verify_connection_owner(connection, pid, port)
        connection.request(
            "GET",
            "/api/v1/operations/metrics",
            headers={"Authorization": "Bearer " + key, "Forwarded": "for=127.0.0.1;proto=https"},
        )
        response = connection.getresponse()
        if response.status != HTTPStatus.OK:
            message = f"authenticated metrics scrape returned HTTP {response.status}"
            raise ValueError(message)
        if response.headers.get_content_type() != "text/plain":
            message = "authenticated metrics response is not plain text"
            raise ValueError(message)
        data = response.read(MAX_METRICS_BYTES + 1)
        if (
            len(data) > MAX_METRICS_BYTES
            or b"# TYPE oauth_resource_requests_total counter" not in data.splitlines()
        ):
            message = "invalid Prometheus metrics response"
            raise ValueError(message)
        sample = BEARER_REJECTION_SAMPLE.search(data)
        if sample is None or not (0 < float(sample[1]) < math.inf):
            message = "missing positive finite bearer rejection counter"
            raise ValueError(message)
        return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        args.output.write_bytes(scrape(args.pid, args.port, sys.stdin.readline().rstrip("\n")))
    except HTTPException:
        sys.exit("invalid HTTP response from the test server")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
