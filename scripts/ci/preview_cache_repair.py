"""Restore only the attested closure of the existing private preview."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import subprocess
from pathlib import Path
from typing import Any

from preview_inputs import upstream_only_options
from preview_manifest import QUALIFICATION_FLAKE, verify_fetch

ARTIFACT_HASHES = {
    "manifest.json": "5c25b1ec6e37b84673b7650108f36a40883d253d938d29f9f2ba941ef2f25724",
    "reference.json": "2f7622a0a5f3a8fd0d1aed594d538cdadb62818f8820b9a55b415817ce83ef46",
}
PROJECT_SHA256 = "baaecf9fd564225e1e4040ec35cedefeb8b95b94d55d856ebd3460704a230f6a"


def read_manifest(directory: Path) -> dict[str, Any]:
    records: dict[str, dict[str, Any]] = {}
    for name, expected in ARTIFACT_HASHES.items():
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Original publication digest mismatch for {name}")
        records[name] = json.loads(data)
    manifest = records["manifest.json"]
    expected_server = {"path": manifest["store_path"], "closure": manifest["closure"]}
    if len(manifest["closure"]) != 7 or records["reference.json"]["server"] != expected_server:
        raise ValueError("Expected the seven independently verified server paths")
    return manifest


def verify_store(manifest: dict[str, Any]) -> None:
    root = manifest["store_path"]
    # Rehash the on-disk contents. The expected NAR hashes come from the pinned
    # publication and its independent build, including the locally built server.
    subprocess.run(["nix", "store", "verify", "--recursive", "--no-trust", root], check=True)
    verify_fetch(manifest, Path(root), qualification=True)


def prepare(manifest: dict[str, Any]) -> None:
    output = subprocess.check_output(
        [
            "nix",
            *upstream_only_options(),
            "build",
            "--no-update-lock-file",
            "--no-link",
            "--print-out-paths",
            f"github:{manifest['repository']}/{manifest['revision']}?dir=.flakehub#{manifest['attribute']}",
        ],
        text=True,
    ).strip()
    if output != manifest["store_path"]:
        raise ValueError("Rebuilt preview differs from the published store path")
    verify_store(manifest)


def verify_project() -> None:
    # Use the same named-project endpoint and Determinate Nix service netrc as the cache action.
    project = json.loads(
        subprocess.check_output(
            [
                "curl",
                "-q",
                "--fail",
                "--silent",
                "--show-error",
                "--proto",
                "=https",
                "--max-time",
                "20",
                "--netrc-file",
                "/nix/var/determinate/netrc",
                f"https://api.flakehub.com/project/{QUALIFICATION_FLAKE}",
            ]
        )
    )
    identity = f"{project['organization_uuid_v7']}:{project['project_uuid_v7']}"
    if hashlib.sha256(identity.encode()).hexdigest() != PROJECT_SHA256:
        raise ValueError("FlakeHub did not resolve the dedicated cache project")


def enqueue(manifest: dict[str, Any], directory: Path) -> None:
    verify_store(manifest)
    verify_project()
    paths = sorted(manifest["closure"])
    connection = http.client.HTTPConnection("127.0.0.1", 37515, timeout=30)
    try:
        connection.request(
            "POST",
            "/api/enqueue-paths",
            json.dumps({"store_paths": paths}),
            {"Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200 or json.loads(response.read(1024)) != {}:
            raise ValueError("The local cache daemon did not acknowledge the server paths")
    finally:
        connection.close()
    with (directory / "cache-enqueued.json").open("x") as receipt:
        json.dump(
            {
                "project": QUALIFICATION_FLAKE,
                "reference": manifest["flakeref_exact"],
                "paths": paths,
            },
            receipt,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "enqueue"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    manifest = read_manifest(args.directory)
    if args.command == "prepare":
        prepare(manifest)
    else:
        enqueue(manifest, args.directory)


if __name__ == "__main__":
    main()
