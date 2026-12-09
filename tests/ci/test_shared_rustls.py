# ruff: noqa: PT027 - the CI helper suite uses standard-library unittest discovery.
"""Keep the rustls security-update sites and their distinct Cargo policies in sync."""

from __future__ import annotations

import re
import sys
import tomllib
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
from check_rustls_features import RING, check_features  # noqa: E402

INHERITED = {("crates/client", "dependencies"), ("crates/crypto", "dependencies")}
PINNED = {("crates/server", "dependencies"), ("crates/loadtest", "dev-dependencies")}
KINDS = ("dependencies", "dev-dependencies", "build-dependencies")


def manifest(directory: Path) -> dict[str, Any]:
    return tomllib.loads((directory / "Cargo.toml").read_text())


def rustls_sites(workspace: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    sites = {}
    for directory in [*workspace["members"], *workspace["exclude"]]:
        doc = manifest(ROOT / directory)
        tables = [("", doc), *doc.get("target", {}).items()]
        for target, table in tables:
            for kind in KINDS:
                for name, value in table.get(kind, {}).items():
                    requirement = {"version": value} if isinstance(value, str) else value
                    if requirement.get("workspace"):
                        requirement_source = workspace["dependencies"][name]
                    else:
                        requirement_source = requirement
                    package = (
                        requirement_source.get("package", name)
                        if isinstance(requirement_source, dict)
                        else name
                    )
                    if package == "rustls":
                        key = ".".join(part for part in (target, kind, name) if part)
                        sites[directory, key] = requirement
    return sites


def stale_pins(sites: dict[tuple[str, str], dict[str, Any]], version: str) -> dict[str, Any]:
    return {
        path: sites[path, f"{kind}.rustls"].get("version")
        for path, kind in PINNED
        if sites[path, f"{kind}.rustls"].get("version") != f"={version}"
    }


def check_lock(packages: list[dict[str, Any]], expected: set[str]) -> None:
    versions = {p["version"] for p in packages if p["name"] == "rustls"}
    if versions != expected:
        message = f"expected locked rustls versions {sorted(expected)}, found {sorted(versions)}"
        raise ValueError(message)


def check_direct_features(directory: str, requirement: dict[str, Any]) -> None:
    provider = "aws_lc_rs" if directory == "crates/crypto" else "ring"
    if set(requirement["features"]) != {provider, "std", "tls12"} or requirement.get(
        "default-features", not requirement.get("workspace", False)
    ):
        message = f"{directory}: unexpected direct rustls features"
        raise ValueError(message)


class SharedRustlsTests(unittest.TestCase):
    def test_security_update_group(self) -> None:
        workspace = manifest(ROOT)["workspace"]
        baseline = workspace["dependencies"]["rustls"]
        version = baseline["version"]
        assert re.fullmatch(r"\d+\.\d+\.\d+", version)
        assert baseline == {"version": version, "default-features": False}
        sites = rustls_sites(workspace)
        assert set(sites) == {(path, f"{kind}.rustls") for path, kind in INHERITED | PINNED}
        for path, kind in INHERITED:
            with self.subTest(path=path, kind=kind):
                value = sites[path, f"{kind}.rustls"]
                assert value.get("workspace") is True
        for (path, _), requirement in sites.items():
            with self.subTest(consumer=path):
                check_direct_features(path, requirement)
        stale = stale_pins(sites, version)
        assert not stale, f"expected ={version}, found {stale}"
        for directory in [".", *workspace["exclude"]]:
            lock = ROOT / directory / "Cargo.lock"
            with self.subTest(path=lock):
                packages = tomllib.loads(lock.read_text())["package"]
                expected = {version} if directory in {".", "fuzz"} else set()
                check_lock(packages, expected)

    def test_missed_loadtest_update(self) -> None:
        workspace = manifest(ROOT)["workspace"]
        current = workspace["dependencies"]["rustls"]["version"]
        line, patch = current.rsplit(".", 1)
        updated = f"{line}.{int(patch) + 1}"
        sites = rustls_sites(workspace)
        sites["crates/server", "dependencies.rustls"]["version"] = f"={updated}"
        assert stale_pins(sites, updated) == {"crates/loadtest": f"={current}"}

    def test_second_locked_version(self) -> None:
        version = manifest(ROOT)["workspace"]["dependencies"]["rustls"]["version"]
        packages = [{"name": "rustls", "version": version}, {"name": "rustls", "version": "0.1.0"}]
        with self.assertRaisesRegex(ValueError, "locked rustls versions"):
            check_lock(packages, {version})

    def test_unexpected_tls_provider_in_inherited_client(self) -> None:
        workspace = manifest(ROOT)["workspace"]
        version = workspace["dependencies"]["rustls"]["version"]
        client = rustls_sites(workspace)["crates/client", "dependencies.rustls"]
        assert client["workspace"] is True
        changed = {**client, "features": [*client["features"], "aws_lc_rs"]}
        with self.assertRaisesRegex(ValueError, "unexpected direct rustls features"):
            check_direct_features("crates/client", changed)
        tree = f"rustls v{version}|ring,std,tls12"
        check_features(f"{tree}\n{tree} (*)", version, RING, "client")
        with self.assertRaisesRegex(ValueError, "client"):
            check_features(tree.replace("ring,", "aws_lc_rs,ring,"), version, RING, "client")
