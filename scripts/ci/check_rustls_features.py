"""Verify the locked rustls features Cargo actually selects for each consumer."""

from __future__ import annotations

import os
import shutil
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin")
RING = frozenset({"ring", "std", "tls12"})
AWS_LC = frozenset({"aws-lc-rs", "aws_lc_rs", "std", "tls12"})
CONSUMERS = {
    "crates/client": RING,
    "crates/crypto": AWS_LC,
    "crates/server": RING | AWS_LC,
    "crates/loadtest": RING,
    ".": RING | AWS_LC,
    "fuzz": RING | AWS_LC,
}


def check_features(tree: str, version: str, features: frozenset[str], context: str) -> None:
    # Cargo abbreviates repeated subtrees with " (*)", including their feature lists.
    rows = {line.removesuffix(" (*)") for line in tree.splitlines() if line.startswith("rustls v")}
    expected = f"rustls v{version}|" + ",".join(sorted(features))
    if rows != {expected}:
        message = f"{context}: expected {expected}, found {sorted(rows)}"
        raise ValueError(message)


def main() -> None:
    cargo = shutil.which("cargo")
    if cargo is None:
        message = "cargo is required to check rustls feature resolution"
        raise RuntimeError(message)
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    version = workspace["dependencies"]["rustls"]["version"]
    for directory, features in CONSUMERS.items():
        manifest = ROOT / directory / "Cargo.toml"
        args = [cargo, "tree", "--manifest-path", str(manifest), "--locked", "--color", "never"]
        if directory == ".":
            args.append("--workspace")
        if os.environ.get("AEG_SECURITY_OFFLINE") == "1":
            args.append("--offline")
        for target in TARGETS:
            for edges in ("normal,build", "normal,build,dev"):
                tree = subprocess.run(
                    [
                        *args,
                        "--target",
                        target,
                        "--edges",
                        edges,
                        "--prefix",
                        "none",
                        "--format",
                        "{p}|{f}",
                    ],
                    check=True,
                    stdout=subprocess.PIPE,
                    text=True,
                    cwd=ROOT,
                    timeout=120,
                )
                check_features(tree.stdout, version, features, f"{directory} {target} {edges}")


if __name__ == "__main__":
    main()
