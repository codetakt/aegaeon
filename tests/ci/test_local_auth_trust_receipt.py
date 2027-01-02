"""The local trust receipt genesis cannot silently reset rollback protection."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "provision_local_auth_trust_receipt",
    REPO_ROOT / "scripts/operations/provision_local_auth_trust_receipt.py",
)
assert SPEC is not None
assert SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class LocalAuthTrustReceiptTests(unittest.TestCase):
    def test_genesis_is_private_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            receipt = directory / "receipt.json"
            MODULE.provision(receipt, "node-a")
            assert receipt.stat().st_mode & 0o777 == 0o600
            assert json.loads(receipt.read_text()) == {
                "schema_version": 1,
                "replica_id": "node-a",
                "environments": {},
            }
            before = receipt.read_bytes()
            with pytest.raises(FileExistsError):
                MODULE.provision(receipt, "node-a")
            assert receipt.read_bytes() == before

    def test_invalid_identity_parent_and_symlink_fail_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            directory.chmod(0o700)
            receipt = directory / "receipt.json"
            for invalid in ("", "node a", "a/b", "a" * 129, "\u00e9"):
                with self.subTest(identity=invalid), pytest.raises(ValueError, match="replica ID"):
                    MODULE.provision(receipt, invalid)
            directory.chmod(0o755)
            with pytest.raises(ValueError, match="private directory"):
                MODULE.provision(receipt, "node-a")
            directory.chmod(0o700)
            target = directory / "preserved"
            target.write_text("preserved")
            receipt.symlink_to(target)
            with pytest.raises(FileExistsError):
                MODULE.provision(receipt, "node-a")
            assert target.read_text() == "preserved"
            with pytest.raises(ValueError, match="absolute path"):
                MODULE.provision(Path("relative.json"), "node-a")

    def test_existing_unknown_receipt_is_preserved(self):
        with tempfile.TemporaryDirectory() as raw:
            receipt = Path(raw) / "receipt.json"
            receipt.write_text("unrecognized previous evidence")
            receipt.parent.chmod(0o700)
            with pytest.raises(FileExistsError):
                MODULE.provision(receipt, "node-b")
            assert receipt.read_text() == "unrecognized previous evidence"


if __name__ == "__main__":
    unittest.main()
