#!/usr/bin/env python3
"""Provision a new replica's empty trust receipt, never overwrite or reset one.

The directory and file must live outside the database backup/restore lifecycle.
This explicit genesis action establishes operator trust; it cannot recover a
lost receipt or prove that a database has not previously been rolled back.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
from pathlib import Path


def provision(receipt: Path, replica_id: str) -> None:
    """Create a private receipt exclusively inside an existing private directory."""
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", replica_id):
        message = "replica ID must be 1..128 ASCII letters, digits, dot, dash or underscore"
        raise ValueError(message)
    if not receipt.is_absolute():
        message = "receipt must be an absolute path"
        raise ValueError(message)
    parent = receipt.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o077:
        message = "receipt parent must be an existing private directory"
        raise ValueError(message)
    document = {"schema_version": 1, "replica_id": replica_id, "environments": {}}
    raw = (json.dumps(document, sort_keys=True) + "\n").encode()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(receipt, flags, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    directory_fd = os.open(receipt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--replica-id", required=True)
    parser.add_argument(
        "--initialize-new-identity",
        action="store_true",
        required=True,
        help="acknowledge a new identity's genesis; never use to reset a lost receipt",
    )
    args = parser.parse_args()
    provision(args.receipt, args.replica_id)
    print("Created a new private trust receipt; retain it independently of database restores.")


if __name__ == "__main__":
    main()
