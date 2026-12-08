#!/usr/bin/env python3
"""Fail-closed CURRENT checkout guard for the *public* source-free relay.

This is a preventive structural/file-type check, NOT proof that historical
public branches/history have no private source or that YAML/shell text could
never contain an accidentally pasted secret. Existing historical privacy
issue stays open until independently reviewed and remediated by the owner.
No private source, private fixture, secret or credential is needed or printed.
"""
from __future__ import annotations

import pathlib
import re
import ssl
import subprocess
import sys

MAX_TRACKED = 512
MAX_PUBLIC_CERT_BYTES = 32 * 1024
FILE_PATTERN = re.compile(r"[A-Za-z0-9_.-]+\Z")
HASH_PATTERN = re.compile(r"[a-f0-9]{40}(?:[a-f0-9]{24})?\Z")
BOOTSTRAP = ".verification-bootstrap"
REQUIRED = {
    ".verification-bootstrap",
    "scripts/checkout-noerith-private.sh",
    "tests/test-noerith-relay-contract.sh",
    "certs/noerith-s05-evidence-recipient.pem",
}


class SourceCustodyDenied(Exception):
    pass


def classify(path: str, mode: str) -> str:
    """Only public workflow controls, scripts, tests and X.509 recipients."""
    if (
        not path
        or len(path) > 512
        or not path.isascii()
        or "\\" in path
        or "\x00" in path
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or mode not in {"100644", "100755"}
    ):
        raise SourceCustodyDenied()
    if path == BOOTSTRAP and mode == "100644":
        return "bootstrap"
    parts = path.split("/")
    if len(parts) == 3 and parts[:2] == [".github", "workflows"]:
        name = parts[2]
        if FILE_PATTERN.fullmatch(name) and name.endswith((".yml", ".yaml")) and mode == "100644":
            return "workflow"
    if len(parts) == 2 and parts[0] in {"scripts", "tests"}:
        name = parts[1]
        if FILE_PATTERN.fullmatch(name) and name.endswith((".sh", ".py")):
            return "public-code"
    if len(parts) == 2 and parts[0] == "certs" and mode == "100644":
        name = parts[1]
        if FILE_PATTERN.fullmatch(name) and name.endswith(".pem"):
            return "public-certificate"
    raise SourceCustodyDenied()


def validate_public_certificate(root: pathlib.Path, name: str) -> None:
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise SourceCustodyDenied()
    stat = path.stat()
    if stat.st_size < 100 or stat.st_size > MAX_PUBLIC_CERT_BYTES:
        raise SourceCustodyDenied()
    data = path.read_bytes()
    if (
        b"PRIVATE KEY" in data
        or data.count(b"-----BEGIN CERTIFICATE-----") != 1
        or data.count(b"-----END CERTIFICATE-----") != 1
    ):
        raise SourceCustodyDenied()
    try:
        der = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
    except (ValueError, UnicodeError):
        raise SourceCustodyDenied() from None
    if not der or der[0] != 0x30:
        raise SourceCustodyDenied()


def check_checkout(root: pathlib.Path) -> None:
    try:
        # Index-stage inventory, not git status output or glob guesses:
        # embedded LF/whitespace filenames cannot elude a NUL-delimited
        # classifier. The public root, not a supplied private root, is fixed
        # by the checked-out script's own canonical path.
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--stage", "--cached", "-z"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=12,
            check=True,
        )
        diff = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all", "-z"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=12,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise SourceCustodyDenied() from None
    if diff.stdout or not result.stdout:
        raise SourceCustodyDenied()
    records = result.stdout.split(b"\x00")
    if records[-1] != b"":
        raise SourceCustodyDenied()
    records.pop()
    if len(records) < len(REQUIRED) or len(records) > MAX_TRACKED:
        raise SourceCustodyDenied()
    seen = set()
    for record in records:
        if b"\t" not in record:
            raise SourceCustodyDenied()
        info, raw_name = record.split(b"\t", 1)
        try:
            mode, blob, stage = info.decode("ascii").split(" ")
            name = raw_name.decode("ascii")
        except (ValueError, UnicodeError):
            raise SourceCustodyDenied() from None
        if stage != "0" or not HASH_PATTERN.fullmatch(blob) or name in seen:
            raise SourceCustodyDenied()
        kind = classify(name, mode)
        seen.add(name)
        if kind == "public-certificate":
            validate_public_certificate(root, name)
    if not REQUIRED.issubset(seen):
        raise SourceCustodyDenied()


def self_test() -> None:
    for path, mode in [
        (".verification-bootstrap", "100644"),
        (".github/workflows/noerith-source-free.yml", "100644"),
        ("scripts/check-noerith-public-relay.py", "100755"),
        ("tests/test-noerith-relay-contract.sh", "100644"),
        ("certs/noerith-s05-evidence-recipient.pem", "100644"),
    ]:
        classify(path, mode)
    for path, mode in [
        ("crates/noerith-model-linux/src/lib.rs", "100644"),
        ("native/owner_fido2.c", "100644"),
        ("Cargo.lock", "100644"),
        ("scripts/enrollment.key", "100644"),
        ("scripts/not-a-script.rs", "100644"),
        (".github/workflows/relay.yml", "120000"),
        (".github/workflows/../secret.yml", "100644"),
        ("certs/secret.pem", "100755"),
        ("docs/secret.txt", "100644"),
    ]:
        try:
            classify(path, mode)
        except SourceCustodyDenied:
            continue
        raise SourceCustodyDenied()


def main() -> int:
    try:
        if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
            self_test()
            print("NOERITH_PUBLIC_RELAY_GUARD_MUTATIONS=PASS")
        elif len(sys.argv) == 1:
            check_checkout(pathlib.Path(__file__).resolve().parent.parent)
            print("NOERITH_PUBLIC_RELAY_CURRENT_SOURCE_FREE=PASS")
        else:
            raise SourceCustodyDenied()
        return 0
    except SourceCustodyDenied:
        # No filename, code, cert contents or secret is ever exposed.
        print("NOERITH_PUBLIC_RELAY_SOURCE_CUSTODY=FAIL", file=sys.stderr)
        return 64


if __name__ == "__main__":
    sys.exit(main())
