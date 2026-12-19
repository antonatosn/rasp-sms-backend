#!/usr/bin/env python3
"""Verify that deployed backend Python files match a local directory or git ref bit-for-bit (U3)."""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import shlex
import subprocess  # nosec B404
import sys


def _hash_lf(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def collect_local_hashes(app_dir: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for p in sorted(app_dir.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(app_dir).as_posix()
        result[rel] = _hash_lf(p.read_bytes())
    return result


def collect_remote_hashes(ssh_target: str, remote_app_dir: str) -> dict[str, str]:
    remote_cmd = (
        f"cd {shlex.quote(remote_app_dir)} && find . -name '*.py' -not -path '*/__pycache__/*' -type f "
        f"| sort | xargs sha256sum"
    )
    proc = subprocess.run(  # nosec B603 B607
        ["ssh", ssh_target, remote_cmd],
        check=True,
        capture_output=True,
        text=True,
    )
    result: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64:
            rel = parts[1].lstrip("./")
            result[rel] = parts[0].lower()
    return result


def compare_hashes(expected: dict[str, str], actual: dict[str, str]) -> tuple[list[str], list[str], list[str]]:
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    diffs = sorted(k for k in (set(expected) & set(actual)) if expected[k] != actual[k])
    return missing, extra, diffs


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify deployed Python files match local backend/app sources.")
    parser.add_argument("--source", default="app", help="Local backend/app directory (default: app)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--target", help="Local deployed directory to compare against")
    group.add_argument("--ssh", help="SSH target (e.g. root@172.16.52.247)")
    parser.add_argument(
        "--remote-dir",
        default="/opt/sms-app/app",
        help="Remote app directory when using --ssh (default: /opt/sms-app/app)",
    )
    args = parser.parse_args()

    expected = collect_local_hashes(pathlib.Path(args.source))
    if args.target:
        actual = collect_local_hashes(pathlib.Path(args.target))
    else:
        actual = collect_remote_hashes(args.ssh, args.remote_dir)

    missing, extra, diffs = compare_hashes(expected, actual)
    print(f"checked={len(actual)} expected={len(expected)} missing={len(missing)} extra={len(extra)} diffs={len(diffs)}")
    for m in missing:
        print(f"MISSING: {m}")
    for e in extra:
        print(f"EXTRA:   {e}")
    for d in diffs:
        print(f"DIFF:    {d} expected={expected[d]} actual={actual[d]}")
    return 0 if (not missing and not extra and not diffs) else 1


if __name__ == "__main__":
    sys.exit(main())
