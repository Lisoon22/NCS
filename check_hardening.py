"""Enforce PIE, a non-executable stack, and full RELRO on a Linux executable."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


def checksec(*args):
    return subprocess.run(
        ["checksec", *args], check=True, stdout=subprocess.PIPE, text=True,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout


def find_violations(binary):
    path = str(binary.resolve(strict=True))
    version = checksec("--version")
    if version.startswith("checksec v2."):
        report = json.loads(checksec("--output=json", f"--file={path}"))
        if not isinstance(report, dict) or set(report) != {path}:
            raise ValueError("expected one checksec result for the requested file")
        checks = report[path]
        required = {"pie": "yes", "nx": "yes", "relro": "full"}
    elif version.startswith(("checksec version 3.", "checksec version v3.")):
        report = json.loads(checksec("--output=json", "file", path))
        if not isinstance(report, list) or len(report) != 1 or report[0]["name"] != path:
            raise ValueError("expected one checksec result for the requested file")
        checks = report[0]["checks"]
        required = {"pie": "PIE Enabled", "nx": "NX enabled", "relro": "Full RELRO"}
    else:
        raise ValueError(f"unrecognized checksec version: {version.strip()!r}")

    violations = []
    for rule, expected in required.items():
        actual = checks[rule]
        if isinstance(actual, dict):
            actual = actual["value"]
        if not isinstance(actual, str) or not actual.strip():
            raise ValueError(f"missing value for {rule.upper()}")
        if actual.casefold() != expected.casefold():
            violations.append(f"FAIL {rule.upper()} | {binary} | expected {expected}, found {actual}")
    return violations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary
    try:
        violations = find_violations(binary)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"ERROR | {binary} | {error}", file=sys.stderr)
        return 2
    if violations:
        print("\n".join(violations))
        return 1
    print(f"PASS | {binary} | PIE, NX, full RELRO")
    return 0


if __name__ == "__main__":
    sys.exit(main())
