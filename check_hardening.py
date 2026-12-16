"""Check one or more Linux executables against a JSON hardening policy."""

import argparse
from collections import Counter
from dataclasses import dataclass, field
from html import escape
import json
import os
from pathlib import Path
import re
from string import Template
import subprocess
import sys
from tempfile import NamedTemporaryFile


ROOT = Path(__file__).resolve().parent
LABELS = {"pie": "PIE", "nx": "NX", "relro": "RELRO", "canary": "Stack canary"}
VALUES = {
    "pie": {"yes": "PIE Enabled", "no": "PIE Disabled", "dso": "DSO"},
    "nx": {"yes": "NX enabled", "no": "NX disabled"},
    "relro": {"full": "Full RELRO", "partial": "Partial RELRO", "no": "No RELRO"},
    "canary": {"yes": "Canary Found", "no": "No Canary Found"},
}


@dataclass
class Result:
    path: Path
    values: dict[str, str] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def status(self):
        if self.error:
            return "ERROR"
        return "FAIL" if self.failures else "PASS"


def unique_keys(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValueError(f"duplicate JSON key: {key}")
        data[key] = value
    return data


def load_policy(path):
    policy = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(policy, dict) or policy.keys() != LABELS.keys():
        raise ValueError("policy must contain exactly pie, nx, relro and canary")

    required = {}
    for rule in LABELS:
        value = policy[rule]
        if rule == "relro":
            if value not in ("full", "partial", "off"):
                raise ValueError("relro must be full, partial or off")
            if value != "off":
                required[rule] = VALUES[rule][value]
        elif not isinstance(value, bool):
            raise ValueError(f"{rule} must be true or false")
        elif value:
            required[rule] = VALUES[rule]["yes"]
    if not required:
        raise ValueError("the policy must enable at least one check")
    return required


def checksec(*args):
    return subprocess.run(
        ["checksec", *args], check=True, capture_output=True, text=True,
        env={**os.environ, "LC_ALL": "C"}, timeout=30,
    ).stdout


def scan(binary, version):
    path = str(binary.resolve(strict=True))
    if not binary.is_file():
        raise ValueError("expected a regular file")

    if version.startswith("2."):
        raw = checksec("--output=json", f"--file={path}")
        report = json.loads(raw, object_pairs_hook=unique_keys)
        if not isinstance(report, dict) or set(report) != {path}:
            raise ValueError("expected one checksec result for the requested file")
        return report[path]

    raw = checksec("--output=json", "file", path)
    report = json.loads(raw, object_pairs_hook=unique_keys)
    if not isinstance(report, list) or len(report) != 1 or report[0]["name"] != path:
        raise ValueError("expected one checksec result for the requested file")
    return report[0]["checks"]


def read_value(rule, value):
    if isinstance(value, dict):
        value = value["value"]
    if isinstance(value, str):
        token = value.strip().casefold()
        for short, label in VALUES[rule].items():
            if token in (short, label.casefold()):
                return label
    raise ValueError(f"unrecognized {rule} result: {value!r}")


def evaluate(binary, version, required):
    try:
        checks = scan(binary, version)
        values = {rule: read_value(rule, checks[rule]) for rule in required}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        return Result(binary, error=str(error))

    failures = []
    for rule, expected in required.items():
        actual = values[rule]
        if actual == expected or (expected == "Partial RELRO" and actual == "Full RELRO"):
            continue
        failures.append(rule)
    return Result(binary, values, failures)


def print_result(result, required):
    if result.error:
        print(f"ERROR | {result.path} | {result.error}", file=sys.stderr)
    elif result.failures:
        for rule in result.failures:
            print(
                f"FAIL {rule.upper()} | {result.path} | expected {required[rule]}, "
                f"found {result.values[rule]}"
            )
    else:
        print(f"PASS | {result.path} | {', '.join(required.values())}")


def report_row(result, required):
    cells = [
        f'<th scope="row">{escape(str(result.path))}</th>',
        f'<td><b class="{result.status}">{result.status}</b></td>',
    ]
    if result.error:
        cells.append(f'<td class="error" colspan="{len(required)}">{escape(result.error)}</td>')
    else:
        for rule in required:
            style = ' class="failed"' if rule in result.failures else ""
            label = LABELS[rule]
            if rule == "relro":
                label += " (full)" if required[rule] == "Full RELRO" else " (partial or full)"
            cells.append(f'<td data-rule="{label}"{style}>{escape(result.values[rule])}</td>')
    return "<tr>" + "".join(cells) + "</tr>"


def write_report(destination, results, policy, required, version):
    template = Template((ROOT / "report_template.html").read_text(encoding="utf-8"))
    counts = Counter(result.status for result in results)
    headers = []
    for rule, expected in required.items():
        requirement = "Partial or full" if expected == "Partial RELRO" else expected
        headers.append(f'<th scope="col">{LABELS[rule]}<small>{requirement}</small></th>')
    html = template.substitute(
        count=len(results), passed=counts["PASS"], failed=counts["FAIL"], errors=counts["ERROR"],
        policy=escape(policy.name), version=escape(version), headers="".join(headers),
        rows="\n".join(report_row(result, required) for result in results),
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = NamedTemporaryFile("w", dir=destination.parent, encoding="utf-8", delete=False)
    try:
        with tmp:
            tmp.write(html)
        os.replace(tmp.name, destination)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, nargs="+", metavar="ELF")
    parser.add_argument("--policy", type=Path, default=ROOT / "policy.json")
    parser.add_argument("--html", type=Path, help="write a standalone HTML report")
    args = parser.parse_args()
    try:
        if args.html:
            inputs = [args.policy, ROOT / "report_template.html", Path(__file__), *args.binaries]
            if args.html.resolve() in {p.resolve() for p in inputs}:
                raise ValueError("report path must differ from the input files")
        required = load_policy(args.policy)
        match = re.match(r"checksec (?:version )?v?([23]\.\d+(?:\.\d+)?)\b", checksec("--version"))
        if not match:
            raise ValueError("expected checksec 2.x or 3.x")
        version = match.group(1)
        results = []
        for binary in args.binaries:
            result = evaluate(binary, version, required)
            print_result(result, required)
            results.append(result)
        if args.html:
            write_report(args.html, results, args.policy, required, version)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"ERROR | {error}", file=sys.stderr)
        return 2

    if any(result.error for result in results):
        return 2
    return 1 if any(result.failures for result in results) else 0


if __name__ == "__main__":
    sys.exit(main())
