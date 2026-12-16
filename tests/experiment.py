"""Verify exact rule sets for all sixteen builds under two policies."""

from itertools import product
import json
from pathlib import Path
import subprocess
import sys

from test_builds import CASES, STRICT_POLICY


FLAGS = {
    "PIE": (["-fPIE", "-pie"], ["-fno-pie", "-no-pie"]),
    "NX": (["-Wl,-z,noexecstack"], ["-Wl,-z,execstack"]),
    "RELRO": (["-Wl,-z,relro,-z,now"], ["-Wl,-z,relro,-z,lazy"]),
    "CANARY": (["-fstack-protector-all"], ["-fno-stack-protector"]),
}


def build_variants():
    folder = Path("build/variants")
    folder.mkdir(exist_ok=True)
    variants = {}
    for choices in product((0, 1), repeat=len(FLAGS)):
        flags = []
        changed = []
        for (rule, options), choice in zip(FLAGS.items(), choices):
            flags.extend(options[choice])
            if choice:
                changed.append(rule)
        name = "baseline" if not changed else "changed-" + "-".join(changed).lower()
        binary = folder / name
        subprocess.run(["gcc", "-O2", *flags, "src/linecount.c", "-o", binary], check=True)
        for data, expected in CASES:
            run = subprocess.run([binary], input=data, capture_output=True, check=True)
            if run.stdout != expected or run.stderr:
                sys.exit(f"Unexpected output for {binary} on {data!r}")
        variants[binary] = changed
    count = len(variants) * len(CASES)
    print(f"Line counting passed all {count} checks across {len(variants)} builds.")
    return variants


def verify(variants, name, policy, enforced):
    profile = Path("build") / f"{name}.json"
    profile.write_text(json.dumps(policy), encoding="utf-8")
    html = profile.with_suffix(".html")
    run = subprocess.run(
        [sys.executable, "check_hardening.py", "--policy", profile, "--html", html, *variants],
        capture_output=True, text=True,
    )
    expected = []
    passed = 0
    for binary, changed in variants.items():
        failures = [rule for rule in changed if rule in enforced]
        if failures:
            expected.extend(f"FAIL {rule} | {binary}" for rule in failures)
        else:
            expected.append(f"PASS | {binary}")
            passed += 1
    observed = [line.rsplit(" | ", 1)[0] for line in run.stdout.splitlines()]
    if run.returncode != 1 or observed != expected:
        sys.exit(f"Unexpected results for {profile}\n{run.stdout}{run.stderr}")
    print(
        f"{name}: all {len(variants)} verdicts matched, {passed} passed, "
        f"{len(variants) - passed} rejected. See {html}."
    )


if __name__ == "__main__":
    builds = build_variants()
    verify(builds, "strict", STRICT_POLICY, set(FLAGS))
    relaxed = {**STRICT_POLICY, "relro": "partial", "canary": False}
    verify(builds, "relaxed", relaxed, {"PIE", "NX"})
