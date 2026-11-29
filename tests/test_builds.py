import subprocess
import sys
import unittest
from pathlib import Path


REGRESSIONS = {
    "no-pie": "PIE",
    "execstack": "NX",
    "partial-relro": "RELRO",
}


class BuildTests(unittest.TestCase):
    def test_line_count(self):
        cases = [(b"", b"0\n"), (b"a\nb\n", b"2\n"), (b"a\nb", b"1\n")]
        for name in ("linecount", *REGRESSIONS):
            for data, expected in cases:
                with self.subTest(build=name, data=data):
                    result = subprocess.run(
                        [Path("build") / name], input=data, capture_output=True, check=True,
                    )
                    self.assertEqual(result.stdout, expected)
                    self.assertEqual(result.stderr, b"")

    def test_policy(self):
        for name, expected_rule in REGRESSIONS.items():
            with self.subTest(build=name):
                result = subprocess.run(
                    [sys.executable, "check_hardening.py", Path("build") / name],
                    text=True, capture_output=True,
                )
                print(result.stdout.rstrip(), flush=True)
                self.assertEqual(result.returncode, 1, result.stderr or result.stdout)
                outcomes = [line.split(" | ", 1)[0] for line in result.stdout.splitlines()]
                self.assertEqual(outcomes, [f"FAIL {expected_rule}"])


if __name__ == "__main__":
    unittest.main()
