import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


REGRESSIONS = {
    "no-pie": "PIE",
    "execstack": "NX",
    "partial-relro": "RELRO",
    "no-canary": "CANARY",
}
STRICT_POLICY = {"pie": True, "nx": True, "relro": "full", "canary": True}
CASES = [(b"", b"0\n"), (b"a\nb\n", b"2\n"), (b"a\nb", b"1\n")]


class BuildTests(unittest.TestCase):
    def test_line_count(self):
        for name in ("linecount", *REGRESSIONS):
            for data, expected in CASES:
                with self.subTest(build=name, data=data):
                    result = subprocess.run(
                        [Path("build") / name], input=data, capture_output=True, check=True,
                    )
                    self.assertEqual(result.stdout, expected)
                    self.assertEqual(result.stderr, b"")


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.policy = Path(temp.name) / "strict.json"
        self.rules = STRICT_POLICY.copy()
        self.policy.write_text(json.dumps(self.rules))

    def run_gate(self, *args):
        return subprocess.run(
            [sys.executable, "check_hardening.py", "--policy", self.policy, *args],
            text=True, capture_output=True,
        )

    def test_policy(self):
        report = Path("build/matrix.html")
        files = [Path("build") / name for name in ("linecount", *REGRESSIONS)]
        result = self.run_gate("--html", report, *files)
        print(result.stdout.rstrip(), flush=True)
        self.assertEqual(result.returncode, 1, result.stderr or result.stdout)
        expected = ["PASS | build/linecount"]
        expected.extend(f"FAIL {rule} | build/{name}" for name, rule in REGRESSIONS.items())
        self.assertEqual([line.rsplit(" | ", 1)[0] for line in result.stdout.splitlines()], expected)
        html = report.read_text(encoding="utf-8")
        self.assertEqual(html.count('class="failed"'), len(REGRESSIONS))
        for path in files:
            self.assertIn(str(path), html)

    def test_relaxed_policy(self):
        self.rules.update(canary=False, relro="partial")
        self.policy.write_text(json.dumps(self.rules))
        result = self.run_gate("build/linecount", "build/no-canary", "build/partial-relro")
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        self.assertEqual(result.stdout.count("PASS |"), 3)

    def test_invalid_policy(self):
        cases = [
            {"canary": "false"},
            {"relro": "any"},
            {"extra": True},
            {"pie": False, "nx": False, "relro": "off", "canary": False},
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                self.policy.write_text(json.dumps({**self.rules, **bad}))
                result = self.run_gate("build/linecount")
                self.assertEqual(result.returncode, 2)
                self.assertIn("ERROR", result.stderr)

    def test_input_error_keeps_other_results(self):
        report = self.policy.parent / "errors.html"
        missing = self.policy.parent / "<missing>&"
        result = self.run_gate("--html", report, "build/no-canary", missing, "build/linecount")
        self.assertEqual(result.returncode, 2)
        self.assertIn("ERROR", result.stderr)
        self.assertIn("FAIL CANARY", result.stdout)
        self.assertIn("PASS | build/linecount", result.stdout)
        html = report.read_text(encoding="utf-8")
        self.assertIn("&lt;missing&gt;&amp;", html)
        self.assertNotIn("<missing>", html)

    def test_report_cannot_replace_input(self):
        before = self.policy.read_bytes()
        result = self.run_gate("--html", self.policy, "build/linecount")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.policy.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
