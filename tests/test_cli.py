from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from zonelint import __version__
from zonelint.cli import main

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = str(ROOT / "examples" / "example.zone")
CLEAN = str(ROOT / "examples" / "clean.zone")


def run(*args):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class DemoTextTests(unittest.TestCase):
    def test_lint_example_zone(self):
        code, out, _ = run("--no-color", "lint", EXAMPLE)
        self.assertEqual(code, 1)
        self.assertIn("zone lint  " + EXAMPLE, out)
        self.assertIn("origin: example.test.  records: 21  score: 19/100", out)
        self.assertIn("error findings: 5", out)
        self.assertIn("warning findings: 7", out)
        self.assertIn("cname-exclusive", out)
        self.assertIn("delegation-missing-glue", out)
        self.assertIn("dangling-mx", out)
        self.assertIn("5 errors, 7 warnings; 21 records", out)
        self.assertNotIn("\x1b[", out)

    def test_lint_clean_zone(self):
        code, out, _ = run("--no-color", "lint", CLEAN)
        self.assertEqual(code, 0)
        self.assertIn("origin: clean.test.  records: 10  score: 100/100", out)
        self.assertIn("no findings", out)
        self.assertIn("0 errors, 0 warnings; 10 records", out)

    def test_records_example_zone(self):
        code, out, _ = run("records", EXAMPLE)
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(lines[0], "records  " + EXAMPLE)
        self.assertTrue(lines[1].startswith("OWNER"))
        self.assertEqual(len(lines), 2 + 21)
        self.assertIn("example.test.", lines[2])
        self.assertIn("SOA", lines[2])
        self.assertIn("loop1.example.test.", out)

    def test_bare_file_defaults_to_lint(self):
        code_a, out_a, _ = run("--no-color", EXAMPLE)
        code_b, out_b, _ = run("--no-color", "lint", EXAMPLE)
        self.assertEqual((code_a, out_a), (code_b, out_b))

    def test_global_options_after_command(self):
        code_a, out_a, _ = run("--no-color", "lint", EXAMPLE)
        code_b, out_b, _ = run("lint", EXAMPLE, "--no-color")
        self.assertEqual((code_a, out_a), (code_b, out_b))

    def test_fail_on_never(self):
        code, out, _ = run("--fail-on", "never", "lint", EXAMPLE)
        self.assertEqual(code, 0)
        self.assertIn("5 errors, 7 warnings", out)

    def test_fail_on_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "warning-only.zone"
            path.write_text(
                "$ORIGIN example.test.\n$TTL 60\n"
                "@ IN SOA ns1.example.test. hostmaster.example.test. "
                "1 3600 900 1209600 600\n"
                "@ IN NS ns1.example.test.\n"
                "ns1 IN A 192.0.2.53\n"
                "www IN TYPE99 abc\n",
                encoding="utf-8",
            )
            code, _out, _ = run("--fail-on", "errors", "lint", str(path))
            self.assertEqual(code, 0)
            code, _out, _ = run("--fail-on", "findings", "lint", str(path))
            self.assertEqual(code, 1)
            code, _out, _ = run("--fail-on", "errors", "lint", EXAMPLE)
            self.assertEqual(code, 1)

    def test_no_color_when_not_a_tty(self):
        code, out, _ = run("lint", EXAMPLE)
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b[", out)


class JsonTests(unittest.TestCase):
    def test_lint_json(self):
        code, out, _ = run("--json", "lint", EXAMPLE)
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "lint")
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["file"], EXAMPLE)
        self.assertEqual(payload["origin"], "example.test.")
        self.assertEqual(payload["score"], 19)
        self.assertEqual(
            payload["summary"], {"errors": 5, "warnings": 7, "findings": 12, "records": 21}
        )
        codes = {finding["code"] for finding in payload["findings"]}
        self.assertIn("cname-loop", codes)
        self.assertIn("srv-target-cname", codes)
        self.assertEqual(len(payload["records"]), 21)
        first = payload["findings"][0]
        self.assertEqual(first["severity"], "error")
        self.assertIn("file", first)
        self.assertIn("line", first)
        self.assertIn("owner", first)

    def test_records_json(self):
        code, out, _ = run("records", CLEAN, "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "records")
        self.assertNotIn("findings", payload)
        self.assertEqual(payload["summary"]["records"], 10)
        self.assertEqual(payload["records"][0]["owner"], "clean.test.")
        self.assertEqual(payload["records"][0]["type"], "SOA")

    def test_json_fail_on_never(self):
        code, _out, _ = run("--json", "--fail-on", "never", "lint", EXAMPLE)
        self.assertEqual(code, 0)

    def test_origin_option_equals_syntax(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "no-origin.zone"
            path.write_text(
                "@ 3600 IN SOA ns1 hostmaster 1 3600 900 1209600 600\n"
                "@ 3600 IN NS ns1\n"
                "ns1 3600 IN A 192.0.2.53\n",
                encoding="utf-8",
            )
            code_a, out_a, _ = run("--json", "--origin", "example.test", "lint", str(path))
            code_b, out_b, _ = run("lint", str(path), "--origin=example.test.", "--json")
            self.assertEqual((code_a, out_a), (code_b, out_b))
            payload = json.loads(out_a)
            self.assertEqual(code_a, 0)
            self.assertEqual(payload["origin"], "example.test.")
            self.assertEqual(payload["records"][0]["owner"], "example.test.")


class ErrorAndUsageTests(unittest.TestCase):
    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "zonelint {}".format(__version__))

    def test_missing_file(self):
        code, out, err = run("lint", "/nonexistent/zonelint-missing.zone")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("zonelint: cannot read /nonexistent/zonelint-missing.zone", err)

    def test_records_missing_file(self):
        code, out, err = run("records", "/nonexistent/zonelint-missing.zone")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot read", err)

    def test_usage_errors(self):
        cases = (
            ("lint",),
            ("records",),
            ("--fail-on", "sometimes", "lint", EXAMPLE),
            ("--origin",),
            ("--bogus",),
            ("lint", EXAMPLE, "extra.zone"),
        )
        for args in cases:
            with self.subTest(args=args):
                code, _out, err = run(*args)
                self.assertEqual(code, 2)
                self.assertIn("usage:", err)

    def test_invalid_origin_value(self):
        code, out, err = run("--origin", "bad..origin", "lint", CLEAN)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("zonelint: invalid --origin", err)

    def test_missing_origin_in_file_reports_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "relative.zone"
            path.write_text("$TTL 60\nwww IN A 192.0.2.1\n", encoding="utf-8")
            code, out, _ = run("--no-color", "lint", str(path))
            self.assertEqual(code, 1)
            self.assertIn("missing-origin", out)


if __name__ == "__main__":
    unittest.main()
