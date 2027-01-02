#!/usr/bin/env python3
"""Tests for the SAST rule builder and gate. Needs pyyaml. No network, no Semgrep.

scanner-gates.test.py runs the real scan. This covers what a real scan rarely produces.
"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import sast_gate  # noqa: E402
import sast_rules  # noqa: E402


def finding(severity="ERROR", message="bad", path="app.py"):
    return {"check_id": "a.b", "path": path, "start": {"line": 3}, "extra": {"severity": severity, "message": message}}


def report(results=(), scanned=("app.py",), errors=()):
    return {"results": list(results), "errors": list(errors), "paths": {"scanned": list(scanned)}}


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def quiet(self, run, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = run(*args)
        return code, out.getvalue()


class Gate(Case):
    def gate(self, data, severity="ERROR", enforce="true"):
        file = self.dir / "r.json"
        file.write_text(data if isinstance(data, str) else json.dumps(data))
        return self.quiet(sast_gate.main, str(file), severity, enforce)

    def test_severity(self):
        for level, at_error, at_warning in (
            ("INFO", 0, 0), ("LOW", 0, 0), ("WARNING", 0, 1), ("MEDIUM", 0, 1), ("ERROR", 1, 1), ("HIGH", 1, 1), ("CRITICAL", 1, 1),
        ):
            with self.subTest(level):
                self.assertEqual(self.gate(report([finding(level)]))[0], at_error)
                self.assertEqual(self.gate(report([finding(level)]), "WARNING")[0], at_warning)
                self.assertEqual(self.gate(report([finding(level)]), "WARNING", "false")[0], 0)

    def test_a_scan_that_did_not_happen_fails_in_report_only_too(self):
        for name, data in (
            ("empty", ""), ("not json", "x"), ("no fields", {}), ("no files", report(scanned=())), ("no source files", report(scanned=("a.md",))),
            ("fatal error", report(errors=[{"level": "error", "message": "boom"}])), ("unknown severity", report([finding("NEW")])),
        ):
            with self.subTest(name):
                self.assertEqual(self.gate(data, enforce="false")[0], 1)
        self.assertEqual(self.quiet(sast_gate.main, str(self.dir / "missing"), "ERROR", "false")[0], 1)

    def test_partly_read_file_warns(self):
        code, output = self.gate(report(errors=[{"level": "warn", "message": "syntax", "path": "app.py"}]))
        self.assertEqual(code, 0)
        self.assertIn("::warning::", output)

    def test_bad_inputs_fail(self):
        self.assertEqual(self.gate(report(), severity="HIGHEST")[0], 1)
        self.assertEqual(self.gate(report(), enforce="")[0], 1)

    def test_text_is_inert(self):
        _, output = self.gate(report([finding(path="a\n::set-env::x.py", message="m\n::error::y")]))
        self.assertEqual([line for line in output.splitlines() if line.startswith("::")], [output.splitlines()[0]])


class Rules(Case):
    def build(self, source, rules):
        root, folder, out = self.dir / "repo", self.dir / "rules", self.dir / "out.yaml"
        for base, files in ((root, {name: "" for name in source}), (folder, {n: yaml.safe_dump({"rules": r}) for n, r in rules.items()})):
            base.mkdir(exist_ok=True)
            for name, text in files.items():
                (base / name).parent.mkdir(parents=True, exist_ok=True)
                (base / name).write_text(text)
        code, _ = self.quiet(sast_rules.main, str(root), str(folder), str(out))
        return code, {r["id"] for r in yaml.safe_load(out.read_text())["rules"]} if code == 0 else set()

    def rule(self, name, category="security", language="python"):
        return {"id": name, "languages": [language], "metadata": {"category": category}}

    def test_only_security_rules_for_languages_present(self):
        rules = {
            "python/a/x.yaml": [self.rule("x"), self.rule("slow", "performance"), self.rule("page", language="generic")],
            "python/b/x.yml": [self.rule("x")],
            "python/b/x.test.yaml": [self.rule("t")],
            "go/g.yaml": [self.rule("g", language="go")],
        }
        # The same short ID twice: both must survive.
        self.assertEqual(self.build(["app.py"], rules), (0, {"python.a.x.x", "python.b.x.x"}))

    def test_typescript_gets_the_javascript_rules(self):
        rules = {"javascript/j.yaml": [self.rule("j", language="javascript")], "typescript/t.yaml": [self.rule("t", language="typescript")]}
        self.assertEqual(self.build(["app.tsx"], rules), (0, {"javascript.j.j", "typescript.t.t"}))

    def test_nothing_to_scan_or_no_rules_fails(self):
        self.assertEqual(self.build(["README.md", "node_modules/x.js"], {})[0], 1)
        self.assertEqual(self.build(["app.py"], {"python/a.yaml": [self.rule("a", "performance")]})[0], 1)


if __name__ == "__main__":
    unittest.main()
