#!/usr/bin/env python3
"""Tests for the DAST gate. Needs pyyaml.

The default run puts a fake docker on PATH, so it takes seconds. --e2e runs the real ZAP
against examples/dast/app.py, needs Docker, and takes one to two minutes.
"""
import contextlib
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import dast  # noqa: E402

E2E = "--e2e" in sys.argv
APP = f"exec {sys.executable} {ROOT}/examples/dast/app.py"
SPEC = str(ROOT / "examples/dast/openapi.json")


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def settings(number, **more):
    url = f"http://localhost:{number}"
    return {"START_COMMAND": f"echo $$ > pid; PORT={number} {APP}", "TARGET_URL": url, "HEALTH_URL": f"{url}/health", "OPENAPI_PATH": SPEC,
            "ENFORCE": "true", "BLOCK_RISK": "High", "START_TIMEOUT": "20", **more}


def alert(risk, rule="40012", name="XSS"):
    return {"riskcode": str(risk), "pluginid": rule, "name": name, "count": "1", "instances": [{"method": "GET", "uri": "http://localhost/x"}]}


def report(*alerts, answered="50"):
    return {"insights": [{"key": "insight.code.2xx", "statistic": answered}], "site": [{"alerts": list(alerts)}]}


@unittest.skipIf(E2E, "--e2e runs only the real scans")
class Fake(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)

    def run_gate(self, data=None, zap_exit=2, during="", **more):
        """(exit code, output) of a run where ZAP is a script that leaves `data` behind."""
        out = self.dir / "out"
        (self.dir / "data.json").write_text(data if isinstance(data, str) else json.dumps(data if data is not None else report()))
        fake = self.dir / "docker"
        fake.write_text(f"#!/bin/sh\necho \"$@\" > {self.dir}/args\n{during}\n[ {zap_exit} = 3 ] || cp {self.dir}/data.json {out}/report.json\nexit {zap_exit}\n")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        text = io.StringIO()
        with mock.patch.dict(os.environ, PATH=f"{self.dir}:{os.environ['PATH']}"), contextlib.redirect_stdout(text):
            code = dast.main(settings(port(), OUT=str(out), **more))
        return code, text.getvalue()

    def test_risk_decides(self):
        for risk, high, medium in ((3, 1, 1), (2, 0, 1), (1, 0, 0), (0, 0, 0)):
            with self.subTest(risk):
                self.assertEqual(self.run_gate(report(alert(risk)))[0], high)
                self.assertEqual(self.run_gate(report(alert(risk)), BLOCK_RISK="Medium")[0], medium)
                self.assertEqual(self.run_gate(report(alert(risk)), ENFORCE="false")[0], 0)

    def test_zap_exit_codes_for_alerts_do_not_decide(self):
        for code in (0, 1, 2):
            self.assertEqual(self.run_gate(zap_exit=code)[0], 0)

    def test_a_scan_that_did_not_happen_fails_in_report_only_too(self):
        for name, more in {
            "ZAP failed": {"zap_exit": 3}, "docker failed": {"zap_exit": 125}, "broken report": {"data": "x"}, "empty report": {"data": {}},
            "no successful response": {"data": report(answered="0")}, "start command failed": {"START_COMMAND": "exit 7"},
            "never healthy": {"START_COMMAND": "sleep 30", "START_TIMEOUT": "2"}, "no spec": {"OPENAPI_PATH": "missing.json", "START_TIMEOUT": "2"},
            "app died": {"during": "kill $(cat pid); sleep 1"},
        }.items():
            with self.subTest(name):
                code, output = self.run_gate(ENFORCE="false", **more)
                self.assertEqual(code, 1)
                self.assertIn("::error::", output)

    def test_only_this_machine_is_scanned(self):
        for url in ("http://example.com", "https://localhost.example.com", "http://localhost@example.com", "http://10.0.0.5", "file:///etc/passwd", ""):
            for name in ("TARGET_URL", "HEALTH_URL"):
                if (name, url) == ("HEALTH_URL", ""):
                    continue  # empty means target_url
                with self.subTest(url, name=name):
                    self.assertEqual(self.run_gate(**{name: url})[0], 1)
                    self.assertFalse((self.dir / "args").exists(), "ZAP must not start")

    def test_spec_cannot_point_elsewhere(self):
        remote = [{"url": "https://example.com"}]
        spec = {"openapi": "3.0.3", "servers": remote, "paths": {"/a": {"servers": remote, "get": {"servers": remote}}}}
        (self.dir / "s.json").write_text(json.dumps(spec))
        self.assertEqual(dast.prepared_spec("s.json", "http://localhost:1"), {"openapi": "3.0.3", "paths": {"/a": {"get": {}}}, "servers": [{"url": "http://localhost:1"}]})
        spec["paths"]["/a"] = {"$ref": "https://example.com/a.json"}
        (self.dir / "s.json").write_text(json.dumps(spec))
        with self.assertRaises(dast.Failed):
            dast.prepared_spec("s.json", "http://localhost:1")

    def test_ignored_rules(self):
        Path(".zap-rules.tsv").write_text("# ours\n\n40012\tIGNORE\twhy\n")
        self.assertEqual(self.run_gate(report(alert(3)))[0], 0)
        self.assertEqual(self.run_gate(report(alert(3, "40018")))[0], 1)
        self.assertIn("40012\tIGNORE", (self.dir / "out/rules.tsv").read_text())
        for bad in ("40012\tWARN\tx", "40012 IGNORE x", "*\tOUTOFSCOPE\t.*", "40012\tIGNORE"):
            Path(".zap-rules.tsv").write_text(bad)
            self.assertEqual(self.run_gate()[0], 1, bad)

    def test_zap_runs_the_full_policy_and_does_not_update_itself(self):
        self.run_gate()
        args = (self.dir / "args").read_text()
        self.assertIn("-c rules.tsv", args)
        self.assertIn("-z -silent", args)
        self.assertRegex(args, r"zaproxy:[\d.]+@sha256:[0-9a-f]{64} ")
        self.assertTrue([x for x in (self.dir / "out/rules.tsv").read_text().splitlines() if x])

    def test_app_is_always_stopped(self):
        for more in ({}, {"zap_exit": 3}, {"START_COMMAND": "exit 7"}):
            Path("stopped").unlink(missing_ok=True)
            self.run_gate(STOP_COMMAND="touch stopped", **more)
            self.assertTrue(Path("stopped").exists())

    def test_waits_for_a_spec_written_after_the_app_is_up(self):
        number = port()
        start = f"PORT={number} {APP[5:]} & sleep 3; cp {SPEC} made.json; wait"
        code, output = self.run_gate(START_COMMAND=start, OPENAPI_PATH="made.json", TARGET_URL=f"http://localhost:{number}", HEALTH_URL=f"http://localhost:{number}/health")
        self.assertEqual(code, 0, output)

    def test_text_is_inert(self):
        _, output = self.run_gate(report(alert(3, name="x\n::set-env::y")))
        self.assertEqual(len([line for line in output.splitlines() if line.startswith("::")]), 1)


@unittest.skipUnless(E2E, "needs Docker, run with --e2e")
class Real(unittest.TestCase):
    def test_real_scans(self):
        """Side by side, because each takes about a minute."""
        def scan(name, more):
            # A process each: the log of one run must not end up in another.
            with tempfile.TemporaryDirectory() as tmp:
                env = {**os.environ, **settings(port()), "OUT": f"{tmp}/out"}
                env.pop("GITHUB_STEP_SUMMARY", None)
                env["START_COMMAND"] = more.get("start", "") + env["START_COMMAND"]
                env.update(more.get("env", {}))
                done = subprocess.run([sys.executable, str(ROOT / "scripts/dast.py")], cwd=tmp, env=env, capture_output=True, text=True, timeout=900)
                return name, done.returncode, done.stdout + done.stderr

        cases = {
            "vulnerable": {"start": "export VULNERABLE=true; "},
            "clean": {},
            "clean without a spec": {"env": {"OPENAPI_PATH": ""}},
        }
        with ThreadPoolExecutor() as pool:
            results = {name: (code, output) for name, code, output in pool.map(lambda c: scan(*c), cases.items())}
        for name, want in (("vulnerable", 1), ("clean", 0), ("clean without a spec", 0)):
            code, output = results[name]
            with self.subTest(name):
                self.assertEqual(code, want, output[-3000:])
                self.assertEqual("::error::ZAP 40012 (High)" in output, want == 1, output[-3000:])
                print(name, [line for line in output.splitlines() if line.startswith("DAST:")])


if __name__ == "__main__":
    unittest.main(argv=[a for a in sys.argv if a != "--e2e"])
