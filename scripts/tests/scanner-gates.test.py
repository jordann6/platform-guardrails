#!/usr/bin/env python3
"""Prove every scanner gate in tf-ci.yml, ci.yml and sast.yml can fail.

The run blocks are read out of the workflow files and executed as written, so this
tests what callers get and not a copy of it. For each gate:

  - known-bad code is blocked, and by the expected rule ID, not just a non-zero exit
  - clean code passes
  - report-only passes on findings but still records them
  - a scanner that crashes fails the job, report-only included
  - the same step with `|| true` added back lets bad code through, which shows the
    checks above would catch that regression

--install also runs the install steps (tf-plan.yml and tf-apply.yml included) and proves a wrong checksum stops them. It needs
Linux and sudo, so it is for CI. Without it, the scanners must already be on PATH.
"""
import json
import os
import random
import re
import shutil
import stat
import string
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "examples" / "scanners"
WORKFLOWS = {n: yaml.safe_load((ROOT / ".github/workflows" / n).read_text()) for n in ("tf-ci.yml", "ci.yml", "sast.yml", "tf-plan.yml", "tf-apply.yml")}
TMP = Path(tempfile.mkdtemp(prefix="scanner-gates-"))
INSTALL = "--install" in sys.argv[1:]


def find_step(workflow, job, name):
    """The step's script and env, refusing anything that would make it non-blocking."""
    spec = WORKFLOWS[workflow]["jobs"][job]
    step = next(s for s in spec["steps"] if s.get("name") == name)
    where = f"{workflow} {job} '{name}'"
    for level in (spec, step):
        if level.get("continue-on-error"):
            raise AssertionError(f"{where} sets continue-on-error")
    if "${{" in step["run"]:
        raise AssertionError(f"{where} has an expression inside its script; pass it through env")
    return step["run"], step.get("env", {})


def resolve(workflow, env, inputs):
    """Turn `${{ inputs.x }}` into the given value or the workflow's default."""
    declared = WORKFLOWS[workflow][True]["workflow_call"]["inputs"]
    out = {}
    for key, value in env.items():
        match = re.fullmatch(r"\$\{\{ inputs\.(\w+) \}\}", str(value))
        if not match:
            raise AssertionError(f"{workflow}: env {key} is not a plain input: {value}")
        name = match[1]
        resolved = inputs.get(name, declared[name].get("default", ""))
        out[key] = str(resolved).lower() if isinstance(resolved, bool) else str(resolved)
    return out


def run(script, cwd, env, path_prefix=None):
    """Run a script the way GitHub runs a step with no explicit shell: bash -e."""
    runner_temp = Path(tempfile.mkdtemp(dir=TMP))
    full = {**os.environ, **env, "RUNNER_TEMP": str(runner_temp)}
    if path_prefix:
        full["PATH"] = f"{path_prefix}:{full['PATH']}"
    done = subprocess.run(["bash", "-e", "-c", script], cwd=cwd, env=full, capture_output=True, text=True, timeout=600)
    return done.returncode, done.stdout + done.stderr


def crashing(tool):
    """A PATH entry where the tool exits 2 and pip does nothing."""
    d = Path(tempfile.mkdtemp(dir=TMP))
    for name, body in ((tool, "echo 'simulated crash' >&2; exit 2"), ("pip", "exit 0")):
        f = d / name
        f.write_text(f"#!/bin/sh\n{body}\n")
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return d


def workdir(kind, nested):
    """A throwaway copy of a fixture, under terraform/ when the gate scans a subfolder."""
    d = Path(tempfile.mkdtemp(dir=TMP))
    shutil.copytree(FIXTURES / kind, d / "terraform" if nested else d, dirs_exist_ok=True)
    return d


def semgrep_rules():
    """The rules at the commit sast.yml pins, fetched once."""
    step = next(s for s in WORKFLOWS["sast.yml"]["jobs"]["semgrep"]["steps"] if s.get("name") == "Fetch rules")
    d = TMP / "semgrep-rules"
    for args in (["init", "-q", str(d)], ["-C", str(d), "fetch", "-q", "--depth", "1", f"https://github.com/{step['with']['repository']}", step["with"]["ref"]],
                 ["-C", str(d), "checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(["git", *args], check=True, timeout=300)


def sast_workdir(kind, nested):
    """The fixture with the two checkouts sast.yml makes next to it."""
    d = workdir(kind, nested)
    # Waived code. It must not block, and must not reach GitHub, which would open an alert.
    # Written here, or the fixture would need a waiver of its own.
    (d / "waived.py").write_text("eval(input())  # nosem" + "grep: eval-detected\n")
    (d / ".guardrails-src").symlink_to(ROOT)
    (d / ".semgrep-rules").symlink_to(TMP / "semgrep-rules")
    return d


def git_repo(kind, _nested):
    """A git repo with one commit. The fake key is made here so no scan of this repo sees it."""
    d = Path(tempfile.mkdtemp(dir=TMP))
    if kind == "bad":
        alphabet = string.ascii_uppercase + "234567"
        key = "AKIA" + "".join(random.SystemRandom().sample(alphabet, 16))
        (d / "settings.env").write_text(f"AWS_ACCESS_KEY_ID={key}\n")
    else:
        (d / "settings.env").write_text("REGION=us-east-1\n")
    git = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "fixture"]):
        subprocess.run([*git, *args], cwd=d, check=True, capture_output=True)
    return d


def sarif_rules(name):
    def read(cwd, _output):
        f = cwd / name
        if not f.exists() or not f.read_text().strip():  # a crash can leave an empty report
            return set()
        # Semgrep IDs are dotted paths. The last part is the rule.
        return {r["ruleId"].split(".")[-1] for r in json.loads(f.read_text())["runs"][0]["results"]}

    return read


def in_output(_cwd, output):
    return set(re.findall(r"\b(CKV_AWS_\d+|AWS-\d{4}|aws-access-token)\b", output))


# One per language sast.yml covers, so a language that silently drops out is noticed.
SAST_RULES = {"subprocess-shell-true", "detect-child-process", "csharp-sqli", "dangerous-exec-command"}

# workflow, job, step, tool, rule (or set of rules) the bad fixture must trigger, rule reader, enforce
# input (None when the gate always blocks), fixture builder, scans terraform/
GATES = [
    ("tf-ci.yml", "secrets", "Scan full history", "gitleaks", "aws-access-token", in_output, None, git_repo, False),
    ("tf-ci.yml", "checkov", "Run Checkov", "checkov", "CKV_AWS_24", in_output, None, workdir, True),
    ("tf-ci.yml", "trivy", "Trivy config scan", "trivy", "AWS-0107", in_output, None, workdir, True),
    ("ci.yml", "secrets", "Scan full history", "gitleaks", "aws-access-token", in_output, None, git_repo, False),
    ("ci.yml", "iac", "Checkov scan", "checkov", "CKV_AWS_24", sarif_rules("results_sarif.sarif"), "enforce_iac", workdir, False),
    ("ci.yml", "iac", "Trivy IaC scan", "trivy", "AWS-0107", sarif_rules("trivy-iac.sarif"), "enforce_iac", workdir, False),
    ("ci.yml", "python", "Bandit SAST", "bandit", "B602", sarif_rules("bandit.sarif"), "enforce_sast", workdir, False),
    ("sast.yml", "semgrep", "Semgrep scan", "semgrep", SAST_RULES, sarif_rules("semgrep.sarif"), "enforce", sast_workdir, False),
]

INSTALLS = [
    ("tf-ci.yml", "secrets", "Install gitleaks"),
    ("tf-ci.yml", "trivy", "Install Trivy"),
    ("tf-ci.yml", "policy", "Install conftest"),
    ("tf-plan.yml", "plan", "Install conftest"),
    ("tf-apply.yml", "plan", "Install conftest"),
    ("ci.yml", "secrets", "Install gitleaks"),
    ("ci.yml", "iac", "Install Trivy"),
]


def check_gate(gate):
    workflow, job, name, tool, rule, rules, enforce, build, nested = gate
    label = f"{workflow} {name}"
    script, env = find_step(workflow, job, name)
    results = []
    expected = rule if isinstance(rule, set) else {rule}
    rule = ", ".join(sorted(expected))

    def case(what, kind, want_block, want_rule, inputs, text=script, path=None):
        cwd = build(kind, nested)
        code, output = run(text, cwd, resolve(workflow, env, inputs), path)
        found = rules(cwd, output)
        ok = "eval-detected" not in found and (code != 0) == want_block and (expected <= found if want_rule else not expected & found)
        results.append((ok, f"{label}: {what}", f"exit {code}, rules {sorted(found)}\n{output[-1500:]}"))

    on, off = ({enforce: True}, {enforce: False}) if enforce else ({}, {})
    case(f"bad code is blocked by {rule}", "bad", True, True, on)
    case("clean code passes", "clean", False, False, on)
    case("a crash fails the job", "bad", True, False, on, path=crashing(tool))
    if enforce:
        case(f"report-only passes but records {rule}", "bad", False, True, off)
        case("a crash fails the job in report-only too", "bad", True, False, off, path=crashing(tool))
    # The regression this suite exists for. It must let bad code through, otherwise the
    # first case would not be what protects the gate.
    case("with `|| true` restored, bad code gets through", "bad", False, True, on, text=f"(\n{script}\n) || true")
    return results


def check_install(install):
    workflow, job, name = install
    script, env = find_step(workflow, job, name)
    label = f"{workflow} {name}"
    code, output = run(script, TMP, resolve(workflow, env, {}))
    results = [(code == 0, f"{label}: the pinned checksum matches", output[-1500:])]
    broken, count = re.subn(r"SHA256=[0-9a-f]{64}", "SHA256=" + "0" * 64, script)
    shim = crashing("sudo")  # reaching sudo would mean unpacking an unverified archive
    code, output = run(broken, TMP, {}, shim)
    stopped = count == 1 and code != 0 and "simulated crash" not in output
    results.append((stopped, f"{label}: a wrong checksum stops it before unpacking", output[-1500:]))
    return results


def main():
    results = []
    try:
        if INSTALL:
            for install in INSTALLS:
                results += check_install(install)
            # Install the pip scanners once, so parallel cases do not race on it.
            pins = {p for w in WORKFLOWS for p in re.findall(r'pip install --quiet "?([\w\[\]]+==[\d.]+)', (ROOT / ".github/workflows" / w).read_text())}
            subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", *sorted(pins)], check=True)
        semgrep_rules()
        with ThreadPoolExecutor(max_workers=4) as pool:
            for group in pool.map(check_gate, GATES):
                results += group
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    for ok, what, detail in results:
        print(f"{'ok  ' if ok else 'FAIL'} {what}")
        if not ok:
            print("     " + detail.replace("\n", "\n     "))
    failed = sum(not ok for ok, _, _ in results)
    print(f"{len(results) - failed} of {len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
