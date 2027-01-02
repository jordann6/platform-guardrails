#!/usr/bin/env python3
"""Decide whether a Semgrep report blocks.

    sast_gate.py REPORT.json SEVERITY ENFORCE

SEVERITY is ERROR or WARNING, and findings at or above it block when ENFORCE is true. A
report that is missing, broken or covers no source files fails either way: a scan that did
not happen looks the same as a clean one.
"""
import json
import os
import sys
from pathlib import Path

import sast_rules

# Semgrep has two scales. Newer rules use the second one.
RANK = {"INFO": 0, "LOW": 0, "WARNING": 1, "MEDIUM": 1, "ERROR": 2, "HIGH": 2, "CRITICAL": 2}


def escape(text):
    """Text from a scanned repo must not be able to start a workflow command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def summary(line):
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(line + "\n")


def main(report, severity, enforce):
    if severity not in ("ERROR", "WARNING") or enforce not in ("true", "false"):
        print(f"::error::block_severity must be ERROR or WARNING and enforce true or false, got {escape(severity)} and {escape(enforce)}")
        return 1
    try:
        data = json.loads(Path(report).read_text())
        scanned = [f for f in data["paths"]["scanned"] if Path(f).suffix in sast_rules.EXTENSIONS]
        problems = data["errors"]
        findings = [
            (RANK[r["extra"]["severity"]], r["extra"]["severity"], r["check_id"], r["path"], r["start"]["line"], r["extra"]["message"])
            for r in data["results"]
        ]
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"::error::The Semgrep report cannot be read ({type(error).__name__}), so nothing was checked.")
        return 1
    fatal = [p for p in problems if p.get("level") == "error"]
    if fatal:
        print(f"::error::Semgrep reported an error: {escape(fatal[0].get('message', 'no message'))[:500]}")
        return 1
    if not scanned:
        print("::error::Semgrep scanned no source files. Check `exclude` and .semgrepignore.")
        return 1
    if problems:
        print(f"::warning::Semgrep could not fully read {len(problems)} places, so they are not fully checked.")
        for problem in problems[:20]:
            print(f"  {escape(problem.get('path', ''))}: {escape(problem.get('message', ''))[:200]}")

    blocking = 0
    for rank, name, rule, path, line, message in sorted(findings, key=lambda f: (-f[0], f[3], f[4])):
        blocks = rank >= RANK[severity]
        blocking += blocks
        level = "error" if blocks else "warning"
        # Properties also need , and : escaped.
        where = escape(path).replace(",", "%2C").replace(":", "%3A")
        print(f"::{level} file={where},line={line}::{escape(rule)} ({name}): {escape(' '.join(message.split())[:300])}")
    result = f"SAST: {len(scanned)} files scanned, {len(findings)} findings, {blocking} at {severity} or above"
    print(result)
    summary(result)
    if blocking and enforce == "false":
        print("Report-only, so this does not block.")
    return 1 if blocking and enforce == "true" else 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
