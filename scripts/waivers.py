#!/usr/bin/env python3
"""Expiring waivers: every scanner skip in a repo needs an entry in waivers.yaml.

    waivers.py inventory ROOT                  print the skips in ROOT as a grandfathered list
    waivers.py check ROOT [--base DIR] [--pr]  compare the skips with ROOT/waivers.yaml
    waivers.py remind ROOT                     open, update or close the reminder issue

--base is a checkout of the target branch. With it, a skip can be grandfathered only if it
was already there. --pr makes expired entries fail; without it they are warnings, so a
merge to main does not break on a date.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from collections import namedtuple
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent / "ai_explain"))
import comment  # noqa: E402
import common  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sast_rules  # noqa: E402

Waiver = namedtuple("Waiver", "rule path resource")
REGISTER = "waivers.yaml"
LIMITS = {"temporary": 180, "accepted": 366}
FIELDS = {"rule", "path", "resource", "owner", "reason", "expires", "type"}
WARN_DAYS = 14
ISSUE_TITLE = "Waivers that expire soon"
IGNORED_DIRS = {".git", ".terraform", ".guardrails-src", "node_modules"}


class Invalid(Exception):
    pass


# --- what counts as a waiver ---------------------------------------------------------

# The forms the pinned scanners honour, tested against each of them.
INLINE = (
    re.compile(r"(?:checkov|bridgecrew|cortex):skip= *([\w-]+(?:,[\w-]+)*)?", re.IGNORECASE),
    re.compile(r"(?:trivy|tfsec):ignore:([^\s:\[]+)", re.IGNORECASE),
    re.compile(r"tflint-ignore(?:-file)?: *([\w-]+(?: *, *[\w-]+)*)"),
)
# Tags that exempt a resource from a policy rule. Keep in step with policy/*.rego.
TAG = re.compile(r'"?\b(lz-lab|purge-protection)"?\s*[=:]\s*"(?:true|off-by-design)"')
TFLINT_OFF = re.compile(r'(?:rule|plugin)\s+"([^"]+)"\s*\{[^}]*?\benabled\s*=\s*false|\b(disabled_by_default)\s*=\s*true', re.DOTALL)


def enclosing(blocks, lines, number):
    """Address of the block a line is in, or of the block a comment stands above."""
    for header, first, last in blocks:
        if first <= number <= last:
            return common.address(header)
    while number <= len(lines) and re.match(r"\s*(#|//|/\*|\*)", lines[number - 1]):
        number += 1
    return next((common.address(h) for h, first, _ in blocks if first == number), "")


def in_terraform(path, text):
    lines, blocks = text.splitlines(), common.blocks(text)
    for number, line in enumerate(lines, 1):
        rules = []
        for pattern in INLINE:
            for found in pattern.findall(line):
                rules += [rule.strip() for rule in found.split(",")] if found else ["*"]
        if not re.match(r"\s*(#|//)", line):
            rules += [f"tag:{tag}" for tag in TAG.findall(line)]
        for rule in rules:
            yield Waiver(rule, path, enclosing(blocks, lines, number))


# Semgrep's own pattern: a space, then the word in any case, then an optional list of rule
# IDs. Without a list it hides every rule. [ ] keeps this line from matching itself.
SEMGREP = re.compile(r"[ ]nosem(?:grep)?(?:[:=]\s*([\w.-]+(?:\s*,\s*[\w.-]+)*))?", re.IGNORECASE)


def in_source(path, text):
    for found in SEMGREP.findall(text):
        for rule in found.split(",") if found else ["*"]:
            yield Waiver(f"semgrep:{rule.strip()}", path, "")


def leaves(value, name=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from leaves(item, f"{name}.{key}" if name else str(key))
    elif isinstance(value, list):
        for item in value:
            yield from leaves(item, name)
    else:
        yield f"{name}={value}"


def in_config(path, text):
    """Files that change what a scanner reports. Each setting is one waiver."""
    name = Path(path).name
    if name == ".trivyignore":
        rules = [line.split("#")[0].split()[0] for line in text.splitlines() if line.split("#")[0].strip()]
        return [Waiver(rule, path, "") for rule in rules]
    if name == ".semgrepignore":
        rules = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
        return [Waiver(f"semgrep:{rule}", path, "") for rule in rules]
    if name == ".zap-rules.tsv":
        rules = [line.split("\t")[0].strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]
        return [Waiver(f"zap:{rule}", path, "") for rule in rules]
    if name == ".checkov.baseline":
        return [
            Waiver(rule, path, finding["resource"])
            for file in json.loads(text)["failed_checks"] for finding in file["findings"] for rule in finding["check_ids"]
        ]
    if name == ".tflint.hcl":
        found = TFLINT_OFF.findall(re.sub(r"(?m)^\s*(#|//).*$", "", text))
        return [Waiver(name or setting, path, "") for name, setting in found]
    return [Waiver(rule, path, "") for rule in leaves(yaml.safe_load(text) or {})]


CONFIG = {".trivyignore", ".checkov.baseline", ".checkov.yaml", ".checkov.yml", "trivy.yaml", ".tflint.hcl", ".semgrepignore", ".zap-rules.tsv"}


def inventory(root):
    found = set()
    for folder, folders, files in os.walk(root):
        folders[:] = [f for f in folders if f not in IGNORED_DIRS]
        for name in files:
            if name.endswith(".tf"):
                read = in_terraform
            elif name in CONFIG:
                read = in_config
            elif Path(name).suffix in sast_rules.EXTENSIONS:
                read = in_source
            else:
                continue
            file = Path(folder, name)
            path = file.relative_to(root).as_posix()
            try:
                found |= set(read(path, file.read_text()))
            except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as error:
                raise Invalid(f"{path} cannot be read ({type(error).__name__})") from None
    return found


# --- the register --------------------------------------------------------------------


def as_waiver(entry):
    values = [entry.get(field, "") for field in Waiver._fields]
    if not all(isinstance(value, str) for value in values) or not values[0] or not values[1]:
        raise Invalid(f"an entry needs rule and path as text, and resource unless it covers a whole file: {entry}")
    return Waiver(*values)


def load(root):
    """({waiver: entry}, {grandfathered waivers}), or Invalid. Dates are not judged here."""
    try:
        data = yaml.safe_load(Path(root, REGISTER).read_text()) or {}
    except FileNotFoundError:
        raise Invalid(f"{REGISTER} is missing. Create it with: waivers.py inventory . > {REGISTER}") from None
    except (OSError, ValueError, yaml.YAMLError) as error:
        raise Invalid(f"{REGISTER} is not valid YAML ({type(error).__name__})") from None
    if not isinstance(data, dict) or set(data) - {"waivers", "grandfathered"}:
        raise Invalid(f"{REGISTER} may hold only the lists waivers and grandfathered")
    lists = [[] if data.get(name) is None else data[name] for name in ("waivers", "grandfathered")]
    if not all(isinstance(part, list) and all(isinstance(e, dict) for e in part) for part in lists):
        raise Invalid(f"waivers and grandfathered in {REGISTER} must be lists of entries")

    entries, old = {}, set()
    for entry in lists[0]:
        waiver = as_waiver(entry)
        if set(entry) - FIELDS:
            raise Invalid(f"{label(waiver)}: unknown field {', '.join(sorted(map(str, set(entry) - FIELDS)))}")
        for field in ("owner", "reason"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise Invalid(f"{label(waiver)}: {field} is missing")
        if entry.get("type", "temporary") not in LIMITS:
            raise Invalid(f"{label(waiver)}: type must be temporary or accepted")
        if type(entry.get("expires")) is not datetime.date:
            raise Invalid(f"{label(waiver)}: expires must be a date such as 2027-06-30")
        if waiver in entries:
            raise Invalid(f"{label(waiver)}: listed twice")
        entries[waiver] = {"type": "temporary", **entry}
    for entry in lists[1]:
        waiver = as_waiver(entry)
        if set(entry) - set(Waiver._fields):
            raise Invalid(f"{label(waiver)}: a grandfathered entry holds only rule, path and resource")
        if waiver in entries or waiver in old:
            raise Invalid(f"{label(waiver)}: listed twice")
        old.add(waiver)
    return entries, old


def label(waiver):
    return f"{waiver.rule} on {waiver.resource or 'the whole file'} in {waiver.path}"


def check(root, base=None, pull_request=False, today=None):
    """(errors, warnings)"""
    today = today or datetime.date.today()
    found = inventory(root)
    entries, old = load(root)
    errors, warnings = [], []

    allowed = old
    if base:
        # A skip is grandfathered only if the target branch has it, and once the target has
        # a register, only if it is grandfathered there. So an expired entry cannot move over.
        allowed = old & inventory(base)
        if Path(base, REGISTER).is_file():
            allowed &= load(base)[1]
        errors += [f"{label(w)}: cannot be grandfathered, it is new. Give it an entry under waivers." for w in sorted(old - allowed)]

    for waiver in sorted(found - set(entries) - old):
        errors.append(f"{label(waiver)}: this skip has no entry in {REGISTER}. Fix the finding, or add an entry with an owner, a reason and an expiry date.")
    for waiver, entry in sorted(entries.items()):
        days = (entry["expires"] - today).days
        limit = LIMITS[entry["type"]]
        if waiver not in found:
            warnings.append(f"{label(waiver)}: no longer used. Remove the entry.")
        elif days < 0:
            (errors if pull_request else warnings).append(f"{label(waiver)}: expired on {entry['expires']}. Fix the finding, or have {entry['owner']} renew it.")
        elif days > limit:
            errors.append(f"{label(waiver)}: expires in {days} days. The most for {entry['type']} is {limit}.")
        elif days <= WARN_DAYS:
            warnings.append(f"{label(waiver)}: expires on {entry['expires']}.")
    warnings += [f"{label(w)}: no longer used. Remove the grandfathered entry." for w in sorted(old - found)]
    if old & found:
        warnings.append(f"{len(old & found)} grandfathered skips have no owner or expiry date yet.")
    return errors, warnings


# --- weekly reminder -----------------------------------------------------------------


def due(root, today=None):
    today = today or datetime.date.today()
    found, (entries, _) = inventory(root), load(root)
    soon = [(e["expires"], w, e) for w, e in entries.items() if w in found and (e["expires"] - today).days <= WARN_DAYS]
    return sorted(soon, key=lambda item: item[:2])


def issue_body(items, today=None):
    today = today or datetime.date.today()
    lines = ["These skips are in use and their entry in `waivers.yaml` has expired or will within "
             f"{WARN_DAYS} days. An expired entry fails every pull request until the finding is fixed or the entry is renewed.",
             "", "| Expires | Rule | Where | Owner | Reason |", "|---|---|---|---|---|"]
    for expires, waiver, entry in items[:100]:
        state = " (expired)" if expires < today else ""
        where = comment.code(waiver.path) + (f" {comment.code(waiver.resource)}" if waiver.resource else "")
        lines.append(f"| {expires}{state} | {comment.code(waiver.rule)} | {where} | {comment.plain(entry['owner'], 80)} | {comment.plain(entry['reason'], 200)} |")
    if len(items) > 100:
        lines.append(f"\n{len(items) - 100} more are not shown.")
    return "\n".join(lines)


def remind(items, repo):
    """Keep one open issue in step with what is due. Returns what was done."""
    jq = f'.[] | select(.user.login == "github-actions[bot]" and .title == "{ISSUE_TITLE}" and (has("pull_request") | not)) | .number'
    numbers = comment.gh("--paginate", f"repos/{repo}/issues?state=open&per_page=100", "--jq", jq).split()
    if items:
        payload = json.dumps({"title": ISSUE_TITLE, "body": issue_body(items)})
        if numbers:
            comment.gh("-X", "PATCH", f"repos/{repo}/issues/{numbers[0]}", "--input", "-", body=payload)
            return "updated"
        comment.gh("-X", "POST", f"repos/{repo}/issues", "--input", "-", body=payload)
        return "opened"
    if numbers:
        comment.gh("-X", "PATCH", f"repos/{repo}/issues/{numbers[0]}", "--input", "-", body=json.dumps({"state": "closed"}))
        return "closed"
    return "nothing due"


# --- command line --------------------------------------------------------------------


def annotate(level, text):
    """Escaped so text from a file cannot start a second workflow command."""
    print(f"::{level}::" + text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("inventory", "check", "remind"))
    parser.add_argument("root")
    parser.add_argument("--base")
    parser.add_argument("--pr", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "inventory":
            listed = [{k: v for k, v in w._asdict().items() if v} for w in sorted(inventory(args.root))]
            print("# Every scanner skip needs an entry. See platform-guardrails, Expiring waivers.")
            print(yaml.safe_dump({"waivers": [], "grandfathered": listed}, sort_keys=False, width=1000), end="")
            return 0
        if args.command == "remind":
            print("issue:", remind(due(args.root), os.environ["GITHUB_REPOSITORY"]))
            return 0
        errors, warnings = check(args.root, args.base, args.pr)
    except Invalid as error:
        annotate("error", str(error))
        return 1
    for text in warnings:
        annotate("warning", text)
    for text in errors:
        annotate("error", text)
    print(f"Waivers: {len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
