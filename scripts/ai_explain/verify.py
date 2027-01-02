"""Job 3. Try each proposed patch on a scratch copy and scan it again. No credentials.

A patch can only change the block its finding points at, and add resources after it. One
that breaks these rules is dropped. One that applies is labelled by what the scanners say:
"rescanned clean" when every finding it is for is gone and nothing new appeared, else
"unverified".
"""
import difflib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import common

# Ways to silence a scanner or a policy rule instead of fixing the code.
SUPPRESSION = re.compile(
    r"checkov:|bridgecrew:|cortex:|trivy:|tfsec:|tflint-ignore|nosec|lz-lab|off-by-design|ignore_changes",
    re.IGNORECASE,
)
# Things a fix for a finding never needs, and that reach outside the resource.
REACHES_OUT = re.compile(r"\b(?:provisioner|local-exec|remote-exec|connection)\b|\b(?:file|templatefile|external|http)\s*\(|^\s*source\s*=", re.MULTILINE)
DISABLED = re.compile(r"^\s*(?:count|for_each)\s*=", re.MULTILINE)

# A made-up value satisfies a scanner without fixing anything, so it is never offered.
PLACEHOLDER = re.compile(
    r"""(?ix)"[^"\n]*(?:\byour[\s_-]|change[\s_-]?me|replace[\s_-]?(?:me|this|with)|placeholder|\btodo\b|\bfixme\b
        |<[a-z][\w\s-]*>|x{4,}|example\.(?:com|org|net)|123456789012|\b0{12}\b
        |\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d)[^"\n]*\"""",
)
RANGES = re.compile(r'\b\w*(?:cidr|source_ranges|ip_range)\w*\s*=\s*(\[[^\]]*\]|"[^"\n]*")')


def bad_range(text):
    """True if an address range written as a literal would not be accepted."""
    for value in RANGES.findall(text):
        for literal in re.findall(r'"([^"]*)"', value):
            if "${" in literal:
                continue
            try:
                ipaddress.ip_network(literal)
            except ValueError:
                return True
            if "/" not in literal:
                return True
    return False


class Rejected(Exception):
    pass


def patched_text(text, finding, entry):
    """The whole file with the patch applied, or Rejected."""
    span = common.find_block(text, finding["resource"]) or common.find_block(text, line=finding["line"])
    if not span:
        raise Rejected("no block to change")
    lines = text.splitlines()
    first, last = span
    original = "\n".join(lines[first - 1:last])
    block, added = original, entry["new_resources"].strip()
    if not entry["edits"] and not added:
        raise Rejected("no change proposed")
    for edit in entry["edits"]:
        if not edit["old_text"] or block.count(edit["old_text"]) != 1:
            raise Rejected("text to replace was not found once")
        block = block.replace(edit["old_text"], edit["new_text"])

    header = original.splitlines()[0]
    parsed = common.blocks(block)
    if block.splitlines()[:1] != [header] or len(parsed) != 1 or parsed[0][2] != len(block.splitlines()):
        raise Rejected("the patch does not keep the block whole")
    provider = common.address(header).split("_")[0]
    extra = common.blocks(added)
    inside = {n for _, start, end in extra for n in range(start, end + 1)}
    if any(line.strip() for n, line in enumerate(added.splitlines(), 1) if n not in inside):
        raise Rejected("only whole resource blocks can be added")
    if any(not h.startswith('resource "') or common.address(h).split("_")[0] != provider for h, _, _ in extra):
        raise Rejected("only resources of the same provider can be added")

    old_lines = set(original.splitlines())
    new = "\n".join([line for line in block.splitlines() if line not in old_lines] + added.splitlines())
    if common.REDACTED in new or SUPPRESSION.search(new) or REACHES_OUT.search(new) or DISABLED.search(new):
        raise Rejected("the patch contains something that is not allowed")
    if PLACEHOLDER.search(new) or bad_range(new):
        raise Rejected("the patch needs a real value from the engineer")
    result = lines[:first - 1] + block.splitlines() + (["", *added.splitlines()] if added else []) + lines[last:]
    return "\n".join(result) + "\n"


def try_patch(root, group, entry, options, before):
    """(diff, clean). The findings in a group all point at the same block."""
    finding = group[0]
    path = Path(root, finding["file"])
    if not path.resolve().is_relative_to(Path(root).resolve()) or not path.is_file():
        raise Rejected("file is outside the scanned directory")
    text = path.read_text()
    with tempfile.TemporaryDirectory() as scratch:
        # The whole checkout, so that modules outside the scanned directory still resolve.
        shutil.copytree(".", Path(scratch, "src"), ignore=shutil.ignore_patterns(".terraform", ".git", ".guardrails-src"), symlinks=True)
        copy = Path(scratch, "src", root)
        target = copy / finding["file"]
        target.write_text(patched_text(text, finding, entry))
        if subprocess.run(["terraform", "fmt", "-no-color", str(target)], capture_output=True, timeout=60).returncode:
            raise Rejected("the patched file is not valid HCL")
        result = target.read_text()
        # Checked after formatting, when a block that an edit closed early shows as two.
        names = [header for header, _, _ in common.blocks(text)]
        wanted = names + [header for header, _, _ in common.blocks(entry["new_resources"].strip())]
        if sorted(header for header, _, _ in common.blocks(result)) != sorted(wanted):
            raise Rejected("the patch adds or removes a block")
        name = str(Path(root, finding["file"]))
        diff = "".join(difflib.unified_diff(text.splitlines(True), result.splitlines(True), f"a/{name}", f"b/{name}"))
        if not diff:
            raise Rejected("no change proposed")
        try:
            after = {common.key(f) for f in common.scan(copy, options, common.tools_for(options))}
        except common.ScanError:
            return diff, False
    return diff, after <= before and not any(common.key(f) in after for f in group)


def verify(root, collected, answer, options):
    findings = {f["id"]: f for f in collected["findings"]}
    order = list(findings)
    chosen = sorted(({**e, "ids": sorted(e["ids"], key=order.index)} for e in answer["explanations"]), key=lambda e: order.index(e["ids"][0]))
    before = {common.key(f) for f in common.scan(root, options, common.tools_for(options))} if chosen else set()

    def one(entry):
        out = {"ids": entry["ids"], **{f: entry[f] for f in ("summary", "risk", "fix")}, "diff": "", "patch": "none", "why": ""}
        try:
            diff, clean = try_patch(root, [findings[i] for i in entry["ids"]], entry, options, before)
            out.update(diff=common.redact(diff), patch="rescanned clean" if clean else "unverified")
            # A secret next to the change would leave the diff with a hole in it.
            if out["diff"] != diff:
                out.update(diff="", patch="none", why="the diff would show a redacted value")
        except Rejected as reason:
            out["why"] = str(reason)
        return out

    with ThreadPoolExecutor(4) as pool:
        return {"status": answer["status"], "reason": answer["reason"], "results": list(pool.map(one, chosen))}


if __name__ == "__main__":
    collected, answer = (json.loads(Path(p).read_text()) for p in sys.argv[1:3])
    result = verify(os.environ["TERRAFORM_DIR"], collected, answer, common.options_from_env(os.environ))
    Path(sys.argv[3]).write_text(json.dumps(result, indent=1))
    for item in result["results"]:
        print(*item["ids"], item["patch"], item["why"])
