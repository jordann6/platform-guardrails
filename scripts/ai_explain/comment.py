"""Job 4. Create or update one pull request comment. No cloud access, no pull request code.

Both inputs are untrusted: one comes from the scanned code, the other from the model. All of
it is shown as plain text, with links and mentions taken out.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import common


def marker(root):
    """Hidden first line that finds our comment again. One comment per scanned directory."""
    return f"<!-- platform-guardrails:ai-explain:{re.sub(r'[^A-Za-z0-9_/-]', '-', root)} -->"


MAX_COMMENT = 60000


def plain(text, limit=600):
    text = common.redact(" ".join(str(text).split()))[:limit]
    text = re.sub(r"(?i)\b(?:https?|ftp|javascript|data):\S+|\bwww\.\S+", "(link removed)", text)
    text = re.sub(r"([\\`*_\[\]()!|#~])", r"\\\1", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("@", "@\u200b")


def code(text):
    """Inline code. Backticks cannot be escaped there, so they are removed."""
    return "`" + re.sub(r"[`|\s]+", " ", str(text))[:200] + "`"


def place(finding, root):
    if not finding["file"]:
        return "whole repo"
    return code(f"{root}/{finding['file']}" + (f":{finding['line']}" if finding["line"] else ""))


def render(collected, verified, root):
    findings, total = collected["findings"], collected["total"]
    lines = [marker(root), f"### Scanner findings explained: {code(root)}", ""]
    if not findings:
        return "\n".join(lines + ["No findings in the latest commit."])
    known = {f["id"]: f for f in findings}
    results = [r for r in verified["results"] if r["ids"] and set(r["ids"]) <= set(known)]
    if not results:
        lines += [f"No explanations this time ({plain(verified['reason'] or verified['status'], 80)}). The findings are listed below.", ""]
    lines += ["| | Rule | Where | Finding |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {code(f['id'])} | {code(f['rule'])} | {place(f, root)} | {plain(f['message'], 200)} |")
    if total > len(findings):
        lines += ["", f"{total - len(findings)} more findings are not shown."]

    for item in results:
        first = known[item["ids"][0]]
        names = ", ".join(f"{code(i)} {code(known[i]['rule'])}" for i in item["ids"])
        section = ["", f"#### {names} on {code(first['resource'] or first['file'] or 'the whole repo')}", "", plain(item["summary"]), "",
                   f"**Risk:** {plain(item['risk'])}", "", f"**Fix:** {plain(item['fix'])}"]
        diff = item["diff"]
        if diff and len(diff) < 8000:
            fence = "`" * max(3, 1 + max(map(len, re.findall("`+", diff)), default=0))
            label = "rescanned clean" if item["patch"] == "rescanned clean" else "unverified"
            section += ["", f"<details><summary>Suggested patch ({label})</summary>", "", fence + "diff", diff.rstrip("\n"), fence, "", "</details>"]
        if len("\n".join(lines + section)) > MAX_COMMENT:
            lines += ["", "The rest is left out because the comment is too long."]
            break
        lines += section
    return "\n".join(lines + ["", "---", "Written by an AI model. It is advice only: the scanners decide whether this can merge. "
                              "\"Rescanned clean\" means the findings it is for are gone and no new one appeared, not that the change is right for this system."])


def gh(*args, body=None):
    run = subprocess.run(["gh", "api", *args], input=body, capture_output=True, text=True, check=True)
    return run.stdout


def post(body, root, repo, number, has_findings):
    """Update our comment, or create it. Returns what was done."""
    jq = f'.[] | select(.user.login == "github-actions[bot]" and (.body | startswith("{marker(root)}"))) | .id'
    ids = gh("--paginate", f"repos/{repo}/issues/{number}/comments?per_page=100", "--jq", jq).split()
    payload = json.dumps({"body": body})
    if ids:
        gh("-X", "PATCH", f"repos/{repo}/issues/comments/{ids[0]}", "--input", "-", body=payload)
        return "updated"
    if not has_findings:
        return "nothing to say"
    gh("-X", "POST", f"repos/{repo}/issues/{number}/comments", "--input", "-", body=payload)
    return "created"


def load(path, default):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return default


if __name__ == "__main__":
    collected = json.loads(Path(sys.argv[1]).read_text())
    # A failed explain or verify job leaves no file. The findings are still worth showing.
    verified = load(sys.argv[2], {"status": "unavailable", "reason": "a job did not finish", "results": []})
    root = os.environ["TERRAFORM_DIR"]
    body = render(collected, verified, root)
    print("comment:", post(body, root, os.environ["GITHUB_REPOSITORY"], int(os.environ["PR_NUMBER"]), bool(collected["findings"])))
