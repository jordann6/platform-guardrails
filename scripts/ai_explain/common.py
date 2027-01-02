"""Shared pieces of the PR explanation jobs: scanners, HCL blocks and redaction."""
import json
import math
import re
import subprocess
from pathlib import Path

MAX_FINDINGS = 10
MAX_BLOCK_CHARS = 6000
REDACTED = "[REDACTED]"

# --- redaction -----------------------------------------------------------------------

# Shapes that are key material wherever they appear.
TOKEN = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bsk-[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}"
    r"|\beyJ[A-Za-z0-9_-]{20,}[A-Za-z0-9_.-]*"
    r"|(?<=AccountKey=)[^;\"\s]+|(?<=SharedAccessSignature=)[^;\"\s]+"
    r"|(?<=://)[^/\s:@\"]+:[^/\s@\"]+(?=@)",
    re.DOTALL,
)
# A name that says it holds a secret, then a quoted or bare value. The bare form catches
# startup scripts and heredocs.
SECRET_ARGUMENT = re.compile(
    r"""(?ix)(["']?[\w.-]*(?:password|passwd|secret|token|private_key|api_?key|access_key
        |credential|connection_string)[\w.-]*\\?["']?[ \t]*[:=][ \t]*)
        (\\"[^"\\]*\\"|"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"',;{}\[\]()]+)""",
)
# Values that are not secrets: references, switches and small numbers.
NOT_SECRET = re.compile(
    r"""(?x)["']{0,2}|"\$\{[^{}"]+\}"|"?(?:true|false|null|optional|required|\d{1,5})"?
        |(?:var|local|data|module|each|self|random_\w+|aws_\w+|azurerm_\w+|google_\w+)\.[\w.\[\]*-]+""",
)
# Long runs that could be keys: mixed case with digits, judged by entropy, or plain hex.
LONG_RUN = re.compile(r"[A-Za-z0-9+/_=-]{24,}")


def entropy(text):
    return -sum(p * math.log2(p) for p in (text.count(c) / len(text) for c in set(text)))


def _long_run(match):
    run = match.group(0)
    mixed = all(re.search(kind, run) for kind in (r"\d", "[a-z]", "[A-Z]"))
    return REDACTED if (mixed and entropy(run) > 3.5) or re.search(r"[0-9a-f]{32}", run) else run


def _secret_argument(match):
    name, value = match.groups()
    return match.group(0) if NOT_SECRET.fullmatch(value) else f'{name}"{REDACTED}"'


def redact(obj):
    """Redact strings in any JSON structure. It prefers hiding too much over too little."""
    if isinstance(obj, dict):
        return {key: redact(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [redact(value) for value in obj]
    if isinstance(obj, str):
        return LONG_RUN.sub(_long_run, SECRET_ARGUMENT.sub(_secret_argument, TOKEN.sub(REDACTED, obj)))
    return obj


# --- HCL blocks ----------------------------------------------------------------------

HEREDOC = re.compile(r"<<-?\s*\"?(\w+)\"?\s*$")


def blocks(text):
    """Top-level blocks as (header, first line, last line), lines counted from 1.

    Relies on terraform fmt layout: a block starts at column 0 and ends at a lone "}".
    A file that is not formatted yields no blocks, so it gets no patch.
    """
    found, header, start, heredoc = [], None, 0, None
    for number, line in enumerate(text.splitlines(), 1):
        if heredoc:
            heredoc = None if line.strip() == heredoc else heredoc
            continue
        if header is None:
            if re.match(r"[a-z_]+\b.*\{\s*$", line):
                header, start = line.rstrip().rstrip("{").strip(), number
            elif re.match(r"[a-z_]+\b.*\{.*\}\s*$", line):
                found.append((line.split("{")[0].strip(), number, number))
        elif line.rstrip() == "}":
            found.append((header, start, number))
            header = None
        match = HEREDOC.search(line)
        if match and header is not None:
            heredoc = match.group(1)
    return found


def address(header):
    """resource "a" "b" -> a.b, data "a" "b" -> data.a.b, module "m" -> module.m"""
    kind, *labels = re.findall(r"[\w-]+", header)
    return ".".join(labels if kind == "resource" else [kind, *labels])


def find_block(text, resource="", line=0):
    for header, first, last in blocks(text):
        if (resource and address(header) == resource) or (not resource and first <= line <= last):
            return first, last
    return None


# --- scanners ------------------------------------------------------------------------


class ScanError(Exception):
    pass


def _json(tool, args, good_codes):
    run = subprocess.run(args, capture_output=True, text=True, timeout=300)  # nosemgrep: dangerous-subprocess-use-audit
    try:
        if run.returncode not in good_codes:
            raise ValueError(f"exit code {run.returncode}")
        return json.loads(run.stdout)
    except ValueError as error:
        raise ScanError(f"{tool} did not produce a report ({error})") from None


def scan_checkov(root, options):
    args = ["checkov", "--directory", str(root), "--framework", "terraform", "--quiet", "--compact", "-o", "json"]
    if options.get("checkov_baseline"):
        args += ["--baseline", options["checkov_baseline"]]
    report = _json("checkov", args, {0, 1})
    for part in report if isinstance(report, list) else [report]:
        for check in part.get("results", {}).get("failed_checks", []):
            first, last = check.get("file_line_range") or (0, 0)
            yield {
                "tool": "checkov", "rule": check["check_id"], "severity": check.get("severity") or "",
                "message": check.get("check_name") or "", "file": check["file_path"].lstrip("/"),
                "line": first, "resource": check.get("resource") or "",
            }


def scan_trivy(root, options):
    args = ["trivy", "config", "--quiet", "--severity", options.get("trivy_severity") or "CRITICAL,HIGH", "--format", "json", str(root)]
    for result in _json("trivy", args, {0}).get("Results") or []:
        for item in result.get("Misconfigurations") or []:
            if item.get("Status", "FAIL") != "FAIL":
                continue
            cause = item.get("CauseMetadata") or {}
            yield {
                "tool": "trivy", "rule": item["ID"], "severity": item.get("Severity", ""),
                "message": " ".join(filter(None, (item.get("Title"), item.get("Message"), item.get("Resolution")))),
                "file": result["Target"], "line": cause.get("StartLine", 0),
                "resource": cause.get("Resource") or "",
            }


def scan_policy(root, options):
    files = [str(f) for f in sorted(Path(root).rglob("*.tf")) if ".terraform" not in f.parts]
    if not files:
        return
    args = ["conftest", "test", "--parser", "hcl2", "--combine", "-o", "json"]
    for folder in options["policies"]:
        args += ["--policy", str(folder)]
    for report in _json("conftest", args + files, {0, 1}):
        for failure in report.get("failures") or []:
            rule, _, message = failure["msg"].partition("] ")
            where = re.match(r"(\S+\.tf): ((?:data\.|module\.)?[\w.-]+?)[\s:]", message)
            path = Path(where.group(1)) if where else None
            yield {
                "tool": "policy", "rule": rule.lstrip("["), "severity": "",
                "message": message.replace(str(root) + "/", ""),
                "file": str(path.relative_to(root)) if path else "", "line": 0,
                "resource": where.group(2) if where else "",
            }


SCANNERS = {"policy": scan_policy, "trivy": scan_trivy, "checkov": scan_checkov}


def scan(root, options, tools=tuple(SCANNERS)):
    """Every finding, each (tool, rule, file, resource) once, in a stable order."""
    root, order = Path(root), list(SCANNERS)
    unique = {}
    for tool in tools:
        for finding in SCANNERS[tool](root, options):
            unique.setdefault(key(finding), finding)
    rank = {"CRITICAL": 0, "HIGH": 1}
    # Missing tags come last, so they cannot push an open port past the cap.
    return sorted(unique.values(), key=lambda f: (
        f["rule"].startswith(("TAG-", "FIN-")), order.index(f["tool"]), rank.get(f["severity"], 2), f["file"], f["line"], f["rule"],
    ))


def key(finding):
    # No line number: a patch moves lines, and the same problem must still match.
    return finding["tool"], finding["rule"], finding["file"], finding["resource"]


def options_from_env(env):
    policies = [folder for folder in env.get("POLICY_DIRS", "").split(":") if folder and Path(folder).is_dir()]
    return {
        "checkov_baseline": env.get("CHECKOV_BASELINE", ""),
        "trivy_severity": env.get("TRIVY_SEVERITY", ""),
        "policies": policies,
        "skip_policy": env.get("SKIP_POLICY") == "true",
    }


def tools_for(options):
    return tuple(t for t in SCANNERS if not (t == "policy" and options["skip_policy"]))
