#!/usr/bin/env python3
"""Start an app on this machine, attack it with OWASP ZAP, and decide whether that blocks.

Settings come from the environment, see dast.yml. Exits 1 on a blocking alert when ENFORCE
is true. Exits 1 either way when the scan did not really happen: the app never became
healthy or died under the scan, ZAP failed, or it never got a successful response.
"""
import contextlib
import json
import os
import platform
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8"
RISK = {"Informational": 0, "Low": 1, "Medium": 2, "High": 3}
RULES = ".zap-rules.tsv"
LOCAL = {"localhost", "127.0.0.1"}
OUT = "zap-report"


class Failed(Exception):
    pass


def escape(text):
    """Text from a scanned app must not be able to start a workflow command."""
    return str(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def local_url(name, value):
    """The API scan sends real attacks, so it may only ever reach this machine."""
    url = urllib.parse.urlsplit(value)
    if url.scheme not in ("http", "https") or url.hostname not in LOCAL or url.username is not None:
        raise Failed(f"{name} must be an http address on localhost or 127.0.0.1, got {value!r}")
    return value


def ignored_rules(path):
    """{rule ID: comment} from .zap-rules.tsv. Each line is ID, IGNORE and a comment."""
    rules = {}
    if not path.is_file():
        return rules
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0].isdigit() or parts[1] != "IGNORE":
            raise Failed(f"{path.name}: each line is a rule ID, IGNORE and a comment, split by tabs: {line!r}")
        rules[parts[0]] = parts[2]
    return rules


def prepared_spec(path, target):
    """The spec with every server replaced by the target, so it cannot point elsewhere."""
    try:
        spec = yaml.safe_load(Path(path).read_text())
    except (OSError, ValueError, yaml.YAMLError) as error:
        raise Failed(f"{path} cannot be read ({type(error).__name__})") from None
    if not isinstance(spec, dict) or not str(spec.get("openapi", "")).startswith("3") or not spec.get("paths"):
        raise Failed(f"{path} is not an OpenAPI 3 document with paths")

    def clean(node):
        if isinstance(node, dict):
            if isinstance(node.get("$ref"), str) and not node["$ref"].startswith("#"):
                raise Failed(f"{path}: only references inside the file are supported, got {node['$ref']!r}")
            return {key: clean(value) for key, value in node.items() if key != "servers"}
        return [clean(item) for item in node] if isinstance(node, list) else node

    return {**clean(spec), "servers": [{"url": target}]}


def healthy(url):
    with contextlib.suppress(OSError, urllib.error.URLError):
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status == 200
    return False


@contextlib.contextmanager
def app(start, stop, health, timeout, spec):
    """Run the app for the length of the scan, and always stop it.

    start may generate the spec after the app is up, so writing it is the last step to wait for.
    """
    if healthy(health):
        raise Failed(f"something already answers at {health}, so the scan might not reach this app")
    process = subprocess.Popen(["bash", "-e", "-c", start], start_new_session=True)
    try:
        deadline = time.monotonic() + timeout
        while not healthy(health) or (spec and not Path(spec).is_file()):
            if process.poll() not in (None, 0):
                raise Failed(f"start_command failed with exit code {process.returncode}")
            if process.returncode == 0 and healthy(health):
                raise Failed(f"the app is up but {spec} does not exist")
            if time.monotonic() > deadline:
                raise Failed(f"the app was not healthy at {health} within {timeout} seconds")
            time.sleep(1)
        yield
    finally:
        if stop:
            subprocess.run(["bash", "-c", stop], check=False, timeout=120)  # nosemgrep: dangerous-subprocess-use-audit
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=10)


def scan(target, spec, rules, out):
    """Run ZAP and return its JSON report."""
    # Docker on macOS cannot share the host's network, so local runs use its alias instead.
    linux = platform.system() == "Linux"
    network = ["--network", "host"] if linux else []
    if not linux:
        url = urllib.parse.urlsplit(target)
        target = url._replace(netloc=url.netloc.replace(url.hostname, "host.docker.internal")).geturl()
    out.mkdir(exist_ok=True)
    out.chmod(0o777)  # ZAP runs as another user
    # A rules file must always be there. Without one the API scan uses a reduced policy that
    # skips rules such as reflected XSS and still prints them as PASS.
    # The DOM XSS rule drives a browser for minutes and an API has no pages for it.
    browser = {"40026": "needs a browser, and an API has no pages"} if spec else {}
    lines = [f"{rule}\tIGNORE\t{why}" for rule, why in {**browser, **rules}.items()] + ["0\tINFO\t(selects the full policy)"]
    (out / "rules.tsv").write_text("\n".join(lines) + "\n")
    if spec:
        (out / "openapi.json").write_text(json.dumps({**spec, "servers": [{"url": target}]}))
        command = ["zap-api-scan.py", "-f", "openapi", "-t", "openapi.json"]
    else:
        command = ["zap-baseline.py", "-t", target]
    # -silent: ZAP would otherwise update its rules at start, and the image pin with it.
    command += ["-c", "rules.tsv", "-J", "report.json", "-r", "report.html", "-T", "10", "-z", "-silent"]
    (out / "report.json").unlink(missing_ok=True)
    done = subprocess.run(["docker", "run", "--rm", *network, "-v", f"{out.resolve()}:/zap/wrk", IMAGE, *command], check=False)
    # 1 and 2 mean alerts. What blocks is decided from the report, by risk.
    if done.returncode not in (0, 1, 2):
        raise Failed(f"ZAP did not finish (exit code {done.returncode})")
    try:
        return json.loads((out / "report.json").read_text())
    except (OSError, ValueError) as error:
        raise Failed(f"ZAP left no readable report ({type(error).__name__})") from None


def judge(report, rules, block_risk):
    """(alerts that count, number that block). Each alert is (risk, rule, name, count, example)."""
    try:
        answered = [float(i["statistic"]) for i in report["insights"] if i["key"] == "insight.code.2xx"]
        alerts = [
            (int(a["riskcode"]), a["pluginid"], a["name"], int(a["count"]), a["instances"][0]["method"] + " " + a["instances"][0]["uri"] if a["instances"] else "")
            for site in report["site"] for a in site["alerts"] if a["pluginid"] not in rules
        ]
    except (KeyError, TypeError, ValueError) as error:
        raise Failed(f"ZAP's report does not have the expected fields ({type(error).__name__})") from None
    if not any(answered):
        raise Failed("the app never gave ZAP a successful response, so nothing behind it was tested")
    alerts.sort(key=lambda alert: (-alert[0], alert[1]))
    return alerts, sum(alert[0] >= RISK[block_risk] for alert in alerts)


def show(alerts, blocking, block_risk):
    names = {value: name for name, value in RISK.items()}
    for risk, rule, name, count, example in alerts:
        level = "error" if risk >= RISK[block_risk] else "warning" if risk else "notice"
        print(f"::{level}::ZAP {escape(rule)} ({names[risk]}): {escape(name)}, {count} times, such as {escape(example)[:300]}")
    result = f"DAST: {len(alerts)} alerts, {blocking} at {block_risk} or above"
    print(result)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(result + "\n")


def main(env):
    try:
        enforce, block_risk = env.get("ENFORCE"), env.get("BLOCK_RISK")
        if enforce not in ("true", "false") or block_risk not in ("Low", "Medium", "High"):
            raise Failed(f"enforce must be true or false and block_risk Low, Medium or High, got {enforce!r} and {block_risk!r}")
        target = local_url("target_url", env.get("TARGET_URL", "")).rstrip("/")
        health = local_url("health_url", env.get("HEALTH_URL") or target)
        rules = ignored_rules(Path(RULES))
        with app(env["START_COMMAND"], env.get("STOP_COMMAND"), health, int(env.get("START_TIMEOUT") or 300), env.get("OPENAPI_PATH")):
            spec = prepared_spec(env["OPENAPI_PATH"], target) if env.get("OPENAPI_PATH") else None
            report = scan(target, spec, rules, Path(env.get("OUT") or OUT))
            if not healthy(health):
                raise Failed("the app stopped answering during the scan")
        alerts, blocking = judge(report, rules, block_risk)
    except Failed as error:
        print(f"::error::{escape(error)}")
        return 1
    show(alerts, blocking, block_risk)
    if blocking and enforce == "false":
        print("Report-only, so this does not block.")
    return 1 if blocking and enforce == "true" else 0


if __name__ == "__main__":
    sys.exit(main(dict(os.environ)))
