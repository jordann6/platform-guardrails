#!/usr/bin/env python3
"""Build one Semgrep rule file for the languages a repo uses, security rules only.

    sast_rules.py ROOT RULES_DIR OUT

RULES_DIR is a checkout of semgrep/semgrep-rules. Most of its rules are about style,
translation or performance, and they would bury the findings this gate is for. Exits 1 when
ROOT has no source in a supported language, or when a language yields no rules.
"""
import os
import sys
from pathlib import Path

import yaml

# TypeScript is checked with the JavaScript rules too: most of them target both.
LANGUAGES = {
    "python": ({".py"}, ("python",)),
    "javascript": ({".js", ".jsx", ".mjs", ".cjs"}, ("javascript",)),
    "typescript": ({".ts", ".tsx", ".mts", ".cts"}, ("javascript", "typescript")),
    "csharp": ({".cs"}, ("csharp",)),
    "go": ({".go"}, ("go",)),
}
# Rules for templates and other text are left out, so what is scanned is exactly EXTENSIONS,
# which is also where waivers.py looks for suppressions.
RULE_LANGUAGES = {"python", "py", "javascript", "js", "typescript", "ts", "csharp", "c#", "go", "golang"}
EXTENSIONS = set().union(*(extensions for extensions, _ in LANGUAGES.values()))
# The checkouts sast.yml makes inside the workspace, and folders that are never our code.
IGNORED_DIRS = {".git", ".guardrails-src", ".semgrep-rules", ".terraform", "node_modules", ".venv", "venv"}


def extensions_in(root):
    found = set()
    for _, folders, files in os.walk(root):
        folders[:] = [f for f in folders if f not in IGNORED_DIRS]
        found |= {Path(name).suffix for name in files}
    return found


def security_rules(rules_dir, folder):
    """Rules under their registry ID. Short IDs repeat across folders, so they would clash."""
    for file in sorted(Path(rules_dir, folder).rglob("*.y*ml")):
        if ".test." in file.name:
            continue
        data = yaml.load(file.read_text(), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        for rule in (data or {}).get("rules", []):
            languages = {str(name).lower() for name in rule.get("languages", [])}
            if rule.get("metadata", {}).get("category") == "security" and languages & RULE_LANGUAGES:
                yield {**rule, "id": ".".join((*file.relative_to(rules_dir).with_suffix("").parts, rule["id"]))}


def main(root, rules_dir, out):
    present = extensions_in(root)
    languages = [name for name, (extensions, _) in LANGUAGES.items() if extensions & present]
    if not languages:
        print("::error::No Python, JavaScript, TypeScript, C# or Go source found, so there is nothing for SAST to scan. Remove the sast job from this repo.")
        return 1
    rules = {}
    for folder in dict.fromkeys(f for name in languages for f in LANGUAGES[name][1]):
        before = len(rules)
        for rule in security_rules(rules_dir, folder):
            if rule["id"] in rules:
                print(f"::error::Two rules are called {rule['id']}.")
                return 1
            rules[rule["id"]] = rule
        if len(rules) == before:
            print(f"::error::No security rules found for {folder}. The rules checkout is broken.")
            return 1
    Path(out).write_text(yaml.safe_dump({"rules": list(rules.values())}, sort_keys=False))
    print(f"SAST rules: {len(rules)} for {', '.join(languages)}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
