"""Job 1. Run the scanners and write redacted, capped findings. No credentials.

Only the finding and the resource block it points at leave this job. Pull request
titles, descriptions and comments are never read.
"""
import json
import os
import sys
from pathlib import Path

import common


def attach_code(finding, root):
    path = Path(root, finding["file"])
    if not finding["file"] or not path.is_file() or not path.resolve().is_relative_to(Path(root).resolve()):
        return finding
    text = path.read_text()
    block = common.find_block(text, finding["resource"]) or common.find_block(text, line=finding["line"])
    if block:
        first, last = block
        code = "\n".join(text.splitlines()[first - 1:last])
        # Too large is left out whole. Half a block would invite a wrong patch.
        if len(code) <= common.MAX_BLOCK_CHARS:
            finding.update(line=first, code=code)
    return finding


def collect(root, options, limit=common.MAX_FINDINGS):
    findings = common.scan(root, options, common.tools_for(options))
    kept = [attach_code(f, root) for f in findings[:limit]]
    for number, finding in enumerate(kept, 1):
        finding["id"] = f"F{number}"
    return {"total": len(findings), "findings": common.redact(kept)}


if __name__ == "__main__":
    limit = min(int(os.environ.get("MAX_FINDINGS") or common.MAX_FINDINGS), 25)
    result = collect(os.environ["TERRAFORM_DIR"], common.options_from_env(os.environ), limit)
    Path(sys.argv[1]).write_text(json.dumps(result, indent=1))
    print(f"{result['total']} findings, {len(result['findings'])} kept")
