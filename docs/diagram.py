"""Render docs/architecture.png.

Needs rsvg-convert (librsvg) and the icon set from: pip install diagrams

    python3 docs/diagram.py
"""
import base64
import pathlib
import subprocess

import diagrams

DOCS = pathlib.Path(__file__).resolve().parent
ICONS = pathlib.Path(diagrams.__file__).resolve().parent.parent / "resources"
BLUE, ORANGE, INK, MUTED = "#1f6feb", "#c2630a", "#1f2937", "#4b5563"
W, H = 1560, 1010
out = []


def icon(path, cx, cy, size=84):
    data = base64.b64encode(path.read_bytes()).decode()
    out.append(f'<image x="{cx - size / 2}" y="{cy - size / 2}" width="{size}" height="{size}" href="data:image/png;base64,{data}"/>')


def text(x, y, lines, anchor="middle", color=INK):
    for n, line in enumerate(lines):
        style = 'font-size="21" font-weight="bold"' if n == 0 else 'font-size="18"'
        out.append(f'<text x="{x}" y="{y + n * 25}" text-anchor="{anchor}" fill="{color if n == 0 else MUTED}" {style}>{line}</text>')


def lane(y, h, title, color, fill):
    out.append(f'<rect x="250" y="{y}" width="1000" height="{h}" rx="16" fill="{fill}" stroke="{color}" stroke-width="2.5"/>')
    out.append(f'<text x="276" y="{y + 38}" font-size="24" font-weight="bold" fill="{color}">{title}</text>')


def arrow(points, color, dashed=False, both=False):
    name = "blue" if color == BLUE else "orange"
    path = " ".join(f"{x},{y}" for x, y in points)
    extra = ' stroke-dasharray="9 7"' if dashed else ""
    extra += f' marker-start="url(#{name})"' if both else ""
    out.append(f'<polyline points="{path}" fill="none" stroke="{color}" stroke-width="3"{extra} marker-end="url(#{name})"/>')


github, actions = ICONS / "onprem/vcs/github.png", ICONS / "onprem/ci/github-actions.png"
trivy, python = ICONS / "onprem/security/trivy.png", ICONS / "programming/language/python.png"

lane(30, 430, "Decides what merges", BLUE, "#eff6ff")
lane(500, 270, "Explains the findings, and cannot block or merge", ORANGE, "#fff7ed")

# Pull request and main
icon(github, 110, 265, 100)
text(110, 348, ["Pull request"])
icon(github, 1430, 265, 100)
text(1430, 348, ["main"])

# Checks that decide
rows = [
    (135, trivy, ["Scanners", "gitleaks, Checkov, Trivy, TFLint", "Semgrep (SAST), ZAP (DAST)"]),
    (265, DOCS / "icons/opa.png", ["Policy as code", "OPA rules on the source and the plan"]),
    (395, python, ["Waivers", "every skip has an owner and a date"]),
]
for y, image, label in rows:
    icon(image, 400, y, 76)
    text(458, y - 3, label, "start")
    arrow([(178, 265), (215, 265), (215, y), (350, y)] if y != 265 else [(178, 265), (350, 265)], BLUE)
    arrow([(790, y), (880, y), (880, 265), (985, 265)] if y != 265 else [(790, 265), (985, 265)], BLUE)
icon(actions, 1060, 265, 96)
text(1060, 345, ["gate", "the one required check"])
arrow([(1125, 265), (1365, 265)], BLUE)
text(1305, 248, ["green"], color=BLUE)

# Jobs that explain
steps = [
    (370, python, ["1. collect", "redacts and caps", "no credentials"]),
    (620, actions, ["2. explain", "AWS role that can", "call one model"]),
    (870, trivy, ["3. verify", "rescans each patch", "no credentials"]),
    (1120, actions, ["4. comment", "can write a comment", "no AWS access"]),
]
for n, (x, image, label) in enumerate(steps):
    icon(image, x, 610, 80)
    text(x, 685, label)
    if n:
        arrow([(steps[n - 1][0] + 52, 610), (x - 54, 610)], ORANGE)
arrow([(85, 372), (85, 610), (318, 610)], ORANGE)
arrow([(620, 752), (620, 832)], ORANGE, dashed=True, both=True)
icon(ICONS / "aws/ml/bedrock.png", 620, 882, 80)
text(675, 878, ["Claude Haiku 4.5", "on Amazon Bedrock"], "start")
arrow([(1120, 752), (1120, 970), (45, 970), (45, 372)], ORANGE, dashed=True)
text(1100, 958, ["one comment, updated on each push"], "end", ORANGE)

marker = "".join(
    f'<marker id="{name}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{color}"/></marker>'
    for name, color in (("blue", BLUE), ("orange", ORANGE))
)
svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="Helvetica, Arial, sans-serif"><defs>{marker}</defs><rect width="{W}" height="{H}" fill="#fff"/>{"".join(out)}</svg>'
subprocess.run(["rsvg-convert", "--width", str(W), "--output", str(DOCS / "architecture.png")], input=svg.encode(), check=True)
