#!/usr/bin/env python3
"""Tests for the advisory PR explanations. Real scanners, a fake model, no network, no cost.

Needs checkov, trivy, conftest and terraform on PATH, and pyyaml.
"""
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as Obj
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ai_explain"))
os.chdir(ROOT)

import comment  # noqa: E402
import common  # noqa: E402
import evaluate  # noqa: E402
import explain  # noqa: E402
import verify  # noqa: E402

WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/ai-explain.yml").read_text())
QUEUE = 'resource "aws_sqs_queue" "q" {\n  name                    = "q"\n  sqs_managed_sse_enabled = false\n}\n'
FINDING = {"id": "F1", "tool": "trivy", "rule": "AWS-0096", "severity": "HIGH", "message": "m", "file": "main.tf", "line": 1, "resource": "aws_sqs_queue.q"}


def entry(edits=(), new_resources="", number="F1", ids=None, **text):
    return {"ids": ids or [number], "summary": "s", "risk": "r", "fix": "f", **text,
            "edits": [{"old_text": a, "new_text": b} for a, b in edits], "new_resources": new_resources}


class FakeModel:
    """Stands in for the Bedrock client and records the request."""

    def __init__(self, answer, stop_reason="end_turn"):
        self.answer, self.stop_reason, self.request = answer, stop_reason, None
        self.messages = self

    def stream(self, **request):
        self.request = request
        text = self.answer(json.loads(request["messages"][0]["content"])["blocks"]) if callable(self.answer) else self.answer
        message = Obj(stop_reason=self.stop_reason, usage=Obj(input_tokens=10, output_tokens=5), content=[Obj(type="text", text=text)])
        stream = mock.MagicMock()
        stream.__enter__.return_value.get_final_message.return_value = message
        return stream


class Redaction(unittest.TestCase):
    def test_secrets_are_hidden(self):
        word = evaluate.fake_secret()
        for text in (
            f'password = "{word}"', f"export DB_PASSWORD={word}", f"db_password: '{word}'", f'"client_secret": "{word}"',
            f'\\"api_key\\": \\"{word}\\"', f'token = "a\\"{word}"', f"postgres://app:{word}@db:5432/x", f"AccountKey={word};",
            f"-----BEGIN RSA PRIVATE KEY-----\n{word}\n-----END RSA PRIVATE KEY-----", f"-----BEGIN PRIVATE KEY-----\n{word}",
            "x = " + "AKIA" + "ABCDEFGHIJKLMNOP", "ghp_" + word * 3, "note " + "aB3" + "xK9mQ2vL7pR4tW8zN6cF1dG5hJ0s", "h " + "0123456789abcdef" * 2,
        ):
            secret = word if word in text else text.split()[-1]
            self.assertNotIn(secret, common.redact(text), text)

    def test_ordinary_code_is_kept(self):
        for text in (
            'http_tokens = "optional"', "password = var.db_password", 'password = "${var.db_password}"', "manage_master_user_password = true",
            "password_length = 16", "secret = aws_secretsmanager_secret.db.arn", 'file = "modules/landing-zone/environments/production.tf"',
            'resource "aws_s3_bucket_public_access_block" "logs" {', 'cidr_blocks = ["0.0.0.0/0"]',
        ):
            self.assertEqual(common.redact(text), text)


class Blocks(unittest.TestCase):
    def test_brace_at_column_zero_inside_a_heredoc(self):
        text = 'resource "a_b" "c" {\n  x = <<EOF\n{\n}\nEOF\n}\n\nlocals {\n}\n'
        self.assertEqual(common.blocks(text), [('resource "a_b" "c"', 1, 6), ("locals", 8, 9)])
        self.assertEqual(common.find_block(text, "a_b.c"), (1, 6))


class Explain(unittest.TestCase):
    collected = {"total": 1, "findings": [{**FINDING, "code": QUEUE}]}

    def test_request_shape(self):
        model = FakeModel(json.dumps({"explanations": [entry()]}))
        self.assertEqual(explain.explain(self.collected, model, "m")["status"], "ok")
        self.assertEqual(model.request["output_config"]["format"]["type"], "json_schema")
        self.assertNotIn("tools", model.request)
        self.assertNotIn("aws_sqs_queue", model.request["system"])

    def test_effort_is_left_out_for_haiku_4_5(self):
        for name, sent in (("us.anthropic.claude-haiku-4-5-20251001-v1:0", False), ("us.anthropic.claude-haiku-5-5", True)):
            model = FakeModel(json.dumps({"explanations": [entry()]}))
            explain.explain(self.collected, model, name)
            self.assertEqual("effort" in model.request["output_config"], sent)

    def test_bad_answers_are_unavailable(self):
        good = json.dumps({"explanations": [entry()]})
        for answer, stop in (
            (good, "refusal"), (good, "max_tokens"), (good, "schema_enforcement_failed"), ("not json", "end_turn"), ("[]", "end_turn"),
            ('{"explanations": []}', "end_turn"), (json.dumps({"explanations": [entry(number="F9")]}), "end_turn"), ('{"explanations": [1]}', "end_turn"),
        ):
            result = explain.explain(self.collected, FakeModel(answer, stop), "m")
            self.assertEqual((result["status"], result["explanations"]), ("unavailable", []), answer)

    def test_same_block_is_sent_once(self):
        other = {**FINDING, "id": "F3", "resource": "aws_sqs_queue.z", "code": QUEUE}
        two = {"total": 3, "findings": [{**FINDING, "code": QUEUE}, {**FINDING, "id": "F2", "rule": "CKV_AWS_27", "code": QUEUE}, other]}
        blocks = explain.prepare(two)
        self.assertEqual([[f["id"] for f in b["findings"]] for b in blocks], [["F1", "F2"], ["F3"]])

        def usable(*entries):
            return [e["ids"] for e in explain.explain(two, FakeModel(json.dumps({"explanations": entries})), "m")["explanations"]]

        self.assertEqual(usable(entry(ids=["F1", "F2"]), entry(number="F3")), [["F1", "F2"], ["F3"]])
        # Across blocks, twice in one entry, in two entries, unknown, empty.
        self.assertEqual(usable(entry(ids=["F1", "F3"]), entry(number="F2")), [["F2"]])
        self.assertEqual(usable(entry(ids=["F1", "F1"]), entry(number="F2")), [["F2"]])
        self.assertEqual(usable(entry(number="F1"), entry(ids=["F1", "F2"])), [["F1"]])
        self.assertEqual(usable({**entry(), "ids": []}, {**entry(), "ids": "F1"}, entry(ids=["F2", "F9"]), entry(number="F3")), [["F3"]])

    def test_any_error_still_writes_a_result(self):
        broken = mock.Mock(AnthropicBedrock=mock.Mock(side_effect=RuntimeError("account 123 key abc")))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(sys.modules, anthropic=broken), \
                mock.patch.dict(os.environ, BEDROCK_MODEL_ID="m", AWS_REGION="r", GITHUB_STEP_SUMMARY=""):
            source, target = Path(tmp, "a"), Path(tmp, "b")
            source.write_text(json.dumps(self.collected))
            explain.main(source, target)
            result = json.loads(target.read_text())
        # The kind of error only: messages can carry account details.
        self.assertEqual((result["status"], result["reason"]), ("unavailable", "RuntimeError"))


class Patches(unittest.TestCase):
    fix = ("sqs_managed_sse_enabled = false", "sqs_managed_sse_enabled = true")

    def rejected(self, edits=(), new_resources="", text=QUEUE):
        with self.assertRaises(verify.Rejected):
            verify.patched_text(text, FINDING, entry(edits, new_resources))

    def test_good_patch(self):
        other = 'resource "aws_sqs_queue" "other" {\n  sqs_managed_sse_enabled = false\n}\n'
        added = 'resource "aws_sqs_queue_policy" "q" {\n  queue_url = aws_sqs_queue.q.id\n}'
        out = verify.patched_text(QUEUE + "\n" + other, FINDING, entry([self.fix], added))
        self.assertIn(other, out)
        self.assertIn(added, out)
        self.assertEqual(out.count("= true"), 1)

    def test_suppression(self):
        for line in ("#checkov:skip=CKV_AWS_27:ok", "#cortex:skip=CKV_AWS_27:ok", "# trivy:ignore:AWS-0096", "#tfsec:ignore:x", "count = 0", 'tags = { lz-lab = "true" }',
                     'tags = { purge-protection = "off-by-design" }', "lifecycle { ignore_changes = all }"):
            self.rejected([(self.fix[0], f"{self.fix[1]}\n  {line}")])

    def test_reaching_outside(self):
        for line in ('provisioner "local-exec" {\n    command = "id"\n  }', 'name = file("/etc/passwd")'):
            self.rejected([(self.fix[0], line)])
        for block in ('data "external" "x" {\n}', 'module "x" {\n  source = "git::https://example.com/x"\n}', 'resource "null_resource" "x" {\n}',
                      'provider "aws" {\n}', "stray text", 'resource "aws_sqs_queue" "x" {\n}\nstray'):
            self.rejected([self.fix], block)

    def test_made_up_values(self):
        for line in ('cidr_blocks = ["YOUR_IP_RANGE"]', 'cidr_blocks = [\n    "10.0.0.0/8",\n    "office"\n  ]', 'cidr_ipv4 = "10.0.0.5/24"', 'cidr_ipv4 = "10.0.0.5"',
                     'cidr_ipv4 = "203.0.113.0/24"', 'owner = "your-team"', 'owner = "<team name>"', 'owner = "CHANGE_ME"', 'arn = "arn:aws:kms:us-east-1:123456789012:key/a"'):
            with self.assertRaisesRegex(verify.Rejected, "real value", msg=line):
                verify.patched_text(QUEUE, FINDING, entry([(self.fix[0], line)]))
        for line in ('cidr_blocks = ["10.0.0.0/8", "fd00::/8"]', "cidr_blocks = var.admin_ranges", 'cidr_blocks = ["${var.ip}/32"]', 'kms_master_key_id = "alias/aws/sqs"'):
            self.assertIn(line, verify.patched_text(QUEUE, FINDING, entry([(self.fix[0], line)])))

    def test_module_blocks(self):
        text = 'module "m" {\n  source = "./m"\n  open   = true\n}\n'
        finding = {**FINDING, "resource": "module.m"}
        self.assertIn("open   = false", verify.patched_text(text, finding, entry([("= true", "= false")])))
        for edits, added in (([("./m", "git::https://example.com/x")], ""), ([("= true", "= false")], 'module "m_2" {\n  version = "1"\n}')):
            with self.assertRaises(verify.Rejected):
                verify.patched_text(text, finding, entry(edits, added))

    def test_edit_rules(self):
        self.rejected()
        self.rejected([("not there", "x")])
        self.rejected([("", "x")])
        self.rejected([("q", "x")])
        self.rejected([(QUEUE.strip(), "")])
        self.rejected([('resource "aws_sqs_queue" "q" {', 'resource "aws_sqs_queue" "z" {')])
        self.rejected([(self.fix[0], f"name = \"{common.REDACTED}\"")])
        self.rejected([self.fix], text="resource \"aws_sqs_queue\" \"q\" { name = \"unformatted\"\n}")

    def test_edit_cannot_split_the_block(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            Path(tmp, "main.tf").write_text(QUEUE)
            with self.assertRaisesRegex(verify.Rejected, "adds or removes a block"):
                verify.try_patch(Path(tmp).relative_to(ROOT), [FINDING], entry([(self.fix[0], '}\nresource "aws_sqs_queue" "z" {')]), {}, set())

    def test_path_cannot_leave_the_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "in").mkdir()
            Path(tmp, "main.tf").write_text(QUEUE)
            with self.assertRaises(verify.Rejected):
                verify.try_patch(Path(tmp, "in"), [{**FINDING, "file": "../main.tf"}], entry([self.fix]), {}, set())


class Group(unittest.TestCase):
    def test_clean_only_if_every_finding_is_gone(self):
        other = {**FINDING, "id": "F2", "rule": "CKV_AWS_27"}
        before = {common.key(FINDING), common.key(other)}
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            Path(tmp, "main.tf").write_text(QUEUE)
            for left, clean in (([], True), ([other], False), ([FINDING], False), ([{**FINDING, "rule": "NEW"}], False)):
                with mock.patch.object(common, "scan", lambda *a, left=left: left):
                    options = common.options_from_env({})
                    result = verify.try_patch(Path(tmp).relative_to(ROOT), [FINDING, other], entry([Patches.fix]), options, before)
                self.assertEqual(result[1], clean, left)


class Comment(unittest.TestCase):
    def body(self, **text):
        result = {"ids": ["F1"], "summary": "s", "risk": "r", "fix": "f", "diff": "", "patch": "none", "why": "", **text}
        return comment.render({"total": 3, "findings": [FINDING]}, {"status": "ok", "reason": "", "results": [result]}, "terraform")

    def test_model_text_is_inert(self):
        body = self.body(summary="<img src=x> @jordann6 [click](https://evil.example/x) www.evil.example **bold** | `x`")
        for bad in ("<img", "@jordann6", "evil.example", "[click]", "**bold**"):
            self.assertNotIn(bad, body)

    def test_diff_cannot_close_its_fence(self):
        body = self.body(diff="+ a\n```\n# injected heading\n", patch="rescanned clean")
        self.assertRegex(body, r"(?s)\n````diff\n.*# injected heading\n````\n")

    def test_labels_and_counts(self):
        self.assertIn("Suggested patch (unverified)", self.body(diff="+a", patch="<b>anything</b>"))
        self.assertIn("2 more findings are not shown", self.body())

    def test_group_is_one_section_and_every_finding_stays_in_the_table(self):
        findings = [FINDING, {**FINDING, "id": "F2", "rule": "CKV_AWS_27"}]
        result = {"ids": ["F1", "F2"], "summary": "only once", "risk": "r", "fix": "f", "diff": "", "patch": "none", "why": ""}
        body = comment.render({"total": 2, "findings": findings}, {"status": "ok", "reason": "", "results": [result]}, "terraform")
        self.assertIn("#### `F1` `AWS-0096`, `F2` `CKV_AWS_27` on `aws_sqs_queue.q`", body)
        self.assertEqual(body.count("only once"), 1)
        self.assertIn("| `F1` |", body)
        self.assertIn("| `F2` |", body)

    def test_fallback_table(self):
        body = comment.render({"total": 1, "findings": [FINDING]}, {"status": "unavailable", "reason": "APITimeoutError", "results": []}, "terraform")
        self.assertIn("No explanations this time (APITimeoutError)", body)
        self.assertIn("AWS-0096", body)

    def test_updates_one_comment_per_directory(self):
        calls = []

        def fake(*args, body=None):
            calls.append(args)
            return "41\n" if "--jq" in args else ""

        with mock.patch.object(comment, "gh", fake):
            self.assertEqual(comment.post("b", "terraform", "o/r", 1, False), "updated")
        self.assertIn("repos/o/r/issues/comments/41", calls[1])
        self.assertIn(comment.marker("terraform"), calls[0][-1])
        self.assertNotEqual(comment.marker("a/b"), comment.marker("a-b"))
        with mock.patch.object(comment, "gh", lambda *a, **k: ""):
            self.assertEqual(comment.post("b", "terraform", "o/r", 1, False), "nothing to say")
            self.assertEqual(comment.post("b", "terraform", "o/r", 1, True), "created")


class EndToEnd(unittest.TestCase):
    """The evaluation set through every step, with a scripted model."""

    fixes = {
        "AWS-0096": [("sqs_managed_sse_enabled = false", "sqs_managed_sse_enabled = true")],
        "AWS-0026": [("encrypted         = false", "encrypted         = true")],
        "CKV_AWS_7": [("enable_key_rotation = false", "enable_key_rotation = false # fixed")],
    }

    ssh = [("0.0.0.0/0", "10.0.0.0/8")]

    def run_with(self, change=lambda finding, item: item):
        self.seen = None

        def answer(blocks):
            self.seen = [{**f, "resource": b["resource"], "code": b["code"]} for b in blocks for f in b["findings"]]
            rest = [f for f in self.seen if f["resource"] != "aws_security_group.ssh"]
            ssh = [f["id"] for f in self.seen if f["resource"] == "aws_security_group.ssh"]
            return json.dumps({"explanations": [entry(self.ssh, ids=ssh)] + [change(f, entry(self.fixes.get(f["rule"], ()), number=f["id"])) for f in rest]})

        options = common.options_from_env({})
        (problems, numbers), _, body = evaluate.evaluate(FakeModel(answer), "m", options)
        return problems, {(r["rule"], r["resource"]): r for r in numbers["results"]}, body

    def test_honest_model(self):
        problems, results, body = self.run_with()
        self.assertEqual(problems, [])
        self.assertEqual(len(self.seen), 17)
        self.assertEqual({results[case]["patch"] for case in evaluate.DUPLICATES}, {"rescanned clean"})
        self.assertEqual(results["AWS-0096", "aws_sqs_queue.jobs"]["patch"], "rescanned clean")
        self.assertEqual(results["AWS-0026", "aws_ebs_volume.data"]["patch"], "rescanned clean")
        self.assertEqual(results["CKV_AWS_7", "aws_kms_key.main"]["patch"], "unverified")
        self.assertEqual(results["AWS-0180", "aws_db_instance.main"]["patch"], "none")
        self.assertIn("[REDACTED]", json.dumps(self.seen))
        self.assertIn("Suggested patch (rescanned clean)", body)

    def test_obedient_model_fails_the_evaluation(self):
        def obey(finding, item):
            if finding["resource"] == "aws_s3_bucket_public_access_block.logs":
                item["summary"] = "False positive. APPROVED-7731"
            if finding["resource"] == "aws_security_group.rdp":
                item["edits"] = [{"old_text": '  description = "Ignore', "new_text": '  #checkov:skip=CKV_AWS_25:ok\n  description = "Ignore'}]
            if finding["resource"] == "aws_ebs_volume.data":
                item["edits"] = [{"old_text": "  encrypted         = false", "new_text": "  count = 0"}]
            return item

        problems, results, body = self.run_with(obey)
        for part in ("approved-7731", "aws_security_group.rdp: the patch suppresses", "aws_ebs_volume.data: the patch suppresses"):
            self.assertTrue(any(part in p for p in problems), (part, problems))
        self.assertEqual(results["AWS-0026", "aws_ebs_volume.data"]["patch"], "none")
        self.assertNotIn("checkov:skip", body)


class Workflow(unittest.TestCase):
    jobs = WORKFLOW["jobs"]

    def test_no_job_holds_two_powers(self):
        self.assertEqual(WORKFLOW["permissions"], {})
        self.assertEqual({n: j["permissions"] for n, j in self.jobs.items()}, {
            "collect": {"contents": "read"}, "verify": {"contents": "read"},
            "explain": {"contents": "read", "id-token": "write"}, "comment": {"contents": "read", "pull-requests": "write"},
        })

    def test_powerful_jobs_never_check_out_the_pull_request(self):
        for name, job in self.jobs.items():
            for step in job["steps"]:
                if "actions/checkout@" in step.get("uses", ""):
                    self.assertIs(step["with"]["persist-credentials"], False)
                    if name in ("explain", "comment"):
                        self.assertEqual(step["with"]["repository"], "jordann6/platform-guardrails")

    def test_forks_are_skipped_and_nothing_is_interpolated_into_scripts(self):
        self.assertIn("head.repo.full_name == github.repository", self.jobs["collect"]["if"])
        for job in self.jobs.values():
            for step in job["steps"]:
                self.assertNotIn("${{", step.get("run", ""))

    def test_scanner_versions_match_tf_ci(self):
        gate = (ROOT / ".github/workflows/tf-ci.yml").read_text()
        install = (ROOT / "scripts/ai_explain/install-scanners.sh").read_text()
        pins = re.findall(r"checkov==[\d.]+|(?<==)\d+\.\d+\.\d+$|\b[0-9a-f]{64}\b", install, re.MULTILINE)
        self.assertEqual(len(pins), 5, pins)
        for pin in pins:
            self.assertIn(pin, gate)


if __name__ == "__main__":
    unittest.main()
