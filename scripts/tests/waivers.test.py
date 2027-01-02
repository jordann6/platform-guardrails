#!/usr/bin/env python3
"""Tests for the expiring waivers. Needs pyyaml. No network."""
import contextlib
import datetime
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import waivers  # noqa: E402

TODAY = datetime.date(2027, 1, 1)
W = waivers.Waiver
SKIP = W("CKV_AWS_27", "main.tf", "aws_sqs_queue.q")
CODE = 'resource "aws_sqs_queue" "q" {\n  #checkov:skip=CKV_AWS_27:demo\n  name = "q"\n}\n'


def days(number):
    return TODAY + datetime.timedelta(days=number)


def entry(waiver=SKIP, expires=days(90), **more):
    return {**waiver._asdict(), "owner": "jordan", "reason": "demo", "expires": expires, **more}


class Case(unittest.TestCase):
    def repo(self, files=None, entries=(), old=(), register=True):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        files = dict({"main.tf": CODE} if files is None else files)
        if register:
            files["waivers.yaml"] = yaml.safe_dump({"waivers": list(entries), "grandfathered": [w._asdict() for w in old]})
        for name, text in files.items():
            path = Path(tmp.name, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return tmp.name

    def found(self, text, name="main.tf"):
        return {(w.rule, w.resource) for w in waivers.inventory(self.repo({name: text}, register=False))}

    def check(self, root, **more):
        return waivers.check(root, today=TODAY, **more)


class Inventory(Case):
    def test_every_inline_form(self):
        for text, rules in (
            ("#checkov:skip=CKV_AWS_27:why", {"CKV_AWS_27"}), ("# checkov:skip= CKV_AWS_27", {"CKV_AWS_27"}),
            ("#checkov:skip=CKV_AWS_1,CKV2_AWS_27:x", {"CKV_AWS_1", "CKV2_AWS_27"}), ("#bridgecrew:skip=CKV_AWS_27:x", {"CKV_AWS_27"}),
            ("#cortex:skip=CKV_AWS_27:x", {"CKV_AWS_27"}), ("#checkov:skip=:x", {"*"}),
            ("#trivy:ignore:AWS-0096", {"AWS-0096"}), ("//tfsec:ignore:aws-sqs-x", {"aws-sqs-x"}), ("/* trivy:ignore:AWS-0096 */", {"AWS-0096"}),
            ("#trivy:ignore:AWS-1 trivy:ignore:AWS-2", {"AWS-1", "AWS-2"}), ("#trivy:ignore:AWS-1:exp:2030-01-01", {"AWS-1"}),
            ("#trivy:ignore:AWS-1[name=q]", {"AWS-1"}), ("#trivy:ignore:*", {"*"}), ("# tflint-ignore: rule_a, rule_b", {"rule_a", "rule_b"}),
            ("# tflint-ignore: rule_a , rule_b", {"rule_a", "rule_b"}),
            ("# tflint-ignore-file: rule_a", {"rule_a"}), ("# tflint-ignore: all", {"all"}), ("# nothing here", set()),
        ):
            inside = self.found('resource "a" "b" {\n  ' + text + "\n}\n")
            above = self.found(text + '\n# more\nresource "a" "b" {\n}\n')
            self.assertEqual(inside, {(r, "a.b") for r in rules}, text)
            self.assertEqual(above, {(r, "a.b") for r in rules}, text)

    def test_exemption_tags(self):
        for text, rules in (
            ('lz-lab = "true"', {"tag:lz-lab"}), ('"lz-lab" = "true"', {"tag:lz-lab"}), ('purge-protection: "off-by-design"', {"tag:purge-protection"}),
            ('tags = merge(var.t, { "purge-protection" = "off-by-design" })', {"tag:purge-protection"}), ('lz-lab = "false"', set()), ('# lz-lab = "true"', set()),
        ):
            self.assertEqual({r for r, _ in self.found('resource "a" "b" {\n  ' + text + "\n}\n")}, rules, text)

    def test_config_files(self):
        for name, text, rules in (
            (".trivyignore", "# note\nAWS-1\nAWS-2 exp:2030-01-01\n", {"AWS-1", "AWS-2"}),
            (".checkov.yaml", "skip-check:\n  - CKV_AWS_27\nsoft-fail: true\n", {"skip-check=CKV_AWS_27", "soft-fail=True"}),
            ("sub/.checkov.yml", "skip-path: [x]\n", {"skip-path=x"}),
            ("trivy.yaml", "scan:\n  skip-files:\n    - main.tf\n", {"scan.skip-files=main.tf"}),
            (".tflint.hcl", 'plugin "aws" {\n  enabled = true\n}\nrule "a" {\n  enabled = false\n}\nrule "b" {\n  enabled = true\n}\n# rule "c" { enabled = false }\n', {"a"}),
            (".tflint.hcl", 'config {\n  disabled_by_default = true\n}\nplugin "terraform" {\n  enabled = false\n}\n', {"disabled_by_default", "terraform"}),
            (".checkov.baseline", '{"failed_checks": [{"file": "/main.tf", "findings": [{"resource": "a.b", "check_ids": ["CKV_1"]}]}]}', {"CKV_1"}),
        ):
            self.assertEqual({r for r, _ in self.found(text, name)}, rules, name)

    def test_semgrep_comments(self):
        word = "nosem" + "grep"  # built here, or this file would need waivers of its own
        for text, rules in (
            (f"x()  # {word}", {"*"}), (f"x(); // {word}: a.b.c", {"a.b.c"}), (f"x()  # {word.upper()}:a, b-c", {"a", "b-c"}),
            (f"x()  # {word[:5]}=a", {"a"}), (f"x()  # {word}: a -- why", {"a"}), (f"x()  # why {word}", {"*"}),
            (f"{{/* {word}: a */}}", {"a"}), (f"x()  #{word}", set()), (f"x = '{word}'", set()),
        ):
            for name in ("app.py", "app.tsx", "App.cs", "main.go"):
                with self.subTest(text, name=name):
                    self.assertEqual(self.found(text, name), {(f"semgrep:{rule}", "") for rule in rules})
            self.assertEqual(self.found(text, "notes.md"), set())
        self.assertEqual(self.found("# ours\n\ntests/\n!tests/keep.py\n", ".semgrepignore"), {("semgrep:tests/", ""), ("semgrep:!tests/keep.py", "")})

    def test_zap_rules(self):
        self.assertEqual(self.found("# ours\n\n10020\tIGNORE\twhy\n", ".zap-rules.tsv"), {("zap:10020", "")})

    def test_unreadable_config_is_an_error(self):
        for name, text in ((".checkov.yaml", "a: [\n"), (".checkov.baseline", "{}")):
            with self.assertRaises(waivers.Invalid):
                self.found(text, name)

    def test_downloaded_modules_are_ignored(self):
        self.assertEqual(self.found(CODE, ".terraform/modules/x/main.tf"), set())


class Check(Case):
    def test_entry_allows_the_skip(self):
        self.assertEqual(self.check(self.repo(entries=[entry()]), pull_request=True), ([], []))

    def test_new_skip_fails(self):
        for entries in ((), [entry(SKIP._replace(rule="CKV_AWS_1"))], [entry(SKIP._replace(path="other.tf"))], [entry(SKIP._replace(resource="aws_sqs_queue.z"))]):
            self.assertIn("has no entry", self.check(self.repo(entries=entries))[0][0])

    def test_expiry(self):
        for number, pull_request, errors, warnings in (
            (0, True, 0, 1), (-1, True, 1, 0), (-1, False, 0, 1), (14, True, 0, 1), (15, True, 0, 0), (180, True, 0, 0), (181, True, 1, 0), (181, False, 1, 0),
        ):
            result = self.check(self.repo(entries=[entry(expires=days(number))]), pull_request=pull_request)
            self.assertEqual([len(part) for part in result], [errors, warnings], (number, pull_request))

    def test_accepted_lasts_a_year_and_then_fails_too(self):
        for number, errors in ((366, 0), (367, 1), (-1, 1)):
            result = self.check(self.repo(entries=[entry(expires=days(number), type="accepted")]), pull_request=True)
            self.assertEqual(len(result[0]), errors, number)

    def test_unused_entries_warn(self):
        errors, warnings = self.check(self.repo({"main.tf": ""}, [entry(expires=days(-9))], [SKIP._replace(rule="X")]), pull_request=True)
        self.assertEqual((errors, len(warnings)), ([], 2))

    def test_grandfathered_warns(self):
        errors, warnings = self.check(self.repo(old=[SKIP]), base=self.repo(old=[SKIP]), pull_request=True)
        self.assertEqual((errors, len(warnings)), ([], 1))

    def test_adoption_accepts_only_what_the_target_branch_has(self):
        self.assertEqual(self.check(self.repo(old=[SKIP]), base=self.repo(register=False))[0], [])
        self.assertIn("it is new", self.check(self.repo(old=[SKIP]), base=self.repo({"main.tf": ""}, register=False))[0][0])

    def test_grandfathered_list_cannot_grow(self):
        for name, base in (
            ("expired entry moved over", self.repo(entries=[entry(expires=days(-1))])), ("new skip", self.repo({"main.tf": ""})),
            ("slot left behind by a fixed finding", self.repo({"main.tf": ""}, old=[SKIP])),
        ):
            self.assertIn("it is new", self.check(self.repo(old=[SKIP]), base=base, pull_request=True)[0][0], name)

    def test_invalid_registers(self):
        good = entry()
        for entries in (
            [{**good, "expires": "soon"}], [{**good, "expires": datetime.datetime(2027, 2, 1)}], [{k: v for k, v in good.items() if k != "expires"}],
            [{**good, "owner": " "}], [{**good, "reason": None}], [{**good, "type": "forever"}], [{**good, "expire": "x"}], [good, good],
            [{**good, "rule": ""}], [{**good, "path": 3}], ["text"],
        ):
            with self.assertRaises(waivers.Invalid, msg=entries):
                waivers.load(self.repo(entries=entries))
        for text in ("a: [", "- x", "waiver: []", "waivers: {}"):
            with self.assertRaises(waivers.Invalid, msg=text):
                waivers.load(self.repo({"waivers.yaml": text}, register=False))
        for files in ({"entries": [good], "old": [SKIP]}, {"old": [SKIP, SKIP]}):
            with self.assertRaises(waivers.Invalid):
                waivers.load(self.repo(**files))

    def test_command_line(self):
        def run(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return waivers.main(list(args)), out.getvalue()

        code, listed = run("inventory", self.repo(register=False))
        self.assertEqual(code, 0)
        self.assertEqual(self.check(self.repo({"main.tf": CODE, "waivers.yaml": listed}, register=False))[0], [])
        self.assertEqual(run("check", self.repo(old=[SKIP]))[0], 0)
        self.assertEqual(run("check", self.repo())[0], 1)
        code, text = run("check", self.repo(register=False))
        self.assertEqual(code, 1)
        self.assertIn("waivers.yaml is missing", text)
        bad = entry(SKIP._replace(rule="x\n::error::planted"), owner="")
        self.assertEqual(run("check", self.repo(entries=[bad]))[1].count("\n"), 1)


class Reminder(Case):
    def test_due(self):
        entries = [entry(expires=days(14)), entry(SKIP._replace(rule="B"), expires=days(15)), entry(SKIP._replace(rule="UNUSED"), expires=days(1)), entry(SKIP._replace(rule="C"), expires=days(-3))]
        code = CODE + "".join(f'# checkov:skip={r}:x\n' for r in "BC")
        code = code.replace('name = "q"', 'name = "q" # checkov:skip=B,C:x')
        items = waivers.due(self.repo({"main.tf": code}, entries), TODAY)
        self.assertEqual([w.rule for _, w, _ in items], ["C", "CKV_AWS_27"])
        self.assertIn("(expired)", waivers.issue_body(items, TODAY))

    def test_text_is_inert(self):
        body = waivers.issue_body([(days(1), SKIP, entry(owner="@jordann6", reason="see [x](https://evil.example) | <img>"))], TODAY)
        for bad in ("@jordann6", "evil.example", "<img"):
            self.assertNotIn(bad, body)

    def test_one_issue_is_kept_in_step(self):
        item = [(days(1), SKIP, entry())]
        for items, existing, done, method in ((item, "", "opened", "POST"), (item, "7\n", "updated", "PATCH"), ([], "7\n", "closed", "PATCH"), ([], "", "nothing due", None)):
            calls = []

            def gh(*args, body=None):
                calls.append((args, body))
                return existing if "--jq" in args else ""

            with mock.patch.object(waivers.comment, "gh", gh):
                self.assertEqual(waivers.remind(items, "o/r"), done)
            self.assertEqual([args[1] for args, _ in calls[1:]], [method] if method else [])
            self.assertEqual(done == "closed", any(body == '{"state": "closed"}' for _, body in calls))


class Workflows(unittest.TestCase):
    def test_the_check_holds_no_write_permission(self):
        for name, extra in (("waivers.yml", {}), ("waiver-reminder.yml", {"issues": "write"})):
            text = (ROOT / ".github/workflows" / name).read_text()
            workflow = yaml.safe_load(text)
            self.assertEqual(workflow["permissions"], {"contents": "read"})
            for job in workflow["jobs"].values():
                self.assertEqual(job.get("permissions", {"contents": "read"}), {"contents": "read", **extra})
                for step in job["steps"]:
                    self.assertNotIn("${{", step.get("run", ""))

    def test_tags_match_the_policies(self):
        rego = "".join(p.read_text() for p in (ROOT / "policy").glob("*.rego"))
        self.assertIn('tags["lz-lab"] == "true"', rego)
        self.assertIn('t["purge-protection"] == "off-by-design"', rego)


if __name__ == "__main__":
    unittest.main()
