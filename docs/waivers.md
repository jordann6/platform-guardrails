# Expiring waivers

A scanner skip is easy to add and nobody comes back to it. With `waivers.yml`, every skip
in the repo needs an entry in `waivers.yaml` that says who owns it, why, and until when.

```yaml
# waivers.yaml
waivers:
  - rule: CKV_AWS_338
    path: backup/main.tf
    resource: aws_cloudwatch_log_group.jobs
    owner: platform-team
    reason: 30-day retention until the log archive is ready.
    expires: 2027-06-30
  - rule: CKV_AWS_18
    path: backup/main.tf
    resource: aws_s3_bucket.meta
    type: accepted
    owner: platform-team
    reason: CloudTrail data events are the audit trail for this bucket.
    expires: 2027-12-31
grandfathered: []
```

- `temporary` is the default and lasts at most 180 days. `accepted` is for permanent design
  decisions, and its date is the yearly review, at most 366 days out.
- A new skip without an entry fails. An expired entry fails pull requests and only warns on
  main, so a date alone never breaks a merge.
- `grandfathered` holds the skips a repo had when it adopted this. They warn. The list can
  only shrink: on a pull request it is compared with the target branch, so a new skip or an
  expired entry cannot be moved there.
- An entry matches on rule, path and resource, not on line number. Moving a resource to
  another file needs the entry updated.

What counts as a skip: Checkov, Trivy, tfsec and TFLint ignore comments in `.tf` files, the
`lz-lab` and `purge-protection` exemption tags, and every setting in `.trivyignore`,
`trivy.yaml`, `.checkov.yaml`, `.checkov.baseline` and rules or plugins switched off in `.tflint.hcl`. An
inline comment is still what the scanner reads, and the entry is what keeps it allowed.

Semgrep skips count too: `nosemgrep` and `nosem` comments in Python, JavaScript, TypeScript,
C# and Go files, and every line of `.semgrepignore`. Write the rule as `semgrep:<rule-id>`,
or `semgrep:*` for a comment that names no rule, and leave out `resource`. One entry covers
that rule in the whole file, so a second comment for the same rule there is not noticed.

ZAP rules switched off in `.zap-rules.tsv` need an entry as `zap:<rule-id>`.

Bandit's `nosec` and gitleaks allow comments are not covered.

To adopt it, list today's skips and commit the file together with the callers.

```bash
pip install pyyaml
python3 path/to/platform-guardrails/scripts/waivers.py inventory . > waivers.yaml
```

```yaml
# .github/workflows/guardrails.yml, once per repo. Add it to the gate job's needs.
  waivers:
    uses: jordann6/platform-guardrails/.github/workflows/waivers.yml@<commit-sha>
    with:
      guardrails_ref: <commit-sha>
```

```yaml
# .github/workflows/waiver-reminder.yml
on:
  schedule:
    - cron: "0 13 * * 1"
jobs:
  remind:
    permissions:
      contents: read
      issues: write
    uses: jordann6/platform-guardrails/.github/workflows/waiver-reminder.yml@<commit-sha>
    with:
      guardrails_ref: <commit-sha>
```

The reminder keeps one issue open that lists entries expired or due within 14 days, and
closes it when nothing is due.
