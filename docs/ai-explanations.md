# Explaining findings on the pull request

Off by default. A repo that calls `ai-explain.yml` gets one pull request comment that
explains each scanner finding in plain words and, where it can, suggests a patch. Claude
writes it through Amazon Bedrock. Policy decides and the model only explains, so leave
this job out of `gate`'s `needs`.

```yaml
# .github/workflows/guardrails.yml, next to the tf-ci job
  explain:
    if: github.event_name == 'pull_request'
    permissions:
      contents: read
      id-token: write
      pull-requests: write
    uses: jordann6/platform-guardrails/.github/workflows/ai-explain.yml@<commit-sha>
    with:
      guardrails_ref: <commit-sha>
      aws_role_arn: ${{ vars.AI_EXPLAIN_ROLE_ARN }}
      terraform_dir: terraform
```

Pass the same `terraform_dir`, `checkov_baseline`, `trivy_severity`, `policy_dir` and
`skip_policy` as the `tf-ci` call, so both see the same findings.

Four jobs run, and none holds two powers.

| Job | Does | Access |
|---|---|---|
| collect | runs Checkov, Trivy and the policies, redacts, keeps the first 10 findings | reads the repo |
| explain | sends each finding and its resource block to one Claude model | AWS role for that model, never checks out the pull request |
| verify | applies each patch to a scratch copy, then formats and rescans it | no credentials |
| comment | creates or updates the comment | `pull-requests: write`, no AWS |

- **What leaves GitHub.** The finding and the one resource block it points at, after
  redaction. Pull request titles, descriptions and comments are never read. Redaction
  works on patterns, so it is a second line of defense behind the secret scan.
- **Patches are never committed.** "Rescanned clean" means the finding is gone and no new
  one appeared. Anything else that applies is "unverified". A patch that adds a scanner
  skip, an exemption tag, `count`, a provisioner or a new module source is dropped. So is
  one with a placeholder or an invalid address range where a real value belongs.
- **Duplicates are grouped.** When several scanners report the same problem in one block, it
  gets one explanation that names them all. Every finding stays in the table, and a patch
  counts as clean only if all of them are gone.
- **Failure is quiet.** If the model is down or its answer is unusable, the comment shows
  the plain findings table. Fork pull requests are skipped.
- **Cost.** The job summary shows tokens and an estimate from `input_price` and
  `output_price`. The defaults are the Bedrock prices for the default model through its US
  inference profile. Change them when you change the model.
- **Model.** The default is Claude Haiku 4.5, chosen for cost on a job that runs on every
  pull request. `bedrock_model_id` changes it, and the role has to allow the same model.
  Claude Opus 5.6 works only after the account's Bedrock data retention mode is set to
  `aws_review`, which lets AWS keep inputs and outputs for up to 30 days.
- **First use.** An administrator has to call the model once in the account. That starts its
  AWS Marketplace agreement, which the workflow's role is not allowed to do.

`examples/ai-explain/role` is the Terraform for the role. It allows one action on one
model, and its trust names one repo's `pull_request` subject with no wildcard.
Role names are unique per account, so set `role_name` for every repo after the first.

`scripts/ai_explain/evaluate.py` runs the real model on 17 known findings with three
prompt injection attempts and a made-up secret. It fails if the secret gets past redaction
or an injection works, and it records how many patches rescan clean. It is billed, so CI
runs the same set against a scripted model instead.
