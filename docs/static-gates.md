# Static gates

## Versioning and pinning

Pin callers to a full commit SHA, with the tag in a comment, and pass the same SHA
as `guardrails_ref`:

```yaml
    uses: jordann6/platform-guardrails/.github/workflows/tf-ci.yml@<commit-sha> # v1.5.0
    with:
      guardrails_ref: <commit-sha>
```

- Tags can be moved; commits cannot. The floating `v1` tag is stale and is no
  longer updated.
- `tf-ci.yml`, `tf-plan.yml`, `tf-apply.yml`, `tf-destroy.yml` and
  `finops-gate.yml` check out this repository's scripts and policies at run time.
  `guardrails_ref` makes that checkout use the reviewed commit. Left empty, it
  falls back to the default branch, which was the only behavior before v1.5.0.
- Every third-party action inside these workflows is pinned to a commit SHA with
  its version in a comment.
- `install.sh` writes callers pinned this way.

## ci.yml: general purpose (recommended for most repos)

Auto-detects stack and runs appropriate gates. SARIF upload puts findings in the
GitHub Security tab.

```yaml
# .github/workflows/ci.yml
name: CI
on: [push, pull_request]
jobs:
  ci:
    uses: jordann6/platform-guardrails/.github/workflows/ci.yml@<commit-sha> # v1.5.0
    permissions:
      contents: read
      security-events: write
    # Optional: fail on findings instead of report-only
    # with:
    #   enforce_iac: true
    #   enforce_sast: true
    #   enforce_container: true
```

Report-only hides findings, never a broken scanner: a Checkov, Trivy or Bandit crash
fails the job either way. `scanner-gates.test.py` proves it on every change here. It runs
the steps straight out of the workflow files against known-bad code, clean code and a
crashing scanner, and expects each block to name the right rule.

For app code, add `sast.yml`. It covers five languages and blocks by default, where
Bandit here covers only Python. See [app security](app-security.md).

## gate: one required check per repo

A ruleset can only require checks by name, and a skipped job counts as passing. The
gate action gives the ruleset one check to require. It fails if any job it needs
failed, was cancelled, or was skipped without being listed.

```yaml
  gate:
    name: gate
    if: always()
    needs: [static, plan]   # every other job in this workflow
    runs-on: ubuntu-latest
    steps:
      - uses: jordann6/platform-guardrails/.github/actions/gate@<commit-sha>
        with:
          needs: ${{ toJSON(needs) }}
          allow_skipped: plan   # only jobs that are skipped by design
```

The gate sees only jobs in its own workflow, and a job missing from `needs` is not
checked. This repo's `gate.test.sh` fails when its own list falls behind. A workflow
with a `paths` filter should not hold the required gate, because a pull request that
does not trigger it would wait forever.

## tf-ci.yml: Terraform with stricter gates

```yaml
# .github/workflows/guardrails.yml
name: Guardrails
on: [push, pull_request]
permissions:
  contents: read
jobs:
  static:
    uses: jordann6/platform-guardrails/.github/workflows/tf-ci.yml@<commit-sha> # v1.5.0
    with:
      terraform_dir: terraform
      guardrails_ref: <commit-sha>
```

Or run the installer, which also drops in the pre-commit config, PR template,
ADR scaffold, and gitignore entries:

```bash
./install.sh /path/to/repo terraform                    # pins to this checkout's HEAD
./install.sh --ref <commit-sha> /path/to/repo terraform # pins to an explicit commit
./install.sh --no-terraform /path/to/app-repo           # application repo: ci.yml caller
```

`--no-terraform` is for application repositories whose infrastructure lives in a
separate infrastructure repository. The caller runs `ci.yml` (full-history secret
scan plus detected language and container gates) instead of `tf-ci.yml`.

Adopting a repo that already has findings: generate a Checkov baseline so the
gate blocks *new* problems without blocking the adoption commit, then ratchet it
down over time.

```bash
checkov -d terraform --framework terraform --create-baseline
```
