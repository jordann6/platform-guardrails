# Plan, apply, destroy and drift

## Cloud authentication

The credentialed workflows (`tf-plan`, `tf-apply`, `tf-destroy`) authenticate
with OIDC only, per cloud:

| Cloud | Inputs | Mechanism |
|---|---|---|
| AWS | `aws_role_arn` (plan/destroy), `plan_role_arn` + `apply_role_arn` (apply) | `aws-actions/configure-aws-credentials` |
| GCP | `gcp_workload_identity_provider` + `gcp_service_account` (plan/destroy), `gcp_plan_service_account` + `gcp_apply_service_account` (apply) | `google-github-actions/auth` through Workload Identity Federation |
| Azure | `azure_client_id` + `azure_tenant_id` + `azure_subscription_id` (plan/destroy/drift), `azure_plan_client_id` + `azure_apply_client_id` (apply) | `azure/login` plus `ARM_USE_OIDC`, so the azurerm and azuread providers and the azurerm backend use the federated token |

Each auth step self-skips when its inputs are empty, so a caller passes only
its own cloud's values.

## The credentialed half

`tf-plan.yml` needs a real cloud read, so it authenticates with GitHub OIDC and
nothing else. No long-lived access keys, and the trust policy should be scoped
to a single repo and ref:

```hcl
condition {
  test     = "StringLike"
  variable = "token.actions.githubusercontent.com:sub"
  values   = ["repo:jordann6/my-repo:ref:refs/heads/main"]
}
```

It plans, runs the destroy guard and the plan policy, summarises the changes into the job summary,
and posts a cost diff. The destroy guard is bypassed only by labelling the pull
request `destroy-approved`, which makes "yes, delete the database" an explicit,
recorded act rather than a scroll-past.

`install.sh` does not wire this up, because it cannot know your role ARN. Once
the role exists, add this job to the repo's `guardrails.yml`:

```yaml
  plan:
    permissions:
      contents: read
      id-token: write
      pull-requests: write
    uses: jordann6/platform-guardrails/.github/workflows/tf-plan.yml@<commit-sha> # v1.5.0
    with:
      terraform_dir: terraform
      aws_role_arn: arn:aws:iam::111111111111:role/gha-plan
      aws_region: us-east-2
      enable_infracost: false
    secrets:
      INFRACOST_API_KEY: ${{ secrets.INFRACOST_API_KEY }}
```

Two things about that block are load-bearing.

The permissions must sit on the job, not at the top of the file. `tf-plan.yml`
declares `id-token: write` and `pull-requests: write`, and a reusable workflow
cannot be granted more than its caller holds. Hoisting them to workflow level
also works, and quietly hands OIDC token-minting to the `static` job, which on a
`pull_request` event is running Terraform written by whoever opened the PR. That
is the exact split these two workflows exist to maintain.

There is no point adding the job with an empty `aws_role_arn` and an `if: false`
until the role is ready. GitHub resolves `uses:` and checks the requested
permissions *before* it evaluates `if:`, so a gated job with missing permissions
still fails the entire run at startup, with no logs and no jobs, on every push.

## Gated apply, destroy, and the TTL guard

`tf-plan.yml` reads. Three more workflows write, tear down, and watch, and all
three authenticate with OIDC only.

`tf-apply.yml` is the just-in-time-to-prod control expressed in CI. It plans
read-only, runs the destroy guard and the plan policy, and saves that exact plan; a second job bound
to a GitHub environment pauses for a required reviewer and then applies the saved
plan. The reviewer approves the change they read, not a promise to re-plan, and
the write-scoped role lives behind the environment so the plan half can never
mutate. Two roles, by design.

```yaml
  apply:
    uses: jordann6/platform-guardrails/.github/workflows/tf-apply.yml@<commit-sha> # v1.5.0
    with:
      terraform_dir: terraform
      environment: prod-apply          # must have a required reviewer
      plan_role_arn:  arn:aws:iam::111111111111:role/gha-plan
      apply_role_arn: arn:aws:iam::111111111111:role/gha-apply
      aws_region: us-east-1
```

`tf-destroy.yml` has two modes because a teardown and the timer that watches for
a forgotten teardown are the same operation from two ends. With `check_only:
false` (wire it to `workflow_dispatch`) it destroys, then re-reads state and
fails if anything hourly survived, which is the section-8 teardown verification.
With `check_only: true` (wire it to `on: schedule`) it is the TTL guard: it reads
live state and fails if any hourly-billed resource is still standing. The red
scheduled run is the alarm; it changes nothing unless you also set
`auto_destroy: true`.

```yaml
# .github/workflows/ttl-guard.yml
on:
  schedule:
    - cron: "0 * * * *"   # hourly: is anything billable still up?
jobs:
  ttl:
    uses: jordann6/platform-guardrails/.github/workflows/tf-destroy.yml@<commit-sha> # v1.5.0
    with:
      terraform_dir: terraform
      aws_role_arn: arn:aws:iam::111111111111:role/gha-plan
      check_only: true
```

### Azure identities for the gated apply

Azure has no role chaining, so the plan/apply split is two identities (user-assigned
managed identities or app registrations), each with its own federated credential:

| Identity | Federated credential subject | Role |
|---|---|---|
| plan | `PREFIX:pull_request` and `PREFIX:ref:refs/heads/main` | Reader on the target scope, Storage Blob Data Contributor on the state container (the plan takes a blob lease) |
| apply | `PREFIX:environment:prod-apply`, plus `PREFIX:environment:destroy` if `tf-destroy.yml` uses it | Write on the target scope |

`PREFIX` is whatever GitHub puts on the repo's tokens. Repos now default to the
immutable form, `repo:OWNER@OWNER_ID/REPO@REPO_ID`; read it with
`gh api repos/OWNER/REPO/actions/oidc/customization/sub`. Entra matches the subject
exactly, with no wildcard, so a credential written as `repo:OWNER/REPO:...` fails
with `AADSTS700213` against an immutable-subject token.

To keep pull requests from touching other roots' state, put an ABAC condition on
the Storage Blob Data Contributor assignment that limits write, delete and lease
to the CI root's state blob. [azure-landing-zone](https://github.com/jordann6/azure-landing-zone#ci)
does this, and proved the path live on 2026-10-26: gated apply, gated destroy, and
the TTL guard.

The apply identity trusts only environment subjects. A workflow edited to drop
`environment:` gets a token whose subject is the branch, which that identity
rejects, so the reviewer gate cannot be skipped by editing YAML. This is the same
property the GCP path gets from conditioning the apply service account's WIF
binding on the environment claim. The backend block needs `use_oidc = true` and
`use_azuread_auth = true` (or rely on the `ARM_USE_OIDC` and `ARM_USE_AZUREAD`
variables the workflows export).

```yaml
  apply:
    uses: jordann6/platform-guardrails/.github/workflows/tf-apply.yml@<commit-sha> # v1.8.1
    with:
      guardrails_ref: <commit-sha>
      terraform_dir: workload
      environment: prod-apply
      azure_plan_client_id:  ${{ vars.AZURE_PLAN_CLIENT_ID }}
      azure_apply_client_id: ${{ vars.AZURE_APPLY_CLIENT_ID }}
      azure_tenant_id:       ${{ vars.AZURE_TENANT_ID }}
      azure_subscription_id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
```

### Roots that assume into other accounts (v1.7.0)

A root whose provider does `assume_role` into a member account has a problem the
saved plan creates: input variables and data sources are frozen into the plan, so
whatever role the plan job picked is the role the apply job replays with. Pick a
read-only member role and the apply fails; pick a write role and the plan job can
write.

Every credentialed job therefore exports `TF_VAR_ci_stage` (`plan` in tf-plan and
the tf-apply plan job, `apply` in the gated apply job, `destroy` for a teardown).
Declare it **ephemeral** in the root, so Terraform does not store it in the plan and
the apply job's own value is the one the provider sees:

```hcl
variable "ci_stage" {
  type      = string
  default   = ""
  ephemeral = true # Terraform 1.10 or later
}

locals {
  member_role = {
    plan    = "gha-plan"
    apply   = "gha-apply"
    destroy = "gha-apply"
  }
}

provider "aws" {
  assume_role {
    role_arn = "arn:aws:iam::${var.member_account_id}:role/${lookup(local.member_role, var.ci_stage, "OrganizationAccountAccessRole")}"
  }
}
```

The variable only selects; IAM enforces. Trust the member read role only from the
plan role and the member write role only from the environment-gated apply role, so
a pull request that edits the mapping still cannot reach a write role. Roots that
do not declare `ci_stage` ignore it.

Two more outputs from v1.7.0: `tf-plan.yml` and `tf-apply.yml` expose
`has_changes` (from `-detailed-exitcode`). A caller that re-plans right after an
apply can assert `has_changes == 'false'`, which catches a perpetual diff the day
it is introduced. `tf-apply.yml` also takes `skip_apply_when_unchanged: true`, so an
empty plan does not page a reviewer to approve a no-op.

### Roots that build what they deploy (v1.9.0)

A root that zips a Lambda with `archive_file` has two problems in CI. A checkout has
no installed dependencies to zip, and a saved plan does not re-read data sources, so
the archive made during plan never exists on the apply runner. `tf-plan.yml`,
`tf-apply.yml`, `tf-destroy.yml` and `tf-drift.yml` take `build_command`, run from
`terraform_dir` before any cloud login:

```yaml
    with:
      terraform_dir: workload
      build_command: ./rotation/build.sh   # writes workload/build/
```

`tf-apply.yml` uploads `build_dir` (default `build`, under `terraform_dir`) with the
saved plan and restores it in the gated job, so the apply replays against the exact
files the reviewer's plan hashed. Make the build reproducible (pinned and hashed
dependencies, no bytecode): the post-apply re-plan runs on a fresh runner, and a
build that differs shows up there as a perpetual diff. Pass the same command to
every workflow that plans the root, destroy and drift included, or their plans fail
to read the archive.

What counts as "hourly" is `scripts/hourly-guard.sh`: NAT gateways, managed
firewalls, VPC/private endpoints, managed databases, k8s control planes, load
balancers, VMs, and their Azure/GCP equivalents. KMS keys, empty backup vaults,
secrets, and log groups are deliberately excluded: they are the ~$1-3/mo standing
footprint the design lets survive a destroy. Override the list per repo with
`.guardrails/hourly-types.txt`.

### Roots with gitignored variables (v1.11.0)

`tf-plan.yml` and `tf-apply.yml` take the same optional `TF_VARS` secret as
`tf-drift.yml`, for roots whose required variables (an org email domain, an alert
address) live in a gitignored `terraform.tfvars`. The plan job writes it to the
runner's temp directory (mode 600, outside the checkout) and adds it with
`-var-file`. The gated apply job never reads it: the saved plan already carries
the values it was planned with.

```yaml
    with:
      terraform_dir: accounts
    secrets:
      TF_VARS: ${{ secrets.ACCOUNTS_TFVARS }}
```

A plan prints variable values that reach resource attributes, and `tf-plan.yml`
posts that plan to the pull request. Declare any personal value in the root as
`sensitive = true` so the plan shows `(sensitive value)` instead.

## Drift detection

A gated apply proves the code and the cloud agreed at merge time. It says nothing
about the console change made afterwards. `tf-drift.yml` runs
`plan -refresh-only -detailed-exitcode` on a schedule: exit 2 means real
infrastructure has moved away from state. `-refresh-only` keeps a merged PR that
is still waiting on its apply from being reported as drift.

On drift it opens one issue per root, labeled `drift`, listing each drifted
resource and the attributes that changed (names only, never values, since a
drifted value can be a secret; see `scripts/drift-summary.sh`). Later runs update
that issue, and the first clean run closes it, so open `drift` issues are the
current drift and nothing else. The run also fails unless `fail_on_drift: false`.

It is read-only: it runs with `-lock=false` and never writes state, so a
scheduled check cannot hold the lock against a real apply. Give it the read-scoped
identity.

A refresh-only plan still needs every required variable. When a root keeps those
in a gitignored `terraform.tfvars`, store that file's contents as a repository
secret and pass it as `TF_VARS`. The job writes it to the runner's temp directory
(mode 600, outside the checkout) and adds it with `-var-file`; GitHub masks the
value in logs.

```yaml
# .github/workflows/drift.yml
on:
  schedule:
    - cron: "17 6 * * *"   # daily
  workflow_dispatch:
permissions:
  contents: read
  id-token: write
  issues: write
jobs:
  drift:
    strategy:
      matrix:
        root: [terraform, observability]
    uses: jordann6/platform-guardrails/.github/workflows/tf-drift.yml@<commit-sha> # v1.8.1
    with:
      guardrails_ref: <commit-sha>
      terraform_dir: ${{ matrix.root }}
      aws_role_arn: arn:aws:iam::111111111111:role/gha-plan
    secrets:
      TF_VARS: ${{ secrets.DRIFT_TFVARS }}   # only if the roots have required variables
```

## Handing outputs to application pipelines

Application pipelines should never read Terraform state, and should not repeat
resource names that infrastructure owns. After a successful apply, `tf-apply.yml`
can publish an allowlisted deployment contract to SSM:

```yaml
    uses: jordann6/platform-guardrails/.github/workflows/tf-apply.yml@<commit-sha> # v1.6.0
    with:
      terraform_dir: delivery
      environment: prod-apply
      apply_role_arn: arn:aws:iam::<account>:role/<apply-role>
      contract_parameter: /delivery/<app>/prod/contract
      contract_allowlist: contract-allowlist.txt   # relative to terraform_dir
      guardrails_ref: <commit-sha>
```

- Only output names listed in the allowlist are published. A listed output that is
  missing or null fails the step and nothing is written.
- The document adds `contract_version`, `source_commit` and `published_at`. The
  workflow exposes `contract_parameter` and `generation_id` as outputs.
- `tf-destroy.yml` takes the same `contract_parameter` and deletes it after a
  destroy, so a contract never outlives its environment.
- Operators who apply locally run the same script:
  `scripts/publish-contract.sh <terraform_dir> <parameter> <allowlist>`.

Consumers should validate the document and compare a generation identifier against
a tag on a live resource, so a contract from a previous environment is rejected.
