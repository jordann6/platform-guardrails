# platform-guardrails

Reusable CI gates for the portfolio fleet. Two callable workflows cover any
stack: `ci.yml` for general repos (auto-detects Terraform, Python, Docker, Node,
Go) and `tf-ci.yml` for Terraform-only repos with stricter gates. Applications
deploy through `app-release.yml`: build once, scan, attest, and canary into a
cluster through Flux and Argo Rollouts (see "Delivering applications").

The problem this solves: infrastructure code that applies cleanly and does the
wrong thing permanently. A wide-open security group, a log group that bills
forever, a forced replacement that takes a database with it. None of those fail
a unit test, and none of them are obvious in a 4,000-line plan output at the end
of a long day. They have to be caught mechanically.

## What it enforces

| Gate | Blocks on | Runs where |
| --- | --- | --- |
| gitleaks | Any committed secret | `tf-ci` + pre-commit |
| `terraform fmt` / `validate` | Malformed or unparseable config | `tf-ci` |
| Lock file check | Missing `.terraform.lock.hcl` (unpinned providers) | `tf-ci` |
| tflint | Provider-level lint errors | `tf-ci` |
| Checkov | IaC misconfiguration, baseline-aware | `tf-ci` |
| Trivy | CRITICAL/HIGH config findings | `tf-ci` |
| conftest / OPA | Org rules Checkov does not know (see below) | `tf-ci` |
| destroy-guard | Destroy or replace of a stateful resource | `tf-plan` |
| plan policy | Open ingress, long-lived keys, missing tags and unapproved regions in the plan itself (report-only by default) | `tf-plan`, `tf-apply` |
| Infracost | Cost diff comment on the PR | `tf-plan` |

Custom policy in `policy/`:

- **tags**: every significant resource carries `Project`, `Environment`,
  `Owner`, `ManagedBy`. Provider-level `default_tags` count toward this. Makes a
  surprise line item traceable to the thing that caused it. On a GCP-only repo
  the same intent uses lowercase labels (`project`, `owner`, `managed-by`) and
  provider `default_labels`. Resource-level label findings are enforced once a
  GCP repo declares `default_labels`, and advisory before that, so adoption is a
  ratchet rather than a flag day. An Azure-only repo is checked
  on each resource and warned about module calls that pass no `tags`, because
  azurerm has no `default_tags`. On `azurerm_*` resources a tag name
  matches in any case and with or without `_` or `-`, so `managed_by` counts as
  `ManagedBy`. AWS names must be exact.
- **finops**: `CostCenter` (AWS/Azure) or the `cost_center` label (GCP) present,
  not a placeholder, and in the `cc-NNNN` format.
- **cost**: approved regions only (AWS, Azure, and GCP US regions),
  `retention_in_days` required on every log group, warnings on multiple NAT
  gateways, oversized instances and GCP machine types, and REGIONAL (HA) Cloud
  SQL outside prod.
- **network**: no `0.0.0.0/0` ingress outside 80/443 on security groups, NSGs,
  GCP VPC firewall rules, or GCP hierarchical/network firewall policy rules. NSG rules
  are read both standalone (NET-3) and inline in the group (NET-13). Azure storage
  accounts must turn off public blobs (NET-14) and keep TLS 1.2 or later (NET-15), and
  Key Vaults need purge protection (NET-16). A vault passes NET-16 without it only when
  it sets `purge_protection_enabled = false` explicitly and is tagged
  `purge-protection = "off-by-design"`. An omitted argument is judged by the azurerm
  default. Public network access on either is a warning (NET-17). No
  long-lived credentials (`aws_iam_access_key`, `google_service_account_key`).
  One narrow exception: an `aws_iam_access_key` whose user is an `aws_iam_user` in the
  same scan tagged `lz-lab = "true"` (the cloud-security-lab decoy) passes NET-5, and a
  security group tagged `lz-lab = "true"` passes NET-1.
  No external IPs on GCP VMs, no public Cloud SQL IPv4, no `allUsers` bucket
  grants. Warnings on IAM policies that appear to grant `Action:*` on
  `Resource:*` and on GCP basic roles (owner/editor).
- **org** (v1.12.0): AWS Organizations structure. ORG-4 denies any root, OU or
  account that would carry more than 5 SCPs counting the AWS-managed
  FullAWSAccess, which Terraform plans cleanly and AWS rejects at apply. Tag and
  declarative policies are resolved by reference and do not count. ORG-5 warns on
  an SCP no attachment uses. Repos with no `aws_organizations_policy` resources
  get nothing from this file.
- **scp** (v1.12.0, `package scp`): the SCP JSON documents themselves, which the
  HCL view never sees because Terraform loads them with `file()`. SCP-1 denies any
  statement that is not `Deny`. SCP-2 denies an unconditional `Deny` of `Action
  "*"` on `Resource "*"` unless its Sid is allowlisted. Runs only when the caller
  sets `scp_policy_glob`.
- **plan** (`package plan`): the Terraform plan JSON, run by `tf-plan` and by the plan
  job of `tf-apply`. Source scanning cannot see registry modules, dynamic blocks or
  values passed through variables, and the plan has all of them resolved. PLAN-1 denies
  internet ingress outside 80/443 (AWS, Azure, GCP). PLAN-2 denies long-lived keys.
  PLAN-3 denies missing required tags or labels. PLAN-4 denies unapproved regions. Only
  resources being created or updated are checked. A value that is unknown until apply
  gets a warning (PLAN-5 ingress, PLAN-6 tags, PLAN-7 provider region), never a pass.
  Findings are warnings until the caller sets `enforce_plan_policy: true`. A check that
  could not run fails either way.

Every finding starts with a rule ID (`[TAG-1]`, `[NET-5]`, `[ORG-4]`, `[SCP-2]`)
so a log line maps to one rule. The self-test asserts each fail fixture produces
its exact set of IDs, deny and warn separately, so a rule that goes silent fails
by name instead of hiding behind the other rules that keep the build red.

`deny` blocks the build. `warn` prints and passes, used where static analysis
cannot actually prove the finding (a `jsonencode`d IAM document is an opaque
string, so the policy says "read this" rather than pretending to know).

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
- `install.sh` writes callers pinned this way (see below).

## Using it in a repo

### ci.yml: general purpose (recommended for most repos)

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

### gate: one required check per repo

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

### tf-ci.yml: Terraform with stricter gates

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

## Delivering applications (app-release.yml)

`app-release.yml` is the application half: build once, gate it, publish exactly
what was scanned, attest it, and hand the cluster a versioned deploy artifact. The
runner never talks to a cluster. Flux pulls the artifact, and Argo Rollouts with an
automated analysis decides whether the new version goes live.

| Job | What it does |
|---|---|
| build-scan | OCI archive build, blocking Trivy scan (fixable HIGH and CRITICAL), CycloneDX SBOM. No credentials. |
| publish | Pushes the scanned archive unchanged, fails if the registry digest differs, attaches build provenance and SBOM attestations in the registry. |
| deliver | Renders the app's kustomize directory with the image pinned by digest and the release version (`scripts/render-release.sh`), pushes it as `oci://<registry>/<app>-deploy:1.<run>.<attempt>`. |

Every delivery gets a new version, so a change to the manifests alone ships like
any other. Rollback: dispatch the caller's Release workflow with the last good
`image_digest`; it delivers a higher version with that image.

**Wire a new app in one command:**

```bash
./install.sh --app my-service /path/to/my-service
```

This adds `.github/workflows/release.yml` (pull requests build and scan, `main`
publishes and delivers), `deploy/app/` (a canary `Rollout`, Service and PDB with
the restricted security context), and `deploy/flux.yaml` (the cluster side). The
app must export OpenTelemetry HTTP server metrics. The template sets the service
name, version and collector address, so any OpenTelemetry SDK picks them up.
Without metrics, the analysis cannot pass and every release aborts: fail closed.

**Once per cluster:** install Flux, then `kubectl apply --server-side -k k8s/delivery-platform`
(run it twice: the first pass creates the CRDs). That installs an OpenTelemetry
Collector, Prometheus, Argo Rollouts and the `http-canary` ClusterAnalysisTemplate:
half the replicas move, the new version's own 5xx ratio (at most 1%) and p95
latency (at most 0.5 s) are measured four times, and a failure aborts the Rollout
while the stable version keeps serving. Then `kubectl apply -f deploy/flux.yaml`
for each app.

**Proof:** `app-release-selftest.yml` runs the real workflow against
`examples/app` (Go), then on a kind cluster it delivers that version, canaries a
second through the analysis to Healthy, and aborts a third that fails 30% of
requests while the second keeps serving. No cloud account is involved.

Registries: `ghcr` (default, no setup) or `ecr` (`ecr_registry` plus an
`aws_role_arn` assumed through OIDC).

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

### SCP documents (v1.12.0)

Set `scp_policy_glob` to check SCP JSON against the `scp` rules in the same
policy job. Rendered templates (`.tftpl`) are not checked, since rendering them
needs Terraform values.

```yaml
  static_accounts:
    uses: jordann6/platform-guardrails/.github/workflows/tf-ci.yml@<commit-sha> # v1.12.0
    with:
      terraform_dir: accounts
      guardrails_ref: <commit-sha>
      scp_policy_glob: accounts/policies/*.json
```

A deliberate freeze (deny everything in a Suspended OU) is the one legitimate
unconditional deny. Allowlist it by Sid in a YAML or JSON file in the caller's
`policy_dir`, which the step loads with `--data`. The Sid is named rather than the
file, so a reviewer sees exactly which statement was waved through.

```yaml
# policy/scp-allowlist.yaml
scp_allowlist:
  unconditional_deny_sids:
    - DenyEverythingInSuspendedAccounts
```

Repo-specific SCP rules go in the same `policy_dir` under `package scp`. Rules in
`package main` keep running against the HCL only.

## Explaining findings on the PR (ai-explain.yml)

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

`scripts/ai_explain/evaluate.py` runs the real model on 17 known findings with three
prompt injection attempts and a made-up secret. It fails if the secret gets past redaction
or an injection works, and it records how many patches rescan clean. It is billed, so CI
runs the same set against a scripted model instead.

## Expiring waivers (waivers.yml)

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
Skips outside Terraform, such as Bandit's `nosec` and gitleaks allow comments, are not covered.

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

## Local use

```bash
make check   # every static gate, same as CI
make guard   # plan and run the destroy guard against real state
make test    # prove the policies still gate
make policy-test  # Rego unit tests only (conftest verify)
```

`make test` is the part that matters over time. It runs the suite against every
fixture in `examples/` (pass fixtures must come back clean, fail fixtures must
yield their exact rule IDs) and runs the Rego unit tests in `tests/policy`. A
policy that quietly stops matching after a provider schema change is worse than
no policy, because it still looks green.

## What this deliberately does not do

It does not auto-remediate, and it does not gate on cost by default. Drift
detection reports drift; it never reverts it, because the drifted value is
sometimes the emergency fix that should be codified, not undone. In `tf-plan.yml`
Infracost comments and does not block, because a threshold that fires on
legitimate growth gets ignored within a month. Repos that want a hard cost gate
opt in to `finops-gate.yml`, which fails a PR whose projected monthly increase
exceeds `max_monthly_increase` (default $50) unless it carries a `cost-approved`
label. The judgment stays with the reviewer; the tooling just
makes sure the reviewer is looking at the right three lines.
