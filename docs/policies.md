# Policies

The rules in `policy/`, by file:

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

## SCP documents (v1.12.0)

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
