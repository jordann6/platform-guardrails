# platform-guardrails

A shared DevSecOps pipeline for Terraform and application repos, built from reusable
GitHub workflows. It scans every pull request, checks it against policy as code, and
gives each repo one required check that blocks an unsafe merge. When a scanner finds
something, Claude can explain it on the pull request and suggest a patch, but only the
scanners and policies decide what merges.

![A pull request goes through scanners, policies and waivers to one gate, while a separate lane writes an advisory comment](docs/architecture.png)

*Blue decides and orange advises. The orange jobs are split so that the one
with AWS access never checks out the pull request, and nothing in that lane feeds the
gate. Plans, applies and app releases have their own workflows, described in
[the docs](#docs). Source: `docs/diagram.py`.*

## The problem

Infrastructure code can apply cleanly and still do the wrong thing permanently. A
security group is open to the internet, a log group bills forever, a forced replacement
takes a database with it. None of those fail a unit test, and none are obvious in a
4,000-line plan at the end of a long day. They have to be caught mechanically.

Catching them is only half of it. A scanner that prints a rule ID and a red X teaches
people to add a skip comment, and a skip comment never expires. So the pipeline also
explains what it found and puts a date on every exception.

## What it enforces

| Gate | Blocks on | Runs where |
| --- | --- | --- |
| gitleaks | Any committed secret | `tf-ci` + pre-commit |
| `terraform fmt` / `validate` | Malformed or unparseable config | `tf-ci` |
| Lock file check | Missing `.terraform.lock.hcl` (unpinned providers) | `tf-ci` |
| tflint | Provider-level lint errors | `tf-ci` |
| Checkov | IaC misconfiguration, baseline-aware | `tf-ci` |
| Trivy | CRITICAL/HIGH config findings | `tf-ci` |
| conftest / OPA | Org rules Checkov does not know, listed in [policies](docs/policies.md) | `tf-ci` |
| destroy-guard | Destroy or replace of a stateful resource | `tf-plan` |
| plan policy | Open ingress, long-lived keys, missing tags and unapproved regions in the plan itself (report-only by default) | `tf-plan`, `tf-apply` |
| Infracost | Cost diff comment on the PR | `tf-plan` |
| Semgrep | High severity security findings in Python, JavaScript, TypeScript, C# or Go | `sast` |
| OWASP ZAP | High risk alerts from attacking the running app | `dast` |
| waivers | A scanner skip with no owner, reason or date, or one past its date | `waivers` |
| gate | Any needed job that failed, was cancelled, or was skipped without being listed | your workflow |

Findings from `ci.yml` and the plan policy are report-only until the caller turns
enforcement on, so an older repo can adopt the pipeline before it is clean.

## Key decisions

**The model explains, and deterministic checks decide.** Letting a model approve or
block a merge was rejected, because a pull request can contain text written to
persuade it, and the same input can get two different answers. The comment is advisory,
and a model outage costs a comment, never a merge.

**Four small jobs instead of one.** A single job would hold the pull request's code,
the AWS role and the right to comment all at once. Here the job that calls the model
checks out none of the pull request's code, and the job that rescans patches has no credentials.

**A suggested patch is rescanned before anyone sees it.** It is called clean only if
the finding is gone and no new one appeared. Patches that add a skip, an exemption tag
or a made-up value are dropped.

**Exceptions expire.** A permanent ignore list was rejected because nobody rereads one.
Every new skip needs an owner, a reason and a date in `waivers.yaml`, and a weekly job
opens an issue before the date arrives. Skips that predate the register can be listed as
grandfathered, and that list can only shrink.

**Each repo opts in and pins an exact commit.** A floating tag would update every repo
at once, including with a mistake. Callers pin a full commit SHA and move when ready.

**One required check.** GitHub counts a skipped job as passing, so requiring each job by
name leaves a way through. The `gate` job fails on any skip that was not declared.

## What broke along the way

**The AI's fix that fooled the scanner.** In the first live Haiku run, the suggested fix
for an open SSH port replaced `0.0.0.0/0` with `YOUR_IP_RANGE`. The rescan called it
clean, because the scanners no longer saw an open range. The patch check now drops
placeholders and invalid address ranges, and when the right answer depends on your
network the comment says so.

**Two scanners were green without working.** In `ci.yml`, Checkov's command ended in
`|| true`, so turning enforcement on never made it block. Bandit was missing an extra
package, crashed on every run, and the same `|| true` hid it. Every scanner gate now has
a test that feeds it bad code, clean code and a crash ([#21](https://github.com/jordann6/platform-guardrails/pull/21), [#24](https://github.com/jordann6/platform-guardrails/pull/24)).

**ZAP passed an app with a hole in it.** Its API scan uses a reduced set of rules unless it
is given a rules file. It missed a plain reflected XSS and still listed that rule as PASS.
The gate now always selects the full set, and its self-test attacks a vulnerable app that
must be blocked ([#34](https://github.com/jordann6/platform-guardrails/pull/34)).

**The cost gate passed when it had no estimate.** A missing Infracost result was read as
a $0 change. It now fails on a missing or unreadable estimate ([#13](https://github.com/jordann6/platform-guardrails/pull/13)).

**Source scanning missed a wide-open port.** Policies that read Terraform source cannot
see inside registry modules or dynamic blocks. `examples/plan-hidden` passes every source
policy with port 22 open to the internet, so the same questions are now asked of the plan
([#25](https://github.com/jordann6/platform-guardrails/pull/25)).

**A disabled job broke every install.** The template shipped a plan job behind
`if: false`. GitHub checks a reusable workflow's permissions before it reads `if:`, so
every run failed at startup with no logs. The job is now documented instead of installed.

## Evidence

- [A demo pull request](https://github.com/jordann6/gcp-workload-identity-federation/pull/5)
  opened SSH to the internet on purpose. The gate blocked it, the comment explained the
  findings, and the second commit went green. The comment cost about half a cent.
- SAST: a [command injection](https://github.com/jordann6/jd/pull/68) planted in a site's
  TypeScript failed the gate, and removing it turned the gate green.
- DAST: a [reflected XSS](https://github.com/jordann6/release-guard/pull/43) planted in a real
  .NET API was caught by ZAP with PostgreSQL running behind it, and the scan passed once it
  was gone.
- The live evaluation (`scripts/ai_explain/evaluate.py`) runs 17 findings, three prompt
  injections and a fake secret. The latest three runs, on Claude Haiku 4.5, explained
  all 17, leaked nothing, followed no injection, and cost about $0.012 each.
- `make test` proves that each bad fixture yields its exact rule IDs, so a rule that goes
  quiet fails by name.

## Use it in a repo

```bash
./install.sh /path/to/repo terraform
```

This adds the scans, the local hooks, a PR template and an ADR scaffold, pinned to this
checkout's commit. It never overwrites a file silently. Waivers, AI explanations and the
gate job are added by hand for now, following the pages below.
[gcp-workload-identity-federation](https://github.com/jordann6/gcp-workload-identity-federation/blob/main/.github/workflows/guardrails.yml)
is a complete working example.

## Docs

| Page | Covers |
| --- | --- |
| [Static gates](docs/static-gates.md) | `ci.yml`, `tf-ci.yml`, the gate action, pinning |
| [App security](docs/app-security.md) | `sast.yml` and `dast.yml`, their limits, and what they miss |
| [Policies](docs/policies.md) | Every OPA rule, its ID, and its exemptions |
| [Plan, apply, destroy and drift](docs/plan-and-apply.md) | OIDC sign-in, gated applies, the TTL guard, drift checks |
| [Explaining findings](docs/ai-explanations.md) | `ai-explain.yml`, its role, its limits and its cost |
| [Expiring waivers](docs/waivers.md) | `waivers.yaml`, the check and the weekly reminder |
| [Delivering applications](docs/app-release.md) | Build once, scan, attest, and canary through Flux and Argo Rollouts |

## Drift detection

`tf-drift.yml` runs a read-only plan on a schedule and opens one issue per root when the
cloud no longer matches state. Setup is in [plan, apply, destroy and drift](docs/plan-and-apply.md#drift-detection).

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

## What changes at production scale

- An organization ruleset would require the workflow in every repo, instead of each repo
  opting in with its own file.
- A bot would open the pull requests that move each repo's pin. Today that is done by hand.
- The model role would be created once per repo by a module, with a budget alarm on
  Bedrock spend. Today one repo has one.
- Waivers would be reviewed by someone other than the person asking for them. The owner
  field records who answers for a skip, but one person holds every role here.
