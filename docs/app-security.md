# App security: SAST and DAST

`sast.yml` reads the code. `dast.yml` attacks the running app. Use the first in any repo
with application code, and the second only in repos that serve HTTP.

Both block by default, and only on the highest severity. Everything lower is reported. Set
`enforce: false` while a repo is being cleaned up.

Both also fail when the scan did not really happen, in report-only too. A crashed scanner
and a clean scan must never look the same.

## sast.yml: Semgrep

```yaml
  sast:
    permissions:
      contents: read
      security-events: write
    uses: jordann6/platform-guardrails/.github/workflows/sast.yml@<commit-sha>
    with:
      guardrails_ref: <commit-sha>
```

| Input | Default | |
| --- | --- | --- |
| `enforce` | `true` | `false` reports findings and passes |
| `block_severity` | `ERROR` | `WARNING` is stricter |
| `exclude` | empty | Paths or globs to leave out, split by spaces |

- Covers Python, JavaScript, TypeScript, C# and Go, picked from the files in the repo.
- Runs only the security rules, about 40 to 550 of them depending on the languages. Semgrep's
  other rules are mostly about style.
- The scanner and its rules are both pinned. The rules are fetched at a fixed commit and not
  copied here, because their license limits redistribution.
- Semgrep skips test folders by default. A `.semgrepignore` replaces that default list.
- Findings also go to the Security tab where the repo has code scanning.

To accept a finding, put `nosemgrep: <rule-id>` in a comment on that line and add a
`semgrep:<rule-id>` entry to `waivers.yaml`. See [waivers](waivers.md).

## dast.yml: OWASP ZAP

```yaml
  dast:
    permissions:
      contents: read
    uses: jordann6/platform-guardrails/.github/workflows/dast.yml@<commit-sha>
    with:
      guardrails_ref: <commit-sha>
      start_command: docker compose up --build -d
      stop_command: docker compose down --volumes
      target_url: http://localhost:8080
      health_url: http://localhost:8080/health
      openapi_path: openapi.json
```

| Input | Default | |
| --- | --- | --- |
| `start_command` | required | Starts the app. It may keep running or return |
| `stop_command` | empty | Always runs, also after a failure |
| `target_url` | required | Must be `localhost` or `127.0.0.1` |
| `health_url` | `target_url` | Must answer 200 before and after the scan |
| `start_timeout` | `300` | Seconds to wait for the app, its build included |
| `openapi_path` | empty | OpenAPI 3 file. Without it ZAP only follows links and reads responses |
| `enforce` | `true` | `false` reports alerts and passes |
| `block_risk` | `High` | `Medium` and `Low` are stricter |

- Give it an OpenAPI file. That is what makes ZAP attack every operation.
- Use real values in the file's examples. With a made-up order ID, every request stops at a
  404 and the code behind it is never tested. `start_command` can create test data and write
  the file as its last step, because the scan waits for it.
- Nothing but the runner itself is ever attacked. Other targets are refused, and `servers`
  entries in the file are replaced.
- The DOM XSS rule is off when there is an OpenAPI file. It drives a browser for minutes, and
  an API has no pages for it.
- The full report is kept as the `zap-report` artifact for 14 days.

To switch a rule off, add a line to `.zap-rules.tsv` with the rule ID, `IGNORE` and a
comment, split by tabs, and a `zap:<rule-id>` entry to `waivers.yaml`.

[release-guard](https://github.com/jordann6/release-guard) is a full example. It creates an
order before the scan, and a test fails when a route is missing from the scanned file.

## What they do not cover

- Logins. ZAP sends no credentials, so routes behind a login are only tested from outside.
- Requests that are rejected early. ZAP changes one value at a time, so an API that checks a
  unique key first will turn most changed requests away.
- Logic flaws, such as one customer reading another's order. Neither tool knows the rules of
  the business.
