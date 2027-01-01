#!/usr/bin/env bash
#
# plan-policy.sh: run the `plan` policies against Terraform plan JSON.
#
# Usage: scripts/plan-policy.sh plan.json
#
# Environment:
#   PLAN_POLICY_ENFORCE=true   Denied findings fail the run. Otherwise they are
#                              reported as warnings and the run passes.
#   POLICY_DIR                 Policy directory. Defaults to the one beside this script.
#
# A check that did not run is an error in both modes: an unreadable plan, a policy that
# does not load, or no rules evaluated (conftest exits 0 when a namespace is missing).
#
# Only rule messages are printed. The plan can contain secrets, so nothing else from it
# goes to the log and it is never sent anywhere.

set -euo pipefail

plan="${1:-}"
policy_dir="${POLICY_DIR:-$(cd "$(dirname "$0")/.." && pwd)/policy}"
enforce="${PLAN_POLICY_ENFORCE:-false}"

fail() {
	echo "::error::plan-policy: $1"
	exit 2
}

[[ -n "$plan" ]] || fail "usage: $0 <plan.json>"
[[ -f "$plan" ]] || fail "plan file not found: $plan"
jq -e '.format_version and .configuration' "$plan" >/dev/null 2>&1 ||
	fail "$plan is not 'terraform show -json' output for a plan"

# conftest exits non-zero when a rule denies, so the report decides the result.
report="$(conftest test --parser json --namespace plan --policy "$policy_dir" -o json "$plan" 2>/dev/null)" || true
jq -e 'type == "array" and length == 1' >/dev/null 2>&1 <<<"$report" ||
	fail "conftest did not produce a report. Check that the policies load."
jq -e '.[0] | (.successes + (.warnings // [] | length) + (.failures // [] | length)) > 0' >/dev/null <<<"$report" ||
	fail "no rules were evaluated"

denied="$(jq '.[0].failures // [] | length' <<<"$report")"
warned="$(jq '.[0].warnings // [] | length' <<<"$report")"

level=warning
[[ "$enforce" == "true" ]] && level=error

# Escaped so text from an address cannot start a second workflow command.
jq -r --arg level "$level" '
	def esc: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
	(.[0].failures // [] | sort_by(.msg)[] | "::\($level)::" + (.msg | esc)),
	(.[0].warnings // [] | sort_by(.msg)[] | "::warning::" + (.msg | esc))
' <<<"$report"

summary="Plan policy: $denied denied, $warned to review"
[[ "$enforce" == "true" ]] || summary="$summary (report only)"
echo "$summary"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
	{
		echo "### $summary"
		jq -r '.[0] | ((.failures // []) + (.warnings // []))[] | "- " + (.msg | gsub("[\r\n]"; " "))' <<<"$report"
	} >>"$GITHUB_STEP_SUMMARY"
fi

if [[ "$enforce" == "true" && "$denied" -gt 0 ]]; then
	exit 1
fi
