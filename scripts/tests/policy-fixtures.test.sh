#!/usr/bin/env bash
# Self-test for the policy suite. A fail fixture that is merely "blocked" proves
# little: one rule can go silent while another keeps the exit code red. Every
# fixture here must yield the EXACT set of rule IDs listed, deny and warn
# separately, so a rule that stops matching (or starts matching where it should
# not) fails this test by name.
#
# Also runs the Rego unit tests in tests/policy.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
failures=0

# ids: print "deny ID" / "warn ID" pairs, sorted, for a conftest JSON report.
# A message without an [ID] prefix shows up as NO-ID, so it cannot hide.
ids() {
	jq -r '
		def id: ([capture("^\\[(?<id>[A-Z]+-[0-9]+)\\]").id][0] // "NO-ID");
		[.[] | ((.failures // [])[] | "deny " + (.msg | id)), ((.warnings // [])[] | "warn " + (.msg | id))]
		| unique | join(" ")
	'
}

# expect NAME "WANT" -- conftest args...
expect() {
	local name="$1" want="$2" got
	shift 3
	local report
	# conftest exits non-zero when rules fire, which is the point here, so the exit
	# code is ignored and the report is required to be a valid JSON array instead.
	# A load or parse error produces no array and fails the check rather than
	# reading as "clean".
	report="$(conftest test -o json "$@" 2>&1 || true)"
	if ! jq -e 'type == "array"' >/dev/null 2>&1 <<<"$report"; then
		echo "FAIL: $name (conftest did not produce a report)"
		echo "$report"
		failures=$((failures + 1))
		return
	fi
	got="$(ids <<<"$report")"
	if [[ "$got" != "$want" ]]; then
		echo "FAIL: $name"
		echo "  want: ${want:-<none>}"
		echo "  got:  ${got:-<none>}"
		failures=$((failures + 1))
	else
		echo "ok: $name (${want:-clean})"
	fi
}

hcl=(--parser hcl2 --combine --policy policy)
scp=(--parser json --namespace scp --policy policy)

expect "AWS pass fixture is clean" "" -- "${hcl[@]}" examples/pass/main.tf
expect "AWS fail fixture" \
	"deny COST-1 deny COST-2 deny FIN-1 deny FIN-2 deny FIN-3 deny NET-1 deny NET-5 deny TAG-1 deny TAG-2 warn COST-3 warn COST-4 warn FIN-10 warn FIN-5 warn NET-4" \
	-- "${hcl[@]}" examples/fail/main.tf
expect "GCP pass fixture is clean" "" -- "${hcl[@]}" examples/pass-gcp/main.tf
expect "GCP fail fixture" \
	"deny FIN-9 deny NET-10 deny NET-11 deny NET-6 deny NET-7 deny NET-8 deny NET-9 deny TAG-3 deny TAG-4 warn COST-5 warn COST-7 warn NET-12" \
	-- "${hcl[@]}" examples/fail-gcp/main.tf
expect "Azure pass fixture is clean" "" -- "${hcl[@]}" examples/pass-azure/main.tf
expect "Azure fail fixture" \
	"deny FIN-2 deny NET-13 deny NET-14 deny NET-15 deny NET-16 deny NET-3 deny TAG-2 warn NET-17 warn TAG-6" \
	-- "${hcl[@]}" examples/fail-azure/main.tf
# An AWS provider beside azurerm keeps the default_tags requirement.
expect "mixed Azure and AWS repo still needs default_tags" \
	"deny COST-1 deny COST-2 deny FIN-1 deny FIN-2 deny FIN-3 deny NET-1 deny NET-13 deny NET-14 deny NET-15 deny NET-16 deny NET-3 deny NET-5 deny TAG-1 deny TAG-2 warn COST-3 warn COST-4 warn FIN-10 warn FIN-5 warn NET-17 warn NET-4" \
	-- "${hcl[@]}" examples/fail/main.tf examples/fail-azure/main.tf
expect "org pass fixture is clean (at the 5-SCP limit)" "" -- "${hcl[@]}" examples/pass-org/main.tf
expect "org fail fixture" "deny ORG-4 warn ORG-5" -- "${hcl[@]}" examples/fail-org/main.tf

expect "SCP pass fixtures are clean with the allowlist" "" \
	-- "${scp[@]}" --data examples/scp/allowlist.yaml examples/scp/pass/*.json
expect "SCP pass fixtures need the allowlist for the suspended freeze" "deny SCP-2" \
	-- "${scp[@]}" examples/scp/pass/*.json
expect "SCP fail fixtures" "deny SCP-1 deny SCP-2" \
	-- "${scp[@]}" --data examples/scp/allowlist.yaml examples/scp/fail/*.json

# The SCP rules live in their own namespace, so they never run on HCL input and
# the HCL rules never run on SCP JSON.
expect "HCL rules ignore SCP JSON" "" -- --parser json --policy policy examples/scp/fail/*.json

if ! conftest verify --policy policy --policy tests/policy; then
	echo "FAIL: Rego unit tests"
	failures=$((failures + 1))
fi

if [[ "$failures" -gt 0 ]]; then
	echo "$failures policy fixture check(s) failed"
	exit 1
fi
echo "all policy fixture checks passed"
