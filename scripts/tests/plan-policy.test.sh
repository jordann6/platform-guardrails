#!/usr/bin/env bash
# Prove the plan policy on real plans, and prove it cannot pass by not running.
# Needs terraform, conftest and jq. Plans offline with mock credentials.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failures=0

# check NAME WANT_EXIT WANT_TEXT ENFORCE PLAN [POLICY_DIR]
check() {
	local name="$1" want="$2" text="$3" out code=0
	out="$(PLAN_POLICY_ENFORCE="$4" POLICY_DIR="${6:-$root/policy}" GITHUB_STEP_SUMMARY="" "$root/scripts/plan-policy.sh" "$5" 2>&1)" || code=$?
	if [[ "$code" -ne "$want" || "$out" != *"$text"* ]]; then
		echo "FAIL: $name (exit $code, want $want with: $text)"
		echo "$out"
		failures=$((failures + 1))
	else
		echo "ok: $name"
	fi
}

cp -R "$root/examples/plan-hidden" "$tmp/root"
rm -rf "$tmp/root/.terraform"
terraform -chdir="$tmp/root" init -input=false -no-color >/dev/null
plan() {
	terraform -chdir="$tmp/root" plan -input=false -no-color -out="$1.tfplan" "${@:2}" >/dev/null
	terraform -chdir="$tmp/root" show -json "$1.tfplan" >"$tmp/$1.json"
}
plan open
plan closed -var 'admin_cidrs=["10.0.0.0/8"]'

# The reason this check exists: the HCL rules see nothing here.
files=("$root/examples/plan-hidden/main.tf" "$root/examples/plan-hidden/modules/service/main.tf")
if conftest test --parser hcl2 --combine --policy "$root/policy" "${files[@]}" >/dev/null; then
	echo "ok: the HCL policies pass the hidden open group"
else
	echo "FAIL: the HCL policies no longer pass the hidden group, so it proves nothing"
	failures=$((failures + 1))
fi

hidden="[PLAN-1] module.service.aws_security_group.this"
check "hidden open group blocks when enforced" 1 "::error::$hidden" true "$tmp/open.json"
check "hidden open group is a warning in report mode" 0 "::warning::$hidden" false "$tmp/open.json"
check "private source passes when enforced" 0 "Plan policy: 0 denied, 0 to review" true "$tmp/closed.json"

# A check that did not run fails, report mode included.
echo '{"resource_changes": []}' >"$tmp/notplan.json"
echo 'not json' >"$tmp/garbage.json"
mkdir "$tmp/broken" "$tmp/empty"
cp "$root"/policy/*.rego "$tmp/broken/"
echo 'deny contains {' >>"$tmp/broken/plan.rego"
cp "$root"/policy/*.rego "$tmp/empty/"
rm "$tmp/empty/plan.rego"
check "missing plan file fails" 2 "plan file not found" false "$tmp/absent.json"
check "wrong JSON fails" 2 "is not 'terraform show -json' output" false "$tmp/notplan.json"
check "invalid JSON fails" 2 "is not 'terraform show -json' output" false "$tmp/garbage.json"
check "a policy that does not load fails" 2 "did not produce a report" false "$tmp/closed.json" "$tmp/broken"
check "no rules evaluated fails" 2 "no rules were evaluated" false "$tmp/closed.json" "$tmp/empty"

# Nothing from the plan but rule messages reaches the log.
jq '.resource_changes[0].change.after.description = "s3cret-value"' "$tmp/open.json" >"$tmp/secret.json"
if PLAN_POLICY_ENFORCE=false "$root/scripts/plan-policy.sh" "$tmp/secret.json" | grep -q 's3cret-value'; then
	echo "FAIL: a plan value reached the log"
	failures=$((failures + 1))
else
	echo "ok: plan values stay out of the log"
fi

[[ "$failures" -eq 0 ]] || { echo "$failures plan policy check(s) failed"; exit 1; }
echo "all plan policy checks passed"
