#!/usr/bin/env bash
# The gate is the one check a ruleset requires, so prove it blocks everything it should,
# and that this repo's own gate needs every other job in its workflow.
set -euo pipefail
cd "$(dirname "$0")/../.."

gate=.github/actions/gate/gate.sh
fails=0

expect() { # expect <pass|block> <name> <needs json> [allow_skipped]
  local want=$1 name=$2 got=pass
  NEEDS=$3 ALLOW_SKIPPED=${4:-} "$gate" >/dev/null 2>&1 || got=block
  if [ "$got" = "$want" ]; then echo "ok   $name"; else
    echo "FAIL $name: wanted $want, got $got"
    fails=1
  fi
}

expect pass "all succeeded" '{"a":{"result":"success"},"b":{"result":"success"}}'
expect block "one failed" '{"a":{"result":"success"},"b":{"result":"failure"}}'
expect block "one cancelled" '{"a":{"result":"success"},"b":{"result":"cancelled"}}'
expect block "skip not allowed" '{"a":{"result":"success"},"b":{"result":"skipped"}}'
expect pass "skip allowed" '{"a":{"result":"success"},"b":{"result":"skipped"}}' "b"
expect pass "two skips allowed, newline separated" '{"a":{"result":"skipped"},"b":{"result":"skipped"}}' $'a\nb'
expect block "allowed to skip, but failed" '{"b":{"result":"failure"}}' "b"
expect block "allow list names an unknown job" '{"a":{"result":"success"}}' "typo"
expect block "a partial name is not a match" '{"plan-b":{"result":"skipped"}}' "plan"
expect block "unknown result" '{"a":{"result":"surprise"}}'
expect block "missing result" '{"a":{}}'
expect block "no needs" '{}'
expect block "empty input" ''
expect block "not JSON" 'nope'

# A job added to the workflow but not to the gate would be ignored by the ruleset.
wf=.github/workflows/self-test.yml
jobs=$(awk '/^jobs:/{j=1;next} j&&/^  [A-Za-z_][A-Za-z0-9_-]*:/{sub(/:.*/,"");print $1}' "$wf" | grep -vx gate | sort)
needed=$(awk '/^  gate:/{g=1;next} g&&/^  [A-Za-z_]/{g=0} g&&/^    needs: \[/{gsub(/.*\[|\].*|,/," ");print}' "$wf" |
  tr -s ' ' '\n' | sed '/^$/d' | sort)
if [ -n "$jobs" ] && [ "$jobs" = "$needed" ]; then echo "ok   $wf gate needs every job"; else
  echo "FAIL $wf gate does not need every job:"
  diff <(echo "$jobs") <(echo "$needed") || true
  fails=1
fi

exit "$fails"
