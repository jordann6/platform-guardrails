#!/usr/bin/env bash
# Decide one required check from the results of every other job in a workflow.
#
# NEEDS          toJSON(needs), an object of job ID to {"result": ...}
# ALLOW_SKIPPED  job IDs that may be skipped, separated by whitespace
#
# Anything except success fails: failure, cancelled, or a skip nobody allowed. So do
# an empty or unreadable NEEDS and an allowed job the gate does not need, because both
# mean the gate is not watching what its author thinks it is.
set -euo pipefail

needs="${NEEDS:-}"
read -r -d '' -a allowed <<<"${ALLOW_SKIPPED:-}" || true

if ! jq -e 'type == "object" and length > 0 and all(.[]; .result | type == "string")' \
  <<<"$needs" >/dev/null 2>&1; then
  echo "::error::The gate received no job results. It must need every other job and pass toJSON(needs)."
  exit 1
fi

status=0
for job in ${allowed[@]+"${allowed[@]}"}; do
  if ! jq -e --arg j "$job" 'has($j)' <<<"$needs" >/dev/null; then
    echo "::error::allow_skipped names '$job', which this gate does not need."
    status=1
  fi
done

while IFS=$'\t' read -r job result; do
  verdict=ok
  case "$result" in
    success) ;;
    skipped)
      verdict=blocked
      for a in ${allowed[@]+"${allowed[@]}"}; do
        [ "$a" = "$job" ] && verdict="ok (skip allowed)"
      done
      ;;
    *) verdict=blocked ;;
  esac
  echo "$job: $result, $verdict"
  if [ "$verdict" = blocked ]; then
    echo "::error::Gate blocked by job '$job' ($result)."
    status=1
  fi
done < <(jq -r 'to_entries[] | [.key, .value.result] | @tsv' <<<"$needs")

exit "$status"
