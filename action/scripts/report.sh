#!/usr/bin/env bash
# Summary of what the agent did through KryptCode, from the readable copy
# of the audit log, for the job summary. The audit log holds no secrets.
# Hosts and paths are what the agent asked for (possibly attacker text), so
# they are shown inert.
set -uo pipefail
. "$GITHUB_ACTION_PATH/scripts/lib.sh"
log=$KC_LOGDIR/audit.jsonl
[ -s "$log" ] || { note "no audit log (the gateway did not start or saw no traffic)"; exit 0; }
command -v jq >/dev/null || { note "jq not found; audit log at $log"; exit 0; }
sleep 1   # the mirror copies lines as they are written
{
  echo "### KryptCode: what the agent sent"
  echo
  jq -r '.decision // "?"' "$log" | sort | uniq -c | awk '{printf "- %s: %s\n", $2, $1}'
  echo
  echo "| count | decision | host | method | path | reason | secrets used |"
  echo "|---|---|---|---|---|---|---|"
  jq -r 'def inert: gsub("[^A-Za-z0-9 ._:/=?&%+@,-]"; "·") | .[0:90];
         [(.decision // "?"), (.host // "" | inert), (.method // ""), (.path // "" | inert), (.reason // ""),
          ((.secrets_used // []) | join(","))] | join("|")' "$log" \
    | sort | uniq -c | sort -rn | head -n 40 \
    | sed -E 's/^ *([0-9]+) /| \1 | /; s/$/ |/; s/\|([^ ])/| \1/g'
} >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
note "audit log: $log ($(wc -l < "$log") lines)"
