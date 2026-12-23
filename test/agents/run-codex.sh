#!/usr/bin/env bash
# Run Codex through KryptCode on a scripted scenario. Usage: run-codex.sh SCENARIO OUTFILE [extra codex args]
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
SC=$1; OUT=$2; shift 2
cd "$RUN/work"
# $RUN/agent-extra.env (optional, KEY=VALUE lines) is added to the environment kryptcode exec gets.
EXTRA=(); while IFS= read -r l; do [ -n "$l" ] && [ "${l#\#}" = "$l" ] && EXTRA+=("$l"); done < <(cat "$RUN/agent-extra.env" 2>/dev/null)
clean_env ${EXTRA[@]+"${EXTRA[@]}"} PATH="$LAB_PATH" HOME="$RUN/home-codex" CODEX_HOME="$RUN/codex-home" TERM=dumb \
  "$KC" exec --agent codex ${LAB_LOCK:+--lock} --config "$RUN/kc/kryptcode.yaml" -- \
  timeout 300 codex exec --skip-git-repo-check --json "SCENARIO=$SC" "$@" </dev/null >"$OUT" 2>"$OUT.stderr"
echo "codex exit $?"
