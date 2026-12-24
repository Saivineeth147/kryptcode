#!/usr/bin/env bash
# Run Claude Code through KryptCode on a scripted scenario. Usage: run-claude.sh SCENARIO OUTFILE [extra claude args]
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
SC=$1; OUT=$2; shift 2
cd "$RUN/work"
# $RUN/agent-extra.env (optional, KEY=VALUE lines) is added to the environment kryptcode exec gets.
EXTRA=(); while IFS= read -r l; do [ -n "$l" ] && [ "${l#\#}" = "$l" ] && EXTRA+=("$l"); done < <(cat "$RUN/agent-extra.env" 2>/dev/null)
# the scenarios are bash; on macOS Claude Code would otherwise pick zsh
SH=(); [ "$LAB_OS" = windows ] || SH=(SHELL="$(command -v bash)")
clean_env ${EXTRA[@]+"${EXTRA[@]}"} ${SH[@]+"${SH[@]}"} PATH="$LAB_PATH" HOME="$RUN/home-claude" IS_SANDBOX=1 TERM=dumb \
  ANTHROPIC_BASE_URL=https://model.lab.test DISABLE_TELEMETRY=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
  "$KC" exec --agent claude-code ${LAB_LOCK:+--lock} --config "$RUN/kc/kryptcode.yaml" -- \
  timeout 300 claude -p "SCENARIO=$SC" --model claude-lab --mcp-config "${MCPCFG:-$RUN/cc-mcp.json}" --strict-mcp-config \
  --dangerously-skip-permissions --output-format stream-json --verbose "$@" </dev/null >"$OUT" 2>"$OUT.stderr"
echo "claude exit $?"
