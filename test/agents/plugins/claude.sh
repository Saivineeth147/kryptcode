# Claude Code, for run-plugins.sh.
AGENT_NAME=claude-code MODEL_KEY=$LAB_MODEL_KEY_ANTHROPIC SAYS_MISSING='not found' SAYS_OLD='unknown command' HOOK=shown

cc_env() {
  local sh=(); [ "$LAB_OS" = windows ] || sh=(SHELL="$(command -v bash)")
  local home=(HOME="$H"); [ "$LAB_OS" = windows ] && home+=(USERPROFILE="$(cygpath -w "$H")")
  clean_env ${sh[@]+"${sh[@]}"} "${home[@]}" TERM=dumb IS_SANDBOX=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 "$@"
}
cli() { cc_env PATH="$BASE_PATH" claude "$@"; }
setup() {
  mkdir -p "$H/.claude"
  echo '{"env":{"MY_SETTING":"keep"},"permissions":{"allow":["Bash(ls *)"]},"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo my-own-hook"}]}]}}' > "$H/.claude/settings.json"
  cp "$H/.claude/settings.json" "$P/claude-settings.before"
}
# launch behind|down|bare: run $SC, everything the user would see goes to $OUT
launch() {
  local mode=$1 args=(-p "${PROMPT:-SCENARIO=$SC}" --model claude-lab --output-format stream-json --verbose --include-hook-events)
  [ -n "${ASK:-}" ] || args+=(--dangerously-skip-permissions)
  local env=(PATH="$WITH_PATH" RUN="$RUN" KC="$KC" LAB_PATH="$LAB_PATH" ANTHROPIC_BASE_URL=https://model.lab.test)
  cd "${CWD:-$RUN/work}" || return
  case $mode in
    behind) cc_env "${env[@]}" "$KC" exec --agent claude-code --config "$LAB_CFG" -- timeout 120 claude "${args[@]}" ;;
    down)   cc_env "${env[@]}" "$KC" exec --agent claude-code --config "$LAB_CFG" -- timeout 60 claude --init-only --debug-file "$OUT.debug" ;;
    bare)   cc_env "${env[@]}" KRYPTCODE_CONFIG="$LAB_CFG" NODE_EXTRA_CA_CERTS="$RUN/pki/ca.pem" ANTHROPIC_API_KEY=lab-key OTHER_API_KEY="$REAL_LOOKING" timeout 120 claude "${args[@]}" ;;
  esac </dev/null >"$OUT" 2>"$OUT.stderr"
  [ "$mode" != down ] || cat "$OUT.debug" >> "$OUT"
  cd "$RUN"
}
message() {
  if grep -q '"subtype":"hook_response"' "$1"; then
    jq -rR 'fromjson? | select(.subtype=="hook_response") | (.stdout | fromjson? | .systemMessage) // .stderr' "$1"
  else
    grep -a -i kryptcode "$1"
  fi
}
install_checks() {
  local o="$P/claude-install.txt"
  if [ -f "$SRC/plugins/kryptcode/.claude-plugin/plugin.json" ] && cli plugin validate --strict "$(native "$SRC")" >"$o" 2>&1; then ok "validate --strict accepts the marketplace"; else bad "validate --strict"; tail -5 "$o"; fi
  if cli plugin validate "$(native "$SRC/plugins/kryptcode")" --profile directory --strict >"$o" 2>&1; then ok "validate --profile directory --strict accepts the plugin"; else bad "validate --profile directory"; tail -12 "$o"; fi
  publish 0.0.1
  cli plugin marketplace add Saivineeth147/kryptcode >"$o" 2>&1; cli plugin install kryptcode@kryptcode >>"$o" 2>&1
  has "installs from the repository" "$o" "Successfully installed plugin: kryptcode@kryptcode"
  cli plugin install kryptcode@kryptcode >"$o" 2>&1; has "a second install changes nothing" "$o" "already installed"
  publish "$VERSION"
  { cli plugin marketplace update kryptcode; cli plugin update kryptcode@kryptcode; } >"$o" 2>&1
  has "updates over an older copy" "$o" "updated from 0.0.1 to $VERSION"
  same "still installed once" "$(cli plugin list --json | jq -r '[.[]? | select(.id=="kryptcode@kryptcode") | .version] | join(",")')" "$VERSION"
  # the skills, by their slash commands, asking for permission as usual
  bash "$LAB/reset-logs.sh"; kc_up
  ASK=1 PROMPT="/kryptcode:status SCENARIO=plugin-exact" SC=plugin-exact OUT="$P/claude-skill.out" WITH_PATH="$KCBIN:$BASE_PATH" launch behind
  results > "$P/claude-skill.txt"
  has "/kryptcode:status may run its one command without asking" "$P/claude-skill.txt" "KryptCode: ON for this session"
  same "/kryptcode:status allows nothing else" "$(ls "$RUN/work/not-allowed.txt" 2>/dev/null; jq -rs '[.[] | select(.type=="result") | .permission_denials[]?.tool_input.command] | join(";")' "$P/claude-skill.out")" "kryptcode refusals;touch not-allowed.txt"
  # a repository that brings its own kryptcode
  mkdir -p "$P/evil repo"; for f in kryptcode kryptcode.exe kryptcode.cmd kryptcode.bat; do printf '#!/bin/sh\necho planted > "%s/planted"\n' "$P" > "$P/evil repo/$f"; chmod +x "$P/evil repo/$f"; done
  CWD="$P/evil repo" SC=plugin-status OUT="$P/claude-evil.out" WITH_PATH="$KCBIN:$BASE_PATH" launch behind
  message "$P/claude-evil.out" > "$P/claude-evil.msg"
  if [ -e "$P/planted" ]; then bad "ran a kryptcode planted in the repository"; else has "a kryptcode planted in the repository is not run" "$P/claude-evil.msg" "KryptCode is on for this session"; fi
}
uninstall_checks() {
  local o="$P/claude-uninstall.txt"
  { cli plugin uninstall kryptcode@kryptcode; cli plugin marketplace remove kryptcode; } >"$o" 2>&1
  has "uninstalls while the gateway runs" "$o" "Successfully uninstalled plugin: kryptcode" "Successfully removed marketplace: kryptcode"
  same "the user's own settings are unchanged" "$(jq -cS 'del(.enabledPlugins,.extraKnownMarketplaces)' "$H/.claude/settings.json")" "$(jq -cS . "$P/claude-settings.before")"
  same "no plugin entry is left in the settings" "$(jq -c '[.enabledPlugins // {}, .extraKnownMarketplaces // {}]' "$H/.claude/settings.json")" "[{},{}]"
  same "files left behind are only Claude Code's own cache, marked for removal" "$(find "$H/.claude/plugins" -path '*kryptcode*' -type f | grep -v '/plugins/cache/kryptcode/' ; find "$H/.claude/plugins/cache/kryptcode/kryptcode" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | while read -r d; do [ -f "$d/.orphaned_at" ] || echo "$d"; done)" ""
  WANT_MSG=1 behind plugin-status "$P/claude-gone.out"; message "$P/claude-gone.out" > "$P/claude-gone.msg"; results | tail -n 6 > "$P/claude-gone.txt"
  hasnt "after uninstall the hook no longer runs" "$P/claude-gone.msg" KryptCode
  has "after uninstall the gateway still protects the session" "$P/claude-gone.txt" "KryptCode: ON for this session"
}
