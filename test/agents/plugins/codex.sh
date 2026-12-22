# Codex, for run-plugins.sh.
AGENT_NAME=codex MODEL_KEY=$LAB_MODEL_KEY_OPENAI HOOK=shown SAYS_MISSING='exited with code 127' SAYS_OLD='exited with code 2' TYPE=hello CODEX_FLAGS=--no-daemon

cx_env() {
  local home=(HOME="$H"); [ "$LAB_OS" = windows ] && home+=(USERPROFILE="$(cygpath -w "$H")")
  clean_env "${home[@]}" CODEX_HOME="$H/.codex" TERM=xterm-256color "$@"
}
cli() { cx_env PATH="$BASE_PATH" codex "$@"; }
setup() {
  local work; work=$(cd "$RUN/work" && { pwd -W 2>/dev/null || pwd -P; }); [ "$LAB_OS" = windows ] && work=${work//\//\\}
  mkdir -p "$H/.codex"
  { sed '/mcp_servers/,$d' "$LAB/codex-config.toml"; printf '[projects.%s]\ntrust_level = "trusted"\n' "$(jq -n --arg d "$work" '$d')"; } > "$H/.codex/config.toml"
  cp "$H/.codex/config.toml" "$P/codex-config.before"
}
launch() {
  local mode=$1 pre=() env=(PATH="$WITH_PATH" RUN="$RUN" KC="$KC" LAB_PATH="$LAB_PATH")
  case $mode in
    behind|down) pre=("$KC" exec --agent codex --config "$LAB_CFG" --) ;;
    bare) env+=(KRYPTCODE_CONFIG="$LAB_CFG" SSL_CERT_FILE="$RUN/pki/bundle.pem" CODEX_CA_CERTIFICATE="$RUN/pki/bundle.pem" OPENAI_API_KEY=lab-key OTHER_API_KEY="$REAL_LOOKING") ;;
  esac
  cd "${CWD:-$RUN/work}" || return
  : > "$OUT"
  [ "$mode" = down ] || [ -n "${ONLY_TUI:-}" ] ||
    cx_env "${env[@]}" ${pre[@]+"${pre[@]}"} timeout 120 codex exec --skip-git-repo-check --json "SCENARIO=$SC" </dev/null >"$OUT" 2>"$OUT.stderr"
  # Codex shows what a start hook says only in its interface
  [ -z "${WANT_MSG:-}" ] ||
    cx_env "${env[@]}" python3 -I "$LAB/tools/tui.py" "${UNTIL:-KryptCode (is|could)|hook.{0,40}(failed|exited)|not found|unknown command}" "$TYPE" ${pre[@]+"${pre[@]}"} codex $CODEX_FLAGS >"$OUT.tui" 2>&1
  cd "$RUN"
}
message() { grep -a -i -E "kryptcode|hook" "$1.tui" 2>/dev/null; }
install_checks() {
  local o="$P/codex-install.txt"
  publish 0.0.1
  cli plugin marketplace add Saivineeth147/kryptcode >"$o" 2>&1; cli plugin add kryptcode@kryptcode >>"$o" 2>&1
  has "installs from the repository" "$o" "Added marketplace \`kryptcode\`" "Added plugin \`kryptcode\`"
  cli plugin add kryptcode@kryptcode >"$o" 2>&1; same "a second install changes nothing" "$(cli plugin list 2>/dev/null | grep -c 'kryptcode@kryptcode.*installed, enabled.*0.0.1')" 1
  publish "$VERSION"
  { cli plugin marketplace upgrade kryptcode; cli plugin add kryptcode@kryptcode; } >"$o" 2>&1
  same "updates over an older copy" "$(cli plugin list 2>/dev/null | grep -c "kryptcode@kryptcode.*installed, enabled.*$VERSION")" 1
  bash "$LAB/reset-logs.sh"; kc_up
  WANT_MSG=1 ONLY_TUI=1 TYPE="" UNTIL="new or changed" SC=none OUT="$P/codex-trust.out" WITH_PATH="$KCBIN:$BASE_PATH" launch behind
  has "Codex asks before it runs the hook" "$P/codex-trust.out.tui" "hook is new or changed"
  WANT_MSG=1 ONLY_TUI=1 TYPE="2|hello" SC=none OUT="$P/codex-trust.out" WITH_PATH="$KCBIN:$BASE_PATH" launch behind
  has "after \"trust all\" the hook runs" "$P/codex-trust.out.tui" "KryptCode is on for this session (agent codex)."
}
bg_check() {
  [ "$LAB_OS" != windows ] || { info "background server: not checked here (the terminal driver ends it on Windows)"; return; }
  local o="$P/codex-bg"
  WANT_MSG=1 ONLY_TUI=1 CODEX_FLAGS="" SC=none OUT="$o-1" WITH_PATH="$KCBIN:$BASE_PATH" launch bare
  WANT_MSG=1 ONLY_TUI=1 CODEX_FLAGS="" SC=none OUT="$o-2" WITH_PATH="$KCBIN:$BASE_PATH" launch behind; message "$o-2" > "$o-2.msg"
  has "joining an unprotected background server: the start message says so" "$o-2.msg" "KryptCode is not protecting this session"
  has "kryptcode exec warns about it" "$o-2.tui" "codex --no-daemon"
  WANT_MSG=1 ONLY_TUI=1 SC=none OUT="$o-3" WITH_PATH="$KCBIN:$BASE_PATH" launch behind; message "$o-3" > "$o-3.msg"
  has "with --no-daemon the session is protected next to it" "$o-3.msg" "KryptCode is on for this session"
  cli app-server daemon stop >/dev/null 2>&1
}
uninstall_checks() {
  local o="$P/codex-uninstall.txt"
  { cli plugin remove kryptcode@kryptcode; cli plugin marketplace remove kryptcode; } >"$o" 2>&1
  has "uninstalls while the gateway runs" "$o" "Removed plugin \`kryptcode\`" "Removed marketplace \`kryptcode\`"
  same "the user's own settings are unchanged" "$(python3 -I -c 'import sys,tomllib; d=tomllib.load(open(sys.argv[1],"rb")); [d.pop(k,0) for k in ("tui","hooks","notice")]; [d.pop(k) for k in ("plugins","marketplaces") if d.get(k)=={}]; print(d==tomllib.load(open(sys.argv[2],"rb")) or d)' "$(native "$H/.codex/config.toml")" "$(native "$P/codex-config.before")")" True
  same "no plugin files are left" "$(find "$H/.codex" -path '*kryptcode*' -type f | grep -v /sessions/)" ""
  info "Codex itself keeps: $(grep -c 'kryptcode@kryptcode:hooks' "$H/.codex/config.toml") trust entry for the removed hook"
  WANT_MSG=1 SC=plugin-status OUT="$P/codex-gone.out" UNTIL="Worked for" WITH_PATH="$KCBIN:$BASE_PATH" launch behind; message "$P/codex-gone.out" > "$P/codex-gone.msg"; results | tail -n 6 > "$P/codex-gone.txt"
  hasnt "after uninstall the hook no longer runs" "$P/codex-gone.msg" "KryptCode is on"
  has "after uninstall the gateway still protects the session" "$P/codex-gone.txt" "KryptCode: ON for this session"
}
