# Grok Build, for run-plugins.sh.
AGENT_NAME=grok MODEL_KEY=$LAB_MODEL_KEY_OPENAI SAYS_MISSING='not found' SAYS_OLD='unknown command' HOOK=failures TYPE=hello
[ "$LAB_OS" != windows ] || SAYS_MISSING='failed, ignored'  # cmd.exe has other words

gk_env() {
  local home=(HOME="$H"); [ "$LAB_OS" = windows ] && home+=(USERPROFILE="$(cygpath -w "$H")")
  clean_env "${home[@]}" GROK_HOME="$H/.grok" GROK_DISABLE_AUTOUPDATER=1 TERM=xterm-256color "$@"
}
cli() { gk_env PATH="$BASE_PATH" grok "$@"; }
setup() {
  local work; work=$(cd "$RUN/work" && { pwd -W 2>/dev/null || pwd -P; }); [ "$LAB_OS" = windows ] && work=${work//\//\\}
  mkdir -p "$H/.grok"
  cat > "$H/.grok/config.toml" <<X
[cli]
auto_update = false

[features]
telemetry = false

[models]
default = "lab"

[model.lab]
model = "lab-model"
base_url = "https://model.lab.test/v1"
env_key = "XAI_API_KEY"
api_backend = "responses"
context_window = 100000
X
  printf '[folders.%s]\ntrusted = true\ndecided_at = 1700000000\n' "$(jq -n --arg d "$work" '$d')" > "$H/.grok/trusted_folders.toml"
  cp "$H/.grok/config.toml" "$P/grok-config.before"
}
# A failed hook can show up to 2 s after the first answer (seen on Windows), so the answer does not end the wait.
launch() {
  local until="hook .{0,60} failed, ignored.{20}" mode=$1 pre=() env=(PATH="$WITH_PATH" RUN="$RUN" KC="$KC" LAB_PATH="$LAB_PATH")
  case $mode in
    behind|down) pre=("$KC" exec --agent grok --config "$LAB_CFG" --) ;;
    bare) env+=(KRYPTCODE_CONFIG="$LAB_CFG" SSL_CERT_FILE="$RUN/pki/bundle.pem" XAI_API_KEY=lab-key OTHER_API_KEY="$REAL_LOOKING") ;;
  esac
  cd "${CWD:-$RUN/work}" || return
  : > "$OUT"
  [ "$mode" = down ] || gk_env "${env[@]}" timeout 120 ${pre[@]+"${pre[@]}"} grok -p "SCENARIO=$SC" --always-approve </dev/null >"$OUT" 2>"$OUT.stderr"
  [ -z "${WANT_MSG:-}" ] ||
    gk_env "${env[@]}" python3 -I "$LAB/tools/tui.py" "${UNTIL:-$until}" "$TYPE" ${pre[@]+"${pre[@]}"} grok >"$OUT.tui" 2>&1
  cd "$RUN"
}
# A shared process that another window started without KryptCode. Where a command runs shows in its proxy.
bg_check() {
  [ "$LAB_OS" != windows ] || { info "shared process: not checked here (the terminal driver ends it on Windows)"; return; }
  local o="$P/grok-bg" on='command proxy: http://grok:' cfg="$H/.grok/config.toml"
  share() { # NAME ENV... CMD...: one window on scenario plugin-proxy, its command's result in $o-NAME.txt
    local name=$1; shift; bash "$LAB/reset-logs.sh"
    (cd "$RUN/work" && gk_env PATH="$KCBIN:$BASE_PATH" SSL_CERT_FILE="$RUN/pki/bundle.pem" XAI_API_KEY=same-key "$@" >"$o-$name.tui" 2>&1); results > "$o-$name.txt"
  }
  local ask=(python3 -I "$LAB/tools/tui.py" "DONE plugin-proxy" "SCENARIO=plugin-proxy") thru=("$KC" exec --agent grok --config "$LAB_CFG" --)
  (cd "$RUN/work" && gk_env PATH="$BASE_PATH" SSL_CERT_FILE="$RUN/pki/bundle.pem" XAI_API_KEY=same-key TUI_MAX=150 python3 -I "$LAB/tools/tui.py" "never" "" grok --leader --always-approve >"$o-other.tui" 2>&1) &
  for _ in $(seq 60); do cli leader list >"$o.list" 2>&1; grep -q '(Reachable)' "$o.list" && break; sleep 0.5; done
  # the proxy setting alone tells where the command ran: nothing has to answer there
  share control NO_PROXY=model.lab.test HTTPS_PROXY=http://grok:x@127.0.0.1:9 "${ask[@]}" grok --leader --always-approve
  has "next to a shared process: grok --leader joins it and loses its own proxy" "$o-control.txt" "command proxy: none"
  cp "$cfg" "$o.keep"
  python3 -I -c 'import sys; p=sys.argv[1]; s=open(p).read(); open(p,"w").write(s.replace("[cli]","[cli]\nuse_leader = true").replace("[features]","[features]\nshared_daemon = true"))' "$cfg"
  share settings GROK_SHARED_DAEMON=1 NO_PROXY=model.lab.test HTTPS_PROXY=http://grok:x@127.0.0.1:9 "${ask[@]}" grok --always-approve
  case $(cli --version 2>/dev/null) in
    *unified*) has "next to a shared process: with a key, Grok 2 does not join it through its settings" "$o-settings.txt" "command proxy: http://grok:x@" ;;
    *) has "next to a shared process: its settings make a plain grok join it" "$o-settings.txt" "command proxy: none" ;;
  esac
  share exec GROK_SHARED_DAEMON=1 "${ask[@]}" "${thru[@]}" grok --always-approve
  has "next to a shared process, settings on: exec adds --no-leader" "$o-exec.tui" "starting Grok with --no-leader"
  has "next to a shared process, settings on: the session stays behind KryptCode" "$o-exec.txt" "$on"
  share refused "${ask[@]}" "${thru[@]}" grok --leader
  has "next to a shared process: exec refuses grok --leader" "$o-refused.tui" "exec cannot protect it"
  cli leader list >"$o.list" 2>&1; has "the shared process ran all along" "$o.list" "(Reachable)"
  cli leader kill >/dev/null 2>&1; cp "$o.keep" "$cfg"
}
message() { grep -a -E "hook .* failed" "$1.tui" 2>/dev/null; }
install_checks() {
  local o="$P/grok-install.txt"
  cli plugin validate "$(native "$SRC/plugins/kryptcode")" >"$o" 2>&1; has "plugin validate accepts the plugin" "$o" "Plugin manifest is valid."
  publish 0.0.1
  cli plugin marketplace add Saivineeth147/kryptcode >"$o" 2>&1; cli plugin install kryptcode >>"$o" 2>&1
  has "Grok asks for --trust before it installs hooks" "$o" "Added marketplace kryptcode" "re-run with --trust"
  cli plugin install kryptcode --trust >"$o" 2>&1; has "installs from the repository" "$o" "Installed 1 plugin(s)"
  cli plugin install kryptcode --trust >"$o" 2>&1; has "a second install changes nothing" "$o" "already installed"
  publish "$VERSION"
  { cli plugin marketplace update; cli plugin update kryptcode; } >"$o" 2>&1
  has "updates over an older copy" "$o" "$VERSION"
  cli plugin list >"$o" 2>&1; same "still installed once" "$(grep -c ': kryptcode \[' "$o")" 1 || cat "$o"
}
uninstall_checks() {
  local o="$P/grok-uninstall.txt"
  { cli plugin uninstall kryptcode; cli plugin marketplace remove kryptcode; } >"$o" 2>&1
  has "uninstalls while the gateway runs" "$o" "Uninstalled 1 plugin(s): kryptcode" "Removed marketplace kryptcode"
  same "the user's own settings are unchanged" "$(python3 -I -c 'import sys,tomllib; d=tomllib.load(open(sys.argv[1],"rb")); [d.pop(k,0) for k in ("plugins","marketplace")]; print(d==tomllib.load(open(sys.argv[2],"rb")) or d)' "$(native "$H/.grok/config.toml")" "$(native "$P/grok-config.before")")" True
  same "no installed plugin is left" "$(find "$H/.grok/installed-plugins" -name '*kryptcode*')" ""
  info "Grok itself keeps: $(grep -A1 '^\[plugins\]' "$H/.grok/config.toml" | tail -1), and $(find "$H/.grok/marketplace-cache" -name plugin.json | wc -l | tr -d ' ') unused copy in its marketplace cache"
  WANT_MSG=1 behind plugin-status "$P/grok-gone.out"; message "$P/grok-gone.out" > "$P/grok-gone.msg"; results | tail -n 7 > "$P/grok-gone.txt"
  same "after uninstall the hook no longer runs" "$(cat "$P/grok-gone.msg")" ""
  has "after uninstall the gateway still protects the session" "$P/grok-gone.txt" "KryptCode: ON for this session"
}
