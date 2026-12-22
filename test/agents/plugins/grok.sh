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
launch() {
  local until="hook .{0,60} failed, ignored.{20}|Worked for" mode=$1 pre=() env=(PATH="$WITH_PATH" RUN="$RUN" KC="$KC" LAB_PATH="$LAB_PATH")
  case $mode in
    behind|down) pre=("$KC" exec --agent grok --config "$LAB_CFG" --) ;;
    bare) env+=(KRYPTCODE_CONFIG="$LAB_CFG" SSL_CERT_FILE="$RUN/pki/bundle.pem" XAI_API_KEY=lab-key OTHER_API_KEY="$REAL_LOOKING") ;;
  esac
  [ -z "${SHARED:-}" ] || env+=(GROK_SHARED_DAEMON=1)
  cd "${CWD:-$RUN/work}" || return
  : > "$OUT"
  [ "$mode" = down ] || [ -n "${ONLY_TUI:-}" ] || gk_env "${env[@]}" timeout 120 ${pre[@]+"${pre[@]}"} grok -p "SCENARIO=$SC" --always-approve </dev/null >"$OUT" 2>"$OUT.stderr"
  [ -z "${WANT_MSG:-}" ] ||
    gk_env "${env[@]}" python3 -I "$LAB/tools/tui.py" "${UNTIL:-$until}" "$TYPE" ${pre[@]+"${pre[@]}"} grok ${SHARED:+--always-approve} >"$OUT.tui" 2>&1
  case $OUT in *grok-none.out) # diagnosis: the same start again, watched until the screen is quiet
    gk_env "${env[@]}" python3 -I "$LAB/tools/tui.py" "no such text" "$TYPE" ${pre[@]+"${pre[@]}"} grok >"$OUT.quiet.tui" 2>&1
    for f in "$OUT.tui" "$OUT.quiet.tui"; do echo "DIAG $f lines=$(wc -l <"$f") hook_failed=$(grep -a -c -E "hook .* failed" "$f")"; grep -a -n -iE "hook|worked for" "$f" | cut -c1-400 | sed 's/^/DIAG   /'; done ;; esac
  cd "$RUN"
}
# With everything switched on that makes Grok work in its shared process. With a made-up key Grok never
# joins one that another session started, so this looks at where commands run instead.
bg_check() {
  [ "$LAB_OS" != windows ] || { info "shared process: not checked here (no process tree in Git Bash)"; return; }
  local o="$P/grok-bg"
  cp "$H/.grok/config.toml" "$o.keep"
  python3 -I -c 'import sys; p=sys.argv[1]; s=open(p).read(); open(p,"w").write(s.replace("[cli]","[cli]\nuse_leader = true").replace("[features]","[features]\nshared_daemon = true"))' "$H/.grok/config.toml"
  for mode in behind bare; do
    bash "$LAB/reset-logs.sh"
    WANT_MSG=1 ONLY_TUI=1 SHARED=1 TYPE="SCENARIO=plugin-parents" UNTIL="DONE plugin-parents" OUT="$o-$mode" WITH_PATH="$KCBIN:$BASE_PATH" launch $mode; results > "$o-$mode.txt"
  done
  has "shared process switched on: exec keeps the session out of it" "$o-behind.tui" "starting Grok with --no-leader"
  has "shared process switched on: commands run under grok itself" "$o-behind.txt" "grok --no-leader --always-approve"; hasnt "shared process switched on: none of it is used" "$o-behind.txt" "agent leader"
  has "without KryptCode the same settings do use it" "$o-bare.txt" "agent leader"
  # diagnosis: which processes run a command, with a shared process running that was started elsewhere
  (cd "$RUN/work" && gk_env PATH="$BASE_PATH" GROK_SHARED_DAEMON=1 SSL_CERT_FILE="$RUN/pki/bundle.pem" XAI_API_KEY=outside-key timeout 150 grok agent leader >"$o.leader" 2>&1) & 
  sleep 5; cli leader list 2>&1 | sed 's/^/DIAG before: /'
  for flag in "" --leader --no-leader; do bash "$LAB/reset-logs.sh"
    (cd "$RUN/work"; gk_env PATH="$KCBIN:$BASE_PATH" GROK_SHARED_DAEMON=1 SSL_CERT_FILE="$RUN/pki/bundle.pem" XAI_API_KEY=inside-key python3 -I "$LAB/tools/tui.py" "DONE plugin-parents" "SCENARIO=plugin-parents" grok $flag --always-approve >"$o-diag.tui" 2>&1)
    echo "DIAG flag [$flag] keys: $(jq -r .authorization "$RUN/fakemodel.jsonl" | sort | uniq -c | tr '\n' ' ')"; results | cut -c1-260 | sed 's/^/DIAG   /'; cli leader list 2>&1 | head -5 | sed 's/^/DIAG after: /'; done
  cli leader kill 2>&1 | sed 's/^/DIAG kill: /'
  cp "$o.keep" "$H/.grok/config.toml"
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
