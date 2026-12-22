# Muse Code, for run-plugins.sh. It runs start hooks but shows nothing they say, so the skills do the talking.
AGENT_NAME=muse MODEL_KEY=$LAB_MODEL_KEY_OPENAI HOOK=none ECHOED=qlow=  # Muse hides anything that looks like a bearer token from its model

mu_env() {
  local home=(HOME="$H"); [ "$LAB_OS" = windows ] && home+=(USERPROFILE="$(cygpath -w "$H")" APPDATA="$(cygpath -w "$H")\\AppData\\Roaming" LOCALAPPDATA="$(cygpath -w "$H")\\AppData\\Local")
  clean_env "${home[@]}" XDG_CONFIG_HOME="$H/.config" XDG_DATA_HOME="$H/.local/share" MUSE_NO_AUTO_UPDATE=1 TERM=dumb "$@"
}
cli() { mu_env PATH="$BASE_PATH" muse "$@"; }
setup() {
  # Muse's Windows sandbox only accepts folders like those in a user's profile, and not the lab's
  [ "$LAB_OS" != windows ] || { H="$(cygpath -m "$USERPROFILE")/lab home muse"; mkdir -p "$H"; git_config "$H"; }
  mkdir -p "$H/.config/muse"
  echo '{"schema_version":1,"provider":"meta","model":"lab-model","endpoint_transport":{"base_url":"https://model.lab.test/v1","auth":"bearer"}}' > "$H/.config/muse/settings.json"
  cp "$H/.config/muse/settings.json" "$P/muse-settings.before"
  # on Windows Muse's sandbox has to be set up once, by an administrator
  [ "$LAB_OS" != windows ] || { cli sandbox windows setup; info "Muse's sandbox: $(cli sandbox windows check | grep '^status=')"; }
}
launch() {
  local mode=$1 pre=() env=(PATH="$WITH_PATH" RUN="$RUN" KC="$KC" LAB_PATH="$LAB_PATH")
  case $mode in
    behind|down) pre=("$KC" exec --agent muse --config "$LAB_CFG" --) ;;
    bare) env+=(KRYPTCODE_CONFIG="$LAB_CFG" SSL_CERT_FILE="$RUN/pki/bundle.pem" META_API_KEY=lab-key OTHER_API_KEY="$REAL_LOOKING") ;;
  esac
  cd "${CWD:-$RUN/work}" || return
  mu_env "${env[@]}" ${pre[@]+"${pre[@]}"} timeout 120 muse exec --approval-mode never --approval-judge off ${SANDBOX---sandbox-network enabled} "SCENARIO=$SC" </dev/null >"$OUT" 2>"$OUT.stderr"
  cd "$RUN"
}
message() { :; }
# Muse's sandbox by default gives commands a proxy that goes past KryptCode.
bg_check() {
  local o="$P/muse-box"
  has "Muse takes the sandbox option for its interface too" <(cli --sandbox-network enabled --version 2>&1) "Muse Code"
  SANDBOX="" behind plugin-status "$o-1"; has "exec refuses to start without a choice about the sandbox" "$o-1.stderr" "--sandbox-network enabled"
  bash "$LAB/reset-logs.sh"; SANDBOX="--sandbox-network proxy-only" behind plugin-status "$o-2"; results > "$o-2.txt"
  has "with Muse's own proxy for commands, status does not say ON" "$o-2.txt" "KryptCode: NOT CONFIRMED" "which is not KryptCode"
}
install_checks() {
  local o="$P/muse-install.txt" id
  cli plugins validate "$SRC/plugins/kryptcode" >"$o" 2>&1; has "plugins validate accepts the plugin" "$o" "valid	kryptcode" "skills=4" "hooks=1"
  publish 0.0.1
  { cli plugins marketplace add kryptcode https://github.com/Saivineeth147/kryptcode.git; cli plugins install kryptcode@kryptcode; } >"$o" 2>&1
  has "installs from the repository" "$o" "installed	kryptcode	0.0.1"
  cli plugins install kryptcode@kryptcode >"$o" 2>&1; cli plugins list >>"$o" 2>&1
  same "a second install changes nothing" "$(grep -c '^kryptcode	0.0.1	enabled=true' "$o")" 1 || cat "$o"
  publish "$VERSION"
  { cli plugins marketplace update kryptcode; cli plugins update kryptcode; cli plugins install kryptcode@kryptcode; } >"$o" 2>&1; cli plugins list >>"$o" 2>&1
  same "updates over an older copy" "$(grep -c "^kryptcode	$VERSION	enabled=true" "$o")" 1 || cat "$o"
  cli plugins inspect kryptcode >"$o" 2>&1; has "Muse asks before it runs the hook" "$o" "status=review_needed" "selectors=Bash(kryptcode status)"
  cli plugins approve kryptcode >"$o" 2>&1; cli plugins inspect kryptcode >>"$o" 2>&1; hasnt "after approval nothing is left to review" "$o" "review_needed"
  id=$(grep -o 'plugin:kryptcode:hook:[^	 ]*' "$o" | head -1)
  # Muse hides the session from hooks, so the hook has to run and say nothing, whether KryptCode is there or not
  echo '{"event":"SessionStart","stdin":{"hook_event_name":"SessionStart","source":"startup"}}' > "$P/muse-hook.json"
  kc_up
  for pre in "" "$KC"; do
    mu_env PATH="$KCBIN:$BASE_PATH" OTHER_API_KEY="$REAL_LOOKING" ${pre:+"$pre" exec --agent muse --config "$LAB_CFG" --} \
      muse plugins hook test "$id" --fixture "$(native "$P/muse-hook.json")" --json >"$o" 2>"$o.stderr"
    same "the start hook runs and claims nothing${pre:+, behind KryptCode too}: Muse hides the session from it" "$(jq -c '.terminals[] | [.status, .exit_code, .stdout, .stderr]' "$o")" '["completed",0,"",""]' || cat "$o" "$o.stderr"
  done; cat "$o" >> "$P/muse-hook.txt"
}
uninstall_checks() {
  local o="$P/muse-uninstall.txt"
  { cli plugins remove kryptcode --delete-data; cli plugins marketplace remove kryptcode; cli plugins list; } >"$o" 2>&1
  hasnt "uninstalls while the gateway runs" "$o" "enabled=true"
  same "the user's own settings are unchanged" "$(jq -S 'with_entries(select(.key as $k | $b[0] | has($k)))' --slurpfile b "$P/muse-settings.before" "$H/.config/muse/settings.json")" "$(jq -S . "$P/muse-settings.before")"
  info "Muse itself adds these settings: $(jq -c --slurpfile b "$P/muse-settings.before" 'with_entries(select(.key as $k | $b[0] | has($k) | not))' "$H/.config/muse/settings.json")"
  info "files left: $(find "$H/.local/share/muse" "$H/.config/muse" -path '*kryptcode*' -type f | wc -l | tr -d ' ')"
  behind plugin-status "$P/muse-gone.out"; results > "$P/muse-gone.txt"
  has "after uninstall the gateway still protects the session" "$P/muse-gone.txt" "KryptCode: ON for this session"
}
