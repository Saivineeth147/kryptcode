# GitHub Copilot CLI, for run-plugins.sh, with its bring-your-own-key provider. It gives what a start hook says to the
# model and shows the user nothing, so the checks look at what the model was sent.
AGENT_NAME=copilot MODEL_KEY=$LAB_MODEL_KEY_OPENAI HOOK=none

cp_env() {
  local home=(HOME="$H"); [ "$LAB_OS" = windows ] && home+=(USERPROFILE="$(cygpath -w "$H")")
  clean_env "${home[@]}" COPILOT_HOME="$H/.copilot" COPILOT_AUTO_UPDATE=false TERM=dumb \
    COPILOT_PROVIDER_BASE_URL=https://model.lab.test/v1 COPILOT_PROVIDER_WIRE_API=responses COPILOT_MODEL=lab-model "$@"
}
cli() { cp_env PATH="$BASE_PATH" copilot "$@"; }
setup() {
  mkdir -p "$H/.copilot"
  echo '{"theme":"dark","hooks":{"sessionStart":[{"type":"command","command":"echo {}"}]}}' > "$H/.copilot/settings.json"
  cp "$H/.copilot/settings.json" "$P/copilot-settings.before"
}
launch() {
  local mode=$1 pre=() env=(PATH="$WITH_PATH" RUN="$RUN" KC="$KC" LAB_PATH="$LAB_PATH")
  case $mode in
    behind|down) pre=("$KC" exec --agent copilot --config "$LAB_CFG" --) ;;
    bare) env+=(KRYPTCODE_CONFIG="$LAB_CFG" SSL_CERT_FILE="$RUN/pki/bundle.pem" NODE_EXTRA_CA_CERTS="$RUN/pki/ca.pem" COPILOT_PROVIDER_API_KEY=lab-key OTHER_API_KEY="$REAL_LOOKING") ;;
  esac
  cd "${CWD:-$RUN/work}" || return
  cp_env "${env[@]}" ${pre[@]+"${pre[@]}"} timeout 120 copilot -p "SCENARIO=$SC" --allow-all </dev/null >"$OUT" 2>"$OUT.stderr"
  cd "$RUN"
}
message() { :; }
told() { jq -r 'select(.main and .step==0) | .kryptcode[]' "$RUN/fakemodel.jsonl"; }
install_checks() {
  local o="$P/copilot-install.txt"
  publish 0.0.1
  { cli plugin marketplace add Saivineeth147/kryptcode; cli plugin install kryptcode@kryptcode; } >"$o" 2>&1
  has "installs from the repository" "$o" 'Marketplace "kryptcode" added' 'Plugin "kryptcode" installed'
  cli plugin install kryptcode@kryptcode >"$o" 2>&1; cli plugin list >"$o" 2>&1
  same "a second install changes nothing" "$(grep -c 'kryptcode@kryptcode.*0\.0\.1' "$o")" 1 || cat "$o"
  publish "$VERSION"
  { cli plugin marketplace update kryptcode; cli plugin update kryptcode@kryptcode; } >"$o" 2>&1; cli plugin list >>"$o" 2>&1
  same "updates over an older copy" "$(grep -c "kryptcode@kryptcode (v$VERSION)" "$o")" 1 || cat "$o"
  bash "$LAB/reset-logs.sh"; kc_up; behind plugin-status "$P/copilot-ctx.out"; told > "$P/copilot-ctx.txt"
  has "behind KryptCode: the model is told so" "$P/copilot-ctx.txt" "requests go through KryptCode"
  bash "$LAB/reset-logs.sh"; SC=plugin-status OUT="$P/copilot-ctx.out" WITH_PATH="$KCBIN:$BASE_PATH" launch bare; told > "$P/copilot-ctx.txt"
  has "not behind KryptCode: the model is asked to tell the user" "$P/copilot-ctx.txt" "not confirmed to run behind it" "Begin your next reply"
}
uninstall_checks() {
  local o="$P/copilot-uninstall.txt"
  { cli plugin uninstall kryptcode@kryptcode; cli plugin marketplace remove kryptcode; cli plugin list; } >"$o" 2>&1
  hasnt "uninstalls while the gateway runs" "$o" "kryptcode@kryptcode (v"
  same "the user's own settings are unchanged" "$(jq -S 'del(.enabledPlugins, .extraKnownMarketplaces)' "$H/.copilot/settings.json")" "$(jq -S . "$P/copilot-settings.before")"
  info "Copilot itself keeps: $(jq -c '{enabledPlugins, extraKnownMarketplaces}' "$H/.copilot/settings.json")"
  same "no plugin files are left" "$(find "$H/.copilot/installed-plugins" -type f -path '*kryptcode*' 2>/dev/null)" ""
  bash "$LAB/reset-logs.sh"; behind plugin-status "$P/copilot-gone.out"; results > "$P/copilot-gone.txt"
  same "after uninstall the hook no longer runs" "$(told)" ""
  has "after uninstall the gateway still protects the session" "$P/copilot-gone.txt" "KryptCode: ON for this session"
}
