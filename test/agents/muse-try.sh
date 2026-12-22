# Exploration only: how Muse starts on Windows.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"; set -a; . "$RUN/secrets.env"; set +a
H="$RUN/mh"; mkdir -p "$H/.config/muse" "$H/AppData/Roaming/muse" "$H/AppData/Local/muse" "$H/.muse"
W=$(cygpath -w "$H"); cp "$LAB/scenarios.json" "$RUN/"; bash "$LAB/kc-start.sh"
S='{"schema_version":1,"provider":"meta","model":"lab-model","endpoint_transport":{"base_url":"https://model.lab.test/v1","auth":"bearer"}}'
for d in .config/muse AppData/Roaming/muse AppData/Local/muse .muse; do echo "$S" > "$H/$d/settings.json"; done
m() { clean_env HOME="$H" USERPROFILE="$W" APPDATA="$W\\AppData\\Roaming" LOCALAPPDATA="$W\\AppData\\Local" MUSE_NO_AUTO_UPDATE=1 TERM=dumb PATH="$LAB_PATH" SSL_CERT_FILE="$(cygpath -w "$RUN/pki/bundle.pem")" META_API_KEY=lab-key "$@"; }
mkdir -p "$RUN/work"; cd "$RUN/work"; git init -q .
m muse sandbox windows check 2>&1 | head -20
try() { for a in "--sandbox-network enabled" "--sandbox-network proxy-only" "--disable-sandbox"; do echo "=== $a"; date; : > "$RUN/fakemodel.jsonl"; m timeout 60 muse exec --trust-workspace --approval-mode never --approval-judge off $a "SCENARIO=plugin-status" </dev/null 2>&1 | head -20
  jq -c '[.main,.step,.tools,.last_tool_result]' "$RUN/fakemodel.jsonl" | awk 'length>0' | sort -u | cut -c1-1500 | head -6; done; }
try; echo "=== setup"; m muse sandbox windows setup 2>&1 | head -30; m muse sandbox windows check 2>&1 | head; try
