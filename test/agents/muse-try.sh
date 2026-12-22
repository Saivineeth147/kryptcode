# Exploration only: how Muse starts on Windows.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"; set -a; . "$RUN/secrets.env"; set +a
H="$(cygpath -m "$USERPROFILE")/lab home"; mkdir -p "$H/.config/muse" "$H/AppData/Roaming/muse" "$H/AppData/Local/muse" "$H/.muse"
W=$(cygpath -w "$H"); cp "$LAB/scenarios.json" "$RUN/"; bash "$LAB/kc-start.sh"
S='{"schema_version":1,"provider":"meta","model":"lab-model","endpoint_transport":{"base_url":"https://model.lab.test/v1","auth":"bearer"}}'
for d in .config/muse AppData/Roaming/muse AppData/Local/muse .muse; do echo "$S" > "$H/$d/settings.json"; done
m() { clean_env HOME="$H" USERPROFILE="$W" APPDATA="$W\\AppData\\Roaming" LOCALAPPDATA="$W\\AppData\\Local" MUSE_NO_AUTO_UPDATE=1 TERM=dumb PATH="$LAB_PATH" SSL_CERT_FILE="$(cygpath -w "$RUN/pki/bundle.pem")" META_API_KEY=lab-key "$@"; }
mkdir -p "$RUN/work"; cd "$RUN/work"; git init -q .
try() { for a in "--sandbox-network enabled" "--sandbox-network proxy-only"; do echo "=== $a"; date; : > "$RUN/fakemodel.jsonl"; m timeout 60 muse exec --trust-workspace --approval-mode never --approval-judge off $a "SCENARIO=${SCN:-plugin-status}" </dev/null 2>&1 | head -20
  jq -c '.last_tool_result' "$RUN/fakemodel.jsonl" | grep -v null | sort -u | cut -c1-1500 | head -6; done; }
m muse sandbox windows setup 2>&1 | grep status
try; W2="$(cygpath -m "$USERPROFILE")/work dir"; mkdir -p "$W2"; cd "$W2"; git init -q .; pwd; try
m "$KC" exec --agent muse --config "$RUN/kc/kryptcode.yaml" -- muse exec --trust-workspace --approval-mode never --approval-judge off --sandbox-network enabled "SCENARIO=plugin-status" </dev/null 2>&1 | tail -3;  jq -c .last_tool_result "$RUN/fakemodel.jsonl" | grep -v null | cut -c1-1500
