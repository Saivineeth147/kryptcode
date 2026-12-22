# Exploration only: how Muse starts on Windows.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"; set -a; . "$RUN/secrets.env"; set +a
H="$RUN/mh"; mkdir -p "$H/.config/muse" "$H/AppData/Roaming/muse" "$H/AppData/Local/muse" "$H/.muse"
W=$(cygpath -w "$H"); cp "$LAB/scenarios.json" "$RUN/"; bash "$LAB/kc-start.sh"
S='{"schema_version":1,"provider":"meta","model":"lab-model","endpoint_transport":{"base_url":"https://model.lab.test/v1","auth":"bearer"}}'
for d in .config/muse AppData/Roaming/muse AppData/Local/muse .muse; do echo "$S" > "$H/$d/settings.json"; done
m() { clean_env HOME="$H" USERPROFILE="$W" APPDATA="$W\\AppData\\Roaming" LOCALAPPDATA="$W\\AppData\\Local" MUSE_NO_AUTO_UPDATE=1 TERM=dumb PATH="$LAB_PATH" SSL_CERT_FILE="$(cygpath -w "$RUN/pki/bundle.pem")" META_API_KEY=lab-key "$@"; }
m muse config --help 2>&1 | head -20; m muse config path 2>&1 | head; m muse sandbox --help 2>&1 | head -20; m muse doctor 2>&1 | head -40
cd "$RUN/work"
for a in "--sandbox-network enabled" "--disable-sandbox"; do echo "=== $a"; m timeout 40 muse exec --approval-mode never --approval-judge off $a "SCENARIO=plugin-status" </dev/null 2>&1 | head -40; echo "exit ${PIPESTATUS[0]}"; done
echo "=== files"; find "$H" -type f | head -60; echo "=== model"; cut -c1-200 "$RUN/fakemodel.jsonl" | tail -5; tail -5 "$RUN/fakemodel.log" "$RUN/front.log" | cut -c1-300
find "$H" -name '*.log' -exec tail -30 {} \; | cut -c1-400
