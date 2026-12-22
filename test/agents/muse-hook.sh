# Exploration only: what muse plugins hook test wants, and what a hook sees.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"; set -a; . "$RUN/secrets.env"; set +a
H="$RUN/mh"; mkdir -p "$H/.config/muse"; bash "$LAB/kc-start.sh"; KD=$(dirname "$KC")
m() { clean_env HOME="$H" XDG_CONFIG_HOME="$H/.config" XDG_DATA_HOME="$H/.local/share" MUSE_NO_AUTO_UPDATE=1 TERM=dumb PATH="$KD:$LAB_PATH" OTHER_API_KEY=sk-proj-FAKEfakeFAKEfakeFAKEfake1234 "$@"; }
SRC=$(cd "$LAB/../.." && pwd); m muse plugins marketplace add kryptcode "$SRC" 2>&1; m muse plugins install kryptcode@kryptcode 2>&1; m muse plugins approve kryptcode; m muse plugins inspect kryptcode | tee "$RUN/i.txt"
id=$(grep -o 'plugin:kryptcode:hook:[^	 ]*' "$RUN/i.txt" | head -1); echo "id $id"; m muse plugins hook test --help
for b in "KRYPTCODE_CONFIG=$RUN/kc/kryptcode.yaml $KC exec --agent muse --config $RUN/kc/kryptcode.yaml -- env" "env"; do :; done
echo '{"event":"SessionStart","stdin":{"hook_event_name":"SessionStart","source":"startup"}}' > "$RUN/f.json"
echo "=== bare"; m muse plugins hook test "$id" --fixture "$RUN/f.json" --json 2>&1 | head -60
echo "=== behind"; m "$KC" exec --agent muse --config "$RUN/kc/kryptcode.yaml" -- muse plugins hook test "$id" --fixture "$RUN/f.json" --json 2>&1 | head -60
# what a real session gives a hook
mkdir -p "$RUN/work"; cd "$RUN/work"; mkdir -p "$RUN/bin2"; printf '#!/bin/sh\n{ date; echo "args $*"; env | cut -d= -f1 | sort | tr "\\n" " "; echo; "%s" "$@"; echo "exit $?"; } >> "%s" 2>&1\n' "$KC" "$RUN/seen.txt" > "$RUN/bin2/kryptcode"; chmod +x "$RUN/bin2/kryptcode"; cat "$RUN/bin2/kryptcode"
S='{"schema_version":1,"provider":"meta","model":"lab-model","endpoint_transport":{"base_url":"https://model.lab.test/v1","auth":"bearer"}}'; cp "$H/.config/muse/settings.json" "$RUN/s.keep"; jq -n --argjson a "$S" --slurpfile b "$RUN/s.keep" '$b[0]*$a' > "$H/.config/muse/settings.json"
LAB_PATH="$RUN/bin2:$LAB_PATH"; KD="$RUN/bin2"; cp "$LAB/scenarios.json" "$RUN/"
for t in behind bare; do rm -f "$RUN/seen.txt"; pre=(); [ $t = bare ] || pre=("$KC" exec --agent muse --config "$RUN/kc/kryptcode.yaml" --)
m SSL_CERT_FILE="$RUN/pki/bundle.pem" META_API_KEY=lab-key "${pre[@]}" timeout 60 muse exec --trust-workspace --approval-mode never --approval-judge off --sandbox-network enabled "SCENARIO=plugin-status" </dev/null 2>&1 | tail -5; echo "=== real session, $t"; cat "$RUN/seen.txt"; done
