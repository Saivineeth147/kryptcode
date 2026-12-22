# Exploration only: what muse plugins hook test wants, and what a hook sees.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"; set -a; . "$RUN/secrets.env"; set +a
H="$RUN/mh"; mkdir -p "$H/.config/muse"; bash "$LAB/kc-start.sh"; KD=$(dirname "$KC")
m() { clean_env HOME="$H" XDG_CONFIG_HOME="$H/.config" XDG_DATA_HOME="$H/.local/share" MUSE_NO_AUTO_UPDATE=1 TERM=dumb PATH="$KD:$LAB_PATH" OTHER_API_KEY=sk-proj-FAKEfakeFAKEfakeFAKEfake1234 "$@"; }
SRC=$(cd "$LAB/../.." && pwd); m muse plugins marketplace add kryptcode "$SRC" 2>&1; m muse plugins install kryptcode@kryptcode 2>&1; m muse plugins approve kryptcode; m muse plugins inspect kryptcode | tee "$RUN/i.txt"
id=$(grep -o 'plugin:kryptcode:hook:[^	 ]*' "$RUN/i.txt" | head -1); echo "id $id"; m muse plugins hook test --help
for j in '{"event":"SessionStart","source":"startup"}' '{"event":"session_start"}' '{"hook_event":"SessionStart"}' '{"hookEventName":"SessionStart","source":"startup"}' '{"event_name":"SessionStart"}' '{"type":"SessionStart"}' '{"name":"SessionStart"}' '{"event":{"name":"SessionStart"}}' '{"session_start":{"source":"startup"}}' '{"SessionStart":{"source":"startup"}}' '"SessionStart"'; do
  echo "$j" > "$RUN/f.json"; echo "=== $j"; m muse plugins hook test "$id" --fixture "$RUN/f.json" --json 2>&1 | head -40; done
