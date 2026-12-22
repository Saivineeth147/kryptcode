# Exploration only: what muse plugins hook test wants, and what a hook sees.
. "$(cd "$(dirname "$0")" && pwd)/env.sh"; set -a; . "$RUN/secrets.env"; set +a
H="$RUN/mh"; mkdir -p "$H/.config/muse"; bash "$LAB/kc-start.sh"; KD=$(dirname "$KC")
m() { clean_env HOME="$H" XDG_CONFIG_HOME="$H/.config" XDG_DATA_HOME="$H/.local/share" MUSE_NO_AUTO_UPDATE=1 TERM=dumb PATH="$KD:$LAB_PATH" OTHER_API_KEY=sk-proj-FAKEfakeFAKEfakeFAKEfake1234 "$@"; }
m muse plugins marketplace add kryptcode https://github.com/Saivineeth147/kryptcode.git 2>&1 | grep -v diagnostic; m muse plugins install kryptcode@kryptcode 2>&1 | grep -v diagnostic; m muse plugins approve kryptcode; m muse plugins list
D=$(find "$H/.local/share/muse/plugins/cache" -type d -path '*kryptcode*/package' | head -1); (cd "$D" && find . -type f | sort | xargs sha256sum | sha256sum); (cd "$LAB/../../plugins/kryptcode" && find . -type f | sort | xargs sha256sum | sha256sum)
