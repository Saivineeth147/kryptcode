#!/usr/bin/env bash
# Build KryptCode from a copy of the repo and set up its lab config dir.
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
SRC=${SRC:-$(cd "$LAB/../.." && pwd)}
[ -x "$KC" ] || (cd "$SRC" && go build -o "$KC" ./cmd/kryptcode)
mkdir -p "$RUN/kc"
clean_env PATH="$LAB_PATH" HOME="$RUN/kc/inithome" "$KC" init --config "$RUN/kc/kryptcode.yaml" >/dev/null
cp "$LAB/kryptcode.lab.yaml" "$RUN/kc/kryptcode.yaml"; chmod 600 "$RUN/kc/kryptcode.yaml"
mkdir -p "$RUN/kc/home"; chmod 700 "$RUN/kc/home"
( set -a; . "$RUN/secrets.env"; umask 077; printf '%s' "$LAB_PUNCT_KEY" > "$RUN/kc/punct.key"; python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.argv[1]))' "$LAB_QUOTE_KEY_B64" > "$RUN/kc/quote.key" )  # run 3: quote.key has both quote marks  # from_file secret with punctuation
echo "KryptCode $("$KC" version) config in $RUN/kc"
