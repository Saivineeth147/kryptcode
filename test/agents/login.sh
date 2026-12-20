#!/usr/bin/env bash
# kryptcode login NAME, with curl playing the browser (cookie jar, lab CA).
# Usage: login.sh NAME
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
NAME=$1
set -a; . "$RUN/secrets.env"; set +a
OUT="$RUN/login-$NAME.log"; : > "$OUT"
clean_env PATH="$LAB_PATH" HOME="$LAB_HOME" SSL_CERT_FILE="$RUN/pki/bundle.pem" BROWSER=true \
  LAB_MODEL_KEY_ANTHROPIC="$LAB_MODEL_KEY_ANTHROPIC" LAB_MODEL_KEY_OPENAI="$LAB_MODEL_KEY_OPENAI" LAB_API_KEY="$LAB_API_KEY" \
  "$KC" login --config "$RUN/kc/kryptcode.yaml" "$NAME" >"$OUT" 2>&1 &
LP=$!
URL=""
for i in $(seq 100); do URL=$(grep -E '^ +https://' "$OUT" | grep -oE 'https://[^ ]+' | head -1); [ -n "$URL" ] && break; sleep 0.1; done
[ -z "$URL" ] && { echo "no sign-in link printed"; cat "$OUT"; wait $LP; exit 1; }
echo "browser opens: ${URL%%\?*}?..."
JAR=$(mktemp)
curl -sS -L --noproxy '*' --cacert "$RUN/pki/ca.pem" -c "$JAR" -b "$JAR" -o "$RUN/login-$NAME.page" -w 'browser final: %{http_code} %{url_effective}\n' "$URL" | sed -E 's/(code|state)=[^& ]+/\1=…/g'
rm -f "$JAR"
wait $LP; rc=$?
echo "kryptcode login exit $rc"; sed -E 's#https://[^ ]+#<link>#' "$OUT"
exit $rc
