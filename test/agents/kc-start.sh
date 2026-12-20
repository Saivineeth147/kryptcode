#!/usr/bin/env bash
# Start kryptcode run (in a pty, answering asks from $RUN/answers). Extra args go to `kryptcode run`.
set -euo pipefail
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
set -a; . "$RUN/secrets.env"; set +a
nohup "${ENV0[@]}" PATH="$LAB_PATH" HOME="$LAB_HOME" LAB_OS="$LAB_OS" RUN="$RUN" SSL_CERT_FILE="$RUN/pki/bundle.pem" \
  LAB_MODEL_KEY_ANTHROPIC="$LAB_MODEL_KEY_ANTHROPIC" LAB_MODEL_KEY_OPENAI="$LAB_MODEL_KEY_OPENAI" LAB_API_KEY="$LAB_API_KEY" \
  KC="$KC" KC_CONFIG="$RUN/kc/kryptcode.yaml" python3 -I "$LAB/kcrun.py" "$@" >>"$RUN/kcrun-driver.log" 2>&1 &
echo $! > "$RUN/pids/kcdriver"
for i in $(seq 50); do curl -s --noproxy '*' -o /dev/null http://127.0.0.1:8787/ 2>/dev/null && break; sleep 0.1; done
echo "kryptcode pid $(cat "$RUN/kc.pid")"
