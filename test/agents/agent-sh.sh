#!/usr/bin/env bash
# Run a shell command as an agent through KryptCode. Usage: agent-sh.sh AGENT 'command'
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
clean_env PATH="$LAB_PATH" HOME="$LAB_HOME" "$KC" exec --agent "$1" ${LAB_LOCK:+--lock} --config "$RUN/kc/kryptcode.yaml" -- bash -c "$2"
