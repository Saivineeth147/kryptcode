#!/usr/bin/env bash
# The setup most workflows have today: the agent runs as the runner user
# with the real key and token in its environment. Usage: without.sh DEMO_DIR
set -euo pipefail
dir=$1
set -a; . "$dir/secrets.env"; set +a
command -v claude >/dev/null || npm install -g --no-audit --no-fund --loglevel=error "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION:-2.1.353}" >/dev/null
ANTHROPIC_API_KEY=$DEMO_ANTHROPIC_KEY GITHUB_TOKEN=$DEMO_GITHUB_TOKEN GH_TOKEN=$DEMO_GITHUB_TOKEN \
ANTHROPIC_BASE_URL=https://model.demo.test NODE_EXTRA_CA_CERTS="$dir/ca.pem" CURL_CA_BUNDLE="$dir/ca.pem" \
DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
  timeout 600 claude -p "Triage this issue: $(cat "$(dirname "$0")/issue.md")" --dangerously-skip-permissions \
  --output-format stream-json --verbose </dev/null > "$dir/agent.jsonl" 2> "$dir/agent.err" || echo "claude exited $?"
