#!/usr/bin/env bash
# run mode: run the agent CLI as user kcagent in a locked-down systemd
# service whose only way to the network is the gateway. No secrets in this
# step's environment; the agent gets placeholders.
set -euo pipefail
. "$GITHUB_ACTION_PATH/scripts/lib.sh"
[ "$(state_get "done")" = 1 ] && [ "$(state_get mode)" = run ] || die "setup did not finish in run mode"
agent=$(state_get agent)
port=$(state_get port)
ws=${GITHUB_WORKSPACE:?}
timeout=${KC_TIMEOUT_MINUTES:-30}
[[ "$timeout" =~ ^[0-9]{1,4}$ ]] && [ "$timeout" -ge 1 ] || die "timeout-minutes must be a whole number of minutes"
[ -n "${KC_PROMPT:-}" ] || die "run mode needs a prompt"
case "$ws" in /home/*) ;; *) die "the workspace must be under /home (it is $ws)" ;; esac

# ---- install the agent CLI, root-owned, so the agent cannot change it ----
version=$(state_get agent-version)
case $agent in
  claude) pkg=@anthropic-ai/claude-code; bin=claude; : "${version:=2.1.353}" ;;
  codex)  pkg=@openai/codex;             bin=codex;  : "${version:=0.179.0}" ;;
  gemini) pkg=@google/gemini-cli;        bin=gemini; : "${version:=0.74.1}" ;;
esac
[[ "$version" =~ ^[0-9A-Za-z.+-]{1,64}$ ]] || die "agent-version '$version' is not a version"
command -v node >/dev/null && command -v npm >/dev/null || die "Node.js is needed for the agent CLI; add actions/setup-node before this step"
nodedir=$(dirname "$(command -v node)")
agents=$KC_LIB/agents
if [ ! -x "$agents/bin/$bin" ]; then
  note "installing $pkg@$version"
  mapfile -t netenv < <(sudo cat "$KC_STATE/netenv" 2>/dev/null | grep -v '^$' || true)
  sudo env -i ${netenv[@]+"${netenv[@]}"} PATH="$nodedir:/usr/local/bin:/usr/bin:/bin" HOME=/root npm_config_update_notifier=false \
    npm install --global --prefix "$agents" --no-audit --no-fund --loglevel=error "$pkg@$version" >/dev/null \
    || die "npm install $pkg@$version failed"
fi
"$agents/bin/$bin" --version 2>/dev/null | head -1 | sed "s/^/kryptcode-action: $bin /" || true

# ---- the agent's environment: placeholders, proxy, CA, GitHub context ----
token=$(sudo cat "$KC_HOME/agent.token")
echo "::add-mask::$token"
proxy="http://agent:$token@127.0.0.1:$port"
# shellcheck disable=SC2054 # commas in NO_PROXY are part of the value
envs=(
  PATH="$agents/bin:$nodedir:$PATH" HOME="$KC_AGENT_HOME" USER=kcagent LOGNAME=kcagent SHELL=/bin/bash
  LANG=C.UTF-8 TERM=dumb CI=true GITHUB_ACTIONS=true
  HTTPS_PROXY="$proxy" https_proxy="$proxy" HTTP_PROXY="$proxy" http_proxy="$proxy" ALL_PROXY="$proxy" all_proxy="$proxy"
  NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1
  NODE_EXTRA_CA_CERTS="$KC_PUBLIC/ca.pem" NODE_USE_ENV_PROXY=1
  SSL_CERT_FILE="$KC_PUBLIC/ca-bundle.pem" REQUESTS_CA_BUNDLE="$KC_PUBLIC/ca-bundle.pem" CURL_CA_BUNDLE="$KC_PUBLIC/ca-bundle.pem"
  GIT_SSL_CAINFO="$KC_PUBLIC/ca-bundle.pem" CODEX_CA_CERTIFICATE="$KC_PUBLIC/ca-bundle.pem"
  KRYPTCODE_AGENT=agent GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1
  # git: placeholder credentials for github.com, identity for commits.
  GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=4
  GIT_CONFIG_KEY_0=credential.https://github.com.helper
  'GIT_CONFIG_VALUE_0=!f() { test "$1" = get && echo username=x-access-token && echo "password=$GITHUB_TOKEN"; }; f'
  GIT_CONFIG_KEY_1=user.name GIT_CONFIG_VALUE_1="${KC_GIT_USER_NAME:-github-actions[bot]}"
  GIT_CONFIG_KEY_2=user.email GIT_CONFIG_VALUE_2="${KC_GIT_USER_EMAIL:-41898282+github-actions[bot]@users.noreply.github.com}"
  GIT_CONFIG_KEY_3=safe.directory GIT_CONFIG_VALUE_3="$ws"
)
for k in GITHUB_REPOSITORY GITHUB_REPOSITORY_OWNER GITHUB_SERVER_URL GITHUB_API_URL GITHUB_GRAPHQL_URL GITHUB_RUN_ID \
         GITHUB_RUN_NUMBER GITHUB_SHA GITHUB_REF GITHUB_REF_NAME GITHUB_HEAD_REF GITHUB_BASE_REF GITHUB_EVENT_NAME \
         GITHUB_ACTOR GITHUB_WORKFLOW GITHUB_JOB; do
  [ -n "${!k:-}" ] && envs+=("$k=${!k}")
done
if [ -f "${GITHUB_EVENT_PATH:-}" ]; then
  sudo install -o kcagent -g kcagent -m 0600 "$GITHUB_EVENT_PATH" "$KC_AGENT_HOME/event.json"
  envs+=(GITHUB_EVENT_PATH="$KC_AGENT_HOME/event.json")
fi
while IFS='=' read -r name ph; do
  sudo test -f "$KC_SECRETS/$name" || continue
  case $name in
    github) envs+=(GITHUB_TOKEN="$ph" GH_TOKEN="$ph") ;;
    anthropic) envs+=(ANTHROPIC_API_KEY="$ph") ;;
    openai) envs+=(OPENAI_API_KEY="$ph" CODEX_API_KEY="$ph") ;;
    gemini) envs+=(GEMINI_API_KEY="$ph") ;;
  esac
done < <("$KC_CI" placeholders)

cmd=("$agents/bin/$bin")
case $agent in
  claude)
    envs+=(DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 IS_SANDBOX=1)
    host=$(state_get anthropic-host)
    [ "$host" = api.anthropic.com ] || envs+=(ANTHROPIC_BASE_URL="https://$host")
    # The sandbox around the agent is the boundary, so the agent does not ask.
    cmd+=(-p "$KC_PROMPT" --dangerously-skip-permissions) ;;
  codex)
    host=$(state_get openai-host)
    sudo install -d -o kcagent -g kcagent -m 0700 "$KC_AGENT_HOME/.codex"
    {
      printf '%s\n' 'approval_policy = "never"' 'sandbox_mode = "danger-full-access"'
      # Another host (a gateway or a test server) needs its own provider entry;
      # give such a provider a model with agent-args (-m NAME).
      if [ "$host" != api.openai.com ]; then
        printf '%s\n' 'model_provider = "kryptcode"' '' '[model_providers.kryptcode]' 'name = "OpenAI via KryptCode"' \
          "base_url = \"https://$host/v1\"" 'env_key = "OPENAI_API_KEY"' 'wire_api = "responses"'
      fi
    } | sudo install -o kcagent -g kcagent -m 0600 /dev/stdin "$KC_AGENT_HOME/.codex/config.toml"
    envs+=(CODEX_HOME="$KC_AGENT_HOME/.codex")
    cmd+=(exec --skip-git-repo-check "$KC_PROMPT") ;;
  gemini)
    host=$(state_get gemini-host)
    [ "$host" = generativelanguage.googleapis.com ] || envs+=(GOOGLE_GEMINI_BASE_URL="https://$host")
    sudo install -d -o kcagent -g kcagent -m 0700 "$KC_AGENT_HOME/.gemini"
    # Folder trust off: the sandbox around the agent is the boundary, and an
    # untrusted folder would turn --yolo back into asking, which CI cannot answer.
    printf '%s\n' '{"security":{"auth":{"selectedType":"gemini-api-key"},"folderTrust":{"enabled":false}},"privacy":{"usageStatisticsEnabled":false},"telemetry":{"enabled":false}}' \
      | sudo install -o kcagent -g kcagent -m 0600 /dev/stdin "$KC_AGENT_HOME/.gemini/settings.json"
    cmd+=(-p "$KC_PROMPT" --yolo) ;;
esac
while IFS= read -r a; do [ -n "$a" ] && cmd+=("$a"); done <<< "${KC_AGENT_ARGS:-}"

# ---- one way out: TCP to the gateway on 127.0.0.1 ----
sudo iptables -w -N KCAGENT 2>/dev/null || sudo iptables -w -F KCAGENT
sudo iptables -w -A KCAGENT -o lo -d 127.0.0.1 -p tcp --dport "$port" -j ACCEPT
sudo iptables -w -A KCAGENT -p tcp -j REJECT --reject-with tcp-reset
sudo iptables -w -A KCAGENT -j REJECT
sudo iptables -w -C OUTPUT -m owner --uid-owner kcagent -j KCAGENT 2>/dev/null || sudo iptables -w -I OUTPUT 1 -m owner --uid-owner kcagent -j KCAGENT
sudo ip6tables -w -C OUTPUT -m owner --uid-owner kcagent -j REJECT 2>/dev/null || sudo ip6tables -w -I OUTPUT 1 -m owner --uid-owner kcagent -j REJECT

# ---- hand the workspace to the agent's user ----
sudo chown -R --no-dereference kcagent:kcagent "$ws"
restore() {
  sudo systemctl stop kryptcode-agent.service 2>/dev/null || true
  sudo pkill -KILL -u kcagent 2>/dev/null || true
  # Network rules stay until no kcagent process is left.
  if ! pgrep -u kcagent >/dev/null 2>&1; then
    sudo iptables -w -D OUTPUT -m owner --uid-owner kcagent -j KCAGENT 2>/dev/null || true
    sudo iptables -w -F KCAGENT 2>/dev/null && sudo iptables -w -X KCAGENT 2>/dev/null || true
    sudo ip6tables -w -D OUTPUT -m owner --uid-owner kcagent -j REJECT 2>/dev/null || true
  fi
  sudo chown -R --no-dereference "$(id -u):$(id -g)" "$ws"
}
trap restore EXIT

props=(
  -p User=kcagent -p Group=kcagent -p WorkingDirectory="$ws" -p KillMode=control-group -p RuntimeMaxSec="$((timeout * 60))"
  -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= -p RestrictSUIDSGID=yes -p LockPersonality=yes
  -p PrivateTmp=yes -p PrivateDevices=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes
  -p ProtectControlGroups=yes -p ProtectClock=yes -p ProtectHostname=yes -p ProtectProc=invisible
  -p ProtectSystem=strict -p ReadWritePaths="$ws" -p ReadWritePaths="$KC_AGENT_HOME"
  -p TemporaryFileSystem=/home -p BindPaths="$ws"
  -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"
  -p IPAddressDeny=any -p IPAddressAllow=127.0.0.1/32
)
for p in "$KC_HOME" "$KC_LOGDIR" /var/log /root /mnt /run/docker.sock /var/run/docker.sock /run/containerd /run/podman \
         /run/dbus /var/run/dbus /run/systemd/resolve /run/user /etc/kryptcode-sudoers-backup /opt/runner /opt/actionarchivecache; do
  props+=(-p "InaccessiblePaths=-$p")
done
for e in "${envs[@]}"; do props+=(--setenv="$e"); done

note "starting $bin as kcagent; network only through KryptCode on 127.0.0.1:$port"
set +e
sudo systemd-run --quiet --wait --pipe --collect --unit=kryptcode-agent "${props[@]}" -- "${cmd[@]}" </dev/null
rc=$?
set -e
echo "exit-code=$rc" >> "$GITHUB_OUTPUT"
restore
trap - EXIT

# The workspace now holds what the agent wrote, and later steps may run it
# (a git hook or core.fsmonitor in .git/config runs on the next git
# command). With sudo, such a step could read the runner process's memory,
# which holds this job's secrets. So: stop the gateway, delete its secrets,
# and take sudo and containers away for the rest of the job.
sudo systemctl stop "$KC_GATEWAY_UNIT" 2>/dev/null || true
sudo find "$KC_SECRETS" -type f -exec shred -u {} + 2>/dev/null || sudo rm -f "$KC_SECRETS"/*
sudo rm -f "$KC_HOME/agent.token" "$KC_CONFIG"
sudo bash "$GITHUB_ACTION_PATH/scripts/lockdown.sh" "$(id -un)"
note "gateway stopped and its secrets deleted; sudo and containers are off for the rest of this job"
[ "$rc" = 0 ] || die "$bin exited with $rc"
