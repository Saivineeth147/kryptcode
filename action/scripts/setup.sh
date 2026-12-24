#!/usr/bin/env bash
# Setup step: build KryptCode, create the gateway's user, write its config
# and secrets, start it, and clean checkout credentials out of the
# workspace. Runs as the runner user, with sudo, before anything untrusted.
# Secret values arrive in KC_*_API_KEY and KC_GITHUB_TOKEN.
set -euo pipefail
umask 077
. "$GITHUB_ACTION_PATH/scripts/lib.sh"

# ---- what we can protect ----
[ "${RUNNER_OS:-}" = Linux ] || die "this version runs on Linux runners only (this is ${RUNNER_OS:-unknown}); see docs/ci/DESIGN.md"
if [ "${RUNNER_ENVIRONMENT:-}" != github-hosted ] && [ "${KC_SELF_HOSTED:-false}" != true ]; then
  die "self-hosted runner: the lockdown changes this machine for good. Set self-hosted: true only on a throwaway VM"
fi
command -v systemd-run >/dev/null && [ -d /run/systemd/system ] || die "systemd is needed to run the gateway as its own user"
sudo -n true 2>/dev/null || die "sudo is needed during setup (it runs before the agent)"
command -v iptables >/dev/null || die "iptables is needed"
case "$(cd "$GITHUB_ACTION_PATH" && pwd -P)/" in
  "$(cd "${GITHUB_WORKSPACE:?}" && pwd -P)"/*) die "use the action as OWNER/REPO/action@COMMIT, not from a path in the workspace: the agent can write the workspace" ;;
esac
[ -e "$KC_STATE/done" ] && die "KryptCode is already set up in this job; use one KryptCode step per job"

mode=${KC_MODE:-run}
case "$mode" in run|wrap) ;; *) die "mode must be run or wrap, not '$mode'" ;; esac
agent=${KC_AGENT:-}
if [ "$mode" = run ]; then
  case "$agent" in claude|codex|gemini) ;; *) die "run mode needs agent: claude, codex or gemini" ;; esac
fi
port=${KC_PORT:-8787}
[[ "$port" =~ ^[0-9]{4,5}$ ]] && [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || die "port must be a number from 1024 to 65535"
case "${KC_GITHUB_WRITE:-false}" in true|false) ;; *) die "github-write must be true or false" ;; esac
downloads=${KC_GITHUB_DOWNLOADS:-auto}
case "$downloads" in
  auto) downloads=false; [ "$mode" = wrap ] && downloads=true ;;
  true|false) ;;
  *) die "github-downloads must be auto, true or false" ;;
esac

if [ "$mode" = wrap ] && [ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] && [ "${KC_ALLOW_ID_TOKEN:-false}" != true ]; then
  die "this job has id-token: write, so a later step could mint a token KryptCode never sees (Claude Code Action does this for its GitHub App). Remove id-token: write from the job, or set allow-id-token: true if you know why it is there"
fi

# The agent must get the key for its own provider.
case "$agent" in
  claude) [ -n "${KC_ANTHROPIC_API_KEY:-}" ] || die "agent claude needs anthropic-api-key" ;;
  codex)  [ -n "${KC_OPENAI_API_KEY:-}" ] || die "agent codex needs openai-api-key" ;;
  gemini) [ -n "${KC_GEMINI_API_KEY:-}" ] || die "agent gemini needs gemini-api-key" ;;
esac
for v in KC_ANTHROPIC_API_KEY KC_OPENAI_API_KEY KC_GEMINI_API_KEY KC_GITHUB_TOKEN; do
  val=${!v:-}
  if [ -n "$val" ]; then
    [ "${#val}" -ge 8 ] || die "${v#KC_} is shorter than 8 characters; that is not a real key"
    case "$val" in *$'\n'*|*$'\r'*) die "${v#KC_} contains a line break" ;; esac
  fi
done
if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then die "something already listens on 127.0.0.1:$port; set port: to another one"; fi

# ---- build from the action's own source, with a clean environment ----
src=$(cd "$GITHUB_ACTION_PATH/.." && pwd)
[ -f "$src/go.mod" ] && [ -d "$src/cmd/kryptcode" ] || die "cannot find the KryptCode source next to the action"
command -v go >/dev/null || die "Go is needed to build KryptCode from this action's source; add actions/setup-go before this step"
build=$(mktemp -d "${RUNNER_TEMP:-/tmp}/kc-build.XXXXXX")
# A runner behind an outbound proxy needs it for the module download.
netenv=()
for k in HTTPS_PROXY https_proxy NO_PROXY no_proxy NODE_EXTRA_CA_CERTS; do [ -n "${!k:-}" ] && netenv+=("$k=${!k}"); done
note "building KryptCode from $(git -C "$src" rev-parse --short HEAD 2>/dev/null || echo source)"
(
  cd "$src"
  env -i ${netenv[@]+"${netenv[@]}"} PATH="$(dirname "$(command -v go)"):/usr/local/bin:/usr/bin:/bin" HOME="$build/home" \
    GOPATH="$build/gopath" GOCACHE="$build/cache" GOMODCACHE="$build/mod" GOENV=off GOFLAGS=-mod=readonly \
    GOTOOLCHAIN=auto GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org CGO_ENABLED=0 \
    go build -trimpath -o "$build/out/" ./cmd/kryptcode ./action/cmd/kcci
) || die "building KryptCode failed"
sudo install -d -o root -g root -m 0755 "$KC_LIB"
sudo install -o root -g root -m 0755 "$build/out/kryptcode" "$KC_BIN"
sudo install -o root -g root -m 0755 "$build/out/kcci" "$KC_CI"
chmod -R u+w "$build" && rm -rf "$build"

# ---- users ----
mkuser() { # name home shell
  id -u "$1" >/dev/null 2>&1 || sudo useradd --system --user-group --home-dir "$2" --shell "$3" "$1"
  for g in sudo admin adm docker systemd-journal lxd; do
    if grep -qx "$g" <<< "$(id -nG "$1" | tr ' ' '\n')"; then die "user $1 is in group $g"; fi
  done
}
mkuser kryptcode "$KC_HOME" /usr/sbin/nologin
if [ "$mode" = run ]; then
  mkuser kcagent "$KC_AGENT_HOME" /bin/bash
  sudo install -d -o kcagent -g kcagent -m 0700 "$KC_AGENT_HOME"
fi
sudo install -d -o kryptcode -g kryptcode -m 0700 "$KC_HOME" "$KC_SECRETS" "$KC_HOME/state"
sudo install -d -o root -g root -m 0755 "$KC_PUBLIC" "$KC_LOGDIR" "$KC_STATE"

# ---- secrets: from env to files only the gateway's user can read ----
put_secret() { # name value
  printf '%s' "$2" | sudo install -o kryptcode -g kryptcode -m 0600 /dev/stdin "$KC_SECRETS/$1"
}
args=(--repo "${GITHUB_REPOSITORY:?}" --port "$port" --home "$KC_HOME")
[ -n "${KC_GITHUB_TOKEN:-}" ] && { put_secret github "$KC_GITHUB_TOKEN"; args+=(--github-token-file "$KC_SECRETS/github"); }
[ -n "${KC_ANTHROPIC_API_KEY:-}" ] && { put_secret anthropic "$KC_ANTHROPIC_API_KEY"; args+=(--anthropic-key-file "$KC_SECRETS/anthropic"); }
[ -n "${KC_OPENAI_API_KEY:-}" ] && { put_secret openai "$KC_OPENAI_API_KEY"; args+=(--openai-key-file "$KC_SECRETS/openai"); }
[ -n "${KC_GEMINI_API_KEY:-}" ] && { put_secret gemini "$KC_GEMINI_API_KEY"; args+=(--gemini-key-file "$KC_SECRETS/gemini"); }
# Keep the real values out of everything this script starts from here on.
unset KC_GITHUB_TOKEN KC_ANTHROPIC_API_KEY KC_OPENAI_API_KEY KC_GEMINI_API_KEY
[ "${KC_GITHUB_WRITE:-false}" = true ] && args+=(--github-write)
[ "$downloads" = true ] && args+=(--github-downloads)
args+=(--anthropic-host "${KC_ANTHROPIC_HOST:-api.anthropic.com}" --openai-host "${KC_OPENAI_HOST:-api.openai.com}" --gemini-host "${KC_GEMINI_HOST:-generativelanguage.googleapis.com}")
while IFS= read -r h; do args+=(--allow-host "$h"); done < <(printf '%s\n' "${KC_ALLOW_HOSTS:-}" | tr ', \t' '\n\n\n' | sed 's/#.*//' | grep -v '^[[:space:]]*$' || true)

"$KC_CI" config "${args[@]}" | sudo install -o kryptcode -g kryptcode -m 0600 /dev/stdin "$KC_CONFIG"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | sudo install -o kryptcode -g kryptcode -m 0600 /dev/stdin "$KC_HOME/agent.token"

# Extra CA certificates for upstream test servers.
gw_env=(-p "Environment=HOME=$KC_HOME")
if [ -n "${KC_UPSTREAM_CA:-}" ]; then
  [ -f "$KC_UPSTREAM_CA" ] || die "upstream-ca: $KC_UPSTREAM_CA is not a file"
  cat /etc/ssl/certs/ca-certificates.crt "$KC_UPSTREAM_CA" | sudo install -o kryptcode -g kryptcode -m 0600 /dev/stdin "$KC_HOME/upstream-ca.pem"
  gw_env+=(-p "Environment=SSL_CERT_FILE=$KC_HOME/upstream-ca.pem")
fi

sudo -u kryptcode "$KC_BIN" check --config "$KC_CONFIG" >/dev/null || { sudo -u kryptcode "$KC_BIN" check --config "$KC_CONFIG" || true; die "the generated config does not pass kryptcode check"; }

# ---- start the gateway as its own user, outside the runner's process tree ----
sudo systemd-run --quiet --unit="$KC_GATEWAY_UNIT" --uid=kryptcode --gid=kryptcode \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p PrivateDevices=yes \
  -p ReadWritePaths="$KC_HOME" -p CapabilityBoundingSet= -p AmbientCapabilities= -p ProtectKernelTunables=yes \
  -p ProtectKernelModules=yes -p ProtectControlGroups=yes -p RestrictSUIDSGID=yes -p LockPersonality=yes \
  -p UMask=0077 -p StandardInput=null -p StandardOutput="append:$KC_HOME/gateway.log" -p StandardError="append:$KC_HOME/gateway.log" \
  "${gw_env[@]}" "$KC_BIN" run --config "$KC_CONFIG"

ready=0
for _ in $(seq 1 100); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then ready=1; break; fi
  sudo systemctl is-active --quiet "$KC_GATEWAY_UNIT" || break
  sleep 0.2
done
if [ "$ready" != 1 ]; then
  sudo tail -n 20 "$KC_HOME/gateway.log" >&2 || true
  die "the gateway did not start"
fi
for f in ca.pem ca-bundle.pem; do sudo install -o root -g root -m 0644 "$KC_HOME/$f" "$KC_PUBLIC/$f"; done

# Readable copy of the audit log (the gateway writes it 0600; it never holds secrets).
sudo systemd-run --quiet --unit="$KC_MIRROR_UNIT" -p UMask=0022 -p StandardOutput="append:$KC_LOGDIR/audit.jsonl" \
  -p StandardError=null tail -n +1 -F "$KC_HOME/audit.jsonl"

sudo "$KC_BIN" doctor --config "$KC_CONFIG" --agent agent >/dev/null || {
  sudo "$KC_BIN" doctor --config "$KC_CONFIG" --agent agent || true
  die "kryptcode doctor failed"
}

# ---- process lockdown, for the rest of the job ----
# In wrap mode the agent runs as the same user as Runner.Worker, which holds
# every secret of the job in memory; only Yama keeps it from attaching.
if [ -e /proc/sys/kernel/yama/ptrace_scope ]; then
  sudo sysctl -q -w kernel.yama.ptrace_scope=2 || die "cannot set kernel.yama.ptrace_scope"
elif [ "$mode" = wrap ]; then
  die "this kernel has no Yama, so the runner process's memory cannot be protected from a step in wrap mode; use run mode"
else
  note "no Yama in this kernel; run mode does not need it (the agent is another user)"
fi
sudo sysctl -q -w fs.suid_dumpable=0
sudo sysctl -q -w "kernel.core_pattern=|/bin/false"
sudo systemctl stop apport.service 2>/dev/null || true

# ---- checkout credentials out of the workspace ----
ws=${GITHUB_WORKSPACE:?}
while IFS= read -r -d '' g; do
  "$KC_CI" scrub-git --workspace "$(dirname "$g")" --runner-temp "${RUNNER_TEMP:-}"
done < <(find "$ws" -maxdepth 4 -name .git -type d -prune -print0 2>/dev/null)

# ---- remember what later steps need ----
save() { printf '%s' "$2" | sudo install -o root -g root -m 0644 /dev/stdin "$KC_STATE/$1"; }
save mode "$mode"
save port "$port"
save agent "$agent"
save agent-version "${KC_AGENT_VERSION:-}"
printf '%s\n' ${netenv[@]+"${netenv[@]}"} | sudo install -o root -g root -m 0600 /dev/stdin "$KC_STATE/netenv"
save anthropic-host "${KC_ANTHROPIC_HOST:-api.anthropic.com}"
save openai-host "${KC_OPENAI_HOST:-api.openai.com}"
save gemini-host "${KC_GEMINI_HOST:-generativelanguage.googleapis.com}"
save "done" 1

# Placeholders as outputs, for the vendor action's with: in wrap mode.
while IFS='=' read -r name ph; do
  if sudo test -f "$KC_SECRETS/$name"; then
    out=$name-api-key; [ "$name" = github ] && out=github-token
    echo "$out=$ph" >> "$GITHUB_OUTPUT"
  fi
done < <("$KC_CI" placeholders)
note "gateway running on 127.0.0.1:$port as user kryptcode; secrets: $(sudo ls "$KC_SECRETS" | tr '\n' ' ')"
