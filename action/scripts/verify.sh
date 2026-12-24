#!/usr/bin/env bash
# Verify step. No secrets in this step's environment. As the user the agent
# will run as, check that no copy of a real secret can be read anywhere and
# that the gateway is out of reach. In wrap mode, then take sudo and
# containers away from the runner user for the rest of the job.
set -euo pipefail
. "$GITHUB_ACTION_PATH/scripts/lib.sh"
[ "$(state_get "done")" = 1 ] || die "setup did not finish"
mode=$(state_get mode)
port=$(state_get port)

if [ "$mode" = run ]; then
  as_agent() { sudo -u kcagent -H -- "$@"; }
  who=kcagent
else
  as_agent() { "$@"; }
  who=$(id -un)
fi

# 1. The gateway's files and process are out of reach.
gwpid=$(sudo systemctl show -p MainPID --value "$KC_GATEWAY_UNIT")
[ -n "$gwpid" ] && [ "$gwpid" != 0 ] || die "gateway is not running"
for p in "$KC_HOME" "$KC_SECRETS" "$KC_CONFIG" "$KC_HOME/agent.token" "/proc/$gwpid/environ" "/proc/$gwpid/mem" "/proc/$gwpid/cmdline"; do
  if as_agent test -r "$p" 2>/dev/null && as_agent head -c1 "$p" >/dev/null 2>&1; then
    case "$p" in */cmdline) continue ;; esac   # holds only the config path
    die "$who can read $p"
  fi
done
for s in $(sudo ls "$KC_SECRETS"); do
  as_agent cat "$KC_SECRETS/$s" >/dev/null 2>&1 && die "$who can read the $s secret"
done

# 2. No copy of any real secret anywhere this user can read: files,
#    and the environment and command line of every process it can see.
skip=(/proc /sys /dev /usr /lib /lib32 /lib64 /libx32 /bin /sbin /boot /snap /opt/hostedtoolcache /var/lib/docker /var/lib/containerd /var/lib/snapd /var/cache/apt /swapfile /mnt/swapfile)
# Files from before this job cannot hold its secrets; the runner writes the
# event file when the job starts. A minute of margin for clock steps.
since=$(( $(stat -c %Y "${GITHUB_EVENT_PATH:-/proc/1}") - 60 ))
sargs=(--proc --timeout 10m --since "$since")
for s in "${skip[@]}"; do sargs+=(--skip "$s"); done
scan_out=$(mktemp)
set +e
sudo sh -c 'cd "$1" && for f in *; do printf "%s=%s\n" "$f" "$(cat "$f")"; done' sh "$KC_SECRETS" | as_agent "$KC_CI" scan "${sargs[@]}" / >"$scan_out" 2>&1
rc=$?
set -e
cat "$scan_out"
case $rc in
  0) ;;
  3) die "a copy of a real secret is readable by $who (paths above). Nothing untrusted has run yet; find where it came from (actions/checkout persist-credentials, a script that echoed it to a file) and remove it" ;;
  *) die "the secret scan failed to run" ;;
esac
grep -q '^scan complete' "$scan_out" || die "the search for copies of the secrets did not finish in 10 minutes, so a copy may be readable by $who. Put this action before the steps that write many files"
rm -f "$scan_out"

# 3. The process lockdown from setup is in place.
if [ -e /proc/sys/kernel/yama/ptrace_scope ]; then
  [ "$(cat /proc/sys/kernel/yama/ptrace_scope)" -ge 2 ] || die "ptrace_scope is not 2"
elif [ "$mode" = wrap ]; then
  die "no Yama in this kernel"
fi
case "$(cat /proc/sys/kernel/core_pattern)" in "|/bin/false") ;; *) die "crash dumps are not off" ;; esac

if [ "$mode" = run ]; then
  as_agent sudo -n true 2>/dev/null && die "kcagent can use sudo"
  note "checks passed: kcagent cannot reach the gateway's files, process or any copy of a secret"
  exit 0
fi

# ---- wrap mode: environment for the vendor action in later steps ----
token=$(sudo cat "$KC_HOME/agent.token")
proxy="http://agent:$token@127.0.0.1:$port"
{
  for k in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy; do echo "$k=$proxy"; done
  echo "NO_PROXY=localhost,127.0.0.1,::1"; echo "no_proxy=localhost,127.0.0.1,::1"
  echo "NODE_EXTRA_CA_CERTS=$KC_PUBLIC/ca.pem"
  echo "NODE_USE_ENV_PROXY=1"
  for k in SSL_CERT_FILE CODEX_CA_CERTIFICATE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO; do echo "$k=$KC_PUBLIC/ca-bundle.pem"; done
  echo "KRYPTCODE_AGENT=agent"
  # Placeholders under the usual names, for steps that read them directly.
  while IFS='=' read -r name ph; do
    sudo test -f "$KC_SECRETS/$name" || continue
    case $name in
      github) echo "GITHUB_TOKEN=$ph"; echo "GH_TOKEN=$ph" ;;
      anthropic) echo "ANTHROPIC_API_KEY=$ph" ;;
      openai) echo "OPENAI_API_KEY=$ph"; echo "CODEX_API_KEY=$ph" ;;
      gemini) echo "GEMINI_API_KEY=$ph" ;;
    esac
  done < <("$KC_CI" placeholders)
} >> "$GITHUB_ENV"
echo "::add-mask::$token"

# ---- wrap mode: take root away from the runner user for the rest of the job ----
sudo bash "$GITHUB_ACTION_PATH/scripts/lockdown.sh" "$(id -un)"

# Check it, as the runner user, without sudo.
if sudo -n true 2>/dev/null; then die "sudo still works after the lockdown"; fi
for s in /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock; do
  [ -e "$s" ] && die "$s still exists after the lockdown"
done
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then die "docker still works after the lockdown"; fi
note "checks passed; sudo and containers are off for the rest of this job"
