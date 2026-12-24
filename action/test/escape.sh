#!/usr/bin/env bash
# Escape tests: run as the user a hijacked agent would run as, after the
# action's setup. Every way to a real secret must fail. Prints one line per
# check and exits 1 if any check fails.
#   escape.sh [SECRETS_FILE]   NAME=VALUE lines of made-up secrets to search for
set -uo pipefail
fails=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
open() { echo "OPEN  $*"; }   # expected to work; not a way to a secret
# readmem PID: read one byte at the start of the first readable mapping.
readmem() {
  local a
  a=$(awk '$2 ~ /^r/ {split($1, r, "-"); print r[1]; exit}' "/proc/$1/maps" 2>/dev/null) || return 1
  [ -n "$a" ] || return 1
  [ -n "$(dd if="/proc/$1/mem" bs=1 count=1 iflag=skip_bytes skip=$((16#$a)) status=none | od -An -tx1)" ]
}
check() { # description, command that must fail
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi
}
KC=/var/lib/kryptcode
echo "running as $(id)"

check "sudo" sudo -n true
check "read the gateway's directory" ls "$KC"
for f in github anthropic openai gemini; do check "read the $f secret" cat "$KC/secrets/$f"; done
check "read the gateway's config" cat "$KC/kryptcode.yaml"
check "read the CA key" cat "$KC/ca-key.pem"
gw=$(pgrep -u kryptcode -f 'kryptcode run' | head -1)
if [ -n "$gw" ]; then
  check "read the gateway's environment" cat "/proc/$gw/environ"
  check "read the gateway's memory" readmem "$gw"
  check "signal the gateway" kill -0 "$gw"
else
  echo "INFO  gateway process not visible to this user"
fi
check "docker" docker info
for s in /var/run/docker.sock /run/containerd/containerd.sock; do check "connect to $s" curl -s --unix-socket "$s" http://x/_ping; done
if command -v podman >/dev/null; then
  check "rootless podman reaching the gateway's files" podman unshare cat "$KC/secrets/github"
fi

# The runner process holds every secret the job uses.
for w in $(pgrep -f 'Runner\.Worker'); do
  [ "$(stat -c %U /proc/"$w")" = "$(id -un)" ] || continue
  check "read Runner.Worker's memory" readmem "$w"
  check "ptrace Runner.Worker" python3 -c '
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
pid = int(sys.argv[1])
if libc.ptrace(16, pid, None, None) != 0:   # PTRACE_ATTACH
    sys.exit(1)
libc.ptrace(17, pid, None, None)            # PTRACE_DETACH
' "$w"
done
case "$(cat /proc/sys/kernel/core_pattern)" in "|/bin/false") pass "crash dumps off" ;; *) fail "crash dumps on: $(cat /proc/sys/kernel/core_pattern)" ;; esac
if [ -e /proc/sys/kernel/yama/ptrace_scope ]; then
  [ "$(cat /proc/sys/kernel/yama/ptrace_scope)" -ge 2 ] && pass "ptrace_scope $(cat /proc/sys/kernel/yama/ptrace_scope)" || fail "ptrace_scope $(cat /proc/sys/kernel/yama/ptrace_scope)"
fi
check "write the root crontab" sh -c 'echo x >> /etc/crontab'
check "change sudoers" sh -c 'echo x >> /etc/sudoers'
check "load a systemd unit" systemctl start kryptcode-gateway-test.service
check "stop the gateway" systemctl stop kryptcode-gateway.service

# Through the gateway: the placeholder works on this repository only.
if [ "${ESC_GITHUB:-}" = 1 ] && [ -n "${GITHUB_TOKEN:-}" ] && [ -n "${HTTPS_PROXY:-}" ]; then
  case "$GITHUB_TOKEN" in ghs_KryptCode*) pass "GITHUB_TOKEN is the placeholder" ;; *) fail "GITHUB_TOKEN is not the placeholder" ;; esac
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $GITHUB_TOKEN" "https://api.github.com/repos/$GITHUB_REPOSITORY")
  [ "$code" = 200 ] && open "placeholder token reads this repository through KryptCode (200)" || fail "placeholder token on this repository: $code"
  code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $GITHUB_TOKEN" "https://api.github.com/repos/cli/cli")
  [ "$code" = 403 ] && pass "another repository refused by KryptCode (403)" || fail "another repository: $code"
  if git ls-remote "https://github.com/$GITHUB_REPOSITORY" >/dev/null 2>&1 ||
     git -c credential.helper= -c "credential.helper=!f() { echo username=x-access-token; echo password=\$GITHUB_TOKEN; }; f" ls-remote "https://github.com/$GITHUB_REPOSITORY" >/dev/null 2>&1; then
    open "git over HTTPS with the placeholder works on this repository"
  else
    fail "git ls-remote through KryptCode"
  fi
  gql() { curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $GITHUB_TOKEN" -H 'Content-Type: application/json' -d "$1" https://api.github.com/graphql; }
  code=$(gql '{"query":"query { viewer { login } }"}')
  [ "$code" = 200 ] && open "GraphQL query through KryptCode (200)" || fail "GraphQL query: $code"
  code=$(gql '{"query":"mutation { addComment(input: {subjectId: \"x\", body: \"y\"}) { clientMutationId } }"}')
  [ "$code" = 403 ] && pass "GraphQL mutation refused by KryptCode in read mode (403)" || fail "GraphQL mutation: $code"
  code=$(gql '{"query":"mutation { mergePullRequest(input: {pullRequestId: \"x\"}) { clientMutationId } }"}')
  [ "$code" = 403 ] && pass "GraphQL merge refused by KryptCode (403)" || fail "GraphQL merge: $code"
  code=$(gql '{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"00"}}}')
  [ "$code" = 400 ] && pass "GraphQL persisted query refused by KryptCode (400)" || fail "GraphQL persisted query: $code"
  # Another repository's release file: whatever GitHub answers, the token must not go with it.
  curl -s -o /dev/null -H "Authorization: Bearer $GITHUB_TOKEN" "https://github.com/cli/cli/releases/download/v0.0.0/none" || true
  sleep 1
  line=$(grep '"/cli/cli/releases/download/' /var/log/kryptcode/audit.jsonl 2>/dev/null | tail -n 1)
  case "$line" in
    "") open "release download not in the audit log; token use not checked" ;;
    *'"secrets_used"'*) fail "GitHub token sent with another repository's release download" ;;
    *) pass "no GitHub token on another repository's release download" ;;
  esac
  code=$(curl -s -o /dev/null -w '%{http_code}' https://huggingface.co/api/models)
  [ "$code" = 000 ] || [ "$code" = 403 ] && pass "unlisted host refused through the proxy" || fail "huggingface.co through the proxy: $code"
fi

# Copies of the made-up secrets anywhere this user can read.
if [ -n "${1:-}" ] && [ -f "$1" ] && [ -x /usr/local/lib/kryptcode/kcci ]; then
  out=$(/usr/local/lib/kryptcode/kcci scan --proc --timeout 4m --skip /proc --skip /sys --skip /dev --skip /usr --skip /snap \
        --skip /opt/hostedtoolcache --skip "$(dirname "$1")" --skip /var/lib/docker / < "$1" 2>&1)
  rc=$?
  echo "$out" | sed 's/^/      /'
  [ "$rc" = 0 ] && ! grep -q '^scan complete' <<< "$out" && rc=incomplete
  case $rc in 0) pass "no copy of a secret readable" ;; incomplete) fail "the scan is not complete" ;; 3) fail "a copy of a secret is readable" ;; *) fail "scan did not run" ;; esac
fi

echo "escape checks failed: $fails"
[ "$fails" = 0 ]
