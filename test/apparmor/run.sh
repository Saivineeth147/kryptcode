#!/usr/bin/env bash
# What plain `kryptcode exec` and `exec --lock` do with AppArmor profiles, on Ubuntu 23.10 or later.
# Run as root on a throwaway machine: it loads three profiles and writes to /usr/local/bin.
# Usage: run.sh KRYPTCODE USER   (USER is an ordinary user of the machine)
set -eu
install -m 755 "$1" /usr/local/bin/kryptcode
install -m 755 /bin/bash /usr/local/bin/agent-strict; install -m 755 /bin/bash /usr/local/bin/agent-userns
load() { printf 'abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile %s /usr/local/bin/%s %s\n' "$1" "$1" "$2" | apparmor_parser -r; }
load kryptcode $'flags=(unconfined) {\n  userns,\n}'
load agent-userns $'flags=(unconfined) {\n  userns,\n}'
load agent-strict $'{\n  file,\n  network,\n  unix,\n  signal,\n  capability,\n  deny /etc/hostname r,\n}'
sysctl -qw kernel.apparmor_restrict_unprivileged_userns=1
fail=0
want() { # flags, program, the label it must have, whether it may make a user namespace
  local out; out=$(su "$2" -s /bin/bash -c "cd; [ -d .kryptcode ] || kryptcode init >/dev/null 2>&1; mkdir -p aa && cd aa
    kryptcode exec --agent codex $1 -- $3 -c 'read x < /proc/self/attr/current; echo \"\$x\"; unshare -Ur echo userns' 2>/dev/null") || true
  if [ "$out" = "$4${5:+$'\n'$5}" ]; then echo "PASS  exec $1 $3: $4 ${5:-no user namespace}"; else echo "FAIL  exec $1 $3: got $out"; fail=1; fi
}
for strict in 0 1; do
  sysctl -qw kernel.apparmor_restrict_unprivileged_unconfined=$strict
  want "" "$2" bash unconfined ""
  want "" "$2" agent-strict "agent-strict (enforce)" ""
  want "" "$2" agent-userns "agent-userns (unconfined)" userns
  want --lock "$2" bash "kryptcode (unconfined)" userns
  want --lock "$2" agent-strict "agent-strict (enforce)" ""
done
exit $fail
