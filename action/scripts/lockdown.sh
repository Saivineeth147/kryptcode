#!/usr/bin/env bash
# wrap mode, run as root by verify.sh: take sudo and container access away
# from the runner user for the rest of the job, so a hijacked agent running
# as that user cannot become root (and from there read the gateway).
# Docker matters as much as sudo: with the docker group, a privileged
# container gives root back (CVE-2025-32955 in another tool).
set -euo pipefail
user=${1:?runner user}
[ "$(id -u)" = 0 ] || { echo "lockdown.sh must run as root" >&2; exit 1; }
[ "$user" != root ] || { echo "refusing to lock down root" >&2; exit 1; }

# Container engines: stop, mask (so socket activation cannot bring them
# back), remove sockets.
for u in docker.socket docker.service containerd.service podman.socket podman.service; do
  if systemctl list-unit-files "$u" >/dev/null 2>&1; then
    systemctl stop "$u" 2>/dev/null || true
    systemctl mask --runtime "$u" >/dev/null 2>&1 || true
  fi
done
rm -f /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock
for g in docker sudo admin wheel lxd; do gpasswd -d "$user" "$g" >/dev/null 2>&1 || true; done

# sudo: keep only root. The old files go to a root-only backup.
backup=/etc/kryptcode-sudoers-backup
install -d -o root -g root -m 0700 "$backup"
new=$(mktemp)
{
  grep -E '^[[:space:]]*Defaults' /etc/sudoers || true
  echo 'root ALL=(ALL:ALL) ALL'
} > "$new"
visudo -c -q -f "$new" || { echo "new sudoers does not parse" >&2; exit 1; }
cp -a /etc/sudoers "$backup/sudoers"
if [ -d /etc/sudoers.d ]; then
  find /etc/sudoers.d -mindepth 1 -maxdepth 1 -exec mv -t "$backup/" {} +
fi
install -o root -g root -m 0440 "$new" /etc/sudoers
rm -f "$new"
visudo -c -q || { echo "sudoers check failed after the change" >&2; exit 1; }

# pkexec and su need a password the runner user does not have; make sure
# root has none that works either.
passwd -l root >/dev/null 2>&1 || true

echo "kryptcode-action: sudo and containers removed for $user"
