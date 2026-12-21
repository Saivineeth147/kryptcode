# Shared settings for the action's scripts. Sourced, not run.
# shellcheck shell=bash disable=SC2034

KC_LIB=/usr/local/lib/kryptcode          # root-owned binaries
KC_BIN=$KC_LIB/kryptcode
KC_CI=$KC_LIB/kcci
KC_HOME=/var/lib/kryptcode               # gateway user's directory, 0700
KC_SECRETS=$KC_HOME/secrets
KC_CONFIG=$KC_HOME/kryptcode.yaml
KC_PUBLIC=/etc/kryptcode                 # CA certificate and bundle, readable by all
KC_LOGDIR=/var/log/kryptcode             # readable copy of the audit log
KC_AGENT_HOME=/var/lib/kcagent           # home of the agent's user (run mode)
KC_STATE=/run/kryptcode-action           # what later steps need to know, root-owned, readable
KC_GATEWAY_UNIT=kryptcode-gateway
KC_MIRROR_UNIT=kryptcode-audit-mirror

die() { echo "::error title=KryptCode::$*" >&2; exit 1; }
note() { echo "kryptcode-action: $*"; }

# state_get NAME prints a value setup.sh saved for later steps.
state_get() { cat "$KC_STATE/$1" 2>/dev/null; }
