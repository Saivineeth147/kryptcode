---
title: "Upgrade and uninstall"
description: "Upgrade KryptCode, or remove it completely, including OAuth sign-ins and any CA trust you added."
source: "docs/UNINSTALL.md"
---
## Upgrade

```sh
go install github.com/Saivineeth147/kryptcode/cmd/kryptcode@latest
```

Then restart `kryptcode run`. Your config, CA, agent tokens, sign-ins and audit log stay in `~/.kryptcode`. Read the [CHANGELOG](/docs/changelog) first: changed defaults and config keys are listed there. `kryptcode check` tells you if the config needs a change.

## Uninstall

1. **Stop KryptCode** (Ctrl-C in the terminal running `kryptcode run`) and close agents started with `kryptcode exec`.

2. **Sign out of each OAuth connection**, so the provider revokes the refresh token:

   ```sh
   kryptcode logout github     # once per connection in the config
   ```

   If a provider has no revocation endpoint, `logout` says so. Remove the app's access in that provider's account settings.

3. **Undo any trust you added for the KryptCode CA.** `kryptcode exec` and `kryptcode env` only point the agent's own environment at the CA, so there is nothing to undo unless you added it somewhere yourself. If you did, remove it there. Find it by the fingerprint `kryptcode ca` prints, or by its name, which starts with `KryptCode local CA`:

   | Where you added it | How to remove it |
   |---|---|
   | macOS keychain | Keychain Access, search for "KryptCode local CA", delete it |
   | Debian, Ubuntu | delete the file you copied into `/usr/local/share/ca-certificates/`, then `sudo update-ca-certificates --fresh` |
   | Fedora, RHEL | delete the file from `/etc/pki/ca-trust/source/anchors/`, then `sudo update-ca-trust` |
   | Windows | `certmgr.msc`, Trusted Root Certification Authorities, delete the "KryptCode local CA" certificate |
   | A tool's own setting or a shell profile | remove `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and similar lines that point into `~/.kryptcode` |

4. **Remove settings you copied by hand**, such as the output of `kryptcode env` in a shell profile or in an agent's settings file (for Claude Code, the `env` block of `~/.claude/settings.json`).

5. **Remove the agent plugin**, if you installed it: see [Agent plugins](/docs/agents/plugins).

6. **Delete the files and the binary:**

   ```sh
   rm -rf ~/.kryptcode                 # config, CA key, agent tokens, sign-ins, audit log
   rm "$(go env GOPATH)/bin/kryptcode"
   ```

   If you set `home`, `audit_log` or `KRYPTCODE_CONFIG` to other places, delete those too. Keep the audit log first if you need the record.

Deleting `ca-key.pem` matters: anyone with it can impersonate websites to programs that trust the KryptCode CA.
