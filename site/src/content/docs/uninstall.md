---
title: "Upgrade and uninstall"
description: "Upgrade KryptCode, or remove it completely, including OAuth sign-ins and any CA trust you added."
source: "docs/UNINSTALL.md"
---
## Upgrade

Run the installer again. On macOS and Linux:

```sh
curl -fsSL https://kryptcode.com/install.sh | sh
```

On Windows, in PowerShell:

```powershell
irm https://kryptcode.com/install.ps1 | iex
```

If you gave the installer another folder with `--dir` or `-Dir`, give it again. `kryptcode version` shows what you have.

If you installed it another way:

| Installed with | Update with |
|---|---|
| Scoop | `scoop update kryptcode` |
| `go install` | `go install github.com/Saivineeth147/kryptcode/cmd/kryptcode@latest` |
| Source | in the clone, `git pull`, then `make build` |
| Docker | the steps under [Docker](#docker) |

Then restart `kryptcode run`. Your config, CA, agent tokens, sign-ins and audit log stay in `~/.kryptcode`. Read the [CHANGELOG](/docs/changelog) first: changed defaults and config keys are listed there. `kryptcode check` tells you if the config needs a change.

### Docker

In the `examples/docker` folder of your clone:

```sh
docker pull ghcr.io/saivineeth147/kryptcode
docker tag ghcr.io/saivineeth147/kryptcode kryptcode:latest
docker compose up -d kryptcode
docker compose exec kryptcode kryptcode version
```

This also works if you built the image yourself before. `docker compose restart` would keep the old version. Your `kryptcode.yaml` and `.env`, and the volume with the CA, sign-ins and audit log, stay as they are.

**If your example is from before 0.5.1**, its network also lets the agent reach services on the Docker host. Check it:

```sh
grep inhibit_ipv4 compose.yaml
```

If this prints nothing, add the two `driver_opts` lines to the `agents` network at the end of `compose.yaml`:

```yaml
networks:
  agents:
    internal: true
    driver_opts:
      com.docker.network.bridge.inhibit_ipv4: "true"
  internet: {}
```

Then close the agent and make the network again. Without `-v`, `down` keeps the volume:

```sh
docker compose down
docker compose up -d kryptcode
```

If `down` says that the network is still in use, an agent is still open. Close it and run both lines again.

## Uninstall

1. **Stop KryptCode** (Ctrl-C in the terminal running `kryptcode run`) and close agents started with `kryptcode exec`. In Docker, close the agent and run `docker compose stop` in `examples/docker`.

2. **Sign out of each OAuth connection**, so the provider revokes the refresh token:

   ```sh
   kryptcode logout github     # once per connection in the config
   ```

   If the connection has a `client_id_env` or `client_secret_env`, run this in the shell where that variable is set. The other secrets are not needed.

   In Docker, the command is `docker compose run --rm kryptcode logout github`.

   If a provider has no revocation endpoint, `logout` says so. Remove the app's access in that provider's account settings.

3. **Undo any trust you added for the KryptCode CA.** `kryptcode exec` and `kryptcode env` only point the agent's own environment at the CA, so there is nothing to undo unless you added it somewhere yourself. If you did, remove it there. Find it by the fingerprint `kryptcode ca` prints, or by its name, which starts with `KryptCode local CA`:

   | Where you added it | How to remove it |
   |---|---|
   | macOS keychain | Keychain Access, search for "KryptCode local CA", delete it |
   | Debian, Ubuntu | delete the file you copied into `/usr/local/share/ca-certificates/`, then `sudo update-ca-certificates --fresh` |
   | Fedora, RHEL | delete the file from `/etc/pki/ca-trust/source/anchors/`, then `sudo update-ca-trust` |
   | Windows | `certmgr.msc`, Trusted Root Certification Authorities, Certificates, delete the "KryptCode local CA" certificate. If you added it for all users of the PC, use `certlm.msc` |
   | A tool's own setting or a shell profile | remove `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE` and similar lines that point into `~/.kryptcode` |

4. **Remove settings you copied by hand**, such as the output of `kryptcode env` in a shell profile or in an agent's settings file (for Claude Code, the `env` block of `~/.claude/settings.json`).

5. **Remove the agent plugin**, if you installed it: see [Agent plugins](/docs/agents/plugins).

6. **Delete the setup folder.** It holds the config, CA key, agent tokens, sign-ins and audit log.

   On macOS and Linux:

   ```sh
   rm -rf ~/.kryptcode
   ```

   On Windows, in PowerShell:

   ```powershell
   Remove-Item -Recurse -Force "$env:USERPROFILE\.kryptcode"
   ```

   In Docker, the folder is in a volume, which the next step deletes.

   If you set `home`, `audit_log` or `KRYPTCODE_CONFIG` to other places, delete those too. Keep the audit log first if you need the record.

7. **Delete the program:**

   | Installed with | Remove with |
   |---|---|
   | The installer, macOS or Linux | `rm "$(command -v kryptcode)"` |
   | The installer, Windows | `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\Programs\kryptcode"` |
   | Scoop | `scoop uninstall kryptcode` |
   | `go install` | `rm "$(go env GOPATH)/bin/kryptcode"` |
   | Source | delete the clone, and the copy you put on your `PATH` |
   | Docker | `docker compose down -v` in `examples/docker` (this deletes its volume too), then `docker image rm kryptcode:latest`, and `docker image rm ghcr.io/saivineeth147/kryptcode` if you downloaded the image. Delete `.env` and `kryptcode-ca.pem`, or the whole clone |

   On Windows, also remove the folder from your `PATH`: open Settings, search for "Edit environment variables for your account", open `Path` and delete the line that ends in `Programs\kryptcode`. On macOS and Linux, delete the line you added to your shell profile, if you added one only for KryptCode.

Deleting `ca-key.pem` matters: anyone with it can impersonate websites to programs that trust the KryptCode CA.
