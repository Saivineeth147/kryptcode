---
title: "Install"
description: "Install KryptCode in one line on macOS, Linux and Windows, or by hand, with go install, from source or in Docker."
---
KryptCode is a single program with nothing else to install. It runs on macOS, Linux and Windows, on 64-bit Intel, AMD and Arm.

| System | Oldest version |
|---|---|
| macOS | 13 (Ventura) |
| Windows | Windows 10, Windows Server 2016 |
| Linux | kernel 3.2 |

These are the limits of Go 1.27, which builds the releases. [`kryptcode exec --lock`](/docs/cli#the-lock) needs macOS, or Linux 5.12 or later.

Version 0.5.1 was tested on macOS 15 and 26, Windows Server 2022 and 2025, Windows 11 on Arm, Ubuntu 22.04 and 24.04, Debian 12 and 13, Fedora 43, Rocky Linux 9 and 10, and Ubuntu 24.04 in WSL2. Not tested: macOS 13 and 14, and Windows 10.

## macOS and Linux

```sh
curl -fsSL https://kryptcode.com/install.sh | sh
```

This puts `kryptcode` in `/usr/local/bin` if you can write there without `sudo`, and in `~/.local/bin` if not. If that folder is not on your `PATH`, the installer prints the one line to add. It does not edit your shell profile.

## Windows

In PowerShell:

```powershell
irm https://kryptcode.com/install.ps1 | iex
```

From the old Command Prompt (`cmd.exe`):

```text
powershell -c "irm https://kryptcode.com/install.ps1 | iex"
```

This puts `kryptcode.exe` in `%LOCALAPPDATA%\Programs\kryptcode` and adds that folder to your user `PATH`. It needs no administrator rights. Windows PowerShell 5.1, which comes with Windows, is enough.

In WSL, use the Linux command.

## What the installer does

1. Finds the latest release and downloads the archive for your system and CPU.
2. Checks it against the release's `checksums.txt`, and refuses to install on a mismatch. When [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) is installed, it also checks the release's signature, and installs nothing if that check fails or cannot reach Sigstore.
3. Tries the new program, then puts it in place. A copy that is running keeps running until you restart it.
4. Asks whether to run `kryptcode init`, if there is no setup yet and you are at a terminal.

You can read the scripts first: [install.sh](https://kryptcode.com/install.sh) and [install.ps1](https://kryptcode.com/install.ps1).

### Options

| macOS and Linux | Windows | Environment variable | What it does |
|---|---|---|---|
| `--version v0.5.1` | `-Version v0.5.1` | `KRYPTCODE_VERSION` | Installs that release instead of the latest |
| `--dir ~/bin` | `-Dir C:\tools` | `KRYPTCODE_INSTALL_DIR` | Installs to another folder |
| `--no-init` | `-NoInit` | `KRYPTCODE_NO_INIT=1` | Does not ask about `kryptcode init` |
| | `-NoPath` | `KRYPTCODE_NO_PATH=1` | Leaves your `PATH` alone |
| `--no-cosign` | `-NoCosign` | `KRYPTCODE_NO_COSIGN=1` | Checks the SHA-256 only, also when `cosign` is installed. For networks that cannot reach Sigstore |
| `--dry-run` | `-DryRun` | | Shows what it would do and changes nothing |

```sh
curl -fsSL https://kryptcode.com/install.sh | sh -s -- --version v0.5.1 --dir ~/bin
```

```powershell
& ([scriptblock]::Create((irm https://kryptcode.com/install.ps1))) -Version v0.5.1 -Dir C:\tools
```

In scripts and CI, where there is no terminal, the installers never ask anything.

## Set it up

If you did not let the installer do it:

```sh
kryptcode init
```

`init` creates `~/.kryptcode` (on Windows, `%USERPROFILE%\.kryptcode`) with:

| File | What it is |
|---|---|
| `kryptcode.yaml` | Starter config: default deny, a `github` secret, rules for model APIs, GitHub and package registries |
| `ca.pem`, `ca-key.pem` | A local certificate authority, made on your machine. The key is readable only by your user |
| `ca-bundle.pem` | Your system's CA list plus the KryptCode CA, for tools that need one file |
| `agents/*.token` | One token per agent (Claude Code, Codex, OpenCode, OpenClaw and others), so KryptCode knows which agent sent a request |

Then continue with the [quick start](/docs/quickstart).

## Other ways to install

### With Scoop

On Windows, with [Scoop](https://scoop.sh):

```powershell
scoop install https://kryptcode.com/scoop/kryptcode.json
```

### By hand

Each [release](https://github.com/Saivineeth147/kryptcode/releases) has an archive for every system, a signed checksum file, a list of contents (SBOM) and build provenance. Download the one for your system, check it against `checksums.txt`, and put `kryptcode` in a folder on your `PATH`.

### With go install

You need Go 1.21 or newer (the go command fetches Go 1.27.5, the minimum KryptCode builds with, if yours is older). If `GOTOOLCHAIN` is set to `local` (the official Go Docker images do this), install Go 1.27.5 or newer yourself ([go.dev/dl](https://go.dev/dl/)).

```sh
go install github.com/Saivineeth147/kryptcode/cmd/kryptcode@latest
```

The binary goes to `$(go env GOPATH)/bin` (usually `~/go/bin`). Make sure that folder is on your `PATH`.

### From source

```sh
git clone https://github.com/Saivineeth147/kryptcode.git
cd kryptcode
make build
```

`make build` writes the binary to `./kryptcode` in the clone. Move it somewhere on your `PATH`. To run the full set of checks the project uses (format, vet, lint, race tests, fuzzing):

```sh
make tools && make check
```

### In Docker

```sh
docker pull ghcr.io/saivineeth147/kryptcode
```

The image runs on 64-bit Intel, AMD and Arm, as a non-root user. It was tested on Linux with Docker Engine, not with Docker Desktop or Podman.

On its own, the container does not protect anything. What protects you is that the agent has no way to the internet except through KryptCode. The repo has an example that does this with two containers, one for KryptCode and one for the agent. Get it, and give the image the name it uses:

```sh
docker tag ghcr.io/saivineeth147/kryptcode kryptcode:latest
git clone --branch v0.5.1 https://github.com/Saivineeth147/kryptcode.git
cd kryptcode
```

Then follow the steps under [Containers](/docs/hardening#containers), without the `docker build` line, because you already have the image. In `examples/docker`, `kryptcode.yaml` holds your rules and `.env` your real keys. The CA key, OAuth sign-ins and audit log are in a Docker volume that the agent's container does not get.

To upgrade, run the `docker pull` and `docker tag` lines again, then `docker compose up -d kryptcode` in `examples/docker`.

## About the local CA

KryptCode has to read your agents' HTTPS traffic to swap placeholders and check rules, so it acts as a certificate authority for them. You do not need to trust it system-wide: `kryptcode exec` and `kryptcode env` trust it only in the agent's environment (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and others).

Keep `~/.kryptcode/ca-key.pem` private. Anyone who has it can impersonate any site to programs that trust the KryptCode CA. `kryptcode ca` prints the CA file and its fingerprint.

## Upgrade or remove

See [Upgrade and uninstall](/docs/uninstall). Removing KryptCode cleanly means signing out of OAuth connections first, so the provider revokes the refresh tokens.
