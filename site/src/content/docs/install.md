---
title: "Install"
description: "Install KryptCode with go install, from source, or in Docker. A one-line installer comes with the first release."
---
KryptCode is a single static binary for macOS, Linux and Windows. Checksummed, signed binaries and a one-line installer come with the first release. Until then, install it with Go, or build the Docker image from the repo.

## One-line installer (coming with the first release)

Once release binaries are published, this will be the quickest way on Linux and macOS. It is not live yet:

```text
curl -fsSL https://kryptcode.com/install.sh | sh
```

The script downloads the archive for your OS and CPU from the GitHub release, checks it against the release's `checksums.txt` (and its Sigstore signature when `cosign` is installed), and puts `kryptcode` in `/usr/local/bin` or `~/.local/bin`. It changes nothing else. You can read it first in the repo: [scripts/install.sh](https://github.com/Saivineeth147/kryptcode/blob/main/scripts/install.sh).

## With go install

You need Go 1.21 or newer (the go command fetches Go 1.27.5, the minimum KryptCode builds with, if yours is older). If `GOTOOLCHAIN` is set to `local` (the official Go Docker images do this), install Go 1.27.5 or newer yourself ([go.dev/dl](https://go.dev/dl/)).

```sh
go install github.com/Saivineeth147/kryptcode/cmd/kryptcode@latest
```

The binary goes to `$(go env GOPATH)/bin` (usually `~/go/bin`). Make sure that folder is on your `PATH`, then check:

```sh
kryptcode version
```

## From source

```sh
git clone https://github.com/Saivineeth147/kryptcode.git
cd kryptcode
make build
```

`make build` writes the binary to `./kryptcode` in the clone. Move it somewhere on your `PATH`. To run the full set of checks the project uses (format, vet, lint, race tests, fuzzing):

```sh
make tools && make check
```

## In Docker

The repo has a `Dockerfile` that builds KryptCode on a distroless image, running as a non-root user. Build it from a clone:

```sh
docker build -t kryptcode:latest .
```

The point of running it in a container is to give the agent no other way out. [`examples/docker/`](https://github.com/Saivineeth147/kryptcode/tree/main/examples/docker/) puts the agent on an internal network where KryptCode is its only route to the internet. The steps are in [Hardening](/docs/hardening).

## Set it up

```sh
kryptcode init
```

`init` creates `~/.kryptcode` with:

| File | What it is |
|---|---|
| `kryptcode.yaml` | Starter config: default deny, a `github` secret, rules for model APIs, GitHub and package registries |
| `ca.pem`, `ca-key.pem` | A local certificate authority, made on your machine. The key is readable only by your user |
| `ca-bundle.pem` | Your system's CA list plus the KryptCode CA, for tools that need one file |
| `agents/*.token` | One token per agent (Claude Code, Codex, OpenCode, OpenClaw), so KryptCode knows which agent sent a request |

Then continue with the [quick start](/docs/quickstart).

## About the local CA

KryptCode has to read your agents' HTTPS traffic to swap placeholders and check rules, so it acts as a certificate authority for them. You do not need to trust it system-wide: `kryptcode exec` and `kryptcode env` trust it only in the agent's environment (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and others).

Keep `~/.kryptcode/ca-key.pem` private. Anyone who has it can impersonate any site to programs that trust the KryptCode CA. `kryptcode ca` prints the CA file and its fingerprint.

## Upgrade or remove

See [Upgrade and uninstall](/docs/uninstall). Removing KryptCode cleanly means signing out of OAuth connections first, so the provider revokes the refresh tokens.
