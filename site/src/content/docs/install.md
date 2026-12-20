---
title: "Install"
description: "Install KryptCode with go install or build it from source. macOS, Linux and Windows."
---
KryptCode is a single static binary. There are no prebuilt downloads yet: checksummed binaries for macOS, Linux and Windows (amd64 and arm64) come with the first release. Until then, install it with Go.

## Requirements

- Go 1.22 or newer ([go.dev/dl](https://go.dev/dl/)).
- macOS, Linux or Windows.

## With go install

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

## Update

Run the same `go install` command again, or `git pull && make build` in your clone and copy the new binary over the old one. Your config and CA in `~/.kryptcode` stay as they are.

## Uninstall

```sh
rm "$(go env GOPATH)/bin/kryptcode"
rm -rf ~/.kryptcode
```

Removing `~/.kryptcode` deletes the CA, agent tokens, OAuth sign-ins and the audit log. To revoke OAuth sign-ins at the provider first, run `kryptcode logout NAME` for each connection.
