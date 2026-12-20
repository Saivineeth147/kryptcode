---
title: "CLI reference"
description: "Every kryptcode command and flag."
---
```
kryptcode init                       create the local CA, agent tokens and a starter config
kryptcode run                        start the gateway
kryptcode check                      check the config and show what it allows
kryptcode env --agent NAME           print shell exports for an agent
kryptcode exec --agent NAME -- CMD   run an agent with KryptCode set up
kryptcode login NAME                 sign in to an OAuth connection in your browser
kryptcode logout NAME                forget an OAuth sign-in
kryptcode ca                         show the CA file and fingerprint
kryptcode version
```

Every command takes `--config PATH`. The default is `$KRYPTCODE_CONFIG`, or `~/.kryptcode/kryptcode.yaml`.

## init

Creates `~/.kryptcode` with a local CA (`ca.pem`, `ca-key.pem`), a CA bundle for tools that need one file (`ca-bundle.pem`), one token per agent in `agents/`, and a starter `kryptcode.yaml`. Files holding keys and tokens are readable only by your user.

## run

```sh
GITHUB_TOKEN=ghp_... kryptcode run [--approval-timeout 1m]
```

Starts the gateway. Real secret values are read from its environment (`from_env`) or files (`from_file`) when it starts. `ask` rules are answered in this terminal; `--approval-timeout` sets how long a question waits before the answer counts as no (default one minute). Without a terminal, `ask` requests are refused. Stop it with Ctrl-C.

## check

Reads the config, reports every problem at once, and prints the agents, each secret with the hosts it may go to, OAuth connections and whether they are signed in, the rules in order and the MCP tool rules. It exits with an error if the config is not valid. Run it after every change.

## env

```sh
eval "$(kryptcode env --agent claude-code)"
```

Prints `export` lines for one agent: the proxy URL with the agent's token, the CA variables for Node, Python, curl, git and Codex, `NO_PROXY` for localhost, and each placeholder under its `export_as` names. It reads the config without the real secret values, so it works in a shell that does not have them. See [any other agent](/docs/agents/other) for the full list.

## exec

```sh
kryptcode exec --agent claude-code -- claude
```

Runs a command with the same settings as `env`, and removes the real secrets' environment variables from its environment. The command's exit code is passed through.

## login

```sh
kryptcode login github
```

Signs in to an OAuth connection in your browser (authorization code with PKCE S256, loopback redirect, state checked) and saves the grant in `~/.kryptcode/grants/`, readable only by your user. For `provider: mcp`, it first finds the server's authorization server and registers a client. See [OAuth broker](/docs/oauth).

## logout

```sh
kryptcode logout github
```

Revokes the refresh token at the provider where it has a revocation endpoint, and deletes the saved grant.

## ca

Prints the CA file path and its SHA-256 fingerprint.

## version

Prints the version.
