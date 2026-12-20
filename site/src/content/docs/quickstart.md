---
title: "Quick start"
description: "Install KryptCode, create the CA and config, start the gateway with your real secrets, and run your agent through it."
---
Four commands, about five minutes. You need Go 1.22 or newer.

## 1. Install

```sh
go install github.com/Saivineeth147/kryptcode/cmd/kryptcode@latest
```

Other ways are on the [install page](/docs/install).

## 2. Create the CA, agent tokens and config

```sh
kryptcode init
```

This writes `~/.kryptcode/kryptcode.yaml`. The starter config refuses every host no rule names, binds a `github` secret to `api.github.com` and `uploads.github.com`, blocks `DELETE` on the GitHub API, and allows the model APIs that Claude Code, Codex and OpenCode use. Open it and adjust it to your secrets and hosts, then check it:

```sh
kryptcode check
```

`check` prints each secret with the hosts it may go to, and the rules in the order they are applied.

## 3. Start the gateway with your real secrets

```sh
GITHUB_TOKEN=ghp_... kryptcode run
```

The real value lives only in KryptCode's environment. Keep this terminal open: when an `ask` rule matches, KryptCode asks you here.

## 4. Start your agent through it

In another terminal:

```sh
kryptcode exec --agent claude-code -- claude
```

`exec` starts the agent with `HTTPS_PROXY` pointing at KryptCode (with that agent's token), the KryptCode CA trusted in the agent's environment, each secret's placeholder under its `export_as` names (`GITHUB_TOKEN=kcp_github`), and the real secrets removed from the agent's environment.

The agent now holds `kcp_github`. When it calls `api.github.com`, KryptCode swaps in the real token. If it is tricked into sending the placeholder to any other host, that host gets a worthless placeholder, or nothing at all if no rule allows the host.

## See what happened

```sh
tail -f ~/.kryptcode/audit.jsonl
```

One line, with some fields left out:

```json
{"agent":"claude-code","kind":"request","method":"DELETE","host":"api.github.com","path":"/repos/a/b","decision":"deny","reason":"policy","rule":"github-no-delete","status":403}
```

## Next

- Set up [Codex](/docs/agents/codex), [OpenCode](/docs/agents/opencode), [OpenClaw](/docs/agents/openclaw) or [another agent](/docs/agents/other).
- Write [rules](/docs/rules) for the hosts your agents need.
- Use the [OAuth broker](/docs/oauth) so agents never hold a refresh token.
- Add [MCP tool rules](/docs/mcp).
