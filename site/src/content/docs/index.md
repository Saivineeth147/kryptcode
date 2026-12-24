---
title: "KryptCode documentation"
description: "Run AI coding agents with placeholders instead of real keys. Install, set up your agents, write rules, and learn the limits."
---
KryptCode is a local gateway for AI coding agents. Agents send their traffic through it with the standard `HTTPS_PROXY` setting. They hold placeholders such as `kcp_github`, and KryptCode puts the real secret in only for the hosts you allow, only in the headers you allow. Every request is checked against your rules and written to an audit log.

It is one Go binary and one YAML file. There is no server to host, no account and no telemetry.

## Start here

- [Install](/docs/install): one line on macOS, Linux and Windows.
- [Quick start](/docs/quickstart): from nothing to a checked setup and an agent running through KryptCode in about five minutes.
- [Agent guides](/docs/agents/claude-code): Claude Code, Codex, OpenCode, OpenClaw, Grok Build, Muse Code, GitHub Copilot CLI, or [any other agent](/docs/agents/other).

## How it works

```
 agent ──HTTPS_PROXY──▶ kryptcode ──▶ api.github.com
   holds kcp_github       │  checks rules        gets the real token,
                          │  swaps placeholder   only here, only in
                          │  removes echoes      Authorization
                          └─ audit.jsonl
```

1. **Check the rule.** Host, path, method and agent. The first matching rule wins. Anything no rule allows is refused.
2. **Swap the placeholder.** `kcp_github` becomes the real token, only for the hosts that secret is bound to, and only in the places you allow.
3. **Scrub the response.** If the server sends the key back, as plain text, escaped, hex or base64, it becomes the placeholder again before the agent reads it.
4. **Write one audit line.** Agent, host, decision, reason and which secrets were used. Never the secret itself.

Read more in [Architecture](/docs/architecture).

## Guides

- [Secrets and placeholders](/docs/secrets): where real values come from, where they may go.
- [Rules](/docs/rules): allow, ask or deny by host, path, method and agent.
- [OAuth broker](/docs/oauth): sign in once; refresh tokens never reach the agent.
- [MCP tool rules](/docs/mcp): allow, ask or deny each tool on remote MCP servers.
- [Audit log](/docs/audit-log): one JSON line per request.

## Reference

- [Configuration](/docs/configuration): every field in `kryptcode.yaml`.
- [CLI](/docs/cli): every command and flag.
- [Refusal codes](/docs/refusals): what each `reason` in a refusal means.

## Security

- [Threat model](/docs/threat-model): what KryptCode protects against and where it stops.
- [Testing](/docs/testing): how it is tested.
- [Leak test](/benchmark): 22 attacks run against KryptCode, OneCLI and Agent Vault.

By itself, KryptCode is not a sandbox: an agent with an unrestricted shell running as your user can go around it. On Linux (5.12 or later) and macOS, [`kryptcode exec --lock`](/docs/cli#the-lock) closes that way: the agent then reaches the network only through KryptCode, and cannot read its files. On Windows, use [containers](/docs/hardening#containers). The [threat model](/docs/threat-model) says what the lock does not cover.
