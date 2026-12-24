---
title: "Quick start"
description: "About five minutes: install, start the gateway with your real secret, check the setup with kryptcode doctor, and see the swap happen."
---
About five minutes. You need a GitHub token to try it with.

## 1. Install, set up and start the gateway

On macOS and Linux:

```sh
curl -fsSL https://kryptcode.com/install.sh | sh

kryptcode init                      # local CA, agent tokens, starter config in ~/.kryptcode
GITHUB_TOKEN=ghp_... kryptcode run  # the real secret lives only in KryptCode's environment
```

On Windows, in PowerShell:

```powershell
irm https://kryptcode.com/install.ps1 | iex

kryptcode init
$env:GITHUB_TOKEN = 'ghp_...'; kryptcode run
```

The installer offers to run `init` for you. If you said yes, skip that line.

Other ways to install are on the [install page](/docs/install). Keep the `run` terminal open: when an `ask` rule matches, KryptCode asks you there.

The starter config refuses every host no rule names, binds a `github` secret to `api.github.com` and `uploads.github.com`, blocks `DELETE` on the GitHub API, and allows the model APIs that Claude Code, Codex and OpenCode use. `kryptcode check` prints what it allows.

## 2. Check the setup

In another terminal:

```sh
kryptcode doctor
```

`doctor` checks that the config loads, the CA is valid, the gateway answers, each agent's token is accepted and each secret has a value. Every line is `ok`, `warn` or `FAIL`, with a fix where there is one. [Troubleshooting](/docs/troubleshooting) has more.

## 3. See the swap happen

```sh
kryptcode exec --agent claude-code -- sh -c 'echo $GITHUB_TOKEN; curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user'
```

```text
kcp_github    the agent only ever sees the placeholder
200           GitHub got the real token
```

In PowerShell, the same in two steps:

```powershell
kryptcode exec --agent claude-code -- cmd /c "echo %GITHUB_TOKEN%"
kryptcode exec --agent claude-code -- curl.exe -s -o NUL -w "%{http_code}" -H "Authorization: Bearer kcp_github" https://api.github.com/user
```

Then look at the record:

```sh
tail -n 1 ~/.kryptcode/audit.jsonl  # one line per request; secrets are never written
```

In PowerShell: `Get-Content ~\.kryptcode\audit.jsonl -Tail 1`.

## 4. Start your agent the same way

```sh
kryptcode exec --agent claude-code -- claude
```

`exec` starts the agent with `HTTPS_PROXY` pointing at KryptCode (with that agent's token), the KryptCode CA trusted in the agent's environment, each secret's placeholder under its `export_as` names (`GITHUB_TOKEN=kcp_github`), and the real secrets removed from the agent's environment. To set things up by hand instead, `kryptcode env --agent NAME` prints the exports.

If the agent is tricked into sending the placeholder to any other host, that host gets a worthless placeholder, or nothing at all if no rule allows the host.

## Next

- Set up [Codex](/docs/agents/codex), [OpenCode](/docs/agents/opencode), [OpenClaw](/docs/agents/openclaw), [Grok Build](/docs/agents/grok-build), [Muse Code](/docs/agents/muse-code), [GitHub Copilot CLI](/docs/agents/copilot-cli) or [another agent](/docs/agents/other).
- Write [rules](/docs/rules) for the hosts your agents need, or start from an [example config](/docs/examples).
- Use the [OAuth broker](/docs/oauth) so agents never hold a refresh token: `kryptcode login github`.
- Add [MCP tool rules](/docs/mcp).
- For hard isolation, start the agent with `kryptcode exec --lock` on Linux (5.12 or later) and macOS, or run it in a container whose only way out is KryptCode: [Hardening](/docs/hardening).
