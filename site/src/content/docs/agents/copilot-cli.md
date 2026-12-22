---
title: "GitHub Copilot CLI"
description: "Run GitHub Copilot CLI through KryptCode."
source: "docs/agents/copilot-cli.md"
---
```sh
kryptcode exec --agent copilot -- copilot
```

Copilot CLI sends its requests through `HTTPS_PROXY`, and so do the commands it runs. The [KryptCode plugin](/docs/agents/plugins) works in it too.

If your config is from before KryptCode 0.4.0, add the agent: run `kryptcode init` again, which writes `agents/copilot.token` and leaves your config as it is, then add this under `agents:`, allow `"*.githubcopilot.com"` under `rules:` and restart `kryptcode run`:

```yaml
  - name: copilot
    token_file: agents/copilot.token
```

Notes:

- To use your own model key without Copilot holding it, give KryptCode a secret with `export_as: [COPILOT_PROVIDER_API_KEY]` and the provider's host, and set `COPILOT_PROVIDER_BASE_URL` and `COPILOT_MODEL` as [GitHub describes](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-byok-models).
- Checked with Copilot CLI 1.0.129 and a custom model endpoint. Signing in with a GitHub account through KryptCode has not been checked. Copilot also takes `GH_TOKEN` and `GITHUB_TOKEN` as a sign-in, and the starter config sets both to a placeholder that is only swapped for GitHub's API.
