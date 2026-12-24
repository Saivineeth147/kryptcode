# KryptCode for AI agents in CI

Run Claude Code, Codex or Gemini CLI in GitHub Actions without the agent ever holding a real API key or GitHub token.

In August 2026 one issue from a stranger got Claude Code Action, Gemini CLI and Codex to hand over CI secrets, through bugs the vendors have since patched. This action takes the keys out of the agent's reach, so the next bypass finds nothing to steal:

- The agent gets placeholders. KryptCode, running as a separate user, swaps in the real key only on the way to the model API, and the real token only on the way to this repository on GitHub.
- The agent runs as its own unprivileged user whose only way to the network is KryptCode. It cannot read KryptCode's files or memory, become root, use Docker, or go around the proxy.
- The token `actions/checkout` stores in `.git` is removed before the agent starts, and before it hands over, the action searches the files changed since the runner started, and the running processes, for a copy of any secret that the agent could read. If it finds one, or cannot finish the search, the job fails. It does not search system folders such as `/usr` and `/opt/hostedtoolcache`, or look inside compressed files. [What is searched](../docs/ci/DESIGN.md#what-the-search-covers).

How it works and what it does not cover: [DESIGN.md](../docs/ci/DESIGN.md).

Put this action first in the job, right after `actions/checkout`, and before any step that runs code from the pull request or the issue (an `npm install`, a build, a test). The setup step holds the real keys for a moment as the runner user, and a process left running by an earlier step as that same user could read them.

## Run mode (recommended)

The action runs the agent itself.

```yaml
on:
  issues:
    types: [opened]

permissions:
  contents: read
  issues: write

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Saivineeth147/kryptcode/action@COMMIT   # pin a full commit
        with:
          agent: claude                               # claude, codex or gemini
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          github-write: true                          # may comment and open pull requests here
          prompt: |
            Triage issue #${{ github.event.issue.number }} in ${{ github.repository }}.
            Read it with `gh issue view`, then label it and comment with what you found.
```

The agent's environment has `ANTHROPIC_API_KEY=sk-ant-kryptcode-anthropic` and `GITHUB_TOKEN=ghs_KryptCodePlaceholder...`. `gh`, `git push` and the agent's own model calls work, because they go through KryptCode.

For Codex use `agent: codex` with `openai-api-key`; for Gemini CLI, `agent: gemini` with `gemini-api-key`.

When the agent stops, the action stops KryptCode, deletes the secrets it held, and turns off `sudo` and Docker for the rest of the job. Files the agent wrote may run in later steps without anyone noticing (a git hook runs on the next `git` command), so keep the agent in its own job and give later steps of that job no other secrets.

The action pins the agent's version (`agent-version` to change it) and starts it without its own permission prompts (`--dangerously-skip-permissions`, `--yolo`, Codex's full access), because the sandbox around it is the boundary. Add arguments, such as a model, with `agent-args`, one per line.

## Wrap mode: keep using a vendor action

If your workflow calls `anthropics/claude-code-action` or `google-github-actions/run-gemini-cli`, put this action first and give the vendor action the placeholders:

```yaml
permissions:
  contents: read
  pull-requests: write
  # no id-token: write (see below)

jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Saivineeth147/kryptcode/action@COMMIT
        id: kc
        with:
          mode: wrap
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          github-write: true
          allow-hosts: |       # what Claude Code Action downloads (checked with v1.0.298)
            registry.npmjs.org
            claude.ai
            downloads.claude.ai
      - uses: anthropics/claude-code-action@COMMIT
        with:
          anthropic_api_key: ${{ steps.kc.outputs.anthropic-api-key }}
          github_token: ${{ steps.kc.outputs.github-token }}
```

Every later step gets the proxy and CA settings, so whatever the vendor action downloads also goes through KryptCode: add those hosts to `allow-hosts` (read-only). Public GitHub release files, which `setup-bun` and similar steps fetch, are allowed by `github-downloads`, on by default in this mode.

For `google-github-actions/run-gemini-cli` (checked with v0.1.22 and Gemini CLI 0.74.1), pass `gemini_api_key: ${{ steps.kc.outputs.gemini-api-key }}` and add `registry.npmjs.org` to `allow-hosts`. That Gemini CLI version ignores the workspace's `.gemini/settings.json` in a folder it doesn't trust, which the action's settings rely on, so set `GEMINI_CLI_TRUST_WORKSPACE: "true"` in the step's `env` only if you trust the repository's `.gemini` files. Its usage statistics go to `play.googleapis.com`, which KryptCode refuses unless you allow it.

`openai/codex-action` does not combine with wrap mode: it needs `sudo` to set itself up, and it already keeps the OpenAI key out of Codex's reach with its own proxy and by dropping `sudo`. Use run mode with `agent: codex` to also put the GitHub token behind a placeholder and lock Codex's network to KryptCode.

Wrap mode keeps the secrets out of reach by taking `sudo`, Docker and `ptrace` away from the runner user for the rest of the job. To see what the vendor action sent, add `- uses: Saivineeth147/kryptcode/action/report@COMMIT` with `if: always()` at the end of the job.

It is weaker than run mode in three ways:

- The agent can still reach the network directly. It has no real secret to send, but it can send repository content.
- Later steps in the same job are not safe from a hijacked agent. Put the agent in its own job, and give later steps no other secrets.
- `id-token: write` lets any step mint tokens KryptCode never sees, so the action refuses to run with it unless you set `allow-id-token: true`.

## Inputs

| Input | Default | |
|---|---|---|
| `mode` | `run` | `run` or `wrap` |
| `agent` | | run mode: `claude`, `codex` or `gemini` |
| `prompt` | | run mode: the prompt |
| `anthropic-api-key`, `openai-api-key`, `gemini-api-key` | | Model keys. Each goes only to its provider's API |
| `github-token` | `github.token` | Goes only to this repository. Empty: no GitHub access |
| `github-write` | `false` | Comment, open pull requests and push branches in this repository |
| `allow-hosts` | | Other hosts the agent may read from (`GET`, `HEAD`), such as `registry.npmjs.org`. In a private repository, keep it empty for agents that read untrusted input: a request to any host can carry repository content out |
| `github-downloads` | `auto` | Public GitHub release files (`GET`), which setup actions such as `setup-bun` fetch. `auto` is on in wrap mode, off in run mode |
| `agent-version`, `agent-args`, `timeout-minutes` | | run mode: the agent's npm version, extra arguments (one per line), time limit |
| `git-user-name`, `git-user-email` | `github-actions[bot]` | run mode: identity for the agent's commits |
| `anthropic-host`, `openai-host`, `gemini-host` | the providers' APIs | Where each key may go, for your own model gateway |
| `port` | `8787` | KryptCode's port on 127.0.0.1 |
| `upstream-ca` | | A file with extra CA certificates (PEM) that KryptCode trusts for the hosts it connects to, such as your own model gateway |
| `allow-id-token` | `false` | wrap mode: run even when the job has `id-token: write` |
| `self-hosted` | `false` | Run on a self-hosted runner. Only on throwaway VMs |

Outputs: the placeholders (`anthropic-api-key`, `openai-api-key`, `gemini-api-key`, `github-token`), `audit-log` (a readable copy of KryptCode's audit log), and `exit-code` in run mode. Run mode also writes a summary of what the agent sent, allowed and refused, to the job summary.

## What the GitHub token can do

The workflow's `permissions:` block still sets what the token itself can do; KryptCode narrows it further:

- The real token is only sent to this repository: its REST API, git over HTTPS and its release files, plus GraphQL and who the caller is (`/user`, `/users/NAME`). Other repositories' REST paths are refused, and a request to anything else (for example another repository's release files with `github-downloads` on) gets the placeholder, not the token.
- Read only, unless `github-write: true`. Then `git push` and writes to this repository's REST API are allowed, apart from the list below: comments, issues, labels, milestones, pull requests, file contents, git objects and the like. That includes approving pull requests (a review that approves, over REST or GraphQL) and committing to any unprotected branch through the contents API, not only with `git push`. Protect your default branch and require reviews from people, so an agent's approval or commit cannot merge on its own.
- Always refused: deletes, merges, and over REST every write to the repository's settings (also topics, interaction limits, security settings, Pages, autolinks and imports), secrets, files under `.github`, Actions, webhooks, deploy keys, collaborators, environments, rulesets, branch protection, branches and refs, releases, deployments, commit statuses, check runs, attestations and security advisories, and `repository_dispatch`. Reading these is allowed as far as the token's permissions go; GitHub shows the names of secrets, never their values. `git push` can change anything the token may push, so a token with permission for workflows can push them.
- GraphQL: KryptCode reads each request. Queries are allowed. Without `github-write` every mutation is refused; with it, only comments, reviews, labels, reactions, assignees, and opening, editing and closing issues and pull requests (the list is `GraphQLWriteMutations` in `action/cmd/kcci/main.go`). Merges, ref and branch changes, commits, branch protection and rulesets are refused in both modes, as are subscriptions, persisted queries and any request KryptCode cannot read. GraphQL is not limited to this repository: queries read whatever the token can read, and with `github-write` the allowed mutations (comments, reviews, issues and pull requests) can act on any repository the token can write to. For the default `github.token` that is only this repository. Use the default token, or one scoped to this repository.
- `git push` cannot be narrowed by branch: protect your default branch.

## Where it runs

Linux runners hosted by GitHub. macOS and Windows runners are refused for now, and self-hosted runners unless you set `self-hosted: true` (only on throwaway VMs: the lockdown changes the machine).

The action builds KryptCode from its own source at the commit you pin, so what runs is the code you can read there. This needs Go (preinstalled on GitHub's Ubuntu runners) and adds about a minute.

## Compared with GitHub Agentic Workflows

GitHub Agentic Workflows keeps the model key out of the agent's container with an API proxy, behind a firewall, for workflows written in its own format. If you are writing a new workflow in that format, it covers the model key. This action is for workflows that already call an agent or a vendor action directly, and it uses the same KryptCode rules you run on your laptop or in other CI systems. It also hands the agent a GitHub token that works on one repository only.
