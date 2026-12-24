---
title: "Scanning CI workflows"
description: "Check GitHub Actions workflows for AI agents that outsiders can steer while they hold secrets."
source: "docs/SCAN.md"
---
`kryptcode scan` checks a repository's GitHub Actions workflows for places where someone outside the project can steer an AI coding agent that holds secrets. It reads local files only and sends nothing anywhere.

```
kryptcode scan                      # the repository in the current directory
kryptcode scan path/to/repo
kryptcode scan .github/workflows/claude.yml
kryptcode scan --format sarif > kryptcode.sarif
```

## Why this exists

Researchers have shown that text from strangers can make AI agents in GitHub Actions hand over CI secrets: [Aikido's PromptPwnd](https://aikido.dev/blog/promptpwnd-github-actions-ai-agents) (December 2025) found attacker-written issue and pull request text reaching agent prompts in Gemini CLI, Claude Code, Codex and GitHub AI Inference workflows; the Cloud Security Alliance's [Comment and Control](https://labs.cloudsecurityalliance.org/research/csa-research-note-comment-control-github-prompt-injection-20/) note (April 2026) covers pull request titles and comments making three vendors' agents leak API keys and GitHub tokens; and its [August 2026 note](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-cicd-secrets-20260808-csa/) covers one issue reaching CI secrets through Claude Code Action, Gemini CLI and Codex. Prompt injection has no complete fix: anything the agent reads can steer it. What you can control is who can start the agent, what it reads, and what it can reach when it goes wrong.

The scan looks at all three for every agent step it finds:

- **Who can start it.** The workflow's triggers, `if:` conditions on the job and step and on the jobs it `needs` (unless its own `if:` uses `always()`, `failure()` or `cancelled()`), permission check steps, and the agent action's own write-access check (and the inputs that turn it off). Each trigger is judged on its own: in `github.event_name == 'issues' || <author check>`, the author check still counts for comments.
- **What it reads.** Issue, pull request and comment text, event fields pasted into the prompt, and repository files from a pull request checkout.
- **What it can reach.** Secrets in its environment or inputs, the `GITHUB_TOKEN` and its permissions, OIDC, credential files left by earlier login steps, and values written to `GITHUB_ENV`.

## What it finds agents in

- Actions: `anthropics/claude-code-action`, `anthropics/claude-code-base-action`, `anthropics/claude-code-security-review`, `openai/codex-action`, `google-github-actions/run-gemini-cli`, `google-gemini/gemini-cli-action`, `actions/ai-inference`, `qodo-ai/pr-agent`, `coderabbitai/ai-pr-reviewer`, `sst/opencode`, `warpdotdev/oz-agent-action`.
- Commands in `run:` steps: `claude`, `codex`, `gemini`, `opencode run`, `copilot`, `cursor-agent`, `aider`, `goose run`, `amp`, `qwen`, `droid exec`, including through `npx`, `pnpm dlx`, `bunx`, `sudo`, `env` and `timeout`. Comments, `echo` text and here-document bodies are not counted. Options are read in quotes, over several lines, and from variables that the step, its `env:` or its script sets.
- Local composite actions (`uses: ./path`), followed up to five levels deep, with their `inputs.*` filled in from the caller.
- Reusable workflows in the same repository (`uses: ./.github/workflows/x.yml`), checked with the caller's triggers and only the secrets the caller passes. A reusable workflow with no caller in the repository is checked for its own settings only.
- [GitHub Agentic Workflows](https://github.github.com/gh-aw/) markdown files. Their generated `.lock.yml` files are skipped, because the compiler adds a firewall and keeps model keys in a proxy that the lock file's agent command does not show.
- Agent settings committed to the repository: `.claude/settings.json`, `.gemini/settings.json` and `.codex/config.toml`.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `text` | `text`, `json` or `sarif` (SARIF 2.1.0) |
| `--fail-on` | `medium` | Exit 1 if any shown finding is at least this severity. `none` never fails. |
| `--min-severity` | `low` | Hide findings below this severity. Use `info` to see everything. |
| `--ignore` | | Comma-separated rule ids to skip |
| `--fail-on-incomplete` | off | Exit 2 if a file could not be read and nothing reached `--fail-on`. See [what could not be read](#what-could-not-be-read). |
| `--list-rules` | | Print the rules and exit |

Exit status is 0 when nothing reaches `--fail-on`, 1 when something does, and 2 for a usage error or when no file could be read.

### What could not be read

When the scan can't read a workflow, or a file that a workflow uses, an agent in it can be missed. Every format says so:

- Text: the last lines name each file and say that the result is not complete.
- JSON: `errors` lists the workflows, `not_read` the files they use.
- SARIF: each one is a notification of the run (`invocations`), which code scanning does not show as an alert.
- With `json` and `sarif`, a warning on stderr gives the number, so it is in the job's log.

The exit status stays the same, because called workflows in other repositories are never read and would fail every scan that has one. To stop on it anyway, use `--fail-on-incomplete`.

### Unclear findings

Some findings depend on something the files don't show: an environment that may require reviewers, a repository variable in `if:`, a test on `github.repository` when the scan doesn't know the repository's name, a gate job that runs a script the scan can't read, or a job that runs on another job's outputs. These are marked unclear: `"certainty": "unclear"` in JSON, with `"unresolved"` saying what is unknown, level `note` in SARIF, and their own "Needs a human check" section in the text output, which also shows the severity they would have if the workflow can run. `--min-severity` filters them by that severity like any other finding, and they never change the exit status.

The scan reads the repository's name from the checkout's `origin` remote. Copied workflows often keep `if: github.repository == 'their/original'`; with the name known, such a job is judged not to run.

## Silencing a finding

Add a comment on the step's first line, on the line above it, or on the job's line:

```yaml
    steps:
      # kryptcode: ignore[agent-reads-outsider-text]
      - uses: anthropics/claude-code-action@v1
```

`# kryptcode: ignore` with no list hides every rule for that step or job. `# kryptcode: ignore-file` anywhere in a file skips the file.

## In CI

Upload SARIF to GitHub code scanning, next to other workflow checkers. As a workflow of its own, for example `.github/workflows/kryptcode-scan.yml` (on a private repository, code scanning needs GitHub Code Security, and the job also needs `actions: read`):

```yaml
name: kryptcode scan
on:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write      # upload the results
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: curl -fsSL https://kryptcode.com/install.sh | sh
      - run: kryptcode scan --format sarif --fail-on none > kryptcode.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: kryptcode.sarif
          category: kryptcode-scan
```

## Other tools

`kryptcode scan` only looks at AI agents. For general workflow problems (shell injection in `run:`, unpinned actions, `pull_request_target` in general, cache poisoning, broad permissions) use [zizmor](https://docs.zizmor.sh/) or poutine; both can write SARIF too, and the results sit side by side in code scanning.

Some other projects check agent workflows as well, such as the AI action rules in sisaku-security's workflow linter and Trail of Bits' agentic actions auditor. For each agent step, KryptCode's scan lists who can start it and what it can reach (secrets, the token and its permissions, OIDC, credential files from earlier steps), following local composite actions and reusable workflows.

## Fixing findings

Most fixes come down to three things:

1. Let only trusted users start the agent, and keep agents off events that carry outsiders' text when the job holds secrets.
2. Give the job only the permissions and tools it needs.
3. Keep real keys out of the agent's environment, so a hijacked agent cannot read them. Two ways to do that:
   - Run the agent through the KryptCode GitHub Action (`uses: Saivineeth147/kryptcode/action@<release tag>`), which runs the agent without the real key in its environment. A job that runs it before the agent, with no real keys in the agent's own inputs or environment, gets no key findings.
   - Move the workflow to GitHub Agentic Workflows, which keeps model keys in a separate proxy and routes writes through safe outputs.

## Severities

- **critical**: anyone can start the agent, it can reach secrets, and it also runs with no limits or with outsider text in its prompt.
- **high**: anyone can steer an agent that can reach secrets or a token that can change code, or outsider-controlled output runs as code.
- **medium**: the agent is started only by trusted users but reads outsiders' text while holding secrets, or a narrower leak path exists.
- **low**: worth fixing, with less at stake, for example a model call with no tools that anyone can start.
- **info**: a setting that only matters if the workflow later runs on outsiders' input. Hidden unless you pass `--min-severity info`.

## Rules

### outsider-starts-agent

Any GitHub user can start the agent (by opening an issue, commenting, or opening a pull request against `pull_request_target`), nothing checks who they are, and the agent can reach secrets or a write token. Also raised when an input turns off the action's own check: `allowed_non_write_users: "*"`, `allowed_bots: "*"`, `allow-users: "*"`, `allow-bots: true`, or Dependabot in an allowed bot list (anyone can make Dependabot the actor with an `@dependabot recreate` comment).

When the agent job runs on another job's outputs (`if: needs.dispatch.outputs.command == 'invoke'`) and an outsider can reach that other job, the scan cannot tell what it will output, so the finding is medium and unclear, unless that job looks up the user's permission (in a step, in `actions/github-script`, or in a repository script it runs), which counts as a check.

What counts as a check: an `author_association` or actor test in `if:`, a test on the opener's user id or login, `pull_request.merged == true`, a `workflow_run` that follows only pushes, schedules or manual runs (read from the followed workflow's own triggers, or from `github.event.workflow_run.event` and `head_repository` tests), the GitHub Agentic Workflows membership check (`GH_AW_REQUIRED_ROLES`) through `needs:`, and a permission lookup in a needed job. A job with `always()` still depends on a needed job when it also tests `needs.<job>.result == 'success'`; `!= 'skipped'` alone only follows a gate that skips the job, not a check that fails it. `!failure()` is the other way round: it follows a check that fails the needed job, not a gate that skips it. A user check must compare with a fixed id or login, and a gate script must call a permission lookup outside comments and act on it. A permission lookup counts only in forms known to stop, and only where the stop is tied to the permission value itself: `exit` with a non-zero number or a variable in the branch that runs for outsiders (the other branch of an `if` on the permission, a `case` arm for other roles, after `||` of an allow test or `&&` of a deny test such as `[ "$p" != admin ] && exit 1`), not inside quotes, a heredoc or a function that is never called; a `grep -q` or `[ ]` allow test run as its own command outside any `if` or `case`, under GitHub's default `bash -e` with no `set +e` and nothing after it that swallows the failure; `setFailed`, `process.exit` with a non-zero status or an uncaught `throw` in the branch of an `if` on the permission value that runs for outsiders; or an output that the lookup step writes as `true` only when the permission test passes, read by a condition that tests it with `== 'true'`, from a lookup step with no `if:` of its own. An exit or error elsewhere in the step, for example when the lookup call itself fails, does not count, and any other test of the output, such as `!= 'false'`, is unclear. A step or job with `continue-on-error`, or an agent step after the check that runs with `always()`, `failure()` or `cancelled()`, gets past any of these. A lookup in any other form is not a check, and the finding is unclear; it is sure when the check plainly never stops (`|| true`, `|| exit 0`, `set +e`, `continue-on-error: true`). The issue's or pull request's own author (`issue.user`, `pull_request.user`, their `author_association`) counts only on events where that person is the one acting: on a comment or review, the person acting is the commenter, so such a test is not a check.

What counts as reach: a secret or token the agent process can read, a `GITHUB_TOKEN` with a write scope other than `copilot-requests`, or `id-token: write`. A key held by a proxy the agent can't read doesn't count: `openai/codex-action` with its default `drop-sudo` or `unprivileged-user` strategy on a fixed Linux or macOS runner, variables a gh-aw firewall leaves out with `--exclude-env`, and a model call with no tools, such as `actions/ai-inference` without an MCP server. Anyone being able to start such an agent is still reported, as low. `env -i` alone keeps nothing out; an agent run as another user is reported as unclear.

Fix: check `author_association` or the actor in `if:`, remove the inputs that open the gate, and keep real keys out of the agent's environment.

### agent-reads-outsider-text

Only trusted users can start the agent, but it runs on issues, comments or pull requests and so reads text that anyone can write, while it can reach secrets or a token that can change code. A check on who triggered the run does not check who wrote the text. This is the setup behind the 2026 Claude Code Action and Gemini CLI reports.

Not raised when the check is on the author of the text itself (for example a new issue from an `OWNER`), or when the only thing in reach is a token that can comment and label.

Fix: limit the agent's tools, keep secrets out of its job, and keep real keys out of the agent's environment.

### event-text-in-prompt

`${{ github.event.issue.body }}`, `${{ github.event.comment.body }}`, `${{ github.head_ref }}` or similar is pasted into the prompt, the system prompt or the agent's command line, directly or through an environment variable. For a model call with no tools it is low, since the text can only change the model's answer, and it is not raised on `pull_request`, where runs from forks have no secrets.

Fix: tell the agent which issue or pull request to look at, and let it read the text as data.

### agent-unrestricted

The agent may run any command or skips its sandbox: `--dangerously-skip-permissions`, `bypassPermissions`, `Bash` or `Bash(*)` or an open `WebFetch` in allowed tools, Codex `danger-full-access`, `--dangerously-bypass-approvals-and-sandbox` or `safety-strategy: unsafe`, Gemini yolo mode, Copilot `--allow-all-tools`, Aider `--yes-always` (or `--yes`), OpenCode `--auto`, Cursor `--force`. An option counts however it is written: in quotes, in a JSON or YAML list, or through a variable the workflow sets, `AIDER_YES_ALWAYS` and `COPILOT_ALLOW_ALL` included. On workflows that outsiders can steer, this raises the other findings to critical or high. Alone it is info.

### agent-output-in-shell

A later step puts `${{ steps.<agent>.outputs.* }}` into a `run:` script, or evals it through an env variable, so the model's words run as shell code.

Fix: pass the output through an env variable, quote it, never eval it, and check it against what you expect.

### agent-verbose-log

`show_full_output: true` (Claude Code Action) or `gemini_debug: true` (Gemini CLI) on a workflow that reads outsiders' text. Everything the agent reads, including files it should not have opened, goes into a log that anyone can read on a public repository.

### credentials-before-agent

A step earlier in the same job logged in to a cloud or registry and left credentials on disk (`google-github-actions/auth`, `aws-actions/configure-aws-credentials`, `azure/login`, `docker/login-action`, SSH key actions, or a checkout with an SSH key or a stored token), and then an agent that reads outsiders' text runs with file access.

Fix: log in in a separate job, or after the agent.

### agent-shared-workspace

Two agent runs share one checkout, and the first one can write files. The second run loads `AGENTS.md`, `CLAUDE.md` and settings the first may have changed under an outsider's instructions.

Fix: run each pass in its own job with a fresh checkout, or make the first pass read-only.

### agent-runs-pr-code

The job checks out the pull request's head (`ref: ${{ github.event.pull_request.head.sha }}`, `gh pr checkout` and the like) in a run with secrets, then starts an agent there. The agent loads the contributor's `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, `.claude/settings.json` and `.env`.

Fix: check out the base branch for the agent and give it the change as a diff, or use `pull_request`, which has no secrets for forks.

### agent-long-lived-token

The agent gets a stored token (`github_token: ${{ secrets.MY_PAT }}`) instead of the per-run `GITHUB_TOKEN`. A leaked stored token keeps working until someone revokes it.

### agent-self-hosted-fork-pr

`pull_request` from forks starts an agent on a self-hosted runner. Fork runs have no secrets, but your runner keeps files, caches and network access between runs.

### agent-config-unrestricted

A committed `.claude/settings.json`, `.gemini/settings.json` or `.codex/config.toml` turns off permission prompts or allows any shell command (`Bash` in Claude Code's `permissions.allow`, `run_shell_command` in Gemini CLI's `tools.allowed`), and agents in this repository's workflows load it.

### agentic-workflow-open-roles

A GitHub Agentic Workflows file sets `roles: all` on a trigger outsiders can cause, or gives the agent write permissions instead of using safe outputs.

## Limits

- The scan does not know whether a repository is public. Findings describe public repositories; on a private repository only people with access can open issues or comment.
- Environments with required reviewers can stop outsiders, but the scan cannot see an environment's rules. A finding behind an environment is marked unclear.
- Work handed to another repository or service (a dispatch to another repository, a webhook) is not followed. A dispatch to a workflow in the same repository, from a job outsiders can start, is followed one step and reported as unclear: `gh workflow run`, `gh api` or `curl` to the `actions/workflows/<file>/dispatches` or `dispatches` endpoints, `createWorkflowDispatch`, `createDispatchEvent` and Octokit `request` calls in `actions/github-script` or in a repository script the step runs, workflow-dispatch actions, `peter-evans/repository-dispatch`, and `peter-evans/slash-command-dispatch` when it lets anyone use the command or its permission is set at run time. A `repository_dispatch` leads to the workflows that listen for its event type; a name, type or numeric id set at run time, or a dispatch the scan sees but can't read, leads to every workflow that listens for that event. Dispatches written in other ways can be missed.
- Reusable workflows and actions from other repositories are not fetched. The result names each such workflow as not checked, and says that it is not complete. Actions from other repositories are not named.
- A file that a workflow uses and that can't be read is named as not checked too, and the result says that it is not complete: a local action or script that is not in the repository (in a submodule that is not checked out, for example), one over 2 MiB, one that can't be parsed, a link to outside the repository, or a workflow that is a symbolic link. They change the exit status only with `--fail-on-incomplete`.
- Expressions are read as text, not evaluated, apart from `github.event_name` tests. Values a job writes at run time (`needs.<job>.outputs`) are unknown. A check built in an unusual way may be missed and reported as missing; silence it with an ignore comment.
- Known limits of the permission check reading. When the scan is not sure a check stops outsiders, it marks the finding unclear rather than guessing, so some workflows that are in fact safe show up in "Needs a human check":
  - Gate scripts in Python, Ruby or other languages are not read; only shell and JavaScript (`actions/github-script` or a repository `.js` script) are.
  - A lookup step that has its own `if:` is not counted, since it may be skipped.
  - A check whose result is passed on in a form other than the ones above (a ternary, a value built from a string, an output read by another step that then exits) is not followed.
  - A gate whose job is marked `continue-on-error`, or whose `continue-on-error` is set at run time, may or may not stop the agent job; it is reported as unclear.
  - Local actions (`uses: ./...`) are read only from the repository being scanned. Actions that a workflow builds or downloads at run time are not read, so an agent started that way can be missed.
- Agents that read issues on a schedule (`gh issue view` in a nightly job) read outsiders' text too; the scan cannot tell what a prompt asks the agent to read.
