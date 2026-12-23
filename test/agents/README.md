# Real-agent lab

Runs real Claude Code and Codex through KryptCode against local fake servers: a scripted model API (`fakemodel.py`, steps in `scenarios.json`), an echo API (`fakeapi.py`), MCP servers (the MCP SDK's `server-everything` and its OAuth example), and an OAuth provider (`idp.mjs`, oidc-provider). A small TLS front (`front/`) serves every `*.lab.test` name with a lab CA. Nothing leaves the machine and no real key is used: `gen-secrets.py` makes new fake secrets for each run.

The `Agents` workflow (`.github/workflows/agents.yml`, started by hand) runs it on Linux, macOS and Windows. To run it locally:

```bash
export RUN=/tmp/labrun NM=/tmp/labrun/nm
mkdir -p "$NM" && (cd "$NM" && npm init -y >/dev/null && npm install @modelcontextprotocol/sdk@1.32.3 @modelcontextprotocol/server-everything@1.0.0 express@5 oidc-provider@9.16.2)
bash test/agents/start-lab.sh     # certs, hosts entries (sudo), servers
bash test/agents/kc-setup.sh      # builds kryptcode into $RUN/bin, lab config in $RUN/kc
bash test/agents/run-matrix.sh    # PASS/FAIL per check in $RUN/matrix-results.txt
bash test/agents/stop-lab.sh
```

With `LAB_LOCK=1`, `run-matrix.sh` starts every agent with `exec --lock` (Linux, as an ordinary user, with `$RUN` in the home folder).

Needs Go, Python 3, Node 22, openssl, curl, jq, `claude` and `codex` on `PATH`, and port 443 on 127.0.0.1. `env.sh` holds the paths and platform differences. On Windows the scripts run in Git Bash; `kryptcode run` gets a pseudo console through pywinpty. Checks that use Unix signals (SIGTERM, SIGHUP, an ignored SIGINT) are skipped there.

`run-plugins.sh claude codex grok muse copilot` checks the [agent plugin](../../docs/agents/plugins.md) in the same lab: it installs the plugin with the commands a user types (git is pointed at a local copy of the checkout), then checks an install over an install, an update, the start message and skills with KryptCode on, off, stopped, missing, too old and with a refused token, hostile text in the audit log, and that uninstalling leaves the user's settings as they were. Results go to `$RUN/plugin-results.txt`. `$RUN` may contain spaces here.
