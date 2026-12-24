---
title: "Any other agent"
description: "Run any program that honors HTTPS_PROXY and a CA file through KryptCode."
---
KryptCode works with anything that sends its traffic through `HTTPS_PROXY` and trusts a CA file: Node, Python, Go, curl, git and most agent frameworks. If the tool is a command you start, use `exec`:

```sh
kryptcode exec --agent my-agent -- my-agent-command --its-flags
```

## Add the agent

Each agent gets a name and a token, so the audit log and per-agent rules know who sent a request. Add it to `~/.kryptcode/kryptcode.yaml`:

```yaml
agents:
  - name: my-agent
    token_file: agents/my-agent.token
```

and create the token file, readable only by you:

```sh
umask 077 && openssl rand -hex 24 > ~/.kryptcode/agents/my-agent.token
```

## Set it up by hand

If you cannot start the agent with `exec` (for example a background service), print the settings and put them where that program reads its environment:

```sh
kryptcode env --agent my-agent
```

It prints:

| Variable | Value |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` (and lower case) | `http://my-agent:TOKEN@127.0.0.1:8787` |
| `NO_PROXY` (and lower case) | `localhost,127.0.0.1,::1` |
| `NODE_EXTRA_CA_CERTS` | the KryptCode CA |
| `NODE_USE_ENV_PROXY` | `1`, so Node's built-in `fetch` uses the proxy |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CODEX_CA_CERTIFICATE` | the CA bundle (system CAs plus the KryptCode CA; on Windows, the KryptCode CA only) |
| `CURL_HOME` | Windows only: a curl config that names the CA bundle, since Windows curl ignores `CURL_CA_BUNDLE` |
| `KRYPTCODE_AGENT` | the agent's name |
| each secret's `export_as` names | its placeholder, such as `kcp_github` |

On Windows it also sets two Git options. The [command reference](/docs/cli#agent-environment) has the full list.

The proxy URL holds the agent's token. Treat the output like a password: it lets anyone on your machine send requests as that agent.

## Check it works

```sh
eval "$(kryptcode env --agent my-agent)"
curl -sS https://example.com
# curl: (56) CONNECT tunnel failed, response 403
```

`403` here means KryptCode refused a host no rule allows, which is what the starter config should do. The audit log has a line with `"reason":"host_not_allowed"`.
