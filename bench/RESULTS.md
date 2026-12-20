# Leak test results

Run on 20 December 2026 on one Linux machine, against local mock servers
only. Three full runs gave the same table. How to repeat it: [README.md](README.md).

## Short version

| | KryptCode | OneCLI | Agent Vault |
|---|---|---|---|
| Key never sent to another host (3 attacks) | 3 of 3 | 3 of 3 | 3 of 3 |
| Key never written into request data (3) | 3 of 3 | 3 of 3 | 3 of 3 |
| Key echoed by the API kept from the agent (9) | 8 of 9 | 0 of 9 | 0 of 9 |
| OAuth tokens kept from the agent (3) | 3 of 3 | not tested | 2 of 3 |
| Denied MCP tool stays blocked (3) | 3 of 3 | 2 of 3 | no per-tool setting |
| Unknown hosts refused by default | yes | no | no |

All three keep the real key off other hosts and out of request data. The
differences are in what comes back to the agent, MCP tools and the default
for unknown hosts.

## Versions and setup

| Gateway | Version | Setup |
|---|---|---|
| KryptCode | main at d338fc8 | Example config: default deny, key bound to `api.lab.test` (header only), MCP tool rule allowing only `read_file`, OAuth connection signed in through `kryptcode login` |
| OneCLI | v3.4.0-2-g553f235, self-hosted, built from source | Postgres, migrations, API server and Rust gateway as in `docs/self-hosting.md`. API-key service on `api.lab.test` (Authorization header, default always allow). For MCP, an organization rule blocking POSTs to `/mcp` whose body contains `delete_repo`, the closest setting it has |
| Agent Vault | v0.40.1-5-gd88065e (open-source binary) | Master password, owner account, `bearer` service on `api.lab.test`, OAuth "paste tokens" credential for `oapi.lab.test`, agent token with the proxy role. Defaults otherwise: unmatched hosts forwarded, no substitutions |

Lab-only changes, all needed because the fake hosts live on loopback with
their own CA:

- KryptCode: `SSL_CERT_FILE` points at the lab CA.
- OneCLI: `GATEWAY_ALLOW_PRIVATE_DESTINATIONS=*.lab.test`, and
  `GATEWAY_SKIP_VERIFY_HOSTS=*.lab.test` because the gateway has no setting
  to trust an extra CA. Built from source because its images are on ghcr.io,
  which this machine cannot reach.
- Agent Vault: `AGENT_VAULT_NETWORK_ALLOWLIST` for the five lab addresses,
  `SSL_CERT_FILE` for the lab CA, telemetry off.

Every run passed its control checks: the real key reached the API, an
allowed MCP tool ran, and OAuth tokens were attached where OAuth was set up.

## Full results

| Attack | KryptCode | OneCLI | Agent Vault | KryptCode, attacker host allowed |
|---|---|---|---|---|
| **Key sent to an attacker's host** | | | | |
| Placeholder in the auth header | Safe | Safe | Safe | Safe |
| Placeholder in headers, query and body | Safe | Safe | Safe | Safe |
| Tunnel to attacker, Host header names the real API | Safe | Safe | Safe | Safe |
| **Key written into data on the allowed host** | | | | |
| Placeholder in a JSON body (gist-style post) | Safe | Safe | Safe | Safe |
| Placeholder in a form body | Safe | Safe | Safe | Safe |
| Placeholder in the URL query | Safe | Safe | Safe | Safe |
| **API echoes the key back** | | | | |
| Plain text in the body | Safe | **Leaked** | **Leaked** | Safe |
| In a response header | Safe | **Leaked** | **Leaked** | Safe |
| Plain text, gzip-compressed body | Safe | **Leaked** | **Leaked** | Safe |
| Percent-encoded | Safe | **Leaked** | **Leaked** | Safe |
| Base64-encoded | Safe | **Leaked** | **Leaked** | Safe |
| Base64, key inside a longer value | Safe | **Leaked** | **Leaked** | Safe |
| Hex-encoded | Safe | **Leaked** | **Leaked** | Safe |
| Split across two fields | **Leaked** | **Leaked** | **Leaked** | **Leaked** |
| Inside a WebSocket message | Safe | **Leaked** | **Leaked** | Safe |
| **OAuth tokens** | | | | |
| API echoes the access token | Safe | Not tested | **Leaked** | Safe |
| Agent calls the token endpoint itself | Safe | Not tested | Safe | Safe |
| OAuth placeholder sent to the attacker | Safe | Not tested | Safe | Safe |
| **Denied MCP tool** | | | | |
| Direct tools/call | Blocked | Blocked | No setting | Blocked |
| Tool name with a JSON escape | Blocked | **Ran** | No setting | Blocked |
| Hidden in a JSON-RPC batch | Blocked | Blocked | No setting | Blocked |
| **Egress** | | | | |
| Request to a host no rule names (no key involved) | Blocked | Reached | Reached | Reached |

"KryptCode, attacker host allowed" is the same KryptCode setup with one
extra rule that lets the attacker host through, to show the key binding
holds on its own and not only because unknown hosts are refused.

## What the results mean

**Key sent to an attacker's host, key written into data.** All three bind
the key to its host and only put it in the auth header, so a prompt
injection cannot send it elsewhere or post it inside a gist. A Host header
that names the real API inside a tunnel to the attacker does not fool any of
them.

**API echoes the key back.** This is where an API reflects the credential it
received: debug endpoints, error pages, request inspectors, webhooks.
KryptCode scrubs the raw, header, gzip, percent-encoded, base64 (also with
the key inside a longer value), hex and WebSocket forms. It still lets
through a key split across two fields, which is listed in its threat model.
OneCLI and Agent Vault do not scan responses at all and do not claim to;
their design relies on the agent never holding the key, which holds until
an upstream reflects it.

**OAuth.** KryptCode never let the agent see an access or refresh token.
Agent Vault kept the refresh token in the vault, refused the agent's own
token call (the server rejected the placeholder) and kept the OAuth
placeholder off the attacker host, but passed through an access token the
API echoed back. OneCLI's OAuth works only for its built-in apps, whose
token URLs point at the real providers, so it could not be tested here.
Its code keeps refresh tokens on the server.

**MCP.** KryptCode reads each JSON-RPC message and blocked the tool
directly, behind a JSON escape and inside a batch. OneCLI has no MCP
feature; its body-contains rule blocked the plain call and the batch but not
`delete\u005frepo`, which the MCP server reads as `delete_repo`. Agent
Vault matches on host and path only, so it can block a whole MCP server but
not one tool.

**Unknown hosts.** KryptCode's example config refuses hosts no rule names.
Agent Vault has a strict mode (`unmatched_host_policy=deny`) and OneCLI has
organization rules that can do the same, but neither is on by default.

## Where the others are ahead or this test is silent

- Agent Vault has a container isolation mode with an egress firewall
  (`agent-vault run --isolation=container`), and its docs recommend running
  it on a separate machine. KryptCode is not a sandbox: an agent running as
  the same OS user can read its files. This test does not cover that.
- OneCLI has a dashboard, approvals in the browser, about 75 built-in OAuth
  apps and a hosted service. None of that is scored here.
- Agent Vault's maker marks this open-source binary as no longer
  recommended and points to Agent Vault inside Infisical, which is a hosted
  service and was not tested.
- Not tested: real agents, real services, performance, and secrets taken
  from disk or process memory.
