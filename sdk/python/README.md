# kryptcode for Python

Use [KryptCode](https://kryptcode.com) from agent code: the model SDK or framework you already use sends its requests through the KryptCode gateway, holding only placeholders. KryptCode puts the real key in on the way out, only for the hosts your config allows, and logs every request under the agent's name.

```sh
pip install "kryptcode @ git+https://github.com/Saivineeth147/kryptcode@v0.5.1#subdirectory=sdk/python"
kryptcode run                    # the gateway, in another terminal
```

The library has no dependencies of its own. It is not on PyPI yet, and the `kryptcode` name there is not ours, so install it from a release tag of this repository as above. Add the framework you use to the same `pip install`.

```python
import kryptcode
from kryptcode.integrations.openai import client

gw = kryptcode.connect("researcher")          # an agent from the KryptCode config
oai = client(gw)                               # api_key is the placeholder kcp_openai
oai.chat.completions.create(model="gpt-5", messages=[{"role": "user", "content": "hi"}])
```

`connect` runs `kryptcode env --agent NAME`, so the binary stays the only thing that reads the config and the agent's token. Inside `kryptcode exec`, with no binary on `PATH`, it reads the same settings from the environment.

### Add the agent and the key to the config

`kryptcode init` makes token files for the coding agents in its starter config. For an agent of your own, write one yourself:

```sh
(umask 077; openssl rand -hex 24 > ~/.kryptcode/agents/researcher.token)
```

Then add the agent to `agents:` in `~/.kryptcode/kryptcode.yaml`, and make sure the key it uses is under `secrets:`. In the starter config the model keys are commented out:

```yaml
agents:
  - name: researcher
    token_file: agents/researcher.token

secrets:
  - name: openai
    from_env: OPENAI_API_KEY          # read by `kryptcode run`, not by your app
    hosts: [api.openai.com]
    export_as: [OPENAI_API_KEY]
```

`kryptcode check` shows mistakes. Restart `kryptcode run`, with the real key in its environment.

## What this protects

The library sends requests through KryptCode. It does not stop other code in the process from going around it. KryptCode keeps the real keys safe and applies your rules only when both of these hold:

- **The real keys are not in the process.** Remove them from the environment and from `.env` files the app loads, or start the app with `kryptcode exec`, which removes them. `connect()` warns when a variable that `kryptcode env` says to remove is still set.
- **The agent's requests all use the library's clients.** Requests made with any other HTTP client skip KryptCode. An agent that runs code or a shell can make such requests, so run it under `kryptcode exec`, or in the Docker setup in [docs/HARDENING.md](../../docs/HARDENING.md) where KryptCode is the only way out.

## Why a library, when `kryptcode exec` works without one

- **Scoped.** Only the clients you hand out go through the gateway. The rest of your app (database, internal services) is untouched, and no environment variable changes.
- **One process, many agents.** Each `connect("name")` carries that agent's token. A crew or graph can give every member its own KryptCode agent, with its own rules and its own lines in the audit log.
- **Fails closed.** Clients ignore `HTTPS_PROXY`, `NO_PROXY` and the like, and never connect directly. A stopped gateway raises `GatewayUnavailable`; a TLS failure raises `UntrustedCertificate`.
- **Refusals you can read.** `kryptcode.denial(err)` gives the reason, rule and audit id from an SDK error or a response. A refused host comes back as a final 403, so SDKs do not retry it; it has a reason but no audit id (the audit log has the entry).

## Integrations

| Framework | Module | Entry points |
|---|---|---|
| OpenAI SDK | `kryptcode.integrations.openai` | `client`, `async_client`, `http_client` |
| Anthropic SDK | `kryptcode.integrations.anthropic` | `client`, `async_client`, `http_client` |
| OpenAI Agents SDK | `kryptcode.integrations.openai_agents` | `use_kryptcode`, `model`, `mcp_params` |
| LangChain, LangGraph | `kryptcode.integrations.langchain` | `chat_openai`, `chat_anthropic` (Python 3.11 or newer, langchain-anthropic 1.7.13 or newer) |
| Pydantic AI | `kryptcode.integrations.pydantic_ai` | `openai_provider`, `anthropic_provider`, `http_client` |
| Claude Agent SDK | `kryptcode.integrations.claude_agent_sdk` | `options`, `env` |
| Google ADK, google-genai | `kryptcode.integrations.google_adk` | `gemini` (google-adk 2.8.0 or newer), `genai_client` |
| CrewAI | `kryptcode.integrations.crewai` | `llm` |
| LiteLLM SDK and proxy | `kryptcode.integrations.litellm` | `configure`, `KryptCodeSecretManager` (LiteLLM 1.101.3 or newer) |
| MCP SDK (remote servers) | `kryptcode.integrations.mcp` | `client_factory` |

Each module imports its framework only when used, so install the framework yourself next to the library.

### A different KryptCode agent per framework agent

```python
from agents import Agent
from kryptcode.integrations.openai_agents import model

researcher = Agent(name="researcher", model=model(kryptcode.connect("researcher"), "gpt-5"))
writer = Agent(name="writer", model=model(kryptcode.connect("writer"), "gpt-5"))
```

### LangGraph

```python
from langchain.agents import create_agent        # a LangGraph graph; pip install langchain
from kryptcode.integrations.langchain import chat_anthropic

graph = create_agent(chat_anthropic("my-agent", model="claude-sonnet-4-5"), tools)
```

### Claude Agent SDK

The SDK starts the Claude Code CLI. `options` starts it the way `kryptcode exec` would: through the gateway, trusting the KryptCode CA, with placeholders, and with real secrets and proxy bypass settings blanked out.

```python
from claude_agent_sdk import query
from kryptcode.integrations.claude_agent_sdk import options

async for message in query(prompt="Fix the failing test", options=options("claude-code", max_turns=5)):
    ...
```

### LiteLLM proxy with placeholders only

A leaked LiteLLM config, database or memory dump then gives away nothing that works. Next to your `config.yaml`, add `kryptcode_litellm.py`:

```python
from kryptcode.integrations.litellm import KryptCodeSecretManager
```

```yaml
general_settings:
  key_management_system: custom
  key_management_settings:
    custom_secret_manager: kryptcode_litellm.KryptCodeSecretManager
model_list:
  - model_name: gpt-5
    litellm_params: {model: openai/gpt-5, api_key: os.environ/OPENAI_API_KEY}
```

```sh
kryptcode exec --agent litellm -- litellm --config config.yaml
```

The secret manager answers `os.environ/NAME` with the placeholder KryptCode exports as `NAME`. If KryptCode exports no such name, or cannot be reached, but the environment has one, it answers `kryptcode-has-no-value-for-NAME-...`, which no provider accepts, so LiteLLM does not use a real key it finds there. LiteLLM's own settings still come from the environment: `LITELLM_*`, `DATABASE_URL`, `REDIS_*`, and names that end like a setting, such as `_API_BASE`, `_REGION` or `_API_VERSION`. Libraries that read the environment without asking LiteLLM, such as the AWS SDK, are not covered, so keep real keys out of it.

Without the `kryptcode` binary on `PATH`, it can tell a placeholder only by `kcp_` at its start or `kryptcode` in it.

### Your own HTTP calls (tools)

```python
gh = gw.httpx_client()        # also httpx2_client, async_httpx_client, requests_session
gh.get("https://api.github.com/user", headers={"Authorization": f"Bearer {gw.placeholder('GITHUB_TOKEN')}"})
```

### Child processes

`gw.env()` is the environment `kryptcode exec` would give a child: real secrets and bypass settings removed, gateway settings and placeholders added. `127.0.0.1` and `localhost` are in `NO_PROXY` there, as with `kryptcode exec`.

## Errors

| Situation | What you get |
|---|---|
| A rule refuses the request | the 403 response; `kryptcode.denial(resp_or_err)` gives reason, rule, audit id |
| Host not allowed, wrong agent token | a 403 or 407 response with KryptCode's headers (not retried); `denial` gives reason and host, no audit id |
| Gateway not running | `GatewayUnavailable` (also the HTTP library's `ConnectError`) |
| KryptCode CA not trusted | `UntrustedCertificate` (also a `ConnectError`) |
| Binary missing, unknown agent, no CA yet | `GatewayNotFound` from `connect` |
| Placeholder not exported | `KeyError` naming what is exported |

A `requests_session()` differs. A rule's refusal is the same 403 response, but a refused host, a wrong agent token and a stopped gateway raise `requests.exceptions.ProxyError`, and an untrusted CA raises `requests.exceptions.SSLError`. `denial()` and `kryptcode_error()` find nothing in those. It never connects directly either.

Inside SDK errors, `kryptcode.kryptcode_error(err)` finds the `GatewayUnavailable` or `UntrustedCertificate` in the cause chain. A server behind KryptCode could send KryptCode's headers itself; check the audit id against KryptCode's audit log when it matters.

## Tests

The tests run every integration against a real `kryptcode run` in front of a fake model API that only answers when the real key arrives (`sdk/testlab`). They need Go (or `KRYPTCODE_BIN`), openssl, and the frameworks you want covered; tests for missing frameworks are skipped.

```sh
pip install -e ".[test]" openai anthropic openai-agents langchain-openai langchain-anthropic \
  "pydantic-ai-slim[openai,anthropic]" claude-agent-sdk google-adk crewai "litellm[proxy]"
pytest
```
