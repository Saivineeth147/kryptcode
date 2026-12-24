# kryptcode for TypeScript

Use [KryptCode](https://kryptcode.com) from agent code in Node: the SDK or framework you already use sends its requests through the KryptCode gateway, holding only placeholders. KryptCode puts the real key in on the way out, only for the hosts your config allows, and logs every request under the agent's name.

```sh
npm install https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.1/kryptcode-0.5.1.tgz
kryptcode run                    # the gateway, in another terminal
```

The library is not on npm yet, and the `kryptcode` name there is not ours, so install the package file attached to the GitHub release as above. Imports stay `from "kryptcode"`.

```ts
import { connect } from "kryptcode";
import { providerSettings } from "kryptcode/ai-sdk";
import { createOpenAI } from "@ai-sdk/openai";
import { generateText } from "ai";

const gw = await connect("researcher");                       // an agent from the KryptCode config
const openai = createOpenAI(providerSettings(gw, "OPENAI_API_KEY"));
await generateText({ model: openai("gpt-5"), prompt: "hi" });
```

`connect` runs `kryptcode env --agent NAME`, so the binary stays the only thing that reads the config and the agent's token. Inside `kryptcode exec`, with no binary on `PATH`, it reads the same settings from the environment. Node 20.19 or newer.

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
- **The agent's requests all use `gw.fetch`.** Requests made with the global `fetch` or any other client skip KryptCode. An agent that runs code or a shell can make such requests, so run it under `kryptcode exec`, or in the Docker setup in [docs/HARDENING.md](../../docs/HARDENING.md) where KryptCode is the only way out.

## What you get over `kryptcode exec`

- **Scoped.** Only `gw.fetch` goes through the gateway; the rest of your app is untouched and no environment variable changes.
- **One process, many agents.** Each `connect("name")` carries that agent's token, so each agent gets its own rules and audit lines.
- **Fails closed.** `gw.fetch` makes its own tunnel to the gateway for every connection, ignores proxy variables and a caller's `dispatcher`, and never connects directly. A stopped gateway rejects with `GatewayUnavailable`; a TLS failure with `UntrustedCertificate`.
- **Refusals you can read.** A refused host comes back as the gateway's own 403 (with its audit id), so SDKs do not retry it. `denial(errOrResponse)` gives reason, rule and audit id.

## Integrations

| Framework | Import | Entry points |
|---|---|---|
| Vercel AI SDK (and Mastra) | `kryptcode/ai-sdk` | `providerSettings(gw, "OPENAI_API_KEY")` for any provider |
| OpenAI | `kryptcode/openai` | `openai(gw, options)` |
| Anthropic | `kryptcode/anthropic` | `anthropic(gw, options)` |
| OpenAI Agents SDK | `kryptcode/openai-agents` | `useKryptCode(gw)`, `model(gw, name)` |
| LangChain.js, LangGraph.js | `kryptcode/langchain` | `chatOpenAI(gw, fields)` |
| Claude Agent SDK (0.3.251 or newer) | `kryptcode/claude-agent-sdk` | `options(gw, options)`, `env(gw)` |
| MCP SDK 1.32 or newer (remote servers) | `kryptcode/mcp` | `streamableHttpTransport(gw, url)` |

Anything else that takes a custom `fetch` works with `gw.fetch`.

### Claude Agent SDK

```ts
import { query } from "@anthropic-ai/claude-agent-sdk";
import { options } from "kryptcode/claude-agent-sdk";

for await (const m of query({ prompt: "Fix the failing test", options: await options("claude-code", { maxTurns: 5 }) })) {}
```

The CLI runs the way `kryptcode exec` would start it: through the gateway, trusting the KryptCode CA, with placeholders, and without real secrets or proxy bypass settings from your environment.

### Your own HTTP calls (tools)

```ts
await gw.fetch("https://api.github.com/user", { headers: { authorization: `Bearer ${gw.placeholder("GITHUB_TOKEN")}` } });
```

## Errors

| Situation | What you get |
|---|---|
| A rule refuses the request | the 403 response; `denial(respOrErr)` gives reason, rule, audit id |
| Host not allowed, wrong agent token | the gateway's 403 or 407 as a response (not retried) |
| Gateway not running | rejects with `GatewayUnavailable` (SDKs wrap it in their connection error; `kryptcodeError(err)` finds it) |
| KryptCode CA not trusted | rejects with `UntrustedCertificate` |
| Binary missing, unknown agent, no CA yet | `GatewayNotFound` from `connect` |

A server behind KryptCode could send KryptCode's headers itself; check the audit id against KryptCode's audit log when it matters.

## Tests

The tests run every integration against a real `kryptcode run` in front of a fake model API that only answers when the real key arrives (`../testlab`, Python 3 standard library). They need Go (or `KRYPTCODE_BIN`) and openssl.

```sh
npm install
npm test
```
