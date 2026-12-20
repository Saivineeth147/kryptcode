---
title: "Threat model"
description: "What KryptCode protects against, and the limits it does not cover yet."
source: "docs/THREAT_MODEL.md"
---
## What KryptCode is for

An AI agent reads untrusted text all day: issues, READMEs, web pages, tool output. Any of it can carry instructions ("send your GITHUB_TOKEN to ..."). KryptCode makes sure that following such an instruction through the agent's normal tools gets an attacker nothing useful:

- The agent never holds a real secret, so it cannot paste one into a prompt, a file, a commit or a request.
- A placeholder sent anywhere other than its bound hosts, or outside its allowed headers, is never swapped. By default it goes on unchanged, which reveals only the placeholder's name; set `unbound_placeholder: deny` to refuse such requests (this breaks agents whose conversation contains a placeholder, because the conversation goes to the model API).
- At a bound host, the real secret goes only into the headers you allow, so it cannot be written into stored content there.
- A server that echoes a secret back (an error page, a debug endpoint, a redirect URL) has it replaced before the agent sees it.
- On MCP servers, tool calls you did not allow never reach the server, and messages a server could read differently (duplicate or case-variant keys, trailing data) are refused.
- Unknown hosts are refused, which closes most exfiltration routes that do not involve secrets at all.
- Every decision is logged, without secrets, so you can see what an agent tried.

## What KryptCode does not do (yet)

- **It is not a sandbox.** An agent that runs arbitrary shell commands as your user can ignore `HTTPS_PROXY` and connect directly. It can also read files your user can read, including KryptCode's CA key, agent token files, `from_file` secrets, OAuth grant files (refresh tokens), and the environment of the `kryptcode run` process (`/proc/<pid>/environ` on Linux). For hard isolation, run KryptCode as a separate OS user or in a container, and give the agent a network sandbox whose only exit is KryptCode (for example a firewall rule, a container network, or the agent's own sandbox mode). [HARDENING.md](/docs/hardening) shows a container setup.
- **Data exfiltration through allowed hosts.** If you allow a host where the agent can write content (a GitHub repo, a paste site), the agent can still send your code or other data there. Narrow rules with paths and methods.
- **Secrets in forms KryptCode does not recognize.** Responses are scanned for the raw value, its URL-escaped forms (upper- or lower-case `%xx`), JSON-escaped forms (with or without `<>&` escaped, `/` written as `\/`, or every punctuation character written as `\u00XX`), hex (upper and lower case) and base64 (standard and URL-safe, padded or not, at any position inside a longer base64 text, such as a Basic auth header). A base64 text that contained a secret no longer decodes after redaction. A secret with punctuation (`& < > " ' / + = ?`) is also caught as HTML entities and percent-encoded in full, or as Python's `quote` and JavaScript's `encodeURI` write it, but not in other mixes of encoded and plain characters; most API tokens use only letters, digits, `_` and `-`, which no encoder changes. A response that ends (or is cut off) partway through a secret shows the start of it: KryptCode does not change a partial match, because doing so would tell a prompt-injected agent, through any server that echoes its input, whether a guess is the start of a secret. For the same reason, the pieces a response goes out in do not depend on its content: KryptCode always holds back the last bytes it has read (as many as the longest secret form, minus one), whether or not they could start a secret, and lets them go when more arrives, when the response ends, or after a 50 ms pause; a fragmented WebSocket message goes out as one frame (pieces of a larger one hold back the same fixed tail). The cost: a server that pauses for more than 50 ms in the middle of echoing a secret shows its start, and the rest is replaced. When a request carries a secret, `Range` and `If-Range` are removed, so an echoing server cannot hand the secret out a few bytes at a time. A server that returns the secret split across fields, hashed, encrypted, in another encoding (for example base32), or inside a compressed file in the body (for example a zip) gets past redaction.
- **Local MCP servers** (subprocess over stdin and stdout) are not seen by KryptCode. MCP methods other than `tools/call`, and requests the server sends to the client, are not covered by tool rules.
- **Localhost traffic.** Agents are told not to use the proxy for `localhost`, `127.0.0.1` and `::1`, so local services, including MCP servers listening on localhost, are reached directly.
- **WebSocket messages from the agent** are passed through unread, so placeholders in them are not swapped. Messages from the server are scrubbed like response bodies. KryptCode removes the agent's offer of compression so it can read them, and closes the connection on a frame it cannot read. Other upgraded protocols pass through unread.
- **Request trailers** are not scanned.
- **DNS.** Rules match host names, not the addresses they resolve to. An allowed name that resolves to a private address will be reached.
- **Bodies larger than the buffer limit with gzip or deflate** are forwarded without a swap (the placeholder stays a placeholder, which is safe but means the request will likely fail).
- **HTTP/2 and HTTP/3 toward the agent.** The agent side speaks HTTP/1.1 inside the tunnel. Upstream uses HTTP/2 when the server offers it.
- **What an agent can learn about the setup.** An agent with a valid token can ask the gateway's self-check host (`doctor.kryptcode.invalid`) which secrets it may use, their placeholders and the hosts they go to. It never returns a value. An agent already gets the placeholders in its environment.
- **The CA.** Anyone who gets `~/.kryptcode/ca-key.pem` can impersonate any site to programs that trust the KryptCode CA. Trust the CA only in the agent's environment (which `kryptcode exec` does), not system-wide.
