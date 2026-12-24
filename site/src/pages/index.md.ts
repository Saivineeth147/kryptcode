import type { APIRoute } from 'astro';
import { faqs } from '../data/faq';
import { summary } from '../data/bench';
import { INSTALL_PS, INSTALL_SH } from '../data/site';

export const GET: APIRoute = () => {
  const text = `# KryptCode

> The secrets and permissions gateway for AI coding agents.

Your agents hold placeholders, never real keys. KryptCode adds the real key on the way out, only for the hosts you allow, blocks everything else, and writes down every request. Open source (Apache-2.0), one Go binary, one YAML file, nothing to host.

## Install

macOS and Linux:

\`\`\`sh
${INSTALL_SH}
\`\`\`

Windows (PowerShell):

\`\`\`powershell
${INSTALL_PS}
\`\`\`

Both check the download against the release's checksums and offer to run kryptcode init. Other ways: https://kryptcode.com/docs/install

## Quick start

\`\`\`sh
kryptcode init                      # local CA, agent tokens, starter config in ~/.kryptcode
GITHUB_TOKEN=ghp_... kryptcode run  # the real secret lives only in KryptCode's environment
kryptcode exec --agent claude-code -- claude   # in another terminal
\`\`\`

In PowerShell, start it with \`$env:GITHUB_TOKEN = 'ghp_...'; kryptcode run\`.

## How it works

1. Check the rule: host, path, method and agent. First match wins, anything else is denied.
2. Swap the placeholder: kcp_github becomes the real token, only for its bound hosts and only in the auth header.
3. Scrub the response: if the server echoes the key back, it turns back into the placeholder.
4. Write one audit line: agent, host, decision, reason and which secrets were used. Never the secret itself.

## Features

- Placeholders, not keys: a secret is bound to hosts and to the headers you allow.
- Echoes are scrubbed: plain, escaped, hex or base64, in headers, bodies, trailers and WebSocket messages.
- Allow, ask or deny per host, path, method and agent. Default deny. Ask rules are answered in the terminal.
- OAuth broker: refresh tokens stay in KryptCode; agents get short-lived, per-agent tokens, DPoP-bound where supported.
- Rules per MCP tool on remote MCP servers, and sign-in to MCP servers that use OAuth.
- One JSON lines audit log, tested to never hold a secret.

## Leak test (December 20, 2026, local mocks)

| Check | KryptCode | OneCLI | Agent Vault |
|---|---|---|---|
${summary.map((s) => `| ${s.label} | ${s.kc} | ${s.one} | ${s.av} |`).join('\n')}

Full results: https://kryptcode.com/benchmark

## Limits

By itself, KryptCode is not a sandbox. An agent with an unrestricted shell as your user can ignore HTTPS_PROXY and read KryptCode's files. On Linux (5.12 or later) and macOS, kryptcode exec --lock closes both ways; on Windows, use containers. A key a server splits across fields or hashes gets past the response check, and so does the start of a key in an answer that ends partway through it. Local (stdin and stdout) MCP servers and localhost traffic are not covered. Threat model: https://kryptcode.com/docs/threat-model

## FAQ

${faqs.map((f) => `### ${f.q}\n\n${f.a}\n`).join('\n')}
## Links

- Docs: https://kryptcode.com/docs
- Source: https://github.com/Saivineeth147/kryptcode
- Security: https://kryptcode.com/security
`;
  return new Response(text, { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } });
};
