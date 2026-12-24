---
title: "Secrets and placeholders"
description: "Where real values come from, which hosts they may go to, and where in a request KryptCode puts them."
---
Agents never see a real secret. They get a placeholder, and KryptCode swaps it for the real value on the way out, but only when three things are true: the request goes to one of the secret's `hosts`, it comes from one of the secret's `agents` (if you set any), and the placeholder sits in a place the secret is allowed (`in` and `headers`).

```yaml
secrets:
  - name: github
    from_env: GITHUB_TOKEN          # read from KryptCode's own environment
    hosts: [api.github.com, uploads.github.com]
    export_as: [GITHUB_TOKEN, GH_TOKEN]
```

The agent gets `GITHUB_TOKEN=kcp_github`. It sends `Authorization: Bearer kcp_github` to `api.github.com`, and the API receives the real token.

## Where the real value comes from

Set exactly one of:

| Field | Use it for |
|---|---|
| `from_env: NAME` | Most cases. The value is read from KryptCode's environment when `kryptcode run` starts, so it does not have to be in a file. |
| `from_file: PATH` | A file readable only by your user (KryptCode refuses files others can read; not checked on Windows). Trailing line breaks are removed. |
| `from_keychain: {service: NAME, account: NAME}` | macOS only. The value is read from your keychain when `kryptcode run` starts, so it is in no file and no environment variable. See [Keys from the macOS keychain](/docs/configuration#keys-from-the-macos-keychain). |
| `value: ...` | Testing only. `kryptcode check` warns about it. |

Values must be at least 8 characters, so they can be found reliably in responses and logs, and may not contain line breaks.

## Where it may go

- **`hosts`** is required. Host patterns are `example.com`, `*.example.com` (subdomains only, not the bare domain), IP addresses, and any of these with `:port`. A bare `*` is refused: a secret that may go anywhere protects nothing.
- **`agents`** limits the secret to some agents. Left out, every agent may use it.
- **`in`** lists the parts of a request where the placeholder is swapped: `header` (the default), `query`, `path`, `body`. Add the others only if an API needs it, because a secret allowed in a body can be written into stored content on that host (a gist, an issue).
- **`headers`** lists which headers. The default is the common auth headers: `Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token`, `X-Goog-Api-Key`, `Ocp-Apim-Subscription-Key`. `["*"]` allows any header.

## The placeholder

The placeholder is `kcp_` plus the secret's name, unless you set `placeholder`. It must be 5 to 128 letters, digits, `_`, `.` or `-`. `kryptcode check` refuses two secrets whose placeholders overlap, and a secret whose value contains a placeholder.

`export_as` lists the environment variable names the agent gets the placeholder under. `kryptcode exec` and `kryptcode env` set them.

## A placeholder in the wrong place

If an agent sends a placeholder to a host it is not bound to, in a part of the request it is not allowed in, or over plain HTTP, KryptCode does not swap it. By default the request goes on with the placeholder unchanged, which is safe (the placeholder is worthless) and noted in the audit log under `unbound_placeholders`. This default matters: agents often carry placeholders in their conversation, which goes to the model API in a request body, and refusing those requests would break the session.

To refuse such requests instead:

```yaml
unbound_placeholder: deny
```

They then fail with `403` and reason `placeholder_for_other_host`, `placeholder_not_allowed_here` or `secret_over_plain_http`. OAuth placeholders have [rules of their own](/docs/refusals#placeholders).

One thing is passed on either way: a request body that KryptCode cannot read, for example one compressed with `br` or `zstd`. A placeholder in it stays a placeholder.

## Echoes

Some servers send the credential back: error pages, debug endpoints, request inspectors, redirect URLs. KryptCode turns every secret it knows back into its placeholder in response headers, bodies (also gzip and streamed responses), trailers and WebSocket messages from the server. It finds the plain value, its URL- and JSON-escaped forms, hex (upper and lower case) and base64 (standard and URL-safe, padded or not, also inside a longer base64 text such as a Basic auth header).

A secret split across two fields, hashed, encrypted or in another encoding gets through. So does the start of a secret when an answer ends partway through it, as an error message does that quotes only the first 100 characters of a request. An agent can use that to find the whole secret, so do not bind a secret to a host with such an echo. See the [threat model](/docs/threat-model).
