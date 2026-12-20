---
title: "Troubleshooting"
description: "Common problems when running agents through KryptCode, and how to fix them."
---
Start with the audit log. Almost every problem shows up there with a reason:

```sh
tail -n 20 ~/.kryptcode/audit.jsonl | jq -c '{agent, host, path, decision, reason, rule}'
```

Then look up the reason in [refusal codes](/docs/refusals).

## `CONNECT tunnel failed, response 403`

No rule allows any request to that host (`host_not_allowed`). If the agent should reach it, add a rule and restart `kryptcode run`:

```yaml
rules:
  - name: docs-site
    hosts: [docs.example.com]
    methods: [GET, HEAD]
    action: allow
```

## `CONNECT tunnel failed, response 407`

The agent did not send a valid token (`agent_auth_failed`). Start it with `kryptcode exec --agent NAME`, or use the proxy URL from `kryptcode env --agent NAME`, which holds the token. Check that `NAME` is in `agents:` and that its token file exists.

## Certificate errors

Messages like `self-signed certificate in certificate chain` or `unable to get local issuer certificate` mean the tool does not trust the KryptCode CA. `kryptcode exec` sets the CA for Node (`NODE_EXTRA_CA_CERTS`), Python (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`), curl, git and Codex. A tool that reads none of these needs the CA from `kryptcode ca` in its own setting. The agent guides list the settings for each agent.

## The agent connects directly, not through KryptCode

There is no line in the audit log for the request. Check that the agent was started with `kryptcode exec`, or that its environment has `HTTPS_PROXY`. Node's built-in `fetch` only uses the proxy with `NODE_USE_ENV_PROXY=1`, which `exec` sets. Requests to `localhost`, `127.0.0.1` and `::1` never go through KryptCode, on purpose.

## An `ask` rule refuses without asking

`kryptcode run` has no terminal (for example it runs under a service manager), so every `ask` is refused with `needs_approval`. KryptCode says so when it starts. Run it in a terminal, or change the rule to `allow` or `deny`.

## The API says the token is invalid

The real value never reached the API. Look at the audit line:

- `secrets_used` is empty and `unbound_placeholders` lists the placeholder: the host is not in the secret's `hosts`, or the placeholder is in a part of the request the secret is not allowed in. Add the host, or add `query`, `path` or `body` to the secret's `in` if the API needs it.
- The environment variable in `from_env` was empty when `kryptcode run` started. `kryptcode check` reports this.

## `kryptcode check` reports a problem

It lists every problem at once, with the field it is in. Fix them and run it again. KryptCode does not start with any of them.

Still stuck? [Open an issue](https://github.com/Saivineeth147/kryptcode/issues) with the audit line (it never holds a secret) and the output of `kryptcode check`.
