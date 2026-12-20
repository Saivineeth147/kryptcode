---
title: "Hardening"
description: "Run KryptCode so the agent has no other way out: containers or a separate OS user, and the settings that matter."
source: "docs/HARDENING.md"
---
On its own, KryptCode keeps secrets out of what an agent reads and sends through its normal tools. It is not a sandbox: an agent with a full shell as your user can skip `HTTPS_PROXY` and read KryptCode's files (see [THREAT_MODEL.md](/docs/threat-model)). To close that gap, the agent must not be able to reach the internet except through KryptCode, and must not be able to read KryptCode's files or environment.

There are two ways to get there.

## Containers (recommended)

[`examples/docker/`](https://github.com/Saivineeth147/kryptcode/tree/main/examples/docker/) runs KryptCode and an agent in two containers:

- The agent is only on an `internal` Docker network. It has no route to the internet, so KryptCode is its only way out.
- KryptCode is on that network and on a normal one. Its CA key, sign-ins and audit log live in a volume the agent never mounts. The real secrets are in KryptCode's environment only.
- The agent gets the CA certificate (not the key), its own agent token, and placeholders.
- KryptCode runs as a non-root user on a distroless image, with a read-only root file system, no Linux capabilities and `no-new-privileges`.

```sh
cd examples/docker
cp .env.example .env                 # put your real GITHUB_TOKEN and a random agent token in .env
docker build -t kryptcode:latest ../..
docker compose run --rm kryptcode init
docker compose up -d kryptcode
docker compose cp kryptcode:/home/nonroot/.kryptcode/ca.pem ./kryptcode-ca.pem
docker compose exec kryptcode kryptcode doctor --agent agent
docker compose run --rm agent
```

Inside the agent container, `echo $GITHUB_TOKEN` prints `kcp_github`, and `curl --noproxy '*' https://example.com` fails: there is no network to reach it on.

To use your own agent, replace the `agent` service's image with one that has your agent installed, and keep its `networks: [agents]` and environment. For `ask` rules, attach to the KryptCode container to answer: `docker attach <container>` (detach with Ctrl-P Ctrl-Q).

The `listen: 0.0.0.0:8787` line in the example config is safe only because the `agents` network is internal. Do not publish port 8787 to the host.

## Separate OS user (no containers)

On Linux or macOS you can get most of the same effect with a second user:

1. Create a user for KryptCode (for example `kryptcode`) and run `kryptcode init` and `kryptcode run` as that user. Its `~/.kryptcode` is then not readable by you or the agent.
2. Give the agent its token and the CA certificate: copy `ca.pem` and the agent's token file to a place your user can read. Never copy `ca-key.pem`.
3. Keep the agent from going around the proxy. On Linux, an `iptables` or `nftables` rule can drop outgoing traffic from your user except to KryptCode's port (`-m owner --uid-owner`). On macOS, use the agent's own sandbox mode if it can limit network access to the proxy.

This is more work to get right than the container setup. If you are unsure, use containers.

## Settings that matter

| Setting | Recommended | Why |
|---|---|---|
| `require_agent_auth` | `true` | Without it, any program that can reach the port uses KryptCode as agent `unknown`. |
| `listen` | a loopback address | Others on your network cannot use your secrets. Use anything else only on a private network, as above. |
| `unbound_placeholder` | `deny` once your setup works | A placeholder sent to the wrong host is refused instead of passed on. |
| Rules | specific hosts, methods and paths | Data can still leave through any host you allow. Allow only what each agent needs. |
| `secrets_over_plain_http` | `false` | Secrets go only over HTTPS. |

`kryptcode check` warns about some risky settings, and `kryptcode doctor` checks a running setup.
