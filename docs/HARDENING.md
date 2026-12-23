# Hardening

On its own, KryptCode keeps secrets out of what an agent reads and sends through its normal tools. By itself it is not a sandbox: an agent with a full shell as your user can skip `HTTPS_PROXY` and read KryptCode's files (see [THREAT_MODEL.md](THREAT_MODEL.md)). To close that gap, the agent must not be able to reach the internet except through KryptCode, and must not be able to read KryptCode's files or environment.

There are three ways to get there.

## The lock (Linux and macOS)

```sh
kryptcode exec --agent claude-code --lock -- claude
```

The operating system then keeps the agent, and every program it starts, behind KryptCode. No container, no second user and no `sudo` is needed. If the lock cannot be put in place, the agent is not started. [CLI.md](CLI.md#the-lock) says what works differently inside, and [THREAT_MODEL.md](THREAT_MODEL.md#the-lock) what the lock covers and what it does not.

It needs Linux 5.12 or later and user namespaces, or macOS (checked on 15 and 26).

### macOS

Nothing needs to be installed. Run `kryptcode run` in a terminal window of its own, and set the variables with your real keys only there: macOS shows the environment of a program to all your other programs. KryptCode wipes its own, and `exec --lock` refuses to start while another program shows one of the keys. Keys kept in files in KryptCode's folder (`from_file`) are never shown this way.

### Ubuntu

Ubuntu 23.10 and later lets only programs with an AppArmor profile use user namespaces, and `exec --lock` says so. Give `kryptcode` a profile, once:

```sh
kc=$(command -v kryptcode) && kc=$(readlink -f "$kc") &&
printf 'abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile kryptcode "%s" flags=(unconfined) {\n  userns,\n}\n' "$kc" |
sudo tee /etc/apparmor.d/kryptcode &&
sudo apparmor_parser -r /etc/apparmor.d/kryptcode
```

The first line stops if `kryptcode` is not on your `PATH`. The profile restricts nothing and only allows this one program, and what it starts, to create user namespaces. Programs in the lock can therefore create them too, as the sandboxes of Claude Code and Codex do. Run it again if you move `kryptcode`. Do not switch the restriction off for the whole system.

## Containers

Use this on Windows, or where the lock does not work.

[`examples/docker/`](../examples/docker/) runs KryptCode and an agent in two containers:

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

This is more work to get right than the lock or the container setup. If you are unsure, use one of those.

## Settings that matter

| Setting | Recommended | Why |
|---|---|---|
| `require_agent_auth` | `true` | Without it, any program that can reach the port uses KryptCode as agent `unknown`. |
| `listen` | a loopback address | Others on your network cannot use your secrets. Use anything else only on a private network, as above. |
| `unbound_placeholder` | `deny` once your setup works | A placeholder sent to the wrong host is refused instead of passed on. |
| Rules | specific hosts, methods and paths | Data can still leave through any host you allow. Allow only what each agent needs. |
| `secrets_over_plain_http` | `false` | Secrets go only over HTTPS. |

`kryptcode check` warns about some risky settings, and `kryptcode doctor` checks a running setup.
