---
title: "Hardening"
description: "Run KryptCode so the agent has no other way out: containers or a separate OS user, and the settings that matter."
source: "docs/HARDENING.md"
---
On its own, KryptCode keeps secrets out of what an agent reads and sends through its normal tools. By itself it is not a sandbox: an agent with a full shell as your user can skip `HTTPS_PROXY` and read KryptCode's files (see [THREAT_MODEL.md](/docs/threat-model)). To close that gap, the agent must not be able to reach the internet except through KryptCode, and must not be able to read KryptCode's files or environment.

There are three ways to get there.

## The lock (Linux and macOS)

```sh
kryptcode exec --agent claude-code --lock -- claude
```

The operating system then keeps the agent, and every program it starts, behind KryptCode. No container, no second user and no `sudo` is needed. If the lock cannot be put in place, the agent is not started. [CLI.md](/docs/cli#the-lock) says what works differently inside, and [THREAT_MODEL.md](/docs/threat-model#the-lock) what the lock covers and what it does not.

It needs Linux 5.12 or later and user namespaces, or macOS (checked on 15 and 26).

### macOS

Nothing needs to be installed. Run `kryptcode run` in a terminal window of its own, and set the variables with your real keys only there: macOS shows the environment of a program to all your other programs. KryptCode wipes its own, and `exec --lock` refuses to start while another program shows one of the keys. Only the running gateway knows them all, so start `kryptcode run` first. Keys in files in KryptCode's folder (`from_file`) and keys that `kryptcode run` reads from the keychain (`from_keychain`) are not shown this way.

### Ubuntu

Ubuntu 23.10 and later lets only programs with an AppArmor profile use user namespaces, and `exec --lock` says so. The profile goes by the path of the program, so first install `kryptcode` where only root can write, such as `/usr/local/bin`:

```sh
sudo install -m 755 "$(command -v kryptcode)" /usr/local/bin/kryptcode
```

Delete the other copies that `type -a kryptcode` lists, and open a new terminal. Then add the profile, once:

```sh
printf 'abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile kryptcode /usr/local/bin/kryptcode flags=(unconfined) {\n  userns,\n}\n' |
sudo tee /etc/apparmor.d/kryptcode &&
sudo apparmor_parser -r /etc/apparmor.d/kryptcode
```

The profile restricts nothing. It allows `kryptcode`, and what it starts, to create user namespaces, which let a program reach more of the kernel. KryptCode keeps that to the lock:

- In a folder that you can write to, such as `~/.local/bin`, any program of yours could put itself in the place of `kryptcode` and get the permission. With a profile for such a path, `exec --lock` refuses to start and says so. Remove that profile then: `sudo apparmor_parser -R /etc/apparmor.d/NAME`, and delete the file.
- Agents in the lock can create user namespaces, as the sandboxes of Claude Code and Codex do.
- Agents that you start with plain `kryptcode exec`, without `--lock`, do not get the permission: `exec` gives it up for them. If it cannot, it says so on stderr. A profile of your own for the program of an agent applies as usual.

Do not switch the restriction off for the whole system.

## Containers

Use this where the lock does not work, or on Windows without WSL2.

[`examples/docker/`](https://github.com/Saivineeth147/kryptcode/tree/v0.5.1/examples/docker/) runs KryptCode and an agent in two containers:

- The agent is only on an `internal` Docker network. It has no route to the internet or to services on the Docker host, so KryptCode is its only way out.
- KryptCode is on that network and on a normal one. Its CA key, sign-ins and audit log live in a volume the agent never mounts. The real secrets are in KryptCode's environment only.
- The agent gets the CA certificate (not the key), its own agent token, and placeholders.
- KryptCode runs as a non-root user on a distroless image, with a read-only root file system, no Linux capabilities and `no-new-privileges`.

```sh
git clone --branch v0.5.1 https://github.com/Saivineeth147/kryptcode.git
cd kryptcode/examples/docker
cp .env.example .env && chmod 600 .env   # put your real GITHUB_TOKEN and a random agent token in .env
docker pull ghcr.io/saivineeth147/kryptcode
docker tag ghcr.io/saivineeth147/kryptcode kryptcode:latest   # the name compose.yaml uses
docker compose run --rm kryptcode init
docker compose up -d kryptcode
docker compose cp kryptcode:/home/nonroot/.kryptcode/ca.pem ./kryptcode-ca.pem
docker compose exec kryptcode kryptcode doctor --agent agent
docker compose run --rm agent
```

- To build the image from the clone and not download it, run `docker build --build-arg VERSION="$(git describe --tags)" -t kryptcode:latest ../..` in place of the `docker pull` and `docker tag` lines.
- If you use an example from before 0.5.1, its network lets the agent reach services on the Docker host. [Upgrade and uninstall](/docs/uninstall#docker) has the fix.
- If `GITHUB_TOKEN` or `KRYPTCODE_AGENT_TOKEN` is set in your shell, Compose takes that one and not the one in `.env`: `unset` it first.
- Copy `ca.pem` before you start the agent. If you did not, Docker made a folder named `kryptcode-ca.pem`: delete it and copy again.
- If `kryptcode.yaml` cannot be read (`permission denied`), run `chmod 644 kryptcode.yaml`: the user in the container is another one than you.

Inside the agent container, `echo $GITHUB_TOKEN` prints `kcp_github`, and `curl --noproxy '*' https://example.com` fails: there is no network to reach it on.

`exec --lock` does not work inside a container with Docker's default settings, and says so. This setup does the same job.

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
