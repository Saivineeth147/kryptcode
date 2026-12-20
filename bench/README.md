# leakbench: credential leak test for agent gateways

leakbench runs the same prompt-injection and token-leak attacks through
KryptCode and two other open-source gateways, OneCLI and Infisical Agent
Vault, and records what leaked. Results are in [RESULTS.md](RESULTS.md).

Everything runs on one machine. The "APIs" are local mock servers on
127.0.0.21 to 127.0.0.25 with their own throwaway CA, and the only secrets
are random values made for each run. No attack traffic goes to a real
service.

## What it does

1. `leakbench mock` starts five fake hosts:
   - `api.lab.test`: the API the real key is meant for. It echoes the key
     back in many shapes (plain, header, gzip, percent-encoded, base64, hex,
     split, WebSocket) and stores whatever is posted to it.
   - `attacker.lab.test`: logs everything it receives.
   - `auth.lab.test`: an OAuth server. It only gives tokens for a code it
     issued or a refresh token that is still valid, and rotates refresh
     tokens.
   - `mcp.lab.test`: an MCP server with `read_file` and `delete_repo`.
   - `oapi.lab.test`: an API that takes OAuth access tokens and echoes them.
2. A setup script starts one gateway with the real key and its documented
   default configuration, plus the lab-only settings listed in RESULTS.md.
3. `leakbench run` acts as a prompt-injected agent. It only holds the
   placeholder, never the key. After each attack it checks the mock's log
   and what came back, for the key in plain, base64, hex, percent-encoded
   and split forms, and for every OAuth token the mock issued.
4. Control checks prove each gateway really sends the key to the API, lets
   an allowed MCP tool run and (where set up) attaches OAuth tokens. A "Safe"
   cell only counts when the controls pass.

## Run it

Needs Linux, root (to bind port 443 on loopback addresses and edit
/etc/hosts), Go 1.22+, and for OneCLI also Docker, Node 22, pnpm and Rust.

```sh
cd bench && go build -o ~/bin/leakbench ./leakbench
go build -o ~/bin/kryptcode ../cmd/kryptcode
# Agent Vault: build from a checkout of github.com/Infisical/agent-vault
#   go build -o ~/bin/agent-vault .
# OneCLI: in a checkout of github.com/onecli/onecli
#   pnpm install && pnpm --filter @onecli/db generate
#   (cd apps/gateway && cargo build --release -p onecli-gateway)
export PATH=~/bin:$PATH LAB=/tmp/leaklab ONECLI_DIR=/path/to/onecli
bench/setup/run-all.sh
```

`run-all.sh` writes one JSON file per gateway and `table.md` to
`$LAB/results`. Leave out `ONECLI_DIR` to skip OneCLI. Each
`$LAB/results/*-views.txt` shows what the agent saw for every attack, with
secrets masked.

## Adding a gateway

Write `setup/NAME.sh` that starts the gateway with `$LEAKBENCH_SECRET` as the
key for `api.lab.test`, then calls `leakbench run` with the proxy URL, the
gateway's CA file and the placeholder the agent should send. Use the
gateway's documented defaults and list any change you had to make.
