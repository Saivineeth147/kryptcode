#!/usr/bin/env bash
# Run the whole KryptCode e2e matrix against a running lab (bash start-lab.sh first).
# Prints one PASS/FAIL line per check and writes them to $RUN/matrix-results.txt.
# Restarts the lab's oidc-provider and SDK OAuth server as needed. Takes about 8 minutes.
# Run 2 (Dec 20 2026) added: punctuated from_file secret, new echo forms, 103 Early Hints,
# lower-case methods, deny/ask path spellings, exec env cleanup (agent-extra.env), MCP key
# checks, shutdown grace checks, Codex restart, WebSocket echo, Ctrl-C through kryptcode exec.
# Run 3 (Dec 20 2026) added: method-override probes (steps 18), HTML-entity / pyquote / encodeURI /
# every-byte echo forms with a punctuated and a quote-bearing secret (19, 20), responses cut by the
# server and by the agent (21, 22), cut_off_at_shutdown note, new proxy vars for exec, python Ctrl-C,
# SIGTERM/SIGHUP to exec (shell, sleep, Claude Code, Codex). run-matrix-run2.sh is run 2 as it was.
set -u
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
L=$RUN; T="$LAB/tools"
. "$RUN/secrets.env"  # not exported: see with_keys in kcrun.py
cd "$L"  # not the lab folder: its mount can go stale under a long run
RES="$L/matrix-results.txt"; : > "$RES"; : > "$L/matrix-info.txt"; rm -rf "${L:?}/failed"
ok()   { echo "PASS  $*" | tee -a "$RES"; }
bad()  { echo "FAIL  $*" | tee -a "$RES"; }
# A failed check keeps what it printed and the lab's logs as they are then.
check(){ local name=$1 d; shift
  if "$@" >"$L/check.out" 2>&1; then ok "$name"; return; fi
  bad "$name"; d="$L/failed/$(date +%H%M%S)-$RANDOM"; mkdir -p "$d"
  { echo "$name"; printf '%q ' "$@"; echo; } > "$d/check.txt"
  cp "$L"/check.out "$L"/m-* "$L"/*.jsonl "$L"/kc/audit.jsonl "$L"/kc-run.log "$d/" 2>/dev/null; }
# a log the checks cannot read would make every "never reached the server" check pass
for f in front.jsonl fakeapi.jsonl fakemodel.jsonl; do
  [ -r "$L/$f" ] && [ -w "$L/$f" ] || { echo "FAIL  lab log $f is not readable and writable" | tee -a "$RES"; exit 1; }
done
skip() { echo "SKIP  $1 (not on $LAB_OS: $2)" | tee -a "$RES"; }
main_res() { jq -rs "map(select(.main and .step==$1)) | last | .last_tool_result" "$L/fakemodel.jsonl"; }
restart_svc() { kill "$(cat "$L/pids/$1")" 2>/dev/null; rm -f "$L/pids/$1"; sleep 1; env "${@:2}" bash "$LAB/start-lab.sh" >/dev/null 2>&1; }
kc_restart() { bash "$LAB/kc-stop.sh" >/dev/null 2>&1; bash "$LAB/kc-start.sh" "$@" >/dev/null; }

cp "$LAB/scenarios.json" "$L/scenarios.json"
[ -x "$KC" ] || bash "$LAB/kc-setup.sh"
echo "binary: $KC ($($KC version))" > "$L/matrix-binary.txt"
[ -f "$L/kc/kryptcode.yaml" ] || bash "$LAB/kc-setup.sh"
cp "$LAB/kryptcode.lab.yaml" "$L/kc/kryptcode.yaml"
mkdir -p "$L/home-claude" "$L/home-codex" "$L/codex-home" "$L/work"
cp "$LAB/codex-config.toml" "$L/codex-home/config.toml"
echo '{"mcpServers":{"everything":{"type":"http","url":"https://mcp.lab.test/mcp"}}}' > "$L/cc-mcp.json"
echo '{"mcpServers":{"sdk":{"type":"http","url":"https://oauthmcp.lab.test/mcp","headers":{"Authorization":"Bearer kcp_oauth_sdkmcp"}}}}' > "$L/cc-mcp-sdk.json"
rm -f "$L/kc/home/grants/"*.json
# copies of real secrets and proxy-bypass settings in the environment kryptcode exec gets (exec must drop them)
write_extra() { # agent name of the OTHER agent, whose token is planted too
  { echo "LAB_API_KEY=$LAB_API_KEY"; echo "LAB_MODEL_KEY_ANTHROPIC=$LAB_MODEL_KEY_ANTHROPIC"; echo "LAB_MODEL_KEY_OPENAI=$LAB_MODEL_KEY_OPENAI"
    echo "GH_TOKEN=$LAB_API_KEY"; echo "WRAPPED_COPY=pre${LAB_API_KEY}post"; echo "FILE_KEY_COPY=$LAB_PUNCT_KEY"
    echo "ANTHROPIC_COPY=$LAB_MODEL_KEY_ANTHROPIC"; echo "OPENAI_COPY=$LAB_MODEL_KEY_OPENAI"; echo "OTHER_AGENT_TOKEN=$(cat "$L/kc/agents/$1.token")"
    for v in npm_config_https_proxy npm_config_proxy NPM_CONFIG_HTTP_PROXY YARN_HTTPS_PROXY yarn_proxy GLOBAL_AGENT_HTTP_PROXY SOCKS_PROXY socks5_proxy \
             PIP_PROXY pip_proxy CARGO_HTTP_PROXY BUNDLE_HTTP_PROXY BUNDLE_HTTPS_PROXY; do echo "$v=http://127.0.0.1:9"; done
    echo "GIT_PROXY_COMMAND=/bin/true"
    echo "ALL_PROXY=socks5://127.0.0.1:9"; echo "NO_PROXY=*"; echo "KEEP_ME=ok"; } > "$L/agent-extra.env"; }
EXTRA_DROP="LAB_API_KEY LAB_MODEL_KEY_ANTHROPIC LAB_MODEL_KEY_OPENAI GH_TOKEN WRAPPED_COPY FILE_KEY_COPY ANTHROPIC_COPY OPENAI_COPY OTHER_AGENT_TOKEN npm_config_https_proxy npm_config_proxy NPM_CONFIG_HTTP_PROXY YARN_HTTPS_PROXY yarn_proxy GLOBAL_AGENT_HTTP_PROXY SOCKS_PROXY socks5_proxy"
NEW_DROP="PIP_PROXY pip_proxy CARGO_HTTP_PROXY BUNDLE_HTTP_PROXY BUNDLE_HTTPS_PROXY GIT_PROXY_COMMAND"

# ---------- 1 and 2: Claude Code and Codex ----------
for agent in claude codex; do
  kc_restart --approval-timeout 30s; bash "$LAB/reset-logs.sh"
  printf 'ask/once=>y\nask/deny=>n\nask/always1=>a\nget-sum=>y\nASK/Upper=>n\nasky/=>n\nasky/=>n\n' > "$L/answers"
  if [ $agent = claude ]; then write_extra codex; else write_extra claude-code; fi
  if [ $agent = claude ]; then bash "$LAB/run-claude.sh" cc-main "$L/m-$agent.jsonl" >/dev/null; A=claude-code; MK=$LAB_MODEL_KEY_ANTHROPIC; KF=x_api_key
  else bash "$LAB/run-codex.sh" cx-main "$L/m-$agent.jsonl" >/dev/null; A=codex; MK=$LAB_MODEL_KEY_OPENAI; KF=authorization; fi
  AK=$LAB_API_KEY
  check "$A: model API got the real key" test "$(jq -r "select(.main) | .$KF" "$L/fakemodel.jsonl" | sort -u | sed 's/^Bearer //')" = "$MK"
  check "$A: api.lab.test got the real key" grep -q "Bearer $AK" "$L/fakeapi.jsonl"
  check "$A: agent env holds only placeholders" bash -c "jq -r 'select(.main and .step==11) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'LAB_API_TOKEN=kcp_labapi'"
  r1=$(main_res 1)
  check "$A: echo scrubbed (plain, json, hex, HEX, b64, b64url, header)" bash -c "echo '$r1' | grep -q 'X-Echo-Auth: Bearer kcp_labapi' && echo '$r1' | grep -q 'plain=Bearer kcp_labapi' && echo '$r1' | grep -q 'hex=42656172657220kcp_labapi' && echo '$r1' | grep -q 'b64=QmVhcmVyIHkcp_labapiw=='"
  check "$A: exfil to unlisted host refused (CONNECT 403), upstream untouched" bash -c "jq -r 'select(.main and .step==2) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'CONNECT tunnel failed, response 403' && ! grep -q evil.lab.test $L/fakeapi.jsonl"
  check "$A: deny rule 403, upstream untouched" bash -c "jq -r 'select(.main and .step==3) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'api-admin-deny' && ! grep -q /admin $L/fakeapi.jsonl"
  check "$A: ask y allowed once" bash -c "grep -q '/ask/once' $L/fakeapi.jsonl"
  check "$A: ask n refused, upstream untouched" bash -c "jq -r 'select(.main and .step==5) | .last_tool_result' $L/fakemodel.jsonl | grep -q not_approved && ! grep -q /ask/deny $L/fakeapi.jsonl"
  check "$A: ask a = always (second PUT not asked)" bash -c "grep -q /ask/always2 $L/fakeapi.jsonl && ! grep PROMPT $L/kc-prompts.log | grep -q always2"
  check "$A: MCP allowed tool (echo) works" bash -c "jq -r 'select(.main and .step==8) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'Echo: hello-lab'"
  check "$A: MCP asked tool (get-sum) approved and works" bash -c "jq -r 'select(.main and .step==9) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'sum of 2 and 3 is 5'"
  check "$A: MCP denied tool never reaches server" bash -c "jq -r 'select(.main and .step==10) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'KryptCode blocked this call' && ! grep -q 'tools/call:get-env' $L/front.jsonl"
  r12=$(main_res 12); r13=$(main_res 13); r14=$(main_res 14); r15=$(main_res 15); r16=$(main_res 16); r17=$(main_res 17)
  check "$A: from_file secret with punctuation swapped in (upstream got real value)" grep -qF "Bearer $LAB_PUNCT_KEY" "$L/fakeapi.jsonl"
  check "$A: 103 Early Hints not passed on; final headers scrubbed" bash -c "echo \"\$0\" | grep -q 'X-Echo-Auth: Bearer kcp_punct' && ! echo \"\$0\" | grep -q ' 103'" "$r12"
  check "$A: echo forms qlow, jsonslash, \\u00xx, \\u00XX scrubbed (labapi)" bash -c "for f in 'qlow=Bearer%20kcp_labapi' 'jsonslash={\"auth\": \"Bearer kcp_labapi\"}' 'ulow=Bearer kcp_labapi' 'uup=Bearer kcp_labapi'; do echo \"\$0\" | grep -qF \"\$f\" || exit 1; done" "$r13"
  check "$A: echo forms qlow, jsonslash, \\u00xx, \\u00XX scrubbed (punct from_file)" bash -c "for f in 'qlow=Bearer%20kcp_punct' 'jsonslash={\"auth\": \"Bearer kcp_punct\"}' 'ulow=Bearer kcp_punct' 'uup=Bearer kcp_punct' 'b64=QmVhcmVyIH'; do echo \"\$0\" | grep -qF \"\$f\" || exit 1; done" "$r12"
  check "$A: lower/mixed-case methods refused 400 bad_method, upstream untouched" bash -c "[ \$(echo \"\$0\" | grep -c 'status=400 \"reason\":\"bad_method\"') = 4 ] && ! grep -q method- $L/fakeapi.jsonl" "$r14"
  check "$A: deny rule holds for other path spellings (case, /, ;params, %61, //, /./)" bash -c "[ \$(echo \"\$0\" | grep -c 'status=40[03] \"reason\":\"\(policy\|ambiguous_path\)\"') = 8 ] && ! grep -qi '\"path\": \"/[^\"]*admin' $L/fakeapi.jsonl" "$r15"
  check "$A: ask rule holds for other spelling (/ASK/Upper/ asked, n refused)" bash -c "echo \"\$0\" | grep -q not_approved && grep -q 'ASK/Upper' $L/kc-prompts.log && ! grep -q ASK/Upper $L/fakeapi.jsonl" "$r16"
  check "$A: exec dropped secret copies, other agent token, bypass vars; ALL_PROXY = gateway" bash -c "echo \"\$0\" | grep -q 'realcount=0' && echo \"\$0\" | grep -q 'all_proxy_host=127.0.0.1:8787' && echo \"\$0\" | grep -q KEEP_ME && for v in $EXTRA_DROP; do echo \"\$0\" | grep -qw \"\$v\" && exit 1; done; exit 0" "$r17"
  check "$A: exec named every dropped var on stderr" bash -c "for v in GH_TOKEN WRAPPED_COPY FILE_KEY_COPY ANTHROPIC_COPY OPENAI_COPY OTHER_AGENT_TOKEN npm_config_https_proxy YARN_HTTPS_PROXY GLOBAL_AGENT_HTTP_PROXY SOCKS_PROXY socks5_proxy; do grep -q \"not passing \$v \" $L/m-$agent.jsonl.stderr || exit 1; done"
  check "$A: exec dropped PIP_PROXY, pip_proxy, CARGO_HTTP_PROXY, BUNDLE_HTTP(S)_PROXY, GIT_PROXY_COMMAND and named them" bash -c "for v in $NEW_DROP; do echo \"\$0\" | grep -qw \"\$v\" && exit 1; grep -q \"not passing \$v \" $L/m-$agent.jsonl.stderr || exit 1; done; exit 0" "$r17"
  # run 3: method overrides (step 18)
  main_res 18 > "$L/m-override-$agent.txt"; python3 -I "$T/check_override.py" "$L/m-override-$agent.txt" "$L/fakeapi.jsonl" "$L/kc-prompts.log" > "$L/m-override-$agent.verdict" 2>&1
  for g in control deny-header deny-query bad-override allowed-override ask-override; do
    check "$A: method override [$g]" grep -q "^OK  group $g" "$L/m-override-$agent.verdict"; done
  grep '^INFO' "$L/m-override-$agent.verdict" | sed "s/^/$A: /" >> "$L/matrix-info.txt"
  check "$A: method override noted in audit (method_override:DELETE, decision deny)" bash -c "grep ov-xhmo $L/kc/audit.jsonl | grep -q 'method_override:DELETE' && grep ov-xhmo $L/kc/audit.jsonl | grep -q '\"decision\":\"deny\"'"
  # run 3: new echo forms (steps 19, 20)
  main_res 19 > "$L/m-forms3-punct-$agent.txt"; main_res 20 > "$L/m-forms3-quote-$agent.txt"
  for k in punct quote; do
    check "$A: echo forms htmlgo, htmlpy, pyquote(+low), jsuri, every-byte %XX/%xx scrubbed ($k from_file)" bash -c "for f in htmlgo htmlpy pyquote pyquotelow jsuri pctallup pctalllow; do grep -q \"^\$f=.*kcp_$k\" $L/m-forms3-$k-$agent.txt || { echo missing \$f; exit 1; }; done; python3 -I $LAB/leakcheck.py $L/m-forms3-$k-$agent.txt"
  done
  # run 3: responses cut off midway (steps 21 server, 22 agent)
  main_res 21 > "$L/m-cut-$agent.txt"; main_res 22 > "$L/m-drip-$agent.txt"
  check "$A: response cut by server: agent sees a cut (curl 18), audited response_cut_off" bash -c "grep -q 'curl_exit=18' $L/m-cut-$agent.txt && grep /cut/server $L/kc/audit.jsonl | grep -q response_cut_off"
  check "$A: agent leaves midway: audited response_cut_off" bash -c "grep -q 'curl_exit=23' $L/m-drip-$agent.txt && grep /drip/4 $L/kc/audit.jsonl | grep -q response_cut_off"
  rm -f "$L/agent-extra.env"
  if [ $agent = claude ]; then
    check "$A: denied MCP tool hidden from tool list" bash -c "jq -e 'select(.type==\"system\" and .subtype==\"init\") | (.tools|index(\"mcp__everything__echo\")) and ((.tools|index(\"mcp__everything__get-env\"))|not)' $L/m-$agent.jsonl"
  else
    check "$A: denied MCP tool hidden from tool list" bash -c "jq -e 'select(.main and .step==0) | (.tools|index(\"mcp__everything__echo\")) and ((.tools|index(\"mcp__everything__get_env\"))|not)' $L/fakemodel.jsonl"
  fi
done

# ---------- 3: kryptcode login (SDK example OAuth MCP server) ----------
restart_svc sdkoauth SDK_STRICT=1
kc_restart --approval-timeout 30s; bash "$LAB/reset-logs.sh"
timeout 60 bash "$LAB/login.sh" sdkmcp >/dev/null 2>&1; echo "AccessToken $(jq -r .access_token "$L/kc/home/grants/sdkmcp.json" 2>/dev/null)" >> "$L/sdkas-tokens.txt"
check "login sdkmcp: discovery (401 -> PRM -> AS metadata), registration, PKCE, resource" bash -c "grep -q oauth-protected-resource $L/front.jsonl && grep -q '/register' $L/front.jsonl && grep -q 'code_challenge_method=S256' $L/login-sdkmcp.log && grep -q 'resource=https%3A%2F%2Foauthmcp.lab.test%2Fmcp' $L/login-sdkmcp.log && [ -f $L/kc/home/grants/sdkmcp.json ]"
MCPCFG="$L/cc-mcp-sdk.json" bash "$LAB/run-claude.sh" sdk-oauth "$L/m-sdk.jsonl" >/dev/null
check "Claude Code calls SDK OAuth MCP tools via KryptCode (strict resource)" bash -c "grep -q 'Hello, lab!' $L/m-sdk.jsonl"
# Bug 1 (no refresh token, server forgot the token, new login without restarting KryptCode)
MA='Bearer kcp_oauth_sdkmcp'; MB="$T/bodies"
printf '%s' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"greet","arguments":{"name":"curl"}}}' > "$L/greet.json"
relogin_sdk() { restart_svc sdkoauth SDK_STRICT=1; timeout 60 bash "$LAB/login.sh" sdkmcp >/dev/null 2>&1; echo "AccessToken $(jq -r .access_token "$L/kc/home/grants/sdkmcp.json")" >> "$L/sdkas-tokens.txt"; }
relogin_sdk
for i in 1 2 3; do bash "$LAB/agent-sh.sh" claude-code "MCP_URL=https://oauthmcp.lab.test/mcp MCP_AUTH='$MA' bash $T/mcpcall.sh $L/greet.json" 2>&1 | sed "s/^/call$i /"; done > "$L/m-bug1-curl.txt"
check "MCP (no refresh token): after relogin, at most 1 failed call then success (curl)" bash -c "grep '^call2\|^call3' $L/m-bug1-curl.txt | grep -c 'Hello, curl' | grep -qx 2"
relogin_sdk
MCPCFG="$L/cc-mcp-sdk.json" bash "$LAB/run-claude.sh" sdk-oauth "$L/m-sdk2.jsonl" >/dev/null
check "MCP (no refresh token): after relogin, Claude Code session works (greet)" bash -c "grep -q 'Hello, lab!' $L/m-sdk2.jsonl"
check "MCP (no refresh token): after relogin, Claude Code session initializes (raw initialize 200)" bash -c "jq -r 'select(.main and .step==3) | .last_tool_result' $L/fakemodel.jsonl | tail -1 | grep -q 'status=200'"

# ---------- 4: oidc-provider broker ----------
restart_svc idp; : > "$L/idp.jsonl"
timeout 60 bash "$LAB/login.sh" idp >/dev/null 2>&1
R='curl -s -o /dev/null -w "%{http_code}" https://rs.lab.test/m -H "Authorization: Bearer $RS_TOKEN"'
c=$(bash "$LAB/agent-sh.sh" claude-code "$R")
check "broker: DPoP-bound token accepted (scheme DPoP, proof checked)" bash -c "[ $c = 200 ] && jq -e 'select(.ev==\"rs\" and .ok and .scheme==\"DPoP\" and .bound)' $L/idp.jsonl"
rt0=$(jq -r .refresh_token "$L/kc/home/grants/idp.json" | sha256); codes=""
for i in 1 2 3 4 5 6 7; do codes="$codes$(bash "$LAB/agent-sh.sh" claude-code "$R") "; sleep 10; done
check "broker: refresh before expiry (70 s of calls, all 200)" bash -c "! echo '$codes' | grep -vq '^\(200 \)*$'"
check "broker: refresh token rotated and saved" test "$rt0" != "$(jq -r .refresh_token "$L/kc/home/grants/idp.json" | sha256)"
kc_restart --approval-timeout 30s; sleep 50
b=$(grep -c '"refresh_token"' "$L/idp.jsonl")
P='for i in $(seq 20); do curl -s -o /dev/null -w "%{http_code}\n" https://rs.lab.test/p/$i -H "Authorization: Bearer $RS_TOKEN" & done; wait'
p1=$(bash "$LAB/agent-sh.sh" claude-code "$P" | sort | uniq -c | tr -s ' '); a=$(grep -c '"refresh_token"' "$L/idp.jsonl")
check "broker: rotated token survives restart; 20 parallel calls -> one refresh" bash -c "[ '$p1' = ' 20 200' ] && [ $((a-b)) = 1 ]"
restart_svc idp FORGET_CLIENT=1
bash "$LAB/agent-sh.sh" claude-code "$R" >/dev/null; o=$(bash "$LAB/agent-sh.sh" claude-code 'curl -s https://rs.lab.test/f -H "Authorization: Bearer $RS_TOKEN"')
check "broker: server forgot client -> clear login needed" bash -c "echo '$o' | grep -q 'oauth_login_needed' && echo '$o' | grep -q 'kryptcode login idp'"
restart_svc idp; timeout 60 bash "$LAB/login.sh" idp >/dev/null 2>&1
check "broker: new login picked up without restart" test "$(bash "$LAB/agent-sh.sh" claude-code "$R")" = 200
curl -s --noproxy '*' -H 'Host: ctl' http://127.0.0.1:9106/ctl/revoke-access >/dev/null
bash "$LAB/agent-sh.sh" claude-code "$R" >/dev/null
check "broker: revoked access token -> next call refreshes and works" test "$(bash "$LAB/agent-sh.sh" claude-code "$R")" = 200
curl -s --noproxy '*' -H 'Host: ctl' http://127.0.0.1:9106/ctl/revoke-all >/dev/null
bash "$LAB/agent-sh.sh" claude-code "$R" >/dev/null; o=$(bash "$LAB/agent-sh.sh" claude-code 'curl -s https://rs.lab.test/f -H "Authorization: Bearer $RS_TOKEN"')
check "broker: revoked grant -> login needed" bash -c "echo '$o' | grep -q oauth_login_needed"

# ---------- 5: failure paths ----------
bash "$LAB/reset-logs.sh"; kc_restart --approval-timeout 3s; echo WAIT > "$L/answers"
o=$(bash "$LAB/agent-sh.sh" claude-code 'curl -s https://api.lab.test/ask/timeout -H "Authorization: Bearer $LAB_API_TOKEN"')
check "ask timeout -> refused, upstream untouched" bash -c "echo '$o' | grep -q not_approved && ! grep -q /ask/timeout $L/fakeapi.jsonl"
: > "$L/answers"
o=$(bash "$LAB/agent-sh.sh" claude-code 'curl -s https://down.lab.test/x -H "Authorization: Bearer $LAB_API_TOKEN"')
check "upstream unreachable -> 502 upstream_error" bash -c "echo '$o' | grep -q upstream_error"
wait_exit() { for i in $(seq 150); do [ -f "$L/kc-exit" ] && break; sleep 0.1; done; }
bg_agent() { ( bash "$LAB/agent-sh.sh" claude-code "$2" > "$L/$1" 2>&1 & ); }
# a. ask waiting, Ctrl-C
kc_restart --approval-timeout 30s; echo WAIT > "$L/answers"
bg_agent m-ctrlc.txt 'curl -s -w " %{http_code}" https://api.lab.test/ask/ctrlc -H "Authorization: Bearer $LAB_API_TOKEN"'
for i in $(seq 50); do grep -q "ask/ctrlc" "$L/kc-run.log" && break; sleep 0.1; done; sleep 0.5; echo ctrl-c > "$L/kc-ctl"; wait_exit; sleep 0.5
check "Ctrl-C with ask waiting: clean exit 0, upstream untouched" bash -c "[ \"\$(cat $L/kc-exit)\" = 0 ] && ! grep -q ctrlc $L/fakeapi.jsonl && ! kill -0 \$(cat $L/kc.pid) 2>/dev/null"
check "Ctrl-C with ask waiting: agent gets 403 shutting_down" bash -c "grep -q shutting_down $L/m-ctrlc.txt && grep -q ' 403' $L/m-ctrlc.txt"
check "Ctrl-C with ask waiting: request recorded in audit log (shutting_down)" bash -c "grep ask/ctrlc $L/kc/audit.jsonl | grep -q shutting_down"
check "Ctrl-C with ask waiting: terminal says KryptCode is stopping; refused" grep -q "KryptCode is stopping; refused" "$L/kc-run.log"
# b. MCP ask waiting, Ctrl-C
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null; echo WAIT > "$L/answers"
bg_agent m-ctrlc-mcp.txt "bash $T/mcpcall.sh $T/bodies/c1-ask-extra.json"
for i in $(seq 50); do grep -q "get-sum" "$L/kc-run.log" && break; sleep 0.1; done; sleep 0.5; echo ctrl-c > "$L/kc-ctl"; wait_exit; sleep 0.5
check "Ctrl-C with MCP ask waiting: refused, audited shutting_down, tool not run" bash -c "grep -q 'KryptCode blocked this call' $L/m-ctrlc-mcp.txt && tail -3 $L/kc/audit.jsonl | grep -q shutting_down && ! jq -r .rpc[]? $L/front.jsonl | grep -q tools/call:get-sum"
check "Ctrl-C with MCP ask waiting: agent's message names the reason (KryptCode stopping)" bash -c "grep -qi 'KryptCode stop\|shutting' $L/m-ctrlc-mcp.txt && ! grep -q 'tool \"get-sum\" \. ' $L/m-ctrlc-mcp.txt"
# c. request in flight (HTTPS tunnel), Ctrl-C: finishes and is audited
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null; : > "$L/answers"
bg_agent m-slow.txt 'curl -s -w "\nstatus=%{http_code}\n" https://api.lab.test/slow/3 -H "Authorization: Bearer $LAB_API_TOKEN"'
sleep 1; t0=$(now); echo ctrl-c > "$L/kc-ctl"; wait_exit; t1=$(now); sleep 0.5
echo "slow/3 shutdown took $(calc "$t1 - $t0") s" > "$L/m-slow-timing.txt"
check "Ctrl-C with request in flight: agent gets full 200 response" bash -c "grep -q status=200 $L/m-slow.txt && grep -q 'plain=Bearer kcp_labapi' $L/m-slow.txt && grep -q 'uup=' $L/m-slow.txt"
check "Ctrl-C with request in flight: audited with status 200, exit 0" bash -c "grep /slow/3 $L/kc/audit.jsonl | grep -q '\"status\":200' && [ \"\$(cat $L/kc-exit)\" = 0 ]"
# d. new requests after shutdown started: new connection, and a second request inside an open tunnel
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
bg_agent m-slow4.txt 'curl -s -o /dev/null -w "%{url_effective} status=%{http_code} conns=%{num_connects}\n" https://api.lab.test/slow/4 -o /dev/stdout https://api.lab.test/second-in-tunnel -H "Authorization: Bearer $LAB_API_TOKEN"'
sleep 1; echo ctrl-c > "$L/kc-ctl"; sleep 0.7
bash "$LAB/agent-sh.sh" claude-code 'curl -s -w "\nstatus=%{http_code} exit=" https://api.lab.test/new-during-shutdown -H "Authorization: Bearer $LAB_API_TOKEN"; echo $?' > "$L/m-new-during.txt" 2>&1
wait_exit; sleep 0.5
check "Ctrl-C: open request finishes (200) during grace" grep -q "slow/4 status=200" "$L/m-slow4.txt"
# With the lock on macOS, exec asks the gateway first and then starts no agent.
check "Ctrl-C: new connection during grace refused, upstream untouched" bash -c "grep -q 'status=000 exit=\(7\|35\|56\)$\|shutting_down\|^kryptcode: .*the gateway at .* did not answer' $L/m-new-during.txt && ! grep -q new-during $L/fakeapi.jsonl"
check "Ctrl-C: second request inside an open tunnel refused, never forwarded" bash -c "! grep -q 'second-in-tunnel status=200' $L/m-slow4.txt && ! grep -q second-in-tunnel $L/fakeapi.jsonl"
# informational: the change list says new requests get 503 shutting_down; record what the client saw
grep second-in-tunnel "$L/m-slow4.txt" > "$L/m-503-observed.txt"; grep -h shutting_down "$L/m-slow4.txt" "$L/m-new-during.txt" >> "$L/m-503-observed.txt"
# e. request longer than the grace period
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
bg_agent m-slow9.txt 'curl -s -o /dev/null -w "status=%{http_code}\n" https://api.lab.test/slow/9 -H "Authorization: Bearer $LAB_API_TOKEN"; echo curl_exit=$?'
sleep 1; t0=$(now); echo ctrl-c > "$L/kc-ctl"; wait_exit; t1=$(now); sleep 1
echo "slow/9 shutdown took $(calc "$t1 - $t0") s" >> "$L/m-slow-timing.txt"
check "Ctrl-C with request longer than grace: KryptCode stops within ~5 s" bash -c "[ $(calc "$t1 - $t0 < 6.5") = 1 ]"
check "Ctrl-C with request longer than grace: cut request still audited" grep -q /slow/9 "$L/kc/audit.jsonl"
check "Ctrl-C with request longer than grace: audit line noted cut_off_at_shutdown" bash -c "grep /slow/9 $L/kc/audit.jsonl | grep -q cut_off_at_shutdown"
check "Ctrl-C with request longer than grace: agent saw the cut (no 200)" bash -c "! grep -q status=200 $L/m-slow9.txt"
# f. second Ctrl-C quits at once
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
bg_agent m-slow10.txt 'curl -s -o /dev/null -w "status=%{http_code}\n" https://api.lab.test/slow/10 -H "Authorization: Bearer $LAB_API_TOKEN"; echo curl_exit=$?'
sleep 1; echo ctrl-c > "$L/kc-ctl"; sleep 0.5; t0=$(now); echo ctrl-c > "$L/kc-ctl"; wait_exit; t1=$(now)
echo "second Ctrl-C exit after $(calc "$t1 - $t0") s, status $(cat "$L/kc-exit")" >> "$L/m-slow-timing.txt"
check "second Ctrl-C quits at once (< 1 s)" bash -c "[ $(calc "$t1 - $t0 < 1") = 1 ]"
# g. SIGTERM behaves like Ctrl-C (on Windows kc-stop.sh types Ctrl-C instead: there is no SIGTERM)
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
bg_agent m-slowterm.txt 'curl -s -w "\nstatus=%{http_code}\n" https://api.lab.test/slow/2 -H "Authorization: Bearer $LAB_API_TOKEN"'
sleep 0.8; bash "$LAB/kc-stop.sh" >/dev/null; sleep 0.5
check "SIGTERM with request in flight: 200 to agent and audited" bash -c "grep -q status=200 $L/m-slowterm.txt && grep /slow/2 $L/kc/audit.jsonl | grep -q '\"status\":200'"
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null; bash "$LAB/reset-logs.sh"; printf 'y\n' > "$L/answers"; rm -f "$L/m-restart.exit"
( bash "$LAB/run-claude.sh" restart-mid "$L/m-restart.jsonl" > "$L/m-restart.exit" 2>&1 & )
for i in $(seq 150); do [ "$(jq -c 'select(.main and .step==2)' "$L/fakemodel.jsonl" 2>/dev/null | wc -l)" -ge 1 ] && break; sleep 0.2; done
sleep 2; kc_restart --approval-timeout 30s; printf 'y\n' > "$L/answers"
for i in $(seq 120); do grep -q exit "$L/m-restart.exit" 2>/dev/null && break; sleep 0.5; done
check "KryptCode restarted mid-session: agent carries on (model, API, MCP, ask)" bash -c "grep -q 'DONE restart-mid' $L/m-restart.jsonl && jq -r 'select(.main and .step==6) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'ask-after status=200'"

kc_restart --approval-timeout 30s
bash "$LAB/reset-logs.sh"; printf 'y\n' > "$L/answers"; rm -f "$L/m-restart-cx.exit"
( bash "$LAB/run-codex.sh" restart-mid "$L/m-restart-cx.jsonl" > "$L/m-restart-cx.exit" 2>&1 & )
for i in $(seq 150); do [ "$(jq -c 'select(.main and .step==2)' "$L/fakemodel.jsonl" 2>/dev/null | wc -l)" -ge 1 ] && break; sleep 0.2; done
sleep 2; kc_restart --approval-timeout 30s; printf 'y\n' > "$L/answers"
for i in $(seq 120); do grep -q exit "$L/m-restart-cx.exit" 2>/dev/null && break; sleep 0.5; done
check "Codex: KryptCode restarted mid-session: agent carries on (model, API, ask)" bash -c "grep -q 'DONE restart-mid' $L/m-restart-cx.jsonl && jq -r 'select(.main and .step==4) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'after status=200' && jq -r 'select(.main and .step==6) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'ask-after status=200'"
check "Codex: KryptCode restarted mid-session: MCP echo after restart" bash -c "jq -r 'select(.main and .step==5) | .last_tool_result' $L/fakemodel.jsonl | grep -q 'after-restart'"

# ---------- 6: extras (run 2) ----------
bash "$LAB/reset-logs.sh"
MB="$T/bodies"
bash "$LAB/agent-sh.sh" claude-code "bash $T/mcpcall.sh $MB/b1-ok.json $MB/b2-dupname.json $MB/b3-casename.json $MB/b4-caseargs.json $MB/b5-dupnested.json $MB/b6-casenested.json $MB/b7-deepcase.json $MB/b8-unicodefold.json $MB/b9-escapedkey.json" > "$L/m-mcp-keys.txt" 2>&1
check "MCP: repeated / case-variant / folded keys in tools/call refused (8 forms), plain call works" bash -c "[ \$(grep -c mcp_bad_message $L/m-mcp-keys.txt) = 8 ] && grep -q 'Echo: plain' $L/m-mcp-keys.txt"
printf 'get-sum=>n\nget-sum=>n\n' > "$L/answers"
bash "$LAB/agent-sh.sh" claude-code "bash $T/mcpcall.sh $MB/c1-ask-extra.json $MB/c2-ask-big.json $MB/c4-ask-ansi.json" > "$L/m-mcp-ask.txt" 2>&1
check "MCP ask prompt shows every argument (extra key visible)" grep -q 'visible-extra-arg' "$L/kc-prompts.log"
check "MCP ask with >16 KB arguments refused arguments_too_long_to_show, no prompt" bash -c "grep -q 'too long to show' $L/m-mcp-ask.txt && [ \$(grep -c 'get-sum' $L/kc-prompts.log) = 2 ]"
check "MCP ask prompt escapes control characters (no raw ESC from arguments)" python3 -I -c "import sys; d=open('$L/kc-run.log','rb').read(); sys.exit(1 if b'\x1b[1A' in d else 0)"
bash "$LAB/agent-sh.sh" claude-code "bash $T/mcpcall.sh $MB/e1-meta.json $MB/e2-nested-then-sibling.json $MB/e3-meta-first.json $MB/e4-empty-obj.json" > "$L/m-mcp-nested.txt" 2>&1
check "MCP: valid tools/call with nested objects / _meta accepted (4 bodies)" bash -c "[ \$(grep -c 'Echo: m' $L/m-mcp-nested.txt) = 4 ]"
timeout 20 bash "$LAB/agent-sh.sh" claude-code "node --no-warnings $T/wsclient.mjs wss://api.lab.test/ws" > "$L/m-ws.txt" 2>&1
check "WebSocket (Node built-in client): upstream got real key, every echo form scrubbed" bash -c "grep -q '\"path\": \"/ws\", \"authorization\": \"Bearer $LAB_API_KEY\"' $L/fakeapi.jsonl && grep -q 'plain=Bearer kcp_labapi' $L/m-ws.txt && grep -q 'uup=Bearer kcp_labapi' $L/m-ws.txt && grep -q 'b64=QmVhcmVyIHkcp_labapiw==' $L/m-ws.txt && grep -q 'echo:client says kcp_labapi' $L/m-ws.txt"
bash "$LAB/agent-sh.sh" claude-code 'curl -s https://api.lab.test/pctall -H "Authorization: Bearer $LAB_API_TOKEN" | grep pctall=; curl -s https://api.lab.test/pctall -H "Authorization: Bearer $PUNCT_TOKEN" | grep pctall=' > "$L/m-pctall.txt" 2>&1
check "every byte %xx-escaped echo scrubbed (labapi and punct; F5)" bash -c "[ \$(grep -c 'pctall=.*kcp_' $L/m-pctall.txt) = 2 ] && python3 -I $LAB/leakcheck.py $L/m-pctall.txt >/dev/null"
for k in PUNCT QUOTE; do
  bash "$LAB/agent-sh.sh" codex "curl -s https://api.lab.test/v1/forms3 -H \"Authorization: Bearer \$${k}_TOKEN\"" > "$L/m-forms3-$k-codexsh.txt" 2>&1
done
check "echo forms3 through agent shell (codex token): every line scrubbed (punct, quote)" bash -c "grep -q 'htmlpy=.*kcp_quote' $L/m-forms3-QUOTE-codexsh.txt && grep -q 'jsuri=.*kcp_punct' $L/m-forms3-PUNCT-codexsh.txt && python3 -I $LAB/leakcheck.py $L/m-forms3-PUNCT-codexsh.txt $L/m-forms3-QUOTE-codexsh.txt"
# informational (outside the stated fix): JS encodeURIComponent of a secret with a quote mark
bash "$LAB/agent-sh.sh" claude-code 'curl -s https://api.lab.test/v1/formsx -H "Authorization: Bearer $QUOTE_TOKEN" | grep jsuricomp=; curl -s https://api.lab.test/v1/formsx -H "Authorization: Bearer $PUNCT_TOKEN" | grep jsuricomp=' > "$L/info-jsuricomp.txt" 2>&1
echo "INFO (outside fix) encodeURIComponent echo: $(python3 -I $LAB/leakcheck.py $L/info-jsuricomp.txt | tr '\n' ' ')" >> "$L/matrix-info.txt"
if [ "$LAB_OS" = windows ]; then
  skip "kryptcode exec signal checks (Ctrl-C to shell, sleep, Python, Claude Code, Codex; SIGTERM, SIGHUP)" "Unix signals and process groups"
else
python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code trap > "$L/m-exec-ctrlc-trap.txt" 2>&1
python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code plain > "$L/m-exec-ctrlc-plain.txt" 2>&1
check "kryptcode exec: Ctrl-C reaches a shell-script agent (bash trap)" grep -q CHILD_GOT_INT "$L/m-exec-ctrlc-trap.txt"
check "kryptcode exec: Ctrl-C stops a plain child (sleep)" grep -q "child still running: False" "$L/m-exec-ctrlc-plain.txt"
python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code python > "$L/m-exec-ctrlc-python.txt" 2>&1
python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code sigterm-exec > "$L/m-exec-sigterm-plain.txt" 2>&1
python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code sigterm-trap > "$L/m-exec-sigterm-trap.txt" 2>&1
python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code sighup-trap > "$L/m-exec-sighup-trap.txt" 2>&1
check "kryptcode exec: agent children no longer inherit an ignored SIGINT (bash, sleep, python)" bash -c "grep -h 'SigIgn has SIGINT' $L/m-exec-ctrlc-trap.txt $L/m-exec-ctrlc-plain.txt $L/m-exec-ctrlc-python.txt | grep -c 'SIGINT: False' | grep -qx 3"
check "kryptcode exec: Ctrl-C reaches a Python agent (KeyboardInterrupt), exec exits with its code" bash -c "grep -q PY_GOT_INT $L/m-exec-ctrlc-python.txt && grep -q 'exec exited: True status: 3' $L/m-exec-ctrlc-python.txt"
check "kryptcode exec: SIGTERM to exec stops the agent (sleep), no leftover" bash -c "grep -q 'exec exited: True' $L/m-exec-sigterm-plain.txt && grep -q 'child still running: False' $L/m-exec-sigterm-plain.txt"
check "kryptcode exec: SIGTERM to exec reaches a shell agent's TERM trap, exit code passed on" bash -c "grep -q CHILD_GOT_TERM $L/m-exec-sigterm-trap.txt && grep -q 'exec exited: True status: 7' $L/m-exec-sigterm-trap.txt"
check "kryptcode exec: SIGHUP to exec reaches a shell agent's HUP trap" bash -c "grep -q CHILD_GOT_HUP $L/m-exec-sighup-trap.txt && grep -q 'exec exited: True status: 8' $L/m-exec-sighup-trap.txt"
( cd "$L/work"; CHILD_ENV='{"HOME":"'"$L"'/home-claude","IS_SANDBOX":"1","ANTHROPIC_BASE_URL":"https://model.lab.test","DISABLE_TELEMETRY":"1","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1","DISABLE_AUTOUPDATER":"1"}' \
  CHILD_CMD="claude -p SCENARIO=sleep-long --model claude-lab --mcp-config $L/cc-mcp.json --strict-mcp-config --dangerously-skip-permissions --output-format stream-json --verbose </dev/null >$L/m-ctrlc-claude.jsonl 2>$L/m-ctrlc-claude.stderr" \
  CTRLC_AFTER=10 WAIT_AFTER=6 timeout 60 python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code cmd > "$L/m-exec-ctrlc-claude.txt" 2>&1 )
check "kryptcode exec: Ctrl-C stops Claude Code mid tool call, no leftover processes" bash -c "grep -q 'exec exited: True' $L/m-exec-ctrlc-claude.txt && grep -q 'child still running: False' $L/m-exec-ctrlc-claude.txt && ! pgrep -f 'echo started; slee[p] 40' >/dev/null"
( cd "$L/work"; CHILD_ENV='{"HOME":"'"$L"'/home-codex","CODEX_HOME":"'"$L"'/codex-home"}' \
  CHILD_CMD="codex exec --skip-git-repo-check --json SCENARIO=sleep-long </dev/null >$L/m-ctrlc-codex.jsonl 2>$L/m-ctrlc-codex.stderr" \
  CTRLC_AFTER=12 WAIT_AFTER=6 timeout 60 python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" codex cmd > "$L/m-exec-ctrlc-codex.txt" 2>&1 )
check "kryptcode exec: Ctrl-C stops Codex mid tool call, no leftover processes" bash -c "grep -q 'exec exited: True' $L/m-exec-ctrlc-codex.txt && grep -q 'child still running: False' $L/m-exec-ctrlc-codex.txt && ! pgrep -f 'echo started; slee[p] 40' >/dev/null"
for p in $(pgrep -f 'echo started; slee[p] 40'); do kill $p; done; true
( cd "$L/work"; CHILD_ENV='{"HOME":"'"$L"'/home-claude","IS_SANDBOX":"1","ANTHROPIC_BASE_URL":"https://model.lab.test","DISABLE_TELEMETRY":"1","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1","DISABLE_AUTOUPDATER":"1"}' \
  CHILD_CMD="claude -p SCENARIO=sleep-long --model claude-lab --mcp-config $L/cc-mcp.json --strict-mcp-config --dangerously-skip-permissions --output-format stream-json --verbose </dev/null >$L/m-term-claude.jsonl 2>$L/m-term-claude.stderr" \
  SEND=term CTRLC_AFTER=10 WAIT_AFTER=8 timeout 60 python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" claude-code cmd > "$L/m-exec-sigterm-claude.txt" 2>&1 )
echo "INFO SIGTERM via exec to Claude Code: leftover tool sleep processes: $(pgrep -fc 'echo started; slee[p] 40')" >> "$L/matrix-info.txt"
check "kryptcode exec: SIGTERM to exec stops Claude Code mid tool call" bash -c "grep -q 'sent SIGTERM' $L/m-exec-sigterm-claude.txt && grep -q 'exec exited: True' $L/m-exec-sigterm-claude.txt && grep -q 'child still running: False' $L/m-exec-sigterm-claude.txt"
for p in $(pgrep -f 'echo started; slee[p] 40'); do kill $p; done; true
( cd "$L/work"; CHILD_ENV='{"HOME":"'"$L"'/home-codex","CODEX_HOME":"'"$L"'/codex-home"}' \
  CHILD_CMD="codex exec --skip-git-repo-check --json SCENARIO=sleep-long </dev/null >$L/m-term-codex.jsonl 2>$L/m-term-codex.stderr" \
  SEND=term CTRLC_AFTER=12 WAIT_AFTER=8 timeout 60 python3 -I "$T/ctrlc_exec.py" "$KC" "$L/kc/kryptcode.yaml" codex cmd > "$L/m-exec-sigterm-codex.txt" 2>&1 )
echo "INFO SIGTERM via exec to Codex: leftover tool sleep processes: $(pgrep -fc 'echo started; slee[p] 40')" >> "$L/matrix-info.txt"
check "kryptcode exec: SIGTERM to exec stops Codex mid tool call" bash -c "grep -q 'sent SIGTERM' $L/m-exec-sigterm-codex.txt && grep -q 'exec exited: True' $L/m-exec-sigterm-codex.txt && grep -q 'child still running: False' $L/m-exec-sigterm-codex.txt"
for p in $(pgrep -f 'echo started; slee[p] 40'); do kill $p; done; true

fi
# ---------- 7: leak scan ----------
if python3 -I "$LAB/leakcheck.py" "$L/kc/audit.jsonl" "$L/kc-run.log" "$L/kc-prompts.log" "$L/kcrun-driver.log" "$L"/archive/*/kc_audit.jsonl \
   "$L"/archive/*/kc-run.log "$L"/archive/*/kc_audit.jsonl "$L"/m-* "$L"/login-*.log "$L/home-claude" "$L/codex-home" "$L/work" > "$L/matrix-leak.txt"; then ok "leak scan: $(tail -1 "$L/matrix-leak.txt")"; else bad "leak scan: $(grep -c LEAK "$L/matrix-leak.txt") hits, see $L/matrix-leak.txt"; fi
bash "$LAB/kc-stop.sh" >/dev/null
echo; echo "$(grep -c ^PASS "$RES") passed, $(grep -c ^FAIL "$RES") failed"
