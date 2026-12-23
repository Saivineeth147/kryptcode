#!/bin/bash
# Test branch only: KryptCode's keychain reading on a real Mac, with a
# throwaway keychain and made-up keys. The machine is thrown away after.
set -u
KEY='sk-FAKE-key-for-tests-0123456789'
KC="$RUNNER_TEMP/lab.keychain-db"; PW=lab-password
S=/usr/bin/security
sec() { printf '\n=== %s\n' "$*"; }
one() { LAB_SERVICE="$1" ./lab.test -test.run TestLabOneRead -test.v 2>&1 | grep RESULT; }
shot() { screencapture -x s.png && sips -Z 900 -s format jpeg -s formatOptions 50 s.png --out s.jpg >/dev/null && { echo "SHOT $1 BEGIN"; base64 -i s.jpg; echo "SHOT $1 END"; }; }
FAIL=0; must() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1: got [$2] want [$3]"; FAIL=1; fi; }

sec setup; sw_vers; uname -m; whoami; launchctl managername
$S create-keychain -p "$PW" "$KC"; $S set-keychain-settings "$KC"; $S unlock-keychain -p "$PW" "$KC"
$S list-keychains -d user -s "$KC"; $S default-keychain -d user -s "$KC"; $S list-keychains; $S default-keychain
go build -o kryptcode ./cmd/kryptcode && go test -c -tags lab -o lab.test ./internal/keystore || exit 1

sec 'values, names and ps, with the real tool'
./lab.test -test.run 'TestLabValues|TestLabNames|TestLabKeyNever' -test.v 2>&1 | tail -60; must "real values" "${PIPESTATUS[0]}" 0

sec 'the prompt of security cuts a key at 128 characters'
LONG=$(printf 'abcdefghij%.0s' {1..20})
prompted() { /usr/bin/expect -c "set timeout 20; log_user 0; spawn $S add-generic-password -s $1 -a acct $3 -w; expect -re {password data.*: } {send -- \"$2\r\"}; expect -re {retype.*: } {send -- \"$2\r\"}; expect eof; catch wait r; exit [lindex \$r 3]"; echo "exit $?"; }
prompted lab-long "$LONG" ""; N=$($S find-generic-password -s lab-long -a acct -w | tr -d '\n' | wc -c | tr -d ' '); must "200 typed at the prompt, stored" "$N" 128
prompted lab-128 "${LONG:0:128}" ""; N=$($S find-generic-password -s lab-128 -a acct -w | tr -d '\n' | wc -c | tr -d ' '); must "128 typed at the prompt, stored" "$N" 128
prompted lab-short "$KEY" ""; must "short key typed at the prompt" "$($S find-generic-password -s lab-short -a acct -w)" "$KEY"

sec 'gateway end to end'
mkdir e2e; ./kryptcode init --config "$PWD/e2e/k.yaml" >/dev/null
conf() { cat > e2e/k.yaml <<Y
listen: 127.0.0.1:18787
audit_log: ./audit.jsonl
require_agent_auth: true
secrets_over_plain_http: true
agents:
  - {name: codex, token_file: agents/codex.token}
secrets:
  - {name: gh, from_keychain: {service: $1, account: acct}, hosts: ["127.0.0.1:18080"], export_as: [GITHUB_TOKEN]}
rules:
  - {name: up, hosts: ["127.0.0.1:18080"], action: allow}
Y
}
conf lab-short
cat > e2e/srv.py <<'P'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        a=s.headers.get('Authorization',''); open('e2e/seen','a').write(a+'\n')
        b=('you sent '+a).encode(); s.send_response(200); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(*a): pass
http.server.HTTPServer(('127.0.0.1',18080),H).serve_forever()
P
python3 e2e/srv.py & SRV=$!
./kryptcode run --config e2e/k.yaml >e2e/run.log 2>&1 </dev/null & GW=$!
sleep 4
OUT=$(./kryptcode exec --config e2e/k.yaml --agent codex -- sh -c 'echo "$GITHUB_TOKEN"; curl -s --noproxy "" -H "Authorization: Bearer $GITHUB_TOKEN" http://127.0.0.1:18080/' 2>/dev/null)
must "agent sees the placeholder, also in the reply" "$OUT" "kcp_gh
you sent Bearer kcp_gh"
must "server got the key" "$(cat e2e/seen)" "Bearer $KEY"
ps -axwwE -o command > e2e/ps; grep -c "kryptcode run" e2e/ps
must "key in any process argument or environment" "$(grep -c "$KEY" e2e/ps)" 0
must "key in gateway output and audit log" "$(cat e2e/run.log e2e/audit.jsonl | grep -c "$KEY")" 0
cat e2e/run.log; kill $GW $SRV; wait 2>/dev/null
conf lab-long; ./kryptcode check --config e2e/k.yaml 2>&1 | grep -i warning | grep 128
conf lab-missing; ./kryptcode check --config e2e/k.yaml; echo "exit $?"

sec 'an item with -T "": who can read it without a prompt'
prompted lab-ask "$KEY" '-T ""'
echo "plain item, read by another program through security: $($S find-generic-password -s lab-short -a acct -w | grep -c "$KEY") (1 = silently)"
( sleep 7; shot ask; osascript -e 'tell application "System Events" to get name of every process whose background only is false' ; osascript -e 'tell application "System Events" to tell process "SecurityAgent" to get entire contents of window 1' ) 2>&1 & 
one lab-ask; wait
echo "security's own exit code when nobody answers for 5 s:"; perl -e 'alarm 5; exec @ARGV' $S find-generic-password -s lab-ask -a acct -g >/dev/null 2>e2e/err; echo "exit $?; key printed: $(grep -c "$KEY" e2e/err)"
conf lab-ask
for c in "why --agent codex http://127.0.0.1:18080/" "env --agent codex"; do T=$(date +%s); perl -e 'alarm 15; exec @ARGV' ./kryptcode ${c%% *} --config e2e/k.yaml ${c#* } >/dev/null 2>&1; echo "kryptcode ${c%% *}: exit $?, $(( $(date +%s) - T )) s, no prompt expected"; done

sec 'answering the prompt'
click() { osascript <<A 2>&1
tell application "System Events" to tell process "SecurityAgent"
  repeat 20 times
    if exists window 1 then exit repeat
    delay 0.5
  end repeat
  set w to window 1
  try
    set value of text field 1 of w to "$2"
  end try
  click button "$1" of w
end tell
A
}
for b in Deny Allow Allow "Always Allow"; do ( sleep 3; echo "click $b: $(click "$b" "$PW")" ) & one lab-ask; wait; done
echo "after Always Allow, any program: "; perl -e 'alarm 8; exec @ARGV' $S find-generic-password -s lab-ask -a acct -w 2>/dev/null | grep -c "$KEY"

sec 'locked keychain, with a screen'
$S lock-keychain "$KC"; ( sleep 6; shot locked ) & one lab-short; wait
sec 'no screen: a background job of the same user'
bg() { cat > job.plist <<X
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>lab.$1</string><key>UserName</key><string>$(whoami)</string><key>RunAtLoad</key><true/>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>$HOME</string></dict><key>WorkingDirectory</key><string>$PWD</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>launchctl managername; $S find-generic-password -s $2 -a acct -g >/dev/null 2>$PWD/bg.err; echo "security exit \$?"; ./kryptcode check --config e2e/k.yaml; echo "kryptcode exit \$?"</string></array>
<key>StandardOutPath</key><string>$PWD/bg.$1</string><key>StandardErrorPath</key><string>$PWD/bg.$1</string></dict></plist>
X
conf "$2"; sudo cp job.plist /Library/LaunchDaemons/lab.$1.plist; sudo chown root:wheel /Library/LaunchDaemons/lab.$1.plist; sudo launchctl bootstrap system /Library/LaunchDaemons/lab.$1.plist; for i in $(seq 1 75); do grep -q 'kryptcode exit' "bg.$1" 2>/dev/null && break; sleep 1; done; cat "bg.$1"; echo "(after $i s)"; must "key in what the job printed" "$(grep -c "$KEY" "bg.$1")" 0; }
bg locked lab-short
$S unlock-keychain -p "$PW" "$KC"; prompted lab-ask2 "$KEY" '-T ""'
bg ask lab-ask2
bg open lab-short
sec done; exit $FAIL
