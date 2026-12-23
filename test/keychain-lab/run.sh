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

limit() { perl -e 'alarm shift; exec @ARGV' "$@"; }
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
cat > e2e/srv.py <<'P'
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        a=s.headers.get('Authorization',''); open('e2e/seen','a').write(a+'\n')
        b=('you sent '+a).encode(); s.send_response(200); s.send_header('Content-Length',str(len(b))); s.end_headers(); s.wfile.write(b)
    def log_message(*a): pass
socketserver.TCPServer(('127.0.0.1',18080),H).serve_forever()
P
windows() { limit 10 osascript -e 'tell application "System Events" to if exists process "SecurityAgent" then return count windows of process "SecurityAgent"' 2>&1; }
# click BUTTON PASSWORD: answers the prompt as a person would.
click() { limit 25 osascript <<A 2>&1
tell application "System Events"
  repeat 24 times
    if exists process "SecurityAgent" then
      if exists window 1 of process "SecurityAgent" then exit repeat
    end if
    delay 0.5
  end repeat
  tell process "SecurityAgent"
    set w to window 1
    if "$2" is not "" then
      set value of text field 1 of w to "$2"
    end if
    click button "$1" of w
  end tell
end tell
A
}
answer() { ( sleep 2; echo "  pressed $1: $(click "$1" "$2")" ) & one "$3"; wait; echo "  prompts left: $(windows)"; }

case "$1" in
base)
sec 'values, names and ps, with the real tool'
./lab.test -test.run 'TestLabValues|TestLabNames|TestLabKeyNever' -test.v 2>&1 | tail -60; must "real values" "${PIPESTATUS[0]}" 0

sec 'the prompt of security cuts a key at 128 characters'
LONG=$(printf 'abcdefghij%.0s' {1..20})
prompted() { /usr/bin/expect -c "set timeout 20; log_user 0; spawn $S add-generic-password -s $1 -a acct $3 -w; expect -re {password data.*: } {send -- \"$2\r\"}; expect -re {retype.*: } {send -- \"$2\r\"}; expect eof; catch wait r; exit [lindex \$r 3]"; echo "exit $?"; }
prompted lab-long "$LONG" ""; N=$($S find-generic-password -s lab-long -a acct -w | tr -d '\n' | wc -c | tr -d ' '); must "200 typed at the prompt, stored" "$N" 128
prompted lab-128 "${LONG:0:128}" ""; N=$($S find-generic-password -s lab-128 -a acct -w | tr -d '\n' | wc -c | tr -d ' '); must "128 typed at the prompt, stored" "$N" 128
prompted lab-short "$KEY" ""; must "short key typed at the prompt" "$($S find-generic-password -s lab-short -a acct -w)" "$KEY"

sec 'gateway end to end'
conf lab-short
python3 e2e/srv.py & SRV=$!; for i in $(seq 1 60); do nc -z 127.0.0.1 18080 && break; sleep 0.5; done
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
conf lab-long; ./kryptcode check --read-keys --config e2e/k.yaml 2>&1 | grep -i warning | grep 128
conf lab-missing; ./kryptcode check --read-keys --config e2e/k.yaml; echo "exit $?"


sec 'check without --read-keys starts neither tool'
$S add-generic-password -s lab-ask -a acct -T "" -w "$KEY"
conf lab-ask
T=$(date +%s); ./kryptcode check --config e2e/k.yaml | grep 'not read'; echo "exit ${PIPESTATUS[0]}, $(( $(date +%s) - T )) s"
must "prompts on screen after check" "$(osascript -e 'tell application "System Events" to count (every process whose name is "SecurityAgent")')" 0
echo "with a program op that only leaves a trace:"
printf '#!/bin/sh\ntouch %s/e2e/op-ran\nprintf sk-FAKE-from-op-1234\n' "$PWD" > e2e/op; chmod 755 e2e/op
sed -e 's/from_keychain: {[^}]*}/from_1password: "op:\/\/v\/i\/f"/' -e '1i\
op_path: op
' e2e/k.yaml > e2e/op.yaml
sudo mkdir -p /usr/local/bin; [ -e /usr/local/bin/op ] || sudo cp e2e/op /usr/local/bin/op
for a in run check "check --json" "check --read-keys" doctor "login gh"; do OUT=$(PATH="$PWD/e2e:$PATH" limit 20 ./kryptcode ${a%% *} --config e2e/op.yaml $(echo "$a" | cut -s -d' ' -f2-) 2>&1); must "$a refuses 1Password" "$(echo "$OUT" | grep -c 'from_1password is not available yet')" 1; done
must "op was started" "$(ls e2e | grep -c op-ran)" 0
ENVOUT=$(OP_SERVICE_ACCOUNT_TOKEN=ops_FAKE OP_CONNECT_TOKEN=ops_FAKE OP_SESSION_x=ops_FAKE ./kryptcode exec --config e2e/k.yaml --agent codex -- env 2>/dev/null); must "1Password credentials in the agent's environment" "$(echo "$ENVOUT" | grep -c 'ops_FAKE')" 0
must "the agent did start" "$(echo "$ENVOUT" | grep -c '^GITHUB_TOKEN=kcp_gh')" 1
;;
answer)
$S add-generic-password -s lab-ask -a acct -T "" -w "$KEY"
conf lab-ask
sec 'answering the prompt, one read each'
echo "Deny";                      answer Deny "" lab-ask
echo "Allow, right password";     answer Allow "$PW" lab-ask
echo "again: it asks again after Allow"; answer Deny "" lab-ask
echo "Allow, wrong password three times"; ( sleep 2; for i in 1 2 3; do echo "  pressed: $(click Allow wrong)"; sleep 2; done; windows; shot wrong; click Deny "" ) & one lab-ask; wait; echo "  prompts left: $(windows)"

sec 'two keys that must ask, in one start'
$S add-generic-password -s lab-ask-b -a acct -T "" -w "$KEY-b"
sed -e "s/^rules:/  - {name: gl, from_keychain: {service: lab-ask-b, account: acct}, hosts: [\"127.0.0.1:18081\"]}\\
rules:/" e2e/k.yaml > e2e/two.yaml
( sleep 2; echo "Allow: $(click Allow "$PW")"; sleep 1; echo "Allow: $(click Allow "$PW")" ) & ./kryptcode check --read-keys --config e2e/two.yaml | grep -A3 Secrets; echo "exit ${PIPESTATUS[0]}"; wait
echo "Deny on the first:"; ( sleep 2; echo "Deny: $(click Deny "")" ) & ./kryptcode check --read-keys --config e2e/two.yaml; echo "exit $?"; wait; echo "prompts left: $(windows)"

sec 'the gateway with a real prompt'
rm -f e2e/seen; python3 e2e/srv.py & SRV=$!; for i in $(seq 1 60); do nc -z 127.0.0.1 18080 && break; sleep 0.5; done
( sleep 2; echo "pressed Allow: $(click Allow "$PW")" ) & CL=$!
./kryptcode run --config e2e/k.yaml >e2e/run2.log 2>&1 </dev/null & GW=$!; wait $CL; sleep 4
./kryptcode doctor --config e2e/k.yaml --agent codex; echo "doctor exit $?"
OUT=$(./kryptcode exec --config e2e/k.yaml --agent codex -- sh -c 'curl -s --noproxy "" -H "Authorization: Bearer $GITHUB_TOKEN" http://127.0.0.1:18080/' 2>/dev/null)
must "agent's reply" "$OUT" "you sent Bearer kcp_gh"; must "server got the key" "$(cat e2e/seen)" "Bearer $KEY"
ps -axwwE -o command > e2e/ps; must "key in any process" "$(grep -c "$KEY" e2e/ps)" 0
must "key in check --json, output, audit log" "$( (./kryptcode check --json --config e2e/k.yaml; cat e2e/run2.log e2e/audit.jsonl) 2>&1 | grep -c "$KEY")" 0
kill $GW $SRV; wait 2>/dev/null

;;
kill-allow|kill-deny|kill-wait|term|left)
$S add-generic-password -s lab-ask -a acct -T "" -w "$KEY"
raw() { $S find-generic-password -s lab-ask -a acct -w >"$1" 2>&1 & P=$!; }
state() { echo "$1: prompts $(windows); SecurityAgent $(pgrep -x SecurityAgent | tr '\n' ' ')"; }
sec "a prompt nobody answers: $1"
raw e2e/first; sleep 3; state "prompt open"
case "$1" in
  kill*) kill -KILL $P;; term) kill -TERM $P;; left) echo "security stays";;
esac
sleep 3; state "3 s later"
[ "$1" = kill-allow ] && echo "Allow on the old prompt: $(click Allow "$PW")"
[ "$1" = kill-deny ] && echo "Deny on the old prompt: $(click Deny "")"
[ "$1" = kill-wait ] && { sleep 60; state "60 s later"; }
sleep 1; state "before the next read"
echo "next read:"; LAB_WAIT=15s one lab-ask & sleep 3; state "during it"; shot "$1"
echo "Allow: $(click Allow "$PW")"; sleep 2; state "after Allow"
[ "$1" = left ] && { echo "Allow again: $(click Allow "$PW")"; sleep 2; state "after the second Allow"; echo "first security printed the key: $(grep -c "$KEY" e2e/first)"; }
sleep 9; state "end of it"
$S add-generic-password -s lab-short -a acct -w "$KEY" & A=$!; sleep 5; kill -0 $A 2>/dev/null && { echo "adding an item hangs too"; kill -KILL $A; } || echo "adding an item works"
echo "a plain item:"; LAB_WAIT=6s one lab-short
sudo killall -9 securityd; sleep 3; echo "after restarting securityd:"; limit 5 $S unlock-keychain -p "$PW" "$KC"; echo "unlock exit $?"
LAB_WAIT=12s one lab-ask & sleep 2; echo "Allow: $(click Allow "$PW")"; sleep 9
;;
locked)
$S add-generic-password -s lab-ask -a acct -T "" -w "$KEY"
conf lab-ask
$S add-generic-password -s lab-short -a acct -w "$KEY"
sec 'Always Allow'
answer "Always Allow" "$PW" lab-ask
echo "now without a click:"; LAB_WAIT=8s one lab-ask
echo "any program through security: $(perl -e 'alarm 6; exec @ARGV' $S find-generic-password -s lab-ask -a acct -w 2>/dev/null | grep -c "$KEY") (1 = silently)"

sec 'locked keychain, with a screen'
$S lock-keychain "$KC"
( sleep 3; osascript -e 'tell application "System Events" to tell process "SecurityAgent" to get name of every button of window 1' 2>&1; shot locked; for b in Cancel Deny; do click "$b" "" ; break; done ) & one lab-short; wait
( sleep 3; for b in OK Unlock; do R=$(click "$b" "$PW"); echo "$b: $R"; echo "$R" | grep -q error || break; done ) & one lab-short; wait

;;
remote)
$S add-generic-password -s lab-short -a acct -w "$KEY"
sec 'over SSH, where macOS cannot ask'
ssh-keygen -q -t ed25519 -N '' -f "$RUNNER_TEMP/k"; mkdir -p ~/.ssh; cat "$RUNNER_TEMP/k.pub" >> ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys
nc -z 127.0.0.1 22 || { sudo launchctl enable system/com.openssh.sshd; sudo launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist; sleep 2; }
over() { limit 75 ssh -o BatchMode=yes -i "$RUNNER_TEMP/k" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 127.0.0.1 "cd '$PWD'; $1" > e2e/ssh 2>&1; echo "exit $?"; cat e2e/ssh; must "key printed over SSH" "$(grep -c "$KEY" e2e/ssh)" 0; }
$S lock-keychain "$KC"
over "launchctl managername; $S list-keychains; $S find-generic-password -s lab-short -a acct -g >/dev/null 2>&1; echo security exit \$?"
conf lab-short; over "./kryptcode check --read-keys --config e2e/k.yaml | grep -v allow"
$S unlock-keychain -p "$PW" "$KC"
$S add-generic-password -s lab-ask4 -a acct -T "" -w "$KEY"
echo "unlocked on the screen, item that must ask:"; conf lab-ask4; over "$S find-generic-password -s lab-ask4 -a acct -g >/dev/null 2>&1; echo security exit \$?; ./kryptcode check --read-keys --config e2e/k.yaml"
echo "unlocked, plain item:"; conf lab-short; over "./kryptcode check --read-keys --config e2e/k.yaml"
echo "unlocked in that SSH session, plain item, then one that must ask:"
conf lab-short; over "$S unlock-keychain -p $PW '$KC'; ./kryptcode check --read-keys --config e2e/k.yaml | grep -v allow"
conf lab-ask4; over "$S unlock-keychain -p $PW '$KC'; ./kryptcode check --read-keys --config e2e/k.yaml | grep -v allow"
echo "wrong password for unlock-keychain:"; $S lock-keychain "$KC"; $S unlock-keychain -p wrong "$KC"; echo "exit $?"; $S unlock-keychain -p "$PW" "$KC"

sec 'a background job started by the system'
cat > job.plist <<X
<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>lab.job</string><key>UserName</key><string>$(whoami)</string><key>RunAtLoad</key><true/>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>$HOME</string></dict><key>WorkingDirectory</key><string>$PWD</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>launchctl managername; $S list-keychains; $S find-generic-password -s lab-short -a acct -g >/dev/null 2>&1; echo "security exit \$?"</string></array>
<key>StandardOutPath</key><string>$PWD/bg</string><key>StandardErrorPath</key><string>$PWD/bg</string></dict></plist>
X
sed -i '' 's/>\/dev\/null 2>&1/\&gt;\/dev\/null 2\&gt;\&amp;1/' job.plist
sudo cp job.plist /Library/LaunchDaemons/lab.job.plist; sudo chown root:wheel /Library/LaunchDaemons/lab.job.plist; sudo launchctl bootstrap system /Library/LaunchDaemons/lab.job.plist
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q 'security exit' bg 2>/dev/null && break; sleep 1; done; cat bg
;;
esac
sec done; exit $FAIL
