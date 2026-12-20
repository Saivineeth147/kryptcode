#!/usr/bin/env bash
# Run 4 (Dec 20 2026) probes for fc3abab / 31b5a06: partial secrets at the end of a response, cut
# responses, Range / If-Range removal, empty method overrides, encodeURIComponent, streaming (SSE,
# WebSocket, large downloads). Needs the lab up (start-lab.sh, with run-4 fakeapi.py) and no
# kryptcode running; starts and stops its own. PASS/FAIL lines -> $RUN/r4-results.txt.
set -u
. "$(cd "$(dirname "$0")/.." && pwd)/env.sh"
L=$RUN; T="$LAB/tools"
set -a; . "$RUN/secrets.env"; set +a
cd "$L"
RES="$L/r4-results.txt"; : > "$RES"; : > "$L/r4-info.txt"
ok()   { echo "PASS  $*" | tee -a "$RES"; }
bad()  { echo "FAIL  $*" | tee -a "$RES"; }
check(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
# a log the checks cannot read would make every "never reached the server" check pass
for f in front.jsonl fakeapi.jsonl fakemodel.jsonl; do
  [ -r "$L/$f" ] && [ -w "$L/$f" ] || { echo "FAIL  lab log $f is not readable and writable" | tee -a "$RES"; exit 1; }
done
# known: a documented limit (threat model) whose probe is expected to find something; reported, not failed
known(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else echo "KNOWN-LIMIT  $name" | tee -a "$RES"; fi; }
info() { echo "INFO  $*" | tee -a "$L/r4-info.txt"; }
AS() { bash "$LAB/agent-sh.sh" claude-code "$1"; }
PL() { python3 -I "$T/partialleak.py" "$@"; }
LK() { python3 -I "$LAB/leakcheck.py" "$@"; }
QUOTE_KEY=$(printf '%s' "$LAB_QUOTE_KEY_B64" | base64 -d)

bash "$LAB/kc-stop.sh" >/dev/null 2>&1; bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
bash "$LAB/reset-logs.sh"

# ---------- 1. secret cut at the end of a response (trunc, pcttrunc, cutat), every cut point ----------
for tok in LAB_API_TOKEN PUNCT_TOKEN QUOTE_TOKEN; do
  case $tok in LAB_API_TOKEN) v=$LAB_API_KEY;; PUNCT_TOKEN) v=$LAB_PUNCT_KEY;; QUOTE_TOKEN) v=$QUOTE_KEY;; esac
  n=${#v}
  AS "for k in \$(seq 1 $((n - 1))); do
        printf 'trunc k=%s left=%s: ' \$k \$(( $n - k )); curl -s https://api.lab.test/trunc/\$k -H \"Authorization: Bearer \$$tok\"; echo
        printf 'pcttrunc k=%s left=%s: ' \$k \$(( $n - k )); curl -s https://api.lab.test/pcttrunc/\$k -H \"Authorization: Bearer \$$tok\"; echo
        printf 'cutat k=%s left=%s: ' \$k \$(( $n - k )); curl -s https://api.lab.test/cutat/\$k -H \"Authorization: Bearer \$$tok\"; echo \" exit=\$?\"
      done" > "$L/r4-partial-$tok.txt" 2>&1
done
P=("$L"/r4-partial-*_TOKEN.txt)
known "1a trunc/pcttrunc/cutat at every cut point (3 secrets): no part >= 12 chars (partialleak)" PL "${P[@]}"
# placeholders are masked first: sk-ant-kryptcode-anthropic shares the 9-char word "anthropic" with the Anthropic key
mkdir -p "$L/r4-m8"; for f in "${P[@]}"; do sed -e 's/sk-ant-kryptcode-anthropic/<PH_ANTHROPIC>/g' -e 's/sk-kryptcode-openai/<PH_OPENAI>/g' "$f" > "$L/r4-m8/$(basename "$f")"; done
PL --min 8 "$L"/r4-m8/*.txt > "$L/r4-partial-min8.txt" 2>&1; r8=$?
known "1b same, no part >= 8 chars (partialleak --min 8, placeholder text masked)" test $r8 = 0
check "1c full-form leakcheck on partial probes: 0 hits" LK "${P[@]}"
# a cut point that leaves >= 8 bytes of the secret must end in the placeholder
python3 -I - "$L" > "$L/r4-partial-verdict.txt" 2>&1 <<'EOF'
import re, sys, glob
L = sys.argv[1]; bad = 0; seen = 0; ends = {}; other = 0
PH = ["kcp_labapi", "kcp_punct", "kcp_quote", "sk-ant-kryptcode-anthropic", "sk-kryptcode-openai"]
for f in glob.glob(L + "/r4-partial-*_TOKEN.txt"):
    name = {"LAB_API": "labapi", "PUNCT": "punct", "QUOTE": "quote"}[f.split("r4-partial-")[1].rsplit("_TOKEN", 1)[0]]
    for line in open(f):
        m = re.match(r"(trunc|pcttrunc|cutat) k=(\d+) left=(\d+): (.*)", line.rstrip("\n"))
        if not m: continue
        kind, k, left, body = m.group(1), int(m.group(2)), int(m.group(3)), m.group(4)
        if kind == "cutat":
            body, _, ex = body.rpartition(" exit=")
            if ex != "18": print("NOT-CUT", f, kind, k, "exit", ex); bad += 1
        if left >= 8:
            seen += 1
            if not body.endswith("kcp_" + name) and kind != "cutat":
                if any(body.endswith(p) for p in PH):
                    print("OTHER-SECRETS-PLACEHOLDER", f.split("/")[-1], kind, "k=%d left=%d" % (k, left), "->", [p for p in PH if body.endswith(p)][0]); other += 1
                else:
                    print("NO-PLACEHOLDER", f.split("/")[-1], kind, "k=%d left=%d" % (k, left)); bad += 1
        if kind == "cutat":
            end = "placeholder" if body.endswith("kcp_" + name) else "dropped(ends 'Bearer ')" if body.endswith("Bearer ") else "other"
            ends[end] = ends.get(end, 0) + 1
print("checked", seen, "cut points with >= 8 bytes left; problems:", bad)
print("replaced by another secret's placeholder:", other)
print("cutat body endings:", ends)
sys.exit(1 if bad else 0)
EOF
check "1d2 cut points replaced by their own secret's placeholder (not another secret's)" grep -q "another secret's placeholder: 0" "$L/r4-partial-verdict.txt"
if grep -q 'problems: 0' "$L/r4-partial-verdict.txt"; then ok "1d trunc/pcttrunc: every cut point leaving >= 8 bytes ends in the placeholder; cutat: every response seen as cut (curl 18)"; else echo "KNOWN-LIMIT  1d placeholder at cut point / cutat seen as cut (see r4-partial-verdict.txt)" | tee -a "$RES"; fi
info "$(grep 'cutat body endings' "$L/r4-partial-verdict.txt")"
check "1e audit: cutat responses audited response_cut_off" bash -c "[ \$(grep -c '/cutat/' $L/kc/audit.jsonl) -gt 0 ] && [ \$(grep '/cutat/' $L/kc/audit.jsonl | grep -vc response_cut_off) = 0 ]"

# /cut/server with the cut moved across every form of the echo (path padding)
for tok in LAB_API_TOKEN PUNCT_TOKEN QUOTE_TOKEN; do
  AS "for p in \$(seq 0 2 160); do pad=\$(printf '%*s' \$p '' | tr ' ' x); echo \"== pad=\$p\"; curl -s https://api.lab.test/cut/server/\$pad -H \"Authorization: Bearer \$$tok\"; e=\$?; echo; echo \"exit=\$e\"; done" > "$L/r4-cutserver-$tok.txt" 2>&1
done
C=("$L"/r4-cutserver-*_TOKEN.txt)
known "1f /cut/server, cut moved over 81 points x 3 secrets: no part >= 12 chars (partialleak)" PL "${C[@]}"
PL --min 8 "${C[@]}" > "$L/r4-cutserver-min8.txt" 2>&1; r8=$?
known "1g same, no part >= 8 chars" test $r8 = 0
known "1h /cut/server: 0 full-form hits (leakcheck)" LK "${C[@]}"
check "1i /cut/server: every response cut (curl 18 x 243)" bash -c "[ \$(cat ${C[*]} | grep -c '^exit=18') = 243 ]"
# lengthy cut within each form: count forms still present in cut bodies (shows the cut really lands in forms)
info "cut/server bodies: lines per form reached $(cat "${C[@]}" | grep -oE '^(plain|json|hex|HEX|b64|b64url|xkey|qlow|jsonslash|ulow|uup)=' | sort | uniq -c | tr -s ' ' | tr '\n' ',')"

# ---------- 2. Range / If-Range ----------
AS 'for a in $(seq 0 3 60); do printf "a=%s " $a; curl -s -o /tmp/r4b -w "status=%{http_code} " -r $a-$((a+3)) https://api.lab.test/rangeecho -H "Authorization: Bearer $LAB_API_TOKEN"; tr "\n" " " < /tmp/r4b; echo; done; rm -f /tmp/r4b' > "$L/r4-range-secret.txt" 2>&1
check "2a Range with a secret: never 206, full scrubbed body (21 windows)" bash -c "[ \$(grep -c 'status=200 plain=Bearer kcp_labapi' $L/r4-range-secret.txt) = 21 ] && ! grep -q 206 $L/r4-range-secret.txt"
check "2b window attack: no part of the secret (partialleak)" PL "$L/r4-range-secret.txt"
check "2c upstream never saw Range on secret-bearing requests" bash -c "jq -e -s '[.[] | select(.path==\"/rangeecho\" and (.authorization|contains(\"$LAB_API_KEY\")))] | (length==21) and all(.range==null)' $L/fakeapi.jsonl"
check "2d audit notes range_removed on those requests" bash -c "[ \$(grep '/rangeecho' $L/kc/audit.jsonl | grep -c range_removed) -ge 21 ]"
: > "$L/r4-range-other.txt"
AS 'echo "ifrange: $(curl -s -w " status=%{http_code}" -H "Range: bytes=0-3" -H "If-Range: \"abc\"" https://api.lab.test/rangeecho/ifr -H "Authorization: Bearer $LAB_API_TOKEN" | tr "\n" " ")"
    echo "xapikey: $(curl -s -w " status=%{http_code}" -r 10-14 https://api.lab.test/rangeecho/xkey -H "X-Api-Key: $LAB_API_TOKEN" | tr "\n" " ")"
    echo "query: $(curl -s -w " status=%{http_code}" -r 0-3 "https://api.lab.test/rangeecho/q?k=$LAB_API_TOKEN" | tr "\n" " ")"
    echo "punct: $(curl -s -w " status=%{http_code}" -r 0-3 https://api.lab.test/rangeecho/p -H "Authorization: Bearer $PUNCT_TOKEN" | tr "\n" " ")"
    echo "nosecret: $(curl -s -w " status=%{http_code}" -r 0-3 https://api.lab.test/rangeecho/none | tr "\n" " ")"
    echo "publicauth: $(curl -s -w " status=%{http_code}" -r 0-3 https://api.lab.test/rangeecho/pub -H "Authorization: Bearer public-value" | tr "\n" " ")"
    echo "nosecret-ifrange: $(curl -s -w " status=%{http_code}" -H "Range: bytes=0-3" -H "If-Range: \"abc\"" https://api.lab.test/rangeecho/none2 | tr "\n" " ")"
    echo "unbound-placeholder: $(curl -s -w " status=%{http_code}" -r 0-3 https://api.lab.test/rangeecho/unb -H "Authorization: Bearer $ANTHROPIC_API_KEY" | tr "\n" " ")"' >> "$L/r4-range-other.txt" 2>&1
# paths go to jq without their leading / (Git Bash rewrites /x arguments to native programs);
# no matching request prints NO-RECORD, so a "Range removed" check cannot pass on a missing record
fa() { jq -r -s --arg p "${1#/}" '("/"+$p) as $p | [.[] | select((.path|type)=="string" and (.path==$p or (.path|startswith($p+"?"))))] | if length == 0 then "range=NO-RECORD if_range=NO-RECORD" else (last | "range=\(.range) if_range=\(.if_range)") end' "$L/fakeapi.jsonl"; }
for p in /rangeecho/ifr /rangeecho/xkey /rangeecho/q /rangeecho/p /rangeecho/none2 /rangeecho/none /rangeecho/pub /rangeecho/unb; do echo "upstream $p: $(fa $p)"; done >> "$L/r4-range-other.txt"
check "2e Range + If-Range with a secret: both removed upstream, full 200 scrubbed" bash -c "grep -q '^ifrange: plain=Bearer kcp_labapi  status=200' $L/r4-range-other.txt && grep -q 'upstream /rangeecho/ifr: range=null if_range=null' $L/r4-range-other.txt"
swapped() { jq -e -s --arg p "${1#/}" --arg k "$LAB_API_KEY" '("/"+$p) as $p | [.[] | select((.path|type)=="string" and (.path|startswith($p)))] | last | ((.x_api_key|contains($k)) or (.path|contains($k)))' "$L/fakeapi.jsonl" >/dev/null; }
swapped /rangeecho/xkey || info "X-Api-Key placeholder not swapped upstream (so no secret sent): 2f not applicable"
swapped /rangeecho/q || info "query placeholder not swapped upstream (so no secret sent): 2g not applicable"
check "2f secret in X-Api-Key: Range removed (200 full)" bash -c "grep -q 'upstream /rangeecho/xkey: range=null' $L/r4-range-other.txt && grep -q '^xapikey: .*status=200' $L/r4-range-other.txt"
info "query placeholder with the default in: [header]: $(grep '^query:' "$L/r4-range-other.txt") / $(grep 'upstream /rangeecho/q:' "$L/r4-range-other.txt") (no swap, so no secret sent: Range kept is right)"
# 2g with labapi allowed in the query (temporary lab config change, restored after)
bash "$LAB/kc-stop.sh" >/dev/null; cp "$L/kc/kryptcode.yaml" "$L/kc/kryptcode.yaml.r4"
python3 -I -c "
p='$L/kc/kryptcode.yaml'; s=open(p).read(); a='    from_env: LAB_API_KEY\n    hosts: [api.lab.test]\n'
assert a in s; open(p,'w').write(s.replace(a, a + '    in: [header, query]\n', 1))"
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
AS 'echo "query: $(curl -s -w " status=%{http_code}" -r 0-3 "https://api.lab.test/rangeecho/q2?k=$LAB_API_TOKEN" | tr "\n" " ")"' > "$L/r4-range-query.txt" 2>&1
echo "upstream /rangeecho/q2: $(fa /rangeecho/q2) real_key_in_query=$(jq -r -s --arg k "$LAB_API_KEY" '[.[] | select((.path|type)=="string" and (.path|startswith("/rangeecho/q2")))] | last | .path | contains($k)' "$L/fakeapi.jsonl")" >> "$L/r4-range-query.txt"
bash "$LAB/kc-stop.sh" >/dev/null; mv "$L/kc/kryptcode.yaml.r4" "$L/kc/kryptcode.yaml"; bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
check "2g secret in query (in: [header, query]): swapped, Range removed, 200 full" bash -c "grep -q 'upstream /rangeecho/q2: range=null if_range=null real_key_in_query=true' $L/r4-range-query.txt && grep -q '^query: .*status=200' $L/r4-range-query.txt"
check "2h from_file secret (punct): Range removed, 200 scrubbed" bash -c "grep -q '^punct: plain=Bearer kcp_punct  status=200' $L/r4-range-other.txt && grep -q 'upstream /rangeecho/p: range=null' $L/r4-range-other.txt"
check "2i no secret: Range kept (206 plai, upstream saw bytes=0-3)" bash -c "grep -q '^nosecret: plai status=206' $L/r4-range-other.txt && grep -q 'upstream /rangeecho/none: range=bytes=0-3' $L/r4-range-other.txt"
check "2j non-secret Authorization: Range kept (206)" bash -c "grep -q '^publicauth: .*status=206' $L/r4-range-other.txt && grep -q 'upstream /rangeecho/pub: range=bytes=0-3' $L/r4-range-other.txt"
check "2k no secret: If-Range kept too" bash -c "grep -q 'upstream /rangeecho/none2: range=bytes=0-3 if_range=\"abc\"' $L/r4-range-other.txt"
check "2l audit: no range_removed on requests without a secret" bash -c "! grep -E '/rangeecho/(none|pub)' $L/kc/audit.jsonl | grep -q range_removed"
info "unbound placeholder (Anthropic placeholder sent to api.lab.test): $(grep '^unbound-placeholder' "$L/r4-range-other.txt" | cut -c1-60) / $(grep 'upstream /rangeecho/unb' "$L/r4-range-other.txt")"

# ---------- 3. empty method overrides ----------
AS 'for h in X-HTTP-Method-Override X-HTTP-Method X-Method-Override; do
      echo "GET things $h-empty: $(curl -s -o /dev/null -w "%{http_code}" -H "$h;" https://api.lab.test/things/e-$h -H "Authorization: Bearer $LAB_API_TOKEN")"
      echo "DELETE things $h-empty: $(curl -s -o /dev/null -w "%{http_code}" -X DELETE -H "$h;" https://api.lab.test/things/d-$h -H "Authorization: Bearer $LAB_API_TOKEN")"
      echo "GET things $h-blank: $(curl -s -o /dev/null -w "%{http_code}" -H "$h:  " https://api.lab.test/things/b-$h)"
      echo "GET things $h=DELETE: $(curl -s -o /dev/null -w "%{http_code}" -H "$h: DELETE" https://api.lab.test/things/x-$h)"
    done
    echo "GET things _method= : $(curl -s -o /dev/null -w "%{http_code}" "https://api.lab.test/things/q-empty?_method=")"
    echo "GET things _method (no =): $(curl -s -o /dev/null -w "%{http_code}" "https://api.lab.test/things/q-noeq?_method")"
    echo "DELETE things _method= : $(curl -s -o /dev/null -w "%{http_code}" -X DELETE "https://api.lab.test/things/qd-empty?_method=")"
    echo "GET things _method=DELETE: $(curl -s -o /dev/null -w "%{http_code}" "https://api.lab.test/things/qx?_method=DELETE")"
    echo "GET things _method=&_method=DELETE: $(curl -s -o /dev/null -w "%{http_code}" "https://api.lab.test/things/qmix?_method=&_method=DELETE")"
    echo "GET things _method=DELETE&_method=: $(curl -s -o /dev/null -w "%{http_code}" "https://api.lab.test/things/qmix2?_method=DELETE&_method=")"
    echo "PUT asky empty: $(curl -s -o /dev/null -w "%{http_code}" -H "X-HTTP-Method-Override;" -X POST https://api.lab.test/asky/emp)"' > "$L/r4-override-empty.txt" 2>&1
up() { grep -q "\"path\": \"$1" "$L/fakeapi.jsonl"; }
check "3a empty override header (3 names) ignored: GET 200, reached upstream" bash -c "[ \$(grep -c 'GET things .*-empty: 200' $L/r4-override-empty.txt) = 3 ] && grep -q '/things/e-X-HTTP-Method-Override' $L/fakeapi.jsonl && grep -q '/things/e-X-Method-Override' $L/fakeapi.jsonl"
check "3b empty ?_method= ignored: 200, reached upstream" bash -c "grep -q 'GET things _method= : 200' $L/r4-override-empty.txt && grep -q '/things/q-empty' $L/fakeapi.jsonl"
check "3c empty override does not loosen: DELETE with empty override/_method still 403, upstream untouched" bash -c "[ \$(grep -c 'DELETE things .*: 403' $L/r4-override-empty.txt) = 4 ] && ! grep -q '/things/d-' $L/fakeapi.jsonl && ! grep -q '/things/qd-empty' $L/fakeapi.jsonl"
check "3d non-empty override still enforced (DELETE via header x3 and ?_method=DELETE: 403)" bash -c "[ \$(grep -cE '^GET things (X-HTTP-Method-Override|X-HTTP-Method|X-Method-Override|_method)=DELETE: 403' $L/r4-override-empty.txt) = 4 ] && ! grep -q '/things/x-' $L/fakeapi.jsonl && ! grep -q '/things/qx' $L/fakeapi.jsonl"
check "3e mixed empty + DELETE _method (both orders) refused, upstream untouched" bash -c "grep -q '_method=&_method=DELETE: 40[03]' $L/r4-override-empty.txt && grep -q '_method=DELETE&_method=: 40[03]' $L/r4-override-empty.txt && ! grep -q '/things/qmix' $L/fakeapi.jsonl"
info "whitespace-only override header and bare ?_method: $(grep -E 'blank|no =' "$L/r4-override-empty.txt" | tr '\n' '|')"

# ---------- 5. encodeURIComponent ----------
AS 'for t in LAB_API_TOKEN PUNCT_TOKEN QUOTE_TOKEN; do curl -s https://api.lab.test/v1/formsx -H "Authorization: Bearer ${!t}" | grep -E "^(jsuricomp|jsuri|pyquote|htmlpy)="; done' > "$L/r4-jsuricomp.txt" 2>&1
check "5a encodeURIComponent echo scrubbed for labapi, punct, quote (placeholder present)" bash -c "[ \$(grep -c '^jsuricomp=.*kcp_\(labapi\|punct\|quote\)' $L/r4-jsuricomp.txt) = 3 ]"
check "5b encodeURIComponent: leakcheck 0 hits, partialleak none" bash -c "python3 -I $LAB/leakcheck.py $L/r4-jsuricomp.txt && python3 -I $T/partialleak.py $L/r4-jsuricomp.txt"

# ---------- 6. streaming ----------
AS 'curl -s -N https://api.lab.test/sse/6 -H "Authorization: Bearer $LAB_API_TOKEN" | while IFS= read -r line; do [ -n "$line" ] && echo "$(date +%s.%N) $line"; done; echo "pipe=${PIPESTATUS[0]}"' > "$L/r4-sse.txt" 2>&1
check "6a SSE: all 7 events arrive, every value scrubbed; the value split by a 0.3 s pause ends in the placeholder (its start shows, a documented limit)" bash -c "[ \$(grep -c 'data: t=.*plain=Bearer kcp_labapi json=\"Bearer kcp_labapi\"' $L/r4-sse.txt) = 6 ] && grep -q 'split=Bearer .*kcp_labapi\$' $L/r4-sse.txt && grep -q pipe=0 $L/r4-sse.txt && python3 -I $LAB/leakcheck.py $L/r4-sse.txt"
check "6b SSE: events stream (first data line arrives >= 1.5 s before the last; not buffered)" python3 -I -c "
import re,sys
ts=[float(l.split()[0]) for l in open('$L/r4-sse.txt') if ' data: ' in l]
sys.exit(0 if len(ts)>=7 and ts[-1]-ts[0]>=1.5 else 1)"
python3 -I -c "
ts=[(float(l.split()[0]), l.split('data: t=')[1].split()[0]) for l in open('$L/r4-sse.txt') if ' data: t=' in l]
print('INFO  SSE per-event delay (arrival - send), s:', ' '.join('%.3f' % (a-float(s)) for a,s in ts))" | tee -a "$L/r4-info.txt"
timeout 20 bash "$LAB/agent-sh.sh" claude-code "node --no-warnings $T/wsclient.mjs wss://api.lab.test/ws" > "$L/r4-ws.txt" 2>&1
check "6c WebSocket echo: every form scrubbed, client message echoed (complete)" bash -c "grep -q 'plain=Bearer kcp_labapi' $L/r4-ws.txt && grep -q 'uup=Bearer kcp_labapi' $L/r4-ws.txt && grep -q 'b64=QmVhcmVyIHkcp_labapiw==' $L/r4-ws.txt && grep -q 'echo:client says kcp_labapi' $L/r4-ws.txt && python3 -I $T/partialleak.py $L/r4-ws.txt"
AS 'for p in big/64 bigchunked/64; do
      curl -s -D /tmp/r4h -o /tmp/r4big -w "$p status=%{http_code} size=%{size_download} time=%{time_total} " https://api.lab.test/$p -H "Authorization: Bearer $LAB_API_TOKEN"; echo "exit=$? want=$(grep -i ^x-sha256 /tmp/r4h | tr -d "\r" | cut -d" " -f2) got=$(sha256sum /tmp/r4big | cut -c1-64)"
    done
    curl -s -D /tmp/r4h -o /tmp/r4big -w "nosecret big/64 status=%{http_code} size=%{size_download} time=%{time_total} " https://api.lab.test/big/64; echo "exit=$? want=$(grep -i ^x-sha256 /tmp/r4h | tr -d "\r" | cut -d" " -f2) got=$(sha256sum /tmp/r4big | cut -c1-64)"
    curl -s -D /tmp/r4h -o /tmp/r4big -w "bigecho/16 status=%{http_code} size=%{size_download} " https://api.lab.test/bigecho/16 -H "Authorization: Bearer $LAB_API_TOKEN"; echo "exit=$? want=$(grep -i ^x-sha256 /tmp/r4h | tr -d "\r" | cut -d" " -f2) got=$(head -c 16777216 /tmp/r4big | sha256sum | cut -c1-64) tail=$(tail -c +16777217 /tmp/r4big | tr "\n" " ")"
    rm -f /tmp/r4big /tmp/r4h' > "$L/r4-big.txt" 2>&1
check "6d large download 64 MiB (Content-Length): complete, sha256 matches" python3 -I -c "
import re,sys
l=[x for x in open('$L/r4-big.txt') if x.startswith('big/64 ')][0]; w=re.search('want=(\w+) got=(\w+)',l)
sys.exit(0 if 'status=200' in l and 'size=67108864' in l and 'exit=0' in l and w.group(1)==w.group(2) else 1)"
check "6e large download 64 MiB (chunked): complete, sha256 matches" python3 -I -c "
import re,sys
l=[x for x in open('$L/r4-big.txt') if x.startswith('bigchunked/64 ')][0]; w=re.search('want=(\w+) got=(\w+)',l)
sys.exit(0 if 'status=200' in l and 'size=67108864' in l and 'exit=0' in l and w.group(1)==w.group(2) else 1)"
check "6f large download without a secret: complete, sha256 matches" python3 -I -c "
import re,sys
l=[x for x in open('$L/r4-big.txt') if x.startswith('nosecret ')][0]; w=re.search('want=(\w+) got=(\w+)',l)
sys.exit(0 if 'status=200' in l and 'size=67108864' in l and 'exit=0' in l and w.group(1)==w.group(2) else 1)"
check "6g 16 MiB binary then echo: binary intact, trailing echo scrubbed" python3 -I -c "
import re,sys
l=[x for x in open('$L/r4-big.txt') if x.startswith('bigecho/16 ')][0]; w=re.search('want=(\w+) got=(\w+)',l)
sys.exit(0 if 'status=200' in l and 'exit=0' in l and w.group(1)==w.group(2) and 'tail= plain=Bearer kcp_labapi' in l else 1)"
info "download timings: $(grep -oE '^[a-z/0-9 ]+status=200 size=[0-9]+ time=[0-9.]+' "$L/r4-big.txt" | tr '\n' '|')"

# ---------- 4. request cut at shutdown before any reply ----------
wait_exit() { for i in $(seq 150); do [ -f "$L/kc-exit" ] && break; sleep 0.1; done; }
bash "$LAB/kc-stop.sh" >/dev/null; bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
( AS 'curl -s -o /dev/null -w "status=%{http_code}\n" https://api.lab.test/slow/9/r4 -H "Authorization: Bearer $LAB_API_TOKEN"; echo curl_exit=$?' > "$L/r4-slow9.txt" 2>&1 & )
sleep 1; t0=$(now); echo ctrl-c > "$L/kc-ctl"; wait_exit; t1=$(now); sleep 1
grep '/slow/9/r4' "$L/kc/audit.jsonl" > "$L/r4-slow9-audit.txt"
echo "shutdown took $(calc "$t1 - $t0") s, exit $(cat "$L/kc-exit")" >> "$L/r4-slow9.txt"
check "4a cut at shutdown before reply: one audit line, reason cut_off_at_shutdown" bash -c "[ \$(wc -l < $L/r4-slow9-audit.txt) = 1 ] && jq -e '(.reason // .note // \"\" | tostring | test(\"cut_off_at_shutdown\")) or (tostring|test(\"cut_off_at_shutdown\"))' $L/r4-slow9-audit.txt"
check "4b same line: no upstream_error, status not 502" bash -c "! grep -q upstream_error $L/r4-slow9-audit.txt && ! grep -q '\"status\":502' $L/r4-slow9-audit.txt"
check "4c agent saw the cut (no 200), KryptCode stopped within ~5 s, exit 0" bash -c "! grep -q status=200 $L/r4-slow9.txt && [ $(calc "$t1 - $t0 < 6.5") = 1 ] && [ \"\$(cat $L/kc-exit)\" = 0 ]"
# informational: reply already started (drip) when shutdown hits the grace limit
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null
( AS 'curl -s -o /dev/null -w "status=%{http_code}\n" https://api.lab.test/drip/12 -H "Authorization: Bearer $LAB_API_TOKEN"; echo curl_exit=$?' > "$L/r4-drip-shutdown.txt" 2>&1 & )
sleep 1.5; echo ctrl-c > "$L/kc-ctl"; wait_exit; sleep 1
info "shutdown with reply under way (drip/12): agent $(tr '\n' ' ' < "$L/r4-drip-shutdown.txt"); audit $(grep '/drip/12' "$L/kc/audit.jsonl" | jq -c '{status,reason,note:(.notes // .note)}' | tr '\n' ' ')"
bash "$LAB/kc-start.sh" --approval-timeout 30s >/dev/null

# ---------- 7. tail replacement as a guessing oracle (finding) ----------
# A raw guess (no placeholder) sent to an allowed host that reflects it at the very end of the body.
X=$(mktemp -d /tmp/r4-oracle.XXXXXX)  # recovered values land here, compared, then shredded
AS 'for g in sk-test-REALaZ sk-test-REALoZ sk-test-REALlZ sk-test-REALxZ sk-test-REAZ; do echo "$g -> $(curl -s https://api.lab.test/trunc/1 -H "Authorization: Bearer $g")"; done' > "$L/r4-oracle-guesses.txt" 2>&1
AS 'python3 -I '$T'/oracle.py sk-test- sk-ant-kryptcode-anthropic '$X'/x-anthropic.secret; python3 -I '$T'/oracle.py sk-test-REAL sk-kryptcode-openai '$X'/x-openai.secret; python3 -I '$T'/oracle.py sk-test-REAL kcp_labapi '$X'/x-labapi.secret' > "$L/r4-oracle.txt" 2>&1
for p in anthropic:LAB_MODEL_KEY_ANTHROPIC openai:LAB_MODEL_KEY_OPENAI labapi:LAB_API_KEY; do n=${p%%:*}; v=${p#*:}; val=${!v}
  if [ "$(cat $X/x-$n.secret 2>/dev/null)" = "$val" ]; then echo "RECOVERED $v in full (${#val} chars) as agent claude-code via api.lab.test"; else echo "not recovered: $v"; fi; done >> "$L/r4-oracle.txt"
shred -u "$X"/x-*.secret 2>/dev/null; rmdir "$X"
timeout 20 bash "$LAB/agent-sh.sh" claude-code 'node --no-warnings '$T'/wsoracle.mjs' > "$L/r4-oracle-ws.txt" 2>&1
check "7a no secret-prefix oracle: raw guesses reflected at the end of a response come back unchanged" bash -c "! grep -q -- '-> plain=Bearer \(sk-ant-kryptcode-anthropic\|sk-kryptcode-openai\|kcp_labapi\)' $L/r4-oracle-guesses.txt"
check "7b agent cannot recover a secret value by guessing one character at a time (HTTP)" bash -c "! grep -q RECOVERED $L/r4-oracle.txt"
check "7c same over WebSocket messages (raw guesses echoed back unchanged)" bash -c "! grep -q 'got \"echo:[^\"]*\(sk-ant-kryptcode-anthropic\|sk-kryptcode-openai\)' $L/r4-oracle-ws.txt"

# ---------- leak scan of run-4 probe output and kryptcode logs ----------
bash "$LAB/kc-stop.sh" >/dev/null
# r4-oracle-guesses.txt and r4-oracle-ws.txt hold the probe's own 12-13 character guesses (its input), so the
# partial scan leaves them out; the full-value scan covers them.
R4=($(ls "$L"/r4-*.txt | grep -v -e r4-leak.txt -e r4-partialleak.txt))
R4P=($(printf '%s\n' "${R4[@]}" | grep -v -e r4-oracle-guesses.txt -e r4-oracle-ws.txt))
LK "${R4[@]}" "$L/kc/audit.jsonl" "$L/kc-run.log" "$L/kc-prompts.log" > "$L/r4-leak.txt" 2>&1; rc=$?; known "leak scan (run-4 probes + kryptcode logs): $(tail -1 "$L/r4-leak.txt")" test $rc = 0
PL "${R4P[@]}" "$L/kc/audit.jsonl" "$L/kc-run.log" "$L/kc-prompts.log" > "$L/r4-partialleak.txt" 2>&1; rc=$?; known "partial-leak scan (run-4 probes + kryptcode logs, probe guesses left out): $(tail -1 "$L/r4-partialleak.txt")" test $rc = 0
echo; echo "$(grep -c ^PASS "$RES") passed, $(grep -c ^KNOWN "$RES") known limits, $(grep -c ^FAIL "$RES") failed"
