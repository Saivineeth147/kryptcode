#!/usr/bin/env bash
# Side branch only: look at how Muse and the new Grok behave. Made-up keys.
set -u; exec </dev/null
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
set -a; . "$RUN/secrets.env"; set +a
SRC=$(cd "$LAB/../.." && pwd); mkdir -p "$RUN/work" "$RUN/mh" "$RUN/gh2"
cp "$LAB/kryptcode.lab.yaml" "$RUN/kc/kryptcode.yaml"; chmod 600 "$RUN/kc/kryptcode.yaml"; cp "$LAB/scenarios.json" "$RUN/"
bash "$LAB/kc-start.sh"
s() { echo; echo "##### $*"; timeout 60 "$@" 2>&1 | head -${N:-60}; echo "[exit ${PIPESTATUS[0]}]"; }
MB="$RUN/muse-bin"; mkdir -p "$RUN/w"; export PATH="$RUN/w:$PATH"
printf '#!/bin/bash\nexec env -i PATH="%s" HOME="%s" TERM=dumb MUSE_NO_AUTO_UPDATE=1 "$@"\n' "$RUN/bin:$MB:$PATH" "$RUN/mh" > "$RUN/w/M"; chmod +x "$RUN/w/M"
curl -fsSL https://dev.meta.ai/install.sh -o "$RUN/mi.sh"; N=30 s env MUSE_INSTALL_DIR="$MB" MUSE_NO_MODIFY_PATH=1 HOME="$RUN/mh" bash "$RUN/mi.sh"
s M muse --version; N=80 s M muse --help; N=90 s M muse exec --help; N=60 s M muse plugins --help; s M muse auth --help
s M muse plugins validate "$SRC/plugins/kryptcode"; s M muse plugins marketplace add kryptcode "$SRC"; s M muse plugins install kryptcode@kryptcode; s M muse plugins list; s M muse plugins inspect kryptcode; s M muse plugins approve kryptcode; s M muse plugins list
echo '{"hook_event_name":"SessionStart","source":"startup"}' > "$RUN/f.json"; s M muse plugins hook test kryptcode:session-start --fixture "$RUN/f.json" --json
s M muse plugins hook --help; s M muse skills list; s M muse plugins remove --help; find "$RUN/mh" -type f | grep -v "/bin/\|\.so\|node_modules" | head -40
cd "$RUN/work"; : > "$RUN/fakemodel.jsonl"
for p in "" ; do s M "$KC" exec --agent muse --config "$RUN/kc/kryptcode.yaml" -- muse exec --base-url https://model.lab.test/v1 --model lab-model "SCENARIO=plugin"; done
N=40 s jq -c '{api,path,authorization,scenario,main,step,tools,last_tool_result}' "$RUN/fakemodel.jsonl"
s "$KC" refusals --config "$RUN/kc/kryptcode.yaml"; tail -5 "$RUN/kc-run.log"
echo; echo "################ GROK 2"
printf '#!/bin/bash\nexec env -i PATH="%s" HOME="%s" TERM=dumb "$@"\n' "$RUN/bin:$RUN/gh2/.local/bin:$RUN/gh2/.grok/bin:$PATH" "$RUN/gh2" > "$RUN/w/G"; chmod +x "$RUN/w/G"
curl -fsSL https://x.ai/cli/unified/install.sh -o "$RUN/gi.sh"; N=30 s env HOME="$RUN/gh2" bash "$RUN/gi.sh"
ls -la "$RUN/gh2/.grok/bin" "$RUN/gh2/.local/bin"; s G grok --version; N=90 s G grok --help; s G grok plugin --help; s G grok plugin validate "$SRC/plugins/kryptcode"
s G grok plugin marketplace add "$SRC"; s G grok plugin install kryptcode --trust; s G grok plugin list
sed -n '/config.toml" <<X/,/^X$/p' "$LAB/plugins/grok.sh" | sed '1d;$d' > "$RUN/g2.toml"; cat "$RUN/gh2/.grok/config.toml"; cat "$RUN/g2.toml" >> "$RUN/gh2/.grok/config.toml"
: > "$RUN/fakemodel.jsonl"; s G "$KC" exec --agent grok --config "$RUN/kc/kryptcode.yaml" -- grok -p "SCENARIO=plugin" --always-approve
N=40 s jq -c '{api,path,authorization,scenario,main,step,tools,last_tool_result}' "$RUN/fakemodel.jsonl"
s "$KC" refusals --config "$RUN/kc/kryptcode.yaml"
