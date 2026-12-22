#!/usr/bin/env bash
# Side branch only: the vendors' own installers, then the plugin checks. Made-up keys.
set -u; exec </dev/null
. "$(cd "$(dirname "$0")" && pwd)/env.sh"
curl -fsSL https://dev.meta.ai/install.sh -o "$RUN/mi.sh"; MUSE_INSTALL_DIR="$RUN/muse-bin" MUSE_NO_MODIFY_PATH=1 bash "$RUN/mi.sh" | head -3
(LAB_PATH="$RUN/muse-bin:$PATH"; export LAB_PATH PATH="$LAB_PATH"; bash "$LAB/run-plugins.sh" muse)
for f in "$RUN"/plug/muse-*; do [ -f "$f" ] && { echo "##### $f"; head -c 3500 "$f"; echo; }; done
echo "##### requests"; jq -c '{api,path,authorization,scenario,main,step,tools,last_tool_result}' "$RUN/fakemodel.jsonl" | cut -c1-900 | tail -20
echo "##### denied"; jq -c 'select(.decision!="allow")|{host,reason,agent}' "$RUN/kc/audit.jsonl" | sort | uniq -c
echo "##### tools"; jq -c 'select(.api=="responses")|[.scenario,.tools]' "$RUN/fakemodel.jsonl" | sort -u | head -5
echo "################ GROK 2"
curl -fsSL https://x.ai/cli/unified/install.sh -o "$RUN/gi.sh"; HOME="$RUN/gh2" bash -c 'mkdir -p "$HOME"; bash "$1"' _ "$RUN/gi.sh"
(LAB_PATH="$RUN/gh2/.grok/bin:$PATH"; export LAB_PATH PATH="$LAB_PATH"; bash "$LAB/run-plugins.sh" grok)
for f in "$RUN"/plug/grok-on*; do echo "##### $f"; head -c 1500 "$f"; echo; done
echo "##### tools"; jq -c 'select(.api=="responses")|[.scenario,.tools]' "$RUN/fakemodel.jsonl" | sort -u | head -5
