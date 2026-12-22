echo "command: MARK=$MARK HTTPS_PROXY=$HTTPS_PROXY"
p=$$; for i in 1 2 3 4 5 6; do
  c=$(ps -o args= -p $p | tr '\n' ' ' | cut -c1-90); echo "  pid $p MARK=$(tr '\0' '\n' </proc/$p/environ 2>/dev/null | sed -n 's/^MARK=//p') proxy=$(tr '\0' '\n' </proc/$p/environ 2>/dev/null | sed -n 's/^HTTPS_PROXY=//p' | sed 's/.*@//') $c"
  case $c in "grok "*|grok) break ;; esac
  p=$(ps -o ppid= -p $p | tr -d ' '); [ "${p:-1}" -gt 1 ] || { echo "  (parent is init)"; break; }; done
