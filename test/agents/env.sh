# Sourced by every lab script: paths and platform differences in one place.
LAB=${LAB:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}
export LAB
case "$(uname -s)" in
  Linux*) LAB_OS=linux ;;
  Darwin*) LAB_OS=macos ;;
  MINGW*|MSYS*|CYGWIN*) LAB_OS=windows ;;
  *) LAB_OS=other ;;
esac
export LAB_OS
export RUN=${RUN:-${TMPDIR:-/tmp}/labrun}
export NM=${NM:-$RUN/nm}
EXE=; [ "$LAB_OS" = windows ] && EXE=.exe
export KC=${KC:-$RUN/bin/kryptcode$EXE}
export LAB_PATH=${LAB_PATH:-$PATH}
export LAB_HOME=${LAB_HOME:-$HOME}
mkdir -p "$RUN"
[ -f "$RUN/secrets.env" ] || python3 -I "$LAB/gen-secrets.py" "$RUN/secrets.env"
case "$LAB_OS" in
  windows) HOSTS_FILE=/c/Windows/System32/drivers/etc/hosts ;;
  *) HOSTS_FILE=/etc/hosts ;;
esac
# ENV0: env -i plus the variables Windows needs to start any program. clean_env NAME=VALUE... CMD...
# runs CMD with only those variables. Use "${ENV0[@]}" where a function cannot go (nohup).
ENV0=(env -i)
if [ "$LAB_OS" = windows ]; then
  # Git Bash keeps Windows' own spelling of some names (ProgramData, SystemRoot), so match any case
  while IFS= read -r kv; do
    case "${kv%%=*}" in
      [Ss][Yy][Ss][Tt][Ee][Mm][Rr][Oo][Oo][Tt]|[Ss][Yy][Ss][Tt][Ee][Mm][Dd][Rr][Ii][Vv][Ee]|[Ww][Ii][Nn][Dd][Ii][Rr]|[Cc][Oo][Mm][Ss][Pp][Ee][Cc]|[Pp][Aa][Tt][Hh][Ee][Xx][Tt]|\
      [Tt][Ee][Mm][Pp]|[Tt][Mm][Pp]|[Uu][Ss][Ee][Rr][Pp][Rr][Oo][Ff][Ii][Ll][Ee]|[Aa][Pp][Pp][Dd][Aa][Tt][Aa]|\
      [Ll][Oo][Cc][Aa][Ll][Aa][Pp][Pp][Dd][Aa][Tt][Aa]|[Pp][Rr][Oo][Gg][Rr][Aa][Mm][Dd][Aa][Tt][Aa]|CURL_HOME) ENV0+=("$kv") ;;
    esac
  done < <(env | grep -E '^[A-Za-z_][A-Za-z0-9_]*=')
  ENV0+=(MSYS2_ARG_CONV_EXCL="path=")  # Git Bash rewrites "path=/x" arguments to native programs into C:/...
fi
clean_env() { "${ENV0[@]}" "$@"; }
calc() { python3 -c 'import sys; v = eval(sys.argv[1], {}); print(int(v) if isinstance(v, bool) else round(v, 3))' "$1"; }  # no bc in Git Bash
now() { python3 -c 'import time; print("%.3f" % time.time())'; }
sha256() { python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }
