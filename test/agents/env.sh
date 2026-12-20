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
  ENV0=(env -i SYSTEMROOT="$SYSTEMROOT" WINDIR="$WINDIR" COMSPEC="$COMSPEC" PATHEXT="$PATHEXT" TEMP="$TEMP" TMP="$TMP"
        USERPROFILE="$USERPROFILE" APPDATA="$APPDATA" LOCALAPPDATA="$LOCALAPPDATA" PROGRAMDATA="$PROGRAMDATA")
fi
clean_env() { "${ENV0[@]}" "$@"; }
calc() { python3 -c 'import sys; v = eval(sys.argv[1], {}); print(int(v) if isinstance(v, bool) else round(v, 3))' "$1"; }  # no bc in Git Bash
now() { python3 -c 'import time; print("%.3f" % time.time())'; }
sha256() { python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }
