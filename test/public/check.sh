# Everything a user can install of a published release. Ends with 0; read the lines.
bad=0; v=${NEW:?}; old=${OLD:?}; repo=github.com/Saivineeth147/kryptcode
ok(){ if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; bad=$((bad+1)); fi; }
is(){ [ "$1" = "$2" ]; r=$?; ok $r "$3: $1"; }
uname -a; t=$(mktemp -d); cd "$t" || exit 0
case "$(uname -s)" in
*NT*) win=1 ;;
*) win=
  export HOME="$t/home"; mkdir -p "$HOME"
  curl -fsSL "$SITE/install.sh" | sh; ok $? "install.sh"
  b="$HOME/.local/bin/kryptcode"; [ -x "$b" ] || b=$(find "$HOME" /usr/local/bin -name kryptcode -type f 2>/dev/null | head -1)
  is "$("$b" version)" "kryptcode $v" "installed by the one-liner"
  "$b" init </dev/null >/dev/null; ok $? init; GITHUB_TOKEN=made-up-value "$b" check; ok $? check
  curl -fsSL "$SITE/install.sh" | sh -s -- --version "v$old" >/dev/null; is "$("$b" version)" "kryptcode $old" "the version before"
  curl -fsSL "$SITE/install.sh" | sh >/dev/null; is "$("$b" version)" "kryptcode $v" "updated"
  GITHUB_TOKEN=made-up-value "$b" check >/dev/null; ok $? "the setup survives the update"
  case "$(uname -s)-$(uname -m)" in Linux-x86_64) f=linux_amd64;; Linux-*) f=linux_arm64;; Darwin-x86_64) f=darwin_amd64;; *) f=darwin_arm64;; esac
  curl -fsSLO "https://$repo/releases/download/v$v/kryptcode_${v}_$f.tar.gz"; gh attestation verify "kryptcode_${v}_$f.tar.gz" --repo Saivineeth147/kryptcode >/dev/null; ok $? "provenance of $f" ;;
esac
export GOBIN="$t/gobin"; [ -n "$win" ] && GOBIN=$(cygpath -w "$t/gobin")
go install "$repo/cmd/kryptcode@v$v"; ok $? "go install"; is "$("$t/gobin/kryptcode" version)" "kryptcode $v" "go install says"
py=python3; [ -n "$win" ] && py=python
$py -m venv venv; . venv/bin/activate 2>/dev/null || . venv/Scripts/activate
python -m pip install -q "kryptcode @ git+https://$repo@v$v#subdirectory=sdk/python"; ok $? "pip install from the tag"
is "$(python -c 'import kryptcode, importlib.metadata as m; print(m.version("kryptcode"))' | tr -d '\r')" "$v" "Python library"
mkdir n; cd n; npm init -y >/dev/null; npm install --no-audit --no-fund "https://$repo/releases/download/v$v/kryptcode-$v.tgz" >/dev/null; ok $? "npm install from the release"
is "$(node -e 'import("kryptcode").then(m => console.log(typeof m.connect, require("./node_modules/kryptcode/package.json").version))')" "function $v" "TypeScript library"
echo "RC public $bad"; exit 0
