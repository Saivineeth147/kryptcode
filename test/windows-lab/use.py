"""Everyday use of kryptcode.exe on Windows, and the places where Windows is different. Made-up keys only.

Usage: python use.py PATH\\kryptcode.exe
"""
import base64, glob, http.server, json, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, threading, time

K = str(pathlib.Path(sys.argv[1]).resolve())
HERE = pathlib.Path(__file__).resolve().parent
KEY = "lab-key-9f8e7d6c5b4a39281706f5e4d3c2b1a0"
ROOT = pathlib.Path(tempfile.mkdtemp(prefix="use")) / "Zoë Müller 日本"
ROOT.mkdir()
fails = 0


def check(name, ok, detail=""):
    global fails
    fails += not ok
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n      " + str(detail)[-900:]), flush=True)


class Echo(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        Echo.seen.append((self.path, auth))
        body = ("start " + auth + " end").encode()
        self.send_response(200)
        if self.path.startswith("/pause/") or self.path.startswith("/drop/"):
            cut = body.index(b"lab-key") + int(self.path.split("/")[2]) if b"lab-key" in body else 5
            if self.path.startswith("/pause/"):
                self.send_header("Content-Length", str(len(body)))
            else:
                self.send_header("Connection", "close"); self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            if self.path.startswith("/pause/"):
                self.wfile.write(body[:cut]); self.wfile.flush(); time.sleep(0.4); self.wfile.write(body[cut:])
            else:
                self.wfile.write(b"%x\r\n" % cut + body[:cut] + b"\r\n"); self.wfile.flush(); time.sleep(0.4)
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
            return
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, *a):  # a dropped connection is not news here
        pass


up = Server(("127.0.0.1", 0), Echo)
UP = up.server_address[1]
threading.Thread(target=up.serve_forever, daemon=True).start()


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def env(**more):
    e = {k: v for k, v in os.environ.items() if not re.search(r"proxy|token|kryptcode|ssl_cert|^home$", k, re.I)}
    e["LAB_KEY"] = KEY
    e.update(more)
    return e


def kc(*a, e=None, t=40, **kw):
    return subprocess.run([K, *a], env=e or env(), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=t, **kw)


class Setup:
    def __init__(self, name, key="from_env: LAB_KEY", extra="", write=None):
        self.dir = ROOT / name
        self.cfg = self.dir / "kryptcode.yaml"
        self.port = port()
        kc("init", "--config", str(self.cfg))
        text = f"""listen: 127.0.0.1:{self.port}
default: deny
require_agent_auth: true
secrets_over_plain_http: true
home: home
agents:
  - name: codex
    token_file: agents/codex.token
secrets:
  - name: lab
    {key}
    hosts: ["127.0.0.1:{UP}"]
    export_as: [LAB_API_KEY]
rules:
  - name: no-admin
    hosts: ["127.0.0.1:{UP}"]
    paths: ["/admin/**"]
    action: deny
  - name: lab
    hosts: ["127.0.0.1:{UP}"]
    action: allow
{extra}"""
        (write or (lambda p, s: p.write_text(s, encoding="utf-8")))(self.cfg, text)
        self.proc = None

    def run(self, e=None):
        self.log = open(self.dir / "run.log", "wb")
        self.proc = subprocess.Popen([K, "run", "--config", str(self.cfg)], env=e or env(), stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.3).close()
                return True
            except OSError:
                if self.proc.poll() is not None:
                    return False
                time.sleep(0.1)
        return False

    def out(self):
        return (self.dir / "run.log").read_text(encoding="utf-8", errors="replace")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill(); self.proc.wait()

    def get(self, path, auth="Bearer kcp_lab", pieces=None):
        """A request as an agent sends it; returns the whole answer, and each piece as it came in pieces."""
        tok = (self.dir / "agents" / "codex.token").read_text().strip()
        basic = base64.b64encode(f"codex:{tok}".encode()).decode()
        s = socket.create_connection(("127.0.0.1", self.port), 10); s.settimeout(10)
        s.sendall(f"GET http://127.0.0.1:{UP}{path} HTTP/1.1\r\nHost: 127.0.0.1:{UP}\r\nProxy-Authorization: Basic {basic}\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n".encode())
        got = b""
        while True:
            try:
                b = s.recv(65536)
            except OSError:
                break
            if not b:
                break
            got += b
            if pieces is not None:
                pieces.append((time.time(), got))
        s.close()
        return got.decode("latin1")


def show_exe():
    d = ROOT / "show src"; d.mkdir()
    (d / "go.mod").write_text("module show\ngo 1.21\n")
    (d / "main.go").write_text('''package main
import ("os"; "strings")
func main() { os.WriteFile(os.Getenv("SHOW_OUT"), []byte(strings.Join(os.Environ(), "\\n")), 0o600) }
''')
    subprocess.run(["go", "build", "-o", "rundll32.exe", "."], cwd=d, check=True)
    return d


# --- a setup in a folder with a space and letters outside ASCII
m = Setup("main")
check("run starts", m.run(), m.out())
check("the server gets the real key, the agent gets it back as the placeholder",
      "start Bearer kcp_lab end" in m.get("/x") and Echo.seen[-1][1] == "Bearer " + KEY, Echo.seen[-1:])
check("a denied path is refused", " 403 " in m.get("/admin/x").split("\r\n")[0])
p = kc("doctor", "--config", str(m.cfg), "--agent", "codex"); check("doctor", p.returncode == 0, p.stdout + p.stderr)
p = kc("refusals", "--config", str(m.cfg)); check("refusals reads the audit log while run writes it", p.returncode == 0 and "rule no-admin" in p.stdout, p.stdout + p.stderr)
check("the audit log holds no key", KEY not in (m.dir / "home" / "audit.jsonl").read_text(encoding="utf-8"))

# --- replies that stop in the middle of a key
worst = ""
for n in range(1, len(KEY), 3):
    pieces = []
    m.get(f"/pause/{n}", pieces=pieces); m.get(f"/drop/{n}", pieces=pieces)
    for _, got in pieces:
        for i in range(len(KEY), 7, -1):
            if KEY[:i].encode() in got:
                worst = max(worst, KEY[:i], key=len); break
check("a server that pauses or drops in the middle of a key shows none of it", not worst, f"{len(worst)} characters of the key")

# --- exec
p = kc("exec", "--config", str(m.cfg), "--agent", "codex", "--", "cmd", "/c", "exit 42"); check("exec passes the exit code on", p.returncode == 42, p.returncode)
p = kc("exec", "--config", str(m.cfg), "--agent", "codex", "--", "findstr", "needle", input="hay\nneedle in it\n"); check("exec passes piped input on", p.stdout.strip() == "needle in it", p.stdout + p.stderr)
p = kc("exec", "--config", str(m.cfg), "--agent", "codex", "--", "no-such-agent"); check("a missing program is a clear error", p.returncode == 1 and "no-such-agent" in p.stderr, p.stderr)
p = kc("exec", "--config", str(m.cfg), "--agent", "codex", "--", sys.executable, "-c", "import os; print(os.environ.get('LAB_KEY'), os.environ['LAB_API_KEY'], os.environ['KRYPTCODE_CONFIG'])")
check("the agent has the placeholder and not the key", p.stdout.startswith("None kcp_lab ") and str(m.cfg) in p.stdout, p.stdout + p.stderr)

mark = ROOT / "started"
py = f"open({str(mark)!r}, 'w')"
for more in ([], ["--lock-allow-port", "5432"]):
    p = kc("exec", "--config", str(m.cfg), "--agent", "codex", "--lock", *more, "--", sys.executable, "-c", py)
    check("exec --lock %srefuses, says why and starts nothing" % " ".join(more + [""]), p.returncode == 1 and "The agent was not started" in p.stderr and "windows" in p.stderr and not mark.exists(), p.stderr)

p = subprocess.run([r"C:\Program Files\Git\bin\bash.exe", "-c", 'eval "$("$K" env --config "$C" --agent codex)" && echo "$LAB_API_KEY|${LAB_KEY-gone}" && curl -s -o /dev/null -w "%{http_connect}" https://blocked.example/'],
                   env=env(K=K, C=str(m.cfg)), capture_output=True, text=True, encoding="utf-8")
check("env works in Git Bash", p.stdout == "kcp_lab|gone\n403", p.stdout + p.stderr)

# --- why says what the gateway does
for path, method, want in (("/x", "GET", "allow"), ("/admin/x", "GET", "deny")):
    p = kc("why", "--config", str(m.cfg), "--agent", "codex", "--method", method, f"http://127.0.0.1:{UP}{path}")
    real = "deny" if " 403 " in m.get(path).split("\r\n")[0] else "allow"
    check(f"why agrees with the gateway on {path}", real == want and re.search({"allow": r"\ballow", "deny": r"\b(deny|refuse|block)"}[want], p.stdout, re.I) and KEY not in p.stdout + p.stderr, p.stdout + p.stderr)
n = len(Echo.seen); kc("why", "--config", str(m.cfg), "--agent", "codex", f"http://127.0.0.1:{UP}/x"); check("why sends nothing", len(Echo.seen) == n)

# --- key storage that Windows does not have
for name, key, say in (("keychain", "from_keychain: {service: s, account: a}", "exists only on macOS"), ("1password", "from_1password: op://v/i/f", "not available yet")):
    s = Setup(name, key)
    for c in (["check"], ["check", "--read-keys"]):
        p = kc(*c, "--config", str(s.cfg)); check(f"{name}: {' '.join(c)} refuses and says why", p.returncode == 1 and say in p.stderr, p.stdout + p.stderr)
    up_ = s.run(); check(f"{name}: run does not start", not up_ and say in s.out(), s.out()); s.stop()

# --- login: what the browser gets
d = show_exe()
s = Setup("login", extra="""oauth:
  - name: prov
    client_id: abc
    client_secret_env: PROV_SECRET
    auth_url: https://idp.example/auth
    token_url: https://idp.example/token
    resource_hosts: [api.example]
""")
e = env(PROV_SECRET="lab-client-secret-0123456789", COPY_OF_KEY="Bearer " + KEY, KEEP_ME="kept", SHOW_OUT=str(ROOT / "browser.txt"))
e["PATH"] = str(d) + ";" + e.get("PATH", e.get("Path", "")); e.pop("Path", None)
q = subprocess.Popen([K, "login", "--config", str(s.cfg), "prov"], env=e, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
for _ in range(50):
    if (ROOT / "browser.txt").exists():
        break
    time.sleep(0.1)
time.sleep(0.5); q.kill(); said = q.communicate()[0].decode("utf-8", "replace")
got = (ROOT / "browser.txt").read_text(encoding="utf-8", errors="replace") if (ROOT / "browser.txt").exists() else "NOT OPENED " + said
check("login opens the browser without the real keys", "KEEP_ME=kept" in got and KEY not in got and "lab-client-secret" not in got, "\n".join(l for l in got.splitlines() if "KEY" in l or "NOT" in l or "SECRET" in l))

# --- two at once
p = subprocess.run([K, "run", "--config", str(m.cfg)], env=env(), stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=20)
check("a second run on the same port stops with a clear error", p.returncode == 1 and str(m.port) in p.stderr, p.stderr)
check("and the first one goes on", "start Bearer kcp_lab end" in m.get("/x"))
bad = []
for r in range(8):
    s = Setup(f"many{r}")
    ps = [subprocess.Popen([K, "exec", "--config", str(s.cfg), "--agent", "codex", "--", "cmd", "/c", "echo %LAB_API_KEY%"], env=env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for _ in range(12)]
    bad += [o for o in (x.communicate()[0].decode("utf-8", "replace").strip() for x in ps) if o != "kcp_lab"]
check("96 first agents, 12 at a time, right after init", not bad, f"{len(bad)} failed, such as: {bad[:2]}")
d2 = ROOT / "inits"; bad = []
for r in range(5):
    c = d2 / str(r) / "kryptcode.yaml"
    ps = [subprocess.Popen([K, "init", "--config", str(c)], env=env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT) for _ in range(6)]
    outs = [x.communicate()[0].decode("utf-8", "replace") for x in ps]
    q = kc("ca", "--config", str(c))
    bad += ([q.stderr] if q.returncode else []) + (outs if all(x.returncode for x in ps) else [])
check("six inits at once leave a setup", not bad, f"{len(bad)}: {bad[:2]}")
m.proc.kill(); m.proc.wait()
check("after a hard kill it starts again at once", m.run() and "start Bearer kcp_lab end" in m.get("/x"), m.out())

# --- files as Windows tools write them
s = Setup("bom", write=lambda p, t: p.write_text(t, encoding="utf-8-sig")); check("a config with a byte order mark (Notepad, PowerShell 5.1)", s.run() and "kcp_lab end" in s.get("/x"), s.out()); s.stop()
s = Setup("crlf", write=lambda p, t: p.write_bytes(t.replace("\n", "\r\n").encode())); check("a config with Windows line ends", s.run() and "kcp_lab end" in s.get("/x"), s.out()); s.stop()
for label, cmd in (("PowerShell 5.1: 'KEY' > file", "'%s' > '%s'"), ("PowerShell 5.1: Set-Content", "Set-Content -Path '%.0s%s' -Value '%s'"), ("PowerShell 5.1: Out-File -Encoding utf8", "'%s' | Out-File -Encoding utf8 '%s'")):
    s = Setup("key" + str(abs(hash(label)) % 1000), key="from_file: lab.key")
    f = str(s.dir / "lab.key").replace("'", "''")
    line = f"Set-Content -Path '{f}' -Value '{KEY}'" if "Set-Content" in label else cmd % (KEY, f)
    subprocess.run(["powershell", "-NoProfile", "-Command", line], check=True)
    up_ = s.run()
    if up_:
        n = len(Echo.seen); s.get("/x"); right = Echo.seen[-1][1] == "Bearer " + KEY if len(Echo.seen) > n else False
        check(f"key file written by {label}", right, "the server got a wrong key: %r" % (Echo.seen[-1:],))
    else:
        check(f"key file written by {label}", False, "run refuses: " + s.out())
    s.stop()
for label, key in (("backslashes", "from_file: sub\\lab.key"), ("a full path", "from_file: '%s'")):
    s = Setup("path-" + label.replace(" ", ""), key=key % (ROOT / ("path-" + label.replace(" ", "")) / "sub" / "lab.key") if "%s" in key else key)
    (s.dir / "sub").mkdir(); (s.dir / "sub" / "lab.key").write_text(KEY)
    check(f"key file named with {label}", s.run() and "kcp_lab end" in s.get("/x"), s.out()); s.stop()
prof = ROOT / "profile"; (prof / "keys").mkdir(parents=True); (prof / "keys" / "lab.key").write_text(KEY)
for t in ("~/keys/lab.key", "~\\keys\\lab.key"):
    s = Setup("tilde" + str(len(glob.glob(str(ROOT / "tilde*")))), key="from_file: " + t)
    check(f"key file named {t}", s.run(env(USERPROFILE=str(prof))) and "kcp_lab end" in s.get("/x"), s.out()); s.stop()

# --- do programs trust the CA when its folder has other letters in its name? (real hosts, no keys)
git = r"C:\Program Files\Git"
clients = {
    "Windows curl": [r"C:\Windows\System32\curl.exe", "-sS", "-o", "NUL", "-w", "%{http_code}", "https://registry.npmjs.org/-/ping"],
    "Git Bash curl": [git + r"\bin\bash.exe", "-c", "curl -sS -o /dev/null -w '%{http_code}' https://registry.npmjs.org/-/ping"],
    "node": ["node", "-e", "fetch('https://registry.npmjs.org/-/ping').then(r => console.log(r.status), e => console.log(e.cause || e))"],
    "Python urllib": [sys.executable, "-c", "import urllib.request; print(urllib.request.urlopen('https://registry.npmjs.org/-/ping').status)"],
    "Python requests": [sys.executable, "-c", "import requests; print(requests.get('https://registry.npmjs.org/-/ping').status_code)"],
    "git": ["git", "ls-remote", "https://github.com/Saivineeth147/kryptcode", "refs/tags/v0.5.0"],
    "npm": ["npm", "view", "is-odd@3.0.1", "version"],
}
subprocess.run([sys.executable, "-m", "pip", "install", "-q", "requests"])
for folder in ("plain", "Zoë Müller", "日本"):
    d = pathlib.Path(tempfile.mkdtemp(prefix="trust")) / folder
    cfg = d / "kryptcode.yaml"; pt = port()
    kc("init", "--config", str(cfg))
    cfg.write_text(cfg.read_text(encoding="utf-8").replace("8787", str(pt)), encoding="utf-8")
    g = subprocess.Popen([K, "run", "--config", str(cfg)], env=env(GITHUB_TOKEN="made-up-value-0123456789"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    for name, cmd in clients.items():
        p = kc("exec", "--config", str(cfg), "--agent", "codex", "--", *cmd, t=60)
        check(f"{name} trusts the CA in {folder}", any(x in p.stdout for x in ("200", "refs/tags/v0.5.0", "3.0.1")), p.stdout + p.stderr)
    g.kill()

# --- Ctrl-C in a real console window
from winpty import PtyProcess

def console(argv, wait_for, e):
    t = PtyProcess.spawn(argv, env=e, dimensions=(40, 160)); out = []
    threading.Thread(target=lambda: [out.append(x) for x in iter(lambda: read(t), None)], daemon=True).start()
    for _ in range(150):
        if wait_for in "".join(out):
            break
        time.sleep(0.1)
    t.sendcontrol("c"); t0 = time.time()
    while t.isalive() and time.time() - t0 < 15:
        time.sleep(0.1)
    alive = t.isalive(); time.sleep(0.5)
    if alive:
        t.terminate(force=True)
    return "".join(out), alive, t.exitstatus

def read(t):
    try:
        return t.read(4096)
    except Exception:
        return None

child = ROOT / "child.py"
child.write_text("import sys, time\nprint('child ready', flush=True)\ntry:\n    time.sleep(60)\nexcept KeyboardInterrupt:\n    print('child got ctrl-c', flush=True); sys.exit(7)\n")
out, alive, code = console([K, "exec", "--config", str(m.cfg), "--agent", "codex", "--", sys.executable, str(child)], "child ready", env())
check("Ctrl-C reaches the agent, and exec ends with its exit code", not alive and "child got ctrl-c" in out and code == 7, (alive, code, out))
m.stop()
out, alive, code = console([K, "run", "--config", str(m.cfg)], "listening on", env())
check("Ctrl-C stops run", not alive and "stopping" in out and code == 0, (alive, code, out))

print(f"{fails} failed")
sys.exit(1 if fails else 0)
