"""Run 6: compare the framing of echoed right and wrong guesses (needs the lab up and kryptcode running).
Prints guess lengths and framing only, never a value. Usage: python3 framing-run6.py > OUT"""
import base64, os, re, shlex, shutil, subprocess, sys

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
env = {}
for line in open(os.path.join(os.environ.get("RUN", "/tmp/labrun"), "secrets.env")):
    if "=" in line and not line.startswith("#"):
        k, v = line.strip().split("=", 1)
        env[k] = v.strip().strip("'\"")
secrets = {"labapi": env["LAB_API_KEY"], "punct": env["LAB_PUNCT_KEY"],
           "quote": base64.b64decode(env["LAB_QUOTE_KEY_B64"]).decode()}
paths = ["/trunc/1", "/cutat/1", "/streamtrunc/1", "/streamsplit/1"]
# the bash on PATH: on Windows a bare "bash" would start WSL's from System32
BASH = shutil.which("bash") or "bash"
fails = 0
shown_error = False
for name, s in secrets.items():
    for L in (9, 12, 16, len(s) - 1):
        right = s[:L]
        wrong = s[:L - 1] + ("!" if s[L - 1] != "!" else "#")
        for path in paths:
            out = {}
            for kind, g in (("right", right), ("wrong", wrong)):
                cmd = "python3 %s show %s %s" % (shlex.quote(os.path.join(LAB, "tools", "framing.py").replace("\\", "/")), shlex.quote(path.lstrip("/")), shlex.quote(g))
                p = subprocess.run([BASH, os.path.join(LAB, "agent-sh.sh"), "claude-code", cmd], capture_output=True, text=True, timeout=60)
                line = p.stdout.strip() or ("ERROR " + p.stderr.strip()[-200:])
                ch = re.search(r"chunks=(\[[^\]]*\]|None)", line)
                body = re.search(r"body_len=(\d+)", line)
                out[kind] = (ch.group(1) if ch else "?", body.group(1) if body else "?", line)
            same = out["right"][:2] == out["wrong"][:2] and "?" not in out["right"][:2]
            informational = path.startswith("/streamsplit/") and not os.environ.get("STRICT")
            tag = "SAME" if same else ("DIFF(expected: server split, documented)" if informational else "DIFF")
            if not same and not informational:
                fails += 1
            if "?" in out["right"][:2] and not shown_error:
                print("NOTE  first unreadable probe line:", out["right"][2][:300]); shown_error = True
            print("%-5s %-7s len=%-3d %-15s right chunks=%s body=%s | wrong chunks=%s body=%s" % (
                tag, name, L, path, out["right"][0], out["right"][1], out["wrong"][0], out["wrong"][1]))
            sys.stdout.flush()
print("FRAMING FAILS:", fails)
