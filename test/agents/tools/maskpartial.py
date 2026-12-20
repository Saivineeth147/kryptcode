"""Run 3: mask PARTS (>= MIN chars, default 10) of real secrets in files, in place: raw substrings, their
every-byte %xx forms and base64 tokens whose decoding holds such a part. Usage: python3 -I maskpartial.py FILE..."""
import base64, binascii, os, re, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIN = 10
sec = {}
for line in open(os.path.join(os.environ.get("RUN", "/tmp/labrun"), "secrets.env")):
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        if k.endswith("_B64"):
            k, v = k[:-4], base64.b64decode(v).decode()
        sec[k] = v.strip("'")
def parts(v):
    return sorted({v[i:j] for i in range(len(v)) for j in range(i + MIN, len(v) + 1)}, key=len, reverse=True)
def has_part(d):
    for name, v in sec.items():
        for i in range(len(v) - MIN + 1):
            if v[i:i + MIN] in d:
                return name
    return None
for path in sys.argv[1:]:
    t = open(path, encoding="utf-8", errors="surrogateescape").read()
    o = t
    for name, v in sec.items():
        for p in parts(v):
            if p in t:
                t = t.replace(p, "<PART:%s>" % name)
            for lo in (True, False):
                e = "".join(("%%%02x" if lo else "%%%02X") % c for c in p.encode())
                if e in t:
                    t = t.replace(e, "<PART:%s:pct>" % name)
    def b64sub(m):
        tok = m.group(0)
        for k in range(4):
            for alt in (tok, tok.replace("-", "+").replace("_", "/")):
                s = alt[k:]; s = s[: len(s) - len(s) % 4]
                try:
                    n = has_part(base64.b64decode(s).decode("latin-1"))
                except (binascii.Error, ValueError):
                    n = None
                if n:
                    return "<PART:%s:base64>" % n
        return tok
    t = re.sub(r"[A-Za-z0-9+/_-]{12,}={0,2}", b64sub, t)
    if t != o:
        open(path, "w", encoding="utf-8", errors="surrogateescape").write(t)
        print("masked parts in", path)
