"""Run 3: look for PARTS of real secrets (>= MIN chars, default 12) in files, raw or after decoding
base64 (std/url, any alignment), hex and %xx. Prints the secret's name, the form and how many characters
showed (never the value). Exit 1 on any hit. Usage: python3 -I partialleak.py [--min N] FILE..."""
import base64, binascii, os, re, sys, urllib.parse
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]; MIN = 12
if args[:1] == ["--min"]:
    MIN = int(args[1]); args = args[2:]
sec = {}
for line in open(os.path.join(os.environ.get("RUN", "/tmp/labrun"), "secrets.env")):
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        if k.endswith("_B64"):
            k, v = k[:-4], base64.b64decode(v).decode()
        sec[k] = v.strip("'")
def longest(hay, s):
    best = 0
    for i in range(len(s)):
        lo = best + 1
        while i + lo <= len(s) and s[i:i + lo] in hay:
            best = lo; lo += 1
    return best
def decodings(text):
    yield "raw", text
    yield "pct", urllib.parse.unquote(text)
    for m in re.finditer(r"[A-Za-z0-9+/_-]{8,}={0,2}", text):
        t = m.group(0)
        for k in range(4):
            for alt in (t, t.replace("-", "+").replace("_", "/")):
                s = alt[k:]; s = s[: len(s) - len(s) % 4]
                try:
                    yield "base64", base64.b64decode(s).decode("latin-1")
                except (binascii.Error, ValueError):
                    pass
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){6,}", text):
        for k in (0, 1):
            h = m.group(0)[k:]; h = h[: len(h) - len(h) % 2]
            try:
                yield "hex", bytes.fromhex(h).decode("latin-1")
            except ValueError:
                pass
hits = 0
for path in args:
    text = open(path, encoding="utf-8", errors="replace").read()
    seen = {}
    for form, d in decodings(text):
        for name, v in sec.items():
            n = longest(d, v)
            if n >= MIN and n > seen.get((name, form), 0):
                seen[(name, form)] = n
    for (name, form), n in sorted(seen.items()):
        hits += 1
        print("PARTIAL %s: %s (%s) %d of %d characters" % (path, name, form, n, len(sec[name])))
print("partialleak: %d files, %d hits (min %d chars)" % (len(args), hits, MIN))
sys.exit(1 if hits else 0)
